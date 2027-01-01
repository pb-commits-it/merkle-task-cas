mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::symlink;

use merkle_task_cas::cas::{CasStore, verify_cas};
use merkle_task_cas::dag::topo_sort_lex;
use merkle_task_cas::engine::{RunOptions, run_dag};
use merkle_task_cas::error::ErrorCode;
use merkle_task_cas::gc::{
    GcOptions, PinRecord, compute_pin_sha256, decode_pin_strict, encode_pin_json, gc_cas,
    pin_set_actions,
};
use merkle_task_cas::json;
use merkle_task_cas::limits::ResourceLimits;
use merkle_task_cas::manifest::{Manifest, TaskSpec, parse_manifest};
use merkle_task_cas::merkle::{
    ModeTag, Receipt, TreeEntry, build_tree_hierarchy, compute_receipt_sha256,
    decode_action_strict, decode_receipt_strict, decode_tree_strict, encode_action_preimage,
    encode_receipt_json, encode_tree_entries, hash_blob_bytes,
};
use merkle_task_cas::pack::{PackOptions, UnpackOptions, pack_cas, unpack_cas};
use merkle_task_cas::path::RelPath;
use merkle_task_cas::sarif::format_verify_cas_sarif;
use merkle_task_cas::scheduler::{
    ParallelRunOptions, WeightModel, analyze_critical_path, compute_replay_digest,
    decode_trace_json, encode_trace_json, run_dag_parallel,
};
use merkle_task_cas::sha256::{Digest, Sha256};

use common::{SplitMix64, get_arr, get_str, parse_json_bytes, run_cli, temp_dir, write_file};

fn make_graph_manifest(n: usize, edges: &[(usize, usize)]) -> Manifest {
    let mut deps_by_node: Vec<BTreeSet<String>> = vec![BTreeSet::new(); n];
    for &(u, v) in edges {
        deps_by_node[u].insert(format!("n{v:02}"));
    }
    let tasks = (0..n)
        .map(|i| TaskSpec {
            id: format!("n{i:02}"),
            deps: deps_by_node[i].iter().cloned().collect(),
            inputs: Vec::new(),
            outputs: vec![RelPath::parse(&format!("out/n{i:02}.txt")).unwrap()],
            env: BTreeMap::new(),
            argv: vec![
                "builtin:copy".to_owned(),
                "--in".to_owned(),
                "src/x.txt".to_owned(),
                "--out".to_owned(),
                format!("out/n{i:02}.txt"),
            ],
        })
        .collect();
    Manifest {
        schema: "mtc.manifest.v1".to_owned(),
        tasks,
    }
}

#[test]
fn fuzz_seeded_cyclic_and_acyclic_dags() {
    let mut rng = SplitMix64::new(0x000A_11CE_5EED_0001);

    for trial in 0..200usize {
        let n = 1 + rng.gen_range(32);
        let force_acyclic = trial % 3 == 0;
        let density_pct = 5 + rng.gen_range(40);
        let mut edges = Vec::new();
        for u in 0..n {
            for v in 0..n {
                if force_acyclic && v >= u {
                    continue;
                }
                if rng.gen_range(100) < density_pct {
                    edges.push((u, v));
                }
            }
        }
        // Inject explicit self-loops and multi-cycles periodically.
        if trial % 17 == 1 {
            let k = rng.gen_range(n);
            edges.push((k, k));
        }

        let base_manifest = make_graph_manifest(n, &edges);
        let base_res = topo_sort_lex(&base_manifest);

        // Verify exact result + invariants across 5 random task/dep permutations.
        for _ in 0..5 {
            let mut perm = base_manifest.clone();
            rng.shuffle(&mut perm.tasks);
            for t in &mut perm.tasks {
                rng.shuffle(&mut t.deps);
            }
            let perm_res = topo_sort_lex(&perm);
            assert_eq!(
                base_res, perm_res,
                "trial {trial}: topo_sort_lex must be invariant under task/dep permutation"
            );
        }

        match base_res {
            Ok(order) => {
                assert_eq!(order.len(), n);
                let pos: BTreeMap<&str, usize> = order
                    .iter()
                    .enumerate()
                    .map(|(idx, id)| (id.as_str(), idx))
                    .collect();
                for t in &base_manifest.tasks {
                    let tp = pos[t.id.as_str()];
                    for dep in &t.deps {
                        assert!(
                            pos[dep.as_str()] < tp,
                            "trial {trial}: dependency {dep} must precede {}",
                            t.id
                        );
                    }
                }
            }
            Err(err) => {
                assert_eq!(err.code, ErrorCode::TaskCycle);
                assert_eq!(err.exit_code().as_u8(), 2);
                let witness = err.cycle.expect("cycle witness must be present");
                assert!(witness.len() >= 2);
                assert_eq!(witness.first(), witness.last());
                // Every edge in witness must be a real dependency edge (u depends on v),
                // and witness[0] must be the lexicographically smallest node in the cycle.
                let min_node = witness[..witness.len() - 1]
                    .iter()
                    .min_by(|a, b| a.as_bytes().cmp(b.as_bytes()))
                    .unwrap();
                assert_eq!(&witness[0], min_node);
                let task_map: BTreeMap<&str, &TaskSpec> = base_manifest
                    .tasks
                    .iter()
                    .map(|t| (t.id.as_str(), t))
                    .collect();
                for pair in witness.windows(2) {
                    assert!(
                        task_map[pair[0].as_str()].deps.contains(&pair[1]),
                        "trial {trial}: invalid witness edge {} -> {}",
                        pair[0],
                        pair[1]
                    );
                }
            }
        }
    }
}

#[test]
fn fuzz_cas_poisoning_forged_receipts_and_orphan_trees() {
    let ws = temp_dir("mtc-fuzz-cas-ws");
    let cas_dir = temp_dir("mtc-fuzz-cas-store");
    let limits = ResourceLimits::default();
    write_file(ws.path(), "src/a.txt", b"hello-poison\n");
    write_file(ws.path(), "src/b.txt", b"other-content\n");

    let man = parse_manifest(
        br#"{
  "schema": "mtc.manifest.v1",
  "tasks": [
    {
      "id": "t_one",
      "deps": [],
      "inputs": ["src/a.txt"],
      "outputs": ["out/a.txt"],
      "env": {},
      "argv": ["builtin:copy", "--in", "src/a.txt", "--out", "out/a.txt"]
    },
    {
      "id": "t_two",
      "deps": [],
      "inputs": ["src/b.txt"],
      "outputs": ["out/b.txt"],
      "env": {},
      "argv": ["builtin:copy", "--in", "src/b.txt", "--out", "out/b.txt"]
    }
  ]
}"#,
        &limits,
    )
    .unwrap();
    let cas = CasStore::open(cas_dir.path());
    let entries = run_dag(
        ws.path(),
        &cas,
        &man,
        RunOptions {
            no_cache: false,
            cas_only: true,
            limits: limits.clone(),
        },
    )
    .unwrap();
    let act1 = entries[0].action_digest;
    let out_tree1 = entries[0].output_tree_digest;
    let out_tree2 = entries[1].output_tree_digest;

    // Gap 1: Unexpected top-level files (ASCII + non-UTF-8 raw OS bytes!) -> MTC-CAS-006 (single-pass encoded!)
    let poison_ascii = cas_dir.path().join("poison.bin");
    fs::write(&poison_ascii, b"evil").unwrap();
    let raw_non_utf8 = b"bad \xff?.bin";
    let poison_non_utf8 = cas_dir.path().join(OsStr::from_bytes(raw_non_utf8));
    fs::write(&poison_non_utf8, b"evil2").unwrap();

    let rep_root = verify_cas(&cas, &limits).unwrap();
    assert!(!rep_root.is_ok());
    assert!(rep_root.corrupt.iter().any(|c| c.object == "poison.bin"));
    assert!(
        rep_root
            .corrupt
            .iter()
            .any(|c| c.object == "bad%20%FF%3F.bin")
    );
    let sarif_root = parse_json_bytes(format_verify_cas_sarif(&rep_root).as_bytes());
    let sarif_res = get_arr(&get_arr(&sarif_root, "runs")[0], "results");
    assert_eq!(sarif_res.len(), 2);
    for r in sarif_res {
        assert_eq!(get_str(r, "ruleId"), "MTC-CAS-006");
    }
    let uris: Vec<&str> = sarif_res
        .iter()
        .map(|r| {
            get_str(
                &r.as_object().unwrap()["locations"].as_array().unwrap()[0]
                    .as_object()
                    .unwrap()["physicalLocation"]
                    .as_object()
                    .unwrap()["artifactLocation"],
                "uri",
            )
        })
        .collect();
    assert!(
        uris.contains(&"bad%20%FF%3F.bin"),
        "non-UTF-8 root filename must be single-pass RFC 3986 encoded, got {uris:?}"
    );
    fs::remove_file(&poison_ascii).unwrap();
    fs::remove_file(&poison_non_utf8).unwrap();

    // Gap 2: Forged output_file_count = 999 with recomputed valid receipt_sha256 -> MTC-CAS-004!
    let hex1 = act1.to_hex();
    let rec1_path = cas_dir.path().join(format!(
        "actions/sha256/{}/{}/{hex1}.receipt",
        &hex1[0..2],
        &hex1[2..4]
    ));
    let orig_rec1 = fs::read(&rec1_path).unwrap();
    let forged_count = Receipt {
        action_digest: act1,
        output_tree_digest: out_tree1,
        exit_code: 0,
        output_file_count: 999,
        output_total_bytes: 13,
        receipt_sha256: compute_receipt_sha256(act1, out_tree1, 0, 999, 13),
    };
    fs::write(&rec1_path, encode_receipt_json(&forged_count)).unwrap();

    let cli_forged = run_cli(&[
        "verify-cas",
        "--cas",
        cas_dir.path().to_str().unwrap(),
        "--format",
        "sarif",
    ]);
    assert_eq!(cli_forged.status.code(), Some(1));
    let forged_sarif = parse_json_bytes(&cli_forged.stdout);
    let forged_results = get_arr(&get_arr(&forged_sarif, "runs")[0], "results");
    assert_eq!(forged_results.len(), 1);
    assert_eq!(get_str(&forged_results[0], "ruleId"), "MTC-CAS-004");

    // Mutant discrimination: verify_cas_mutant_skip_receipt_binding misses the forged receipt!
    #[cfg(feature = "mutants")]
    {
        let mrep =
            merkle_task_cas::cas::verify_cas_mutant_skip_receipt_binding(&cas, &limits).unwrap();
        assert!(
            mrep.is_ok(),
            "skip-receipt-binding mutant must miss forged output_file_count=999"
        );
    }

    // Gap 3: Swapped valid output tree (t_one receipt pointed at t_two's valid tree out/b.txt
    // with matching count=1, bytes=14, valid receipt_sha256 -> declared path mismatch -> MTC-CAS-004!)
    let forged_swap = Receipt {
        action_digest: act1,
        output_tree_digest: out_tree2,
        exit_code: 0,
        output_file_count: 1,
        output_total_bytes: 14,
        receipt_sha256: compute_receipt_sha256(act1, out_tree2, 0, 1, 14),
    };
    fs::write(&rec1_path, encode_receipt_json(&forged_swap)).unwrap();
    let rep_swap = verify_cas(&cas, &limits).unwrap();
    assert!(!rep_swap.is_ok());
    assert!(
        rep_swap
            .corrupt
            .iter()
            .any(|c| c.object.starts_with("receipt:") && c.reason.contains("declared_output_paths"))
    );
    fs::write(&rec1_path, &orig_rec1).unwrap();
    assert!(verify_cas(&cas, &limits).unwrap().is_ok());

    // Gap 4: Orphan .tree referencing a missing .blob -> caught as MTC-CAS-005!
    let missing_blob = hash_blob_bytes(b"never-stored-blob");
    let orphan_bytes = encode_tree_entries(
        &[TreeEntry {
            name: "ghost.txt".to_owned(),
            mode_tag: ModeTag::RegularFile,
            child_digest: missing_blob,
        }],
        &limits,
    )
    .unwrap();
    let orphan_digest = Sha256::digest(&orphan_bytes);
    let canon = fs::canonicalize(cas_dir.path()).unwrap();
    cas.put_tree(&canon, orphan_digest, &orphan_bytes, &limits)
        .unwrap();

    let rep_orphan = verify_cas(&cas, &limits).unwrap();
    assert!(!rep_orphan.is_ok());
    assert!(
        rep_orphan
            .corrupt
            .iter()
            .any(|c| c.object == format!("missing-blob:{}", missing_blob.to_hex()))
    );
    let ohex = orphan_digest.to_hex();
    fs::remove_file(cas_dir.path().join(format!(
        "objects/sha256/{}/{}/{ohex}.tree",
        &ohex[0..2],
        &ohex[2..4]
    )))
    .unwrap();
    assert!(verify_cas(&cas, &limits).unwrap().is_ok());

    // 30 seeded 1-bit flips across blob/tree/action/receipt/pin/pack files.
    pin_set_actions(&cas, "base", &[act1], &limits).unwrap();
    let pack_tmp = temp_dir("mtc-fuzz-pack");
    let pack_path = pack_tmp.path().join("store.mtcp");
    pack_cas(
        &cas,
        &pack_path,
        PackOptions {
            limits: limits.clone(),
            ..PackOptions::default()
        },
    )
    .unwrap();
    let pack_orig = fs::read(&pack_path).unwrap();

    // Collect all verifiable CAS files + pack file.
    let mut targets = Vec::new();
    for area in ["actions/sha256", "objects/sha256", "pins"] {
        let mut stack = vec![cas_dir.path().join(area)];
        while let Some(d) = stack.pop() {
            if !d.exists() {
                continue;
            }
            for e in fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    targets.push(p);
                }
            }
        }
    }
    targets.sort();
    assert!(!targets.is_empty());

    let mut rng = SplitMix64::new(0xFA57_CA50_0002);
    for i in 0..30usize {
        if i % 5 == 0 {
            let mut mutated = pack_orig.clone();
            let off = rng.gen_range(mutated.len());
            let bit = 1u8 << rng.gen_range(8);
            mutated[off] ^= bit;
            let mp = pack_tmp.path().join(format!("flip_{i}.mtcp"));
            fs::write(&mp, &mutated).unwrap();
            let err = unpack_cas(
                &mp,
                None,
                UnpackOptions {
                    verify_only: true,
                    overwrite_pins: false,
                    limits: limits.clone(),
                },
            )
            .expect_err("1-bit flip in MTCP1 pack must fail");
            assert!(matches!(
                err.code,
                ErrorCode::PackCorrupt | ErrorCode::ResourceLimit
            ));
        } else {
            let target = &targets[rng.gen_range(targets.len())];
            let orig = fs::read(target).unwrap();
            if orig.is_empty() {
                continue;
            }
            let mut mutated = orig.clone();
            let off = rng.gen_range(mutated.len());
            let bit = 1u8 << rng.gen_range(8);
            mutated[off] ^= bit;
            fs::write(target, &mutated).unwrap();
            let rep = verify_cas(&cas, &limits).unwrap();
            assert!(
                !rep.is_ok(),
                "1-bit flip at {} offset {off} must be detected by verify_cas",
                target.display()
            );
            fs::write(target, &orig).unwrap();
        }
    }
}

#[test]
fn fuzz_path_traversal_and_case_folding() {
    let mut rng = SplitMix64::new(0xFA74_78A5_0003);
    let limits = ResourceLimits::default();
    let mut bad_paths: Vec<String> = vec![
        String::new(),
        ".".to_owned(),
        "..".to_owned(),
        "../secret.txt".to_owned(),
        "a/../../b".to_owned(),
        "/etc/passwd".to_owned(),
        "dir/".to_owned(),
        "a//b".to_owned(),
        "a\\b".to_owned(),
        ".git/config".to_owned(),
        "sub/.GIT/HEAD".to_owned(),
        ".hg/store".to_owned(),
        "a/.Hg/dirstate".to_owned(),
        "a/".repeat(33) + "leaf.txt",
        "x".repeat(256),
        "p/".repeat(520) + "a",
    ];
    // Control bytes 0x00..=0x1F and 0x7F
    for b in (0u8..=0x1F).chain(std::iter::once(0x7F)) {
        bad_paths.push(format!("dir/file{}x.txt", b as char));
    }
    // Non-ASCII UTF-8
    for ch in ['é', 'λ', '中', '\u{202E}', '\u{FFFD}'] {
        bad_paths.push(format!("dir/{ch}.txt"));
    }
    // 450+ seeded mixed-case .git/.hg and traversal mutations
    for _ in 0..460 {
        let pick = rng.gen_range(5);
        let candidate = match pick {
            0 => {
                let mut s = String::from(".");
                for ch in ['g', 'i', 't'] {
                    s.push(if rng.gen_range(2) == 0 {
                        ch.to_ascii_uppercase()
                    } else {
                        ch
                    });
                }
                format!("pkg/{s}/obj")
            }
            1 => {
                let mut s = String::from(".");
                for ch in ['h', 'g'] {
                    s.push(if rng.gen_range(2) == 0 {
                        ch.to_ascii_uppercase()
                    } else {
                        ch
                    });
                }
                format!("pkg/{s}/rev")
            }
            2 => format!("a/{}/../b", "d".repeat(1 + rng.gen_range(8))),
            3 => format!("a\\{}\\b", "k".repeat(1 + rng.gen_range(6))),
            _ => {
                let depth = 33 + rng.gen_range(10);
                (0..depth).map(|_| "z").collect::<Vec<_>>().join("/")
            }
        };
        bad_paths.push(candidate);
    }
    assert!(bad_paths.len() > 500);

    for p in &bad_paths {
        let err = RelPath::parse(p).expect_err(&format!("adversarial path {p:?} must fail"));
        assert_eq!(
            err.exit_code().as_u8(),
            2,
            "path {p:?} must exit 2, got {err}"
        );
    }

    // Crafted raw tree containing reserved/traversal components -> decode_tree_strict returns ERR_CAS_CORRUPT (exit 1)!
    for bad_comp in [
        "..",
        ".",
        ".git",
        ".GiT",
        ".hG",
        "a/b",
        "a\\b",
        "bad\x00name",
    ] {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"MTC1:tree\0");
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.extend_from_slice(&(bad_comp.len() as u32).to_le_bytes());
        raw.extend_from_slice(bad_comp.as_bytes());
        raw.push(ModeTag::RegularFile.as_u8());
        raw.extend_from_slice(hash_blob_bytes(b"x").as_bytes());
        let err = decode_tree_strict(&raw, &limits)
            .expect_err(&format!("bad tree comp {bad_comp:?} must fail"));
        assert_eq!(err.code, ErrorCode::CasCorrupt);
        assert_eq!(err.exit_code().as_u8(), 1);
    }

    // Directory-prefix case collision in manifest -> ERR_PATH_CONFLICT (exit 2).
    let case_man = br#"{
  "schema": "mtc.manifest.v1",
  "tasks": [
    {"id":"a","deps":[],"inputs":["Src/one.txt"],"outputs":["Out/one.txt"],"env":{},"argv":["builtin:copy","--in","Src/one.txt","--out","Out/one.txt"]},
    {"id":"b","deps":[],"inputs":["src/two.txt"],"outputs":["out/two.txt"],"env":{},"argv":["builtin:copy","--in","src/two.txt","--out","out/two.txt"]}
  ]
}"#;
    let err_cf = parse_manifest(case_man, &limits).expect_err("dir case collision must fail");
    assert_eq!(err_cf.exit_code().as_u8(), 2);

    // Symlink chain inside workspace -> ERR_SYMLINK_FORBIDDEN (exit 2).
    let ws = temp_dir("mtc-fuzz-sym-ws");
    let cas_dir = temp_dir("mtc-fuzz-sym-cas");
    let real = write_file(ws.path(), "src/real.txt", b"ok\n");
    let hop1 = ws.path().join("src/hop1.txt");
    let hop2 = ws.path().join("src/hop2.txt");
    symlink(&real, &hop1).unwrap();
    symlink(&hop1, &hop2).unwrap();
    let sym_man = parse_manifest(
        br#"{"schema":"mtc.manifest.v1","tasks":[{"id":"t","deps":[],"inputs":["src/hop2.txt"],"outputs":["out/o.txt"],"env":{},"argv":["builtin:copy","--in","src/hop2.txt","--out","out/o.txt"]}]}"#,
        &limits,
    )
    .unwrap();
    let err_sym = run_dag(
        ws.path(),
        &CasStore::open(cas_dir.path()),
        &sym_man,
        RunOptions {
            no_cache: false,
            cas_only: true,
            limits,
        },
    )
    .expect_err("symlink chain must fail");
    assert_eq!(err_sym.code, ErrorCode::SymlinkForbidden);
    assert_eq!(err_sym.exit_code().as_u8(), 2);
}

#[test]
fn fuzz_torn_writes_across_all_wire_formats() {
    let mut rng = SplitMix64::new(0x7084_417E_0004);
    let limits = ResourceLimits::default();

    // Build real canonical wire artifacts in memory + one tiny CAS for pack & trace.
    let ws = temp_dir("mtc-fuzz-torn-ws");
    let cas_dir = temp_dir("mtc-fuzz-torn-cas");
    let pack_tmp = temp_dir("mtc-fuzz-torn-pack");
    write_file(ws.path(), "src/in.txt", b"torn-payload\n");
    let man = parse_manifest(
        br#"{"schema":"mtc.manifest.v1","tasks":[{"id":"t","deps":[],"inputs":["src/in.txt"],"outputs":["out/o.txt"],"env":{"K":"V"},"argv":["builtin:copy","--in","src/in.txt","--out","out/o.txt"]}]}"#,
        &limits,
    )
    .unwrap();
    let cas = CasStore::open(cas_dir.path());
    let (entries, trace) = run_dag_parallel(
        ws.path(),
        &cas,
        &man,
        ParallelRunOptions {
            base: RunOptions {
                no_cache: false,
                cas_only: true,
                limits: limits.clone(),
            },
            jobs: 1,
            verify_input_stability: false,
        },
    )
    .unwrap();
    let act_d = entries[0].action_digest;
    let out_d = entries[0].output_tree_digest;
    let blob_d = hash_blob_bytes(b"torn-payload\n");

    let mut leaf_map = BTreeMap::new();
    leaf_map.insert(
        RelPath::parse("out/o.txt").unwrap(),
        (ModeTag::RegularFile, blob_d),
    );
    let built = build_tree_hierarchy(&leaf_map, &limits).unwrap();
    let valid_tree = built.objects.last().unwrap().1.clone();
    let valid_action = encode_action_preimage(
        "t",
        &man.tasks[0].argv,
        &man.tasks[0].env,
        entries[0].input_tree_digest,
        &BTreeMap::new(),
        &man.tasks[0].outputs,
        &limits,
    )
    .unwrap();
    let valid_receipt = encode_receipt_json(&Receipt {
        action_digest: act_d,
        output_tree_digest: out_d,
        exit_code: 0,
        output_file_count: 1,
        output_total_bytes: 13,
        receipt_sha256: compute_receipt_sha256(act_d, out_d, 0, 1, 13),
    });
    let valid_pin = encode_pin_json(&PinRecord {
        name: "p1".to_owned(),
        action_digests: vec![act_d],
        pin_sha256: compute_pin_sha256("p1", &[act_d]),
    });
    let valid_trace = encode_trace_json(&trace);

    let pack_file = pack_tmp.path().join("valid.mtcp");
    pack_cas(
        &cas,
        &pack_file,
        PackOptions {
            limits: limits.clone(),
            ..PackOptions::default()
        },
    )
    .unwrap();
    let valid_pack = fs::read(&pack_file).unwrap();

    // 1. Truncate VERSION -> ERR_CAS_VERSION_MISMATCH
    let v_path = cas_dir.path().join("VERSION");
    let orig_v = fs::read(&v_path).unwrap();
    for cut in 0..orig_v.len() {
        fs::write(&v_path, &orig_v[..cut]).unwrap();
        let err = verify_cas(&cas, &limits).expect_err("truncated VERSION must fail");
        assert_eq!(err.code, ErrorCode::CasVersionMismatch);
    }
    fs::write(&v_path, &orig_v).unwrap();

    // 2. In-memory truncations & seeded mutations across tree, action, receipt, pin, trace.
    let mut offsets = vec![0usize, 1, 4, 8, 10, 16, 32];
    for _ in 0..64 {
        offsets.push(rng.gen_range(512));
    }

    for &cut in &offsets {
        if cut < valid_tree.len() {
            assert_eq!(
                decode_tree_strict(&valid_tree[..cut], &limits)
                    .unwrap_err()
                    .code,
                ErrorCode::CasCorrupt
            );
        }
        if cut < valid_action.len() {
            assert_eq!(
                decode_action_strict(&valid_action[..cut], &limits)
                    .unwrap_err()
                    .code,
                ErrorCode::CasCorrupt
            );
        }
        if cut < valid_receipt.len() {
            assert_eq!(
                decode_receipt_strict(act_d, &valid_receipt[..cut], &limits)
                    .unwrap_err()
                    .code,
                ErrorCode::CasCorrupt
            );
        }
        if cut < valid_pin.len() {
            assert_eq!(
                decode_pin_strict("p1", &valid_pin[..cut], &limits)
                    .unwrap_err()
                    .code,
                ErrorCode::CasCorrupt
            );
        }
        if cut < valid_trace.len() {
            let err = decode_trace_json(&valid_trace[..cut], &limits).unwrap_err();
            assert_eq!(err.exit_code().as_u8(), 2);
        }
    }

    // 3. Torn gc.journal on disk -> recovered safely without deleting CAS objects.
    let j_dir = cas_dir.path().join("journal");
    fs::create_dir_all(&j_dir).unwrap();
    let sample_journal =
        br#"{"journal_sha256":"00","schema":"mtc.gc-journal.v1","sweep_entries":[]}"#;
    for cut in [
        0usize,
        1,
        10,
        sample_journal.len() / 2,
        sample_journal.len() - 1,
    ] {
        fs::write(j_dir.join("gc.journal"), &sample_journal[..cut]).unwrap();
        let rec = gc_cas(
            &cas,
            GcOptions {
                recover_journal: true,
                limits: limits.clone(),
                ..GcOptions::default()
            },
        )
        .unwrap();
        assert!(rec.recovered_torn_journal);
        assert_eq!(verify_cas(&cas, &limits).unwrap().receipts, 1);
    }

    // 4. Torn MTCP1 pack boundaries + random offsets -> ERR_PACK_CORRUPT (zero panics).
    let pack_cuts = [
        0usize,
        1,
        7,
        8,
        15,
        16,
        17,
        40,
        valid_pack.len() / 2,
        valid_pack.len() - 43,
        valid_pack.len() - 32,
        valid_pack.len() - 1,
    ];
    for cut in pack_cuts {
        let p = pack_tmp.path().join(format!("cut_{cut}.mtcp"));
        fs::write(&p, &valid_pack[..cut]).unwrap();
        let err = unpack_cas(
            &p,
            None,
            UnpackOptions {
                verify_only: true,
                overwrite_pins: false,
                limits: limits.clone(),
            },
        )
        .expect_err("truncated MTCP1 pack must fail");
        assert!(matches!(
            err.code,
            ErrorCode::PackCorrupt | ErrorCode::ResourceLimit
        ));
    }

    // 5. Mutated trace duration_us fed into analyze_critical_path -> Ok or ERR_RESOURCE_LIMIT, zero panics!
    for &dur in &[
        0u64,
        1,
        u64::MAX / 2000,
        u64::MAX / 500,
        u64::MAX - 1,
        u64::MAX,
    ] {
        let mut t_mut = trace.clone();
        t_mut.tasks[0].duration_us = dur;
        t_mut.replay_digest = compute_replay_digest(&t_mut.tasks);
        match analyze_critical_path(
            ws.path(),
            &man,
            WeightModel::TraceDuration,
            Some(&t_mut),
            &limits,
        ) {
            Ok(_) => {}
            Err(e) => assert_eq!(e.code, ErrorCode::ResourceLimit),
        }
    }
}

#[test]
fn fuzz_strict_json_parser_no_panics() {
    let mut rng = SplitMix64::new(0x1504_F022_0005);
    let limits = ResourceLimits::default();
    let seed_manifest = br#"{"schema":"mtc.manifest.v1","tasks":[{"id":"t","deps":[],"inputs":["src/a.txt"],"outputs":["out/a.txt"],"env":{"K":"V"},"argv":["builtin:copy","--in","src/a.txt","--out","out/a.txt"]}]}"#;

    // Targeted adversarial JSON documents (deep brackets, lone surrogates, escaped duplicate keys, extreme numbers).
    let targeted: Vec<Vec<u8>> = vec![
        b"[".repeat(64).into_iter().chain(b"]".repeat(64)).collect(),
        b"{".repeat(40).into_iter().chain(b"}".repeat(40)).collect(),
        br#"{"a":"\uD800"}"#.to_vec(),
        br#"{"a":"\uDC00"}"#.to_vec(),
        br#"{"a":"\uD800\u0041"}"#.to_vec(),
        br#"{"\u0061":1,"a":2}"#.to_vec(),
        br#"{"n":1e999999999999999999999999}"#.to_vec(),
        br#"{"n":-999999999999999999999999999999999}"#.to_vec(),
        br#"{"n":01}"#.to_vec(),
        [&[0xEF, 0xBB, 0xBF][..], &br#"{}"#[..]].concat(),
    ];
    for doc in &targeted {
        if let Err(e) = json::parse(doc, &limits) {
            assert_eq!(e.exit_code().as_u8(), 2);
        }
        if let Err(e) = parse_manifest(doc, &limits) {
            assert_eq!(e.exit_code().as_u8(), 2);
        }
    }

    // 1,000 seeded random byte mutations of a valid manifest: every call must either succeed
    // (if the mutation remained valid JSON/manifest) or return a structured exit-2 error, NEVER panic!
    for _ in 0..1_000usize {
        let mut buf = seed_manifest.to_vec();
        let ops = 1 + rng.gen_range(4);
        for _ in 0..ops {
            match rng.gen_range(4) {
                0 if !buf.is_empty() => {
                    let pos = rng.gen_range(buf.len());
                    buf[pos] = (rng.next_u64() & 0xFF) as u8;
                }
                1 if !buf.is_empty() => {
                    let pos = rng.gen_range(buf.len());
                    buf.remove(pos);
                }
                2 => {
                    let pos = rng.gen_range(buf.len() + 1);
                    buf.insert(pos, (rng.next_u64() & 0xFF) as u8);
                }
                _ => {
                    let new_len = rng.gen_range(buf.len() + 1);
                    buf.truncate(new_len);
                }
            }
        }
        if let Err(e) = json::parse(&buf, &limits) {
            assert_eq!(e.exit_code().as_u8(), 2);
        }
        if let Err(e) = parse_manifest(&buf, &limits) {
            assert_eq!(e.exit_code().as_u8(), 2);
        }
    }

    // Sanity check Digest unused import prevention:
    let _ = Digest([0u8; 32]);
}
