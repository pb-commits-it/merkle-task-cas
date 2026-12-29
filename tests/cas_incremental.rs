mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

use merkle_task_cas::action::{
    ActionContext, execute_builtin, stage_cas_blob_by_copy, verify_sandbox_outputs,
};
use merkle_task_cas::cas::{CasState, CasStore, verify_cas};
use merkle_task_cas::engine::{PlanStatus, RunOptions, RunStatus, plan_dag, run_dag};
use merkle_task_cas::error::ErrorCode;
use merkle_task_cas::json::{self, JsonValue};
use merkle_task_cas::limits::ResourceLimits;
use merkle_task_cas::manifest::{parse_builtin_argv, parse_manifest};
use merkle_task_cas::merkle::{
    ModeTag, Receipt, build_tree_hierarchy, compute_receipt_sha256, encode_action_preimage,
    encode_receipt_json, hash_blob_bytes,
};
use merkle_task_cas::path::RelPath;
use merkle_task_cas::sha256::{Digest, Sha256};

use common::{
    get_arr, get_str, get_u64, get_val, load_fixtures, parse_json_bytes, run_cli, temp_dir,
    write_file, write_ws_files,
};

fn blob_path(cas_root: &std::path::Path, hex: &str) -> PathBuf {
    cas_root
        .join("objects")
        .join("sha256")
        .join(&hex[0..2])
        .join(&hex[2..4])
        .join(format!("{hex}.blob"))
}

fn receipt_path(cas_root: &std::path::Path, hex: &str) -> PathBuf {
    cas_root
        .join("actions")
        .join("sha256")
        .join(&hex[0..2])
        .join(&hex[2..4])
        .join(format!("{hex}.receipt"))
}

fn collect_all_files(root: &std::path::Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(rd) = fs::read_dir(&dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.is_file() {
                    out.push(p);
                }
            }
        }
    }
    out.sort();
    out
}

#[test]
fn diamond_incremental_v1_v2_cli_plan_run_early_cutoff_and_d02() {
    let fx = load_fixtures();
    let dd = get_val(&fx, "dag_diamond_incremental");
    let ws = temp_dir("mtc-diam-ws");
    let cas_dir = temp_dir("mtc-diam-cas");
    let manifest_dir = temp_dir("mtc-diam-man");
    let manifest_path = manifest_dir.path().join("manifest.json");
    fs::write(
        &manifest_path,
        json::to_canonical_string(get_val(dd, "manifest")),
    )
    .expect("write manifest");
    write_ws_files(ws.path(), get_val(dd, "workspace_v1"));

    // v1 cold run via black-box CLI
    let out1 = run_cli(&[
        "run",
        "--workspace",
        ws.path().to_str().unwrap(),
        "--manifest",
        manifest_path.to_str().unwrap(),
        "--cas",
        cas_dir.path().to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        out1.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let j1 = parse_json_bytes(&out1.stdout);
    assert_eq!(get_str(&j1, "schema"), "mtc.run.v1");
    assert_eq!(get_u64(get_val(&j1, "summary"), "executed"), 5);
    assert_eq!(get_u64(get_val(&j1, "summary"), "cache_hits"), 0);

    let v1_exp = get_val(get_val(dd, "v1_cold_run"), "tasks")
        .as_object()
        .expect("tasks");
    for task_json in get_arr(&j1, "tasks") {
        let tid = get_str(task_json, "task_id");
        let exp = &v1_exp[tid];
        assert_eq!(
            get_str(task_json, "status"),
            get_str(exp, "expected_status"),
            "{tid}"
        );
        assert_eq!(
            get_str(task_json, "input_tree_digest"),
            get_str(exp, "expected_input_tree_digest"),
            "{tid}"
        );
        assert_eq!(
            get_str(task_json, "action_digest"),
            get_str(exp, "expected_action_digest"),
            "{tid}"
        );
        assert_eq!(
            get_str(task_json, "output_tree_digest"),
            get_str(exp, "expected_output_tree_digest"),
            "{tid}"
        );
        assert_eq!(
            get_str(task_json, "receipt_sha256"),
            get_str(exp, "expected_receipt_sha256"),
            "{tid}"
        );
    }
    // Verify materialized output blob digests match v1 expectations
    let out_file_by_task = [
        ("leaf_hdr", "out/hdr.txt"),
        ("mid_left", "out/left.txt"),
        ("mid_right", "out/right.txt"),
        ("app_bundle", "out/bundle.txt"),
        ("side_report", "out/side.txt"),
    ];
    for (tid, rel) in out_file_by_task {
        let bytes = fs::read(ws.path().join(rel)).expect("read materialized output");
        assert_eq!(
            hash_blob_bytes(&bytes).to_hex(),
            get_str(&v1_exp[tid], "expected_output_blob_digest"),
            "{tid}"
        );
    }

    // Apply v2 leaf mutation (1 byte in src/hdr.txt)
    write_ws_files(ws.path(), get_val(dd, "workspace_v2_delta"));

    // plan --json predicts exact dirty set
    let plan_out = run_cli(&[
        "plan",
        "--workspace",
        ws.path().to_str().unwrap(),
        "--manifest",
        manifest_path.to_str().unwrap(),
        "--cas",
        cas_dir.path().to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(plan_out.status.code(), Some(0));
    let pj = parse_json_bytes(&plan_out.stdout);
    assert_eq!(get_str(&pj, "schema"), "mtc.plan.v1");
    let exp_plan = get_val(get_val(dd, "v2_leaf_mutation"), "expected_plan_statuses")
        .as_object()
        .expect("plan statuses");
    for t in get_arr(&pj, "tasks") {
        let tid = get_str(t, "task_id");
        assert_eq!(
            get_str(t, "status"),
            exp_plan[tid].as_str().expect("status"),
            "plan {tid}"
        );
    }

    // v2 warm run executes exactly 4 tasks and cache-hits side_report
    let out2 = run_cli(&[
        "run",
        "--workspace",
        ws.path().to_str().unwrap(),
        "--manifest",
        manifest_path.to_str().unwrap(),
        "--cas",
        cas_dir.path().to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(out2.status.code(), Some(0));
    let j2 = parse_json_bytes(&out2.stdout);
    assert_eq!(get_u64(get_val(&j2, "summary"), "executed"), 4);
    assert_eq!(get_u64(get_val(&j2, "summary"), "cache_hits"), 1);

    let v2_exp = get_val(get_val(dd, "v2_leaf_mutation"), "tasks")
        .as_object()
        .expect("v2 tasks");
    for task_json in get_arr(&j2, "tasks") {
        let tid = get_str(task_json, "task_id");
        let exp = &v2_exp[tid];
        assert_eq!(
            get_str(task_json, "status"),
            get_str(exp, "expected_status"),
            "{tid}"
        );
        assert_eq!(
            get_str(task_json, "action_digest"),
            get_str(exp, "expected_action_digest"),
            "{tid}"
        );
        assert_eq!(
            get_str(task_json, "output_tree_digest"),
            get_str(exp, "expected_output_tree_digest"),
            "{tid}"
        );
        assert_eq!(
            get_str(task_json, "receipt_sha256"),
            get_str(exp, "expected_receipt_sha256"),
            "{tid}"
        );
    }

    // Warm outputs equal clean cold-CAS rebuild bit-for-bit
    let clean_ws = temp_dir("mtc-diam-clean-ws");
    let clean_cas = temp_dir("mtc-diam-clean-cas");
    write_ws_files(clean_ws.path(), get_val(dd, "workspace_v1"));
    write_ws_files(clean_ws.path(), get_val(dd, "workspace_v2_delta"));
    let clean_out = run_cli(&[
        "run",
        "--workspace",
        clean_ws.path().to_str().unwrap(),
        "--manifest",
        manifest_path.to_str().unwrap(),
        "--cas",
        clean_cas.path().to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(clean_out.status.code(), Some(0));
    for (_, rel) in out_file_by_task {
        assert_eq!(
            fs::read(ws.path().join(rel)).expect("warm"),
            fs::read(clean_ws.path().join(rel)).expect("cold"),
            "warm != cold for {rel}"
        );
    }

    // --cas-only does not materialize outputs; --no-cache executes all 5 tasks
    let cas_only_ws = temp_dir("mtc-casonly-ws");
    let cas_only_cas = temp_dir("mtc-casonly-cas");
    write_ws_files(cas_only_ws.path(), get_val(dd, "workspace_v1"));
    let co_out = run_cli(&[
        "run",
        "--workspace",
        cas_only_ws.path().to_str().unwrap(),
        "--manifest",
        manifest_path.to_str().unwrap(),
        "--cas",
        cas_only_cas.path().to_str().unwrap(),
        "--cas-only",
        "--json",
    ]);
    assert_eq!(co_out.status.code(), Some(0));
    assert!(!cas_only_ws.path().join("out/bundle.txt").exists());

    let nc_out = run_cli(&[
        "run",
        "--workspace",
        cas_only_ws.path().to_str().unwrap(),
        "--manifest",
        manifest_path.to_str().unwrap(),
        "--cas",
        cas_only_cas.path().to_str().unwrap(),
        "--no-cache",
        "--cas-only",
        "--json",
    ]);
    assert_eq!(nc_out.status.code(), Some(0));
    let ncj = parse_json_bytes(&nc_out.stdout);
    assert_eq!(get_u64(get_val(&ncj, "summary"), "executed"), 5);
    assert_eq!(get_u64(get_val(&ncj, "summary"), "cache_hits"), 0);

    // D-02 controlled mutant: encoding dep_output_digests as U32(0) yields stale cache hit
    #[cfg(feature = "mutants")]
    {
        let limits = ResourceLimits::default();
        let manifest = parse_manifest(
            json::to_canonical_string(get_val(dd, "manifest")).as_bytes(),
            &limits,
        )
        .expect("parse");
        let mws = temp_dir("mtc-d02-ws");
        let mcas_dir = temp_dir("mtc-d02-cas");
        let mcas = CasStore::open(mcas_dir.path());
        write_ws_files(mws.path(), get_val(dd, "workspace_v1"));
        let r1 = merkle_task_cas::engine::run_dag_mutant_zero_deps(
            mws.path(),
            &mcas,
            &manifest,
            RunOptions {
                no_cache: false,
                cas_only: true,
                limits: limits.clone(),
            },
        )
        .expect("d02 v1");
        let ml1 = r1.iter().find(|e| e.task_id == "mid_left").expect("ml");
        assert_eq!(
            ml1.action_digest.to_hex(),
            get_str(&v1_exp["mid_left"], "mutant_nodeps_action_digest")
        );

        write_ws_files(mws.path(), get_val(dd, "workspace_v2_delta"));
        let r2 = merkle_task_cas::engine::run_dag_mutant_zero_deps(
            mws.path(),
            &mcas,
            &manifest,
            RunOptions {
                no_cache: false,
                cas_only: true,
                limits,
            },
        )
        .expect("d02 v2");
        let ml2 = r2.iter().find(|e| e.task_id == "mid_left").expect("ml");
        assert_eq!(ml2.status, RunStatus::CacheHit);
        assert_eq!(ml2.output_tree_digest, ml1.output_tree_digest);
        assert_ne!(
            ml2.output_tree_digest.to_hex(),
            get_str(&v2_exp["mid_left"], "expected_output_tree_digest")
        );
    }
}

#[test]
fn dag_early_cutoff_same_byte_len() {
    let fx = load_fixtures();
    let ec = get_val(&fx, "dag_early_cutoff");
    let limits = ResourceLimits::default();
    let manifest = parse_manifest(
        json::to_canonical_string(get_val(ec, "manifest")).as_bytes(),
        &limits,
    )
    .expect("parse");

    let ws = temp_dir("mtc-ec-ws");
    let cas_dir = temp_dir("mtc-ec-cas");
    let cas = CasStore::open(cas_dir.path());
    write_ws_files(ws.path(), get_val(ec, "workspace_v1"));

    let r1 = run_dag(ws.path(), &cas, &manifest, RunOptions::default()).expect("v1 run");
    for e in &r1 {
        let exp = get_val(get_val(ec, "v1"), &e.task_id);
        assert_eq!(e.status, RunStatus::Executed);
        assert_eq!(
            e.input_tree_digest.to_hex(),
            get_str(exp, "expected_input_tree_digest")
        );
        assert_eq!(
            e.action_digest.to_hex(),
            get_str(exp, "expected_action_digest")
        );
        assert_eq!(
            e.output_tree_digest.to_hex(),
            get_str(exp, "expected_output_tree_digest")
        );
    }

    write_ws_files(ws.path(), get_val(ec, "workspace_v2"));
    let plan = plan_dag(ws.path(), &cas, &manifest, &limits).expect("v2 plan");
    assert!(matches!(plan[0].status, PlanStatus::DirtyDirect { .. }));
    assert!(matches!(plan[1].status, PlanStatus::DirtyTransitive { .. }));

    let r2 = run_dag(ws.path(), &cas, &manifest, RunOptions::default()).expect("v2 run");
    let v2 = get_val(ec, "v2_same_byte_len");
    assert_eq!(r2[0].task_id, "t_count");
    assert_eq!(r2[0].status, RunStatus::Executed);
    assert_eq!(
        r2[0].output_tree_digest.to_hex(),
        get_str(get_val(v2, "t_count"), "expected_output_tree_digest")
    );
    assert_eq!(r2[1].task_id, "t_wrap");
    assert_eq!(r2[1].status, RunStatus::CacheHit);
    assert_eq!(
        r2[1].output_tree_digest.to_hex(),
        get_str(get_val(v2, "t_wrap"), "expected_output_tree_digest")
    );
}

#[test]
fn cas_integrity_tamper_dangling_version_mismatch_d06_and_d07() {
    let fx = load_fixtures();
    let dd = get_val(&fx, "dag_diamond_incremental");
    let ci = get_val(&fx, "cas_integrity");
    let limits = ResourceLimits::default();
    let manifest_str = json::to_canonical_string(get_val(dd, "manifest"));
    let manifest = parse_manifest(manifest_str.as_bytes(), &limits).expect("parse");

    let build_clean_cas = || {
        let ws = temp_dir("mtc-ci-ws");
        let cas_dir = temp_dir("mtc-ci-cas");
        let man_dir = temp_dir("mtc-ci-man");
        let man_path = man_dir.path().join("manifest.json");
        fs::write(&man_path, &manifest_str).expect("write manifest");
        write_ws_files(ws.path(), get_val(dd, "workspace_v1"));
        let cas = CasStore::open(cas_dir.path());
        run_dag(ws.path(), &cas, &manifest, RunOptions::default()).expect("cold run");
        (ws, cas_dir, man_dir, man_path)
    };

    // 1. atomic_dedup_and_clean_verify
    {
        let (_ws, cas_dir, _md, _mp) = build_clean_cas();
        let out = run_cli(&[
            "verify-cas",
            "--cas",
            cas_dir.path().to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(out.status.code(), Some(0));
        let j = parse_json_bytes(&out.stdout);
        assert_eq!(get_str(&j, "schema"), "mtc.verify-cas.v1");
        assert_eq!(get_str(&j, "status"), "ok");
        assert_eq!(get_u64(&j, "tmp_leftovers"), 0);
        assert!(get_arr(&j, "corrupt").is_empty());
    }

    // 2. tamper_blob_1bit (exact 9-byte hdr blob byte 0 XOR 0x01)
    let hdr_hex = get_str(get_val(ci, "tamper_blob_1bit"), "target_blob_digest");
    {
        let (_ws, cas_dir, _md, _mp) = build_clean_cas();
        let bp = blob_path(cas_dir.path(), hdr_hex);
        let mut bytes = fs::read(&bp).expect("read hdr blob");
        assert_eq!(bytes.len(), 9);
        #[cfg(feature = "mutants")]
        let expected_sizes: BTreeMap<String, u64> = collect_all_files(cas_dir.path())
            .into_iter()
            .filter_map(|p| {
                let rel = p
                    .strip_prefix(cas_dir.path())
                    .ok()?
                    .to_string_lossy()
                    .into_owned();
                Some((rel, fs::metadata(&p).ok()?.len()))
            })
            .collect();
        bytes[0] ^= 0x01;
        fs::write(&bp, &bytes).expect("flip blob");

        let out = run_cli(&[
            "verify-cas",
            "--cas",
            cas_dir.path().to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(out.status.code(), Some(1));
        let err_j = parse_json_bytes(&out.stderr);
        assert_eq!(get_str(&err_j, "code"), "ERR_CAS_CORRUPT");

        #[cfg(feature = "mutants")]
        {
            let mrep = merkle_task_cas::cas::verify_cas_mutant_size_only(
                &CasStore::open(cas_dir.path()),
                &expected_sizes,
                &limits,
            )
            .expect("d06 mutant");
            assert!(
                mrep.is_ok(),
                "D-06 size-only mutant must miss 1-bit blob flip"
            );
        }
    }

    // 3. tamper_tree_1bit & tamper_action_1bit
    for ext in ["tree", "action"] {
        let (_ws, cas_dir, _md, _mp) = build_clean_cas();
        let target = collect_all_files(&cas_dir.path().join("objects"))
            .into_iter()
            .find(|p| p.extension().and_then(|e| e.to_str()) == Some(ext))
            .expect("find object");
        let mut bytes = fs::read(&target).expect("read");
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        fs::write(&target, &bytes).expect("flip");
        let out = run_cli(&[
            "verify-cas",
            "--cas",
            cas_dir.path().to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(out.status.code(), Some(1), "ext={ext}");
        assert_eq!(
            get_str(&parse_json_bytes(&out.stderr), "code"),
            "ERR_CAS_CORRUPT"
        );
    }

    // 4. tamper_receipt_1bit across ALL 3 variants (receipt_sha256 XOR 0x01, ':' XOR 0x01, hex letter XOR 0x20)
    for variant in ["sha_flip", "colon_flip", "hex_case_flip"] {
        let (ws, cas_dir, _md, mp) = build_clean_cas();
        let rp = collect_all_files(&cas_dir.path().join("actions"))
            .into_iter()
            .find(|p| p.extension().and_then(|e| e.to_str()) == Some("receipt"))
            .expect("find receipt");
        let mut bytes = fs::read(&rp).expect("read receipt");
        match variant {
            "sha_flip" => {
                let text = std::str::from_utf8(&bytes).unwrap();
                let pos =
                    text.find("\"receipt_sha256\":\"").unwrap() + "\"receipt_sha256\":\"".len();
                bytes[pos] ^= 0x01;
            }
            "colon_flip" => {
                let pos = bytes.iter().position(|&b| b == b':').unwrap();
                bytes[pos] ^= 0x01;
            }
            "hex_case_flip" => {
                let text = std::str::from_utf8(&bytes).unwrap();
                let start =
                    text.find("\"action_digest\":\"").unwrap() + "\"action_digest\":\"".len();
                let pos = (start..start + 64)
                    .find(|&i| matches!(bytes[i], b'a'..=b'f'))
                    .expect("lowercase hex letter");
                bytes[pos] ^= 0x20;
            }
            _ => unreachable!(),
        }
        fs::write(&rp, &bytes).expect("write tampered receipt");

        let out = run_cli(&[
            "verify-cas",
            "--cas",
            cas_dir.path().to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(out.status.code(), Some(1), "variant={variant}");
        // Must NEVER map CAS JSON corruption to ERR_JSON_* (exit 2)
        assert_eq!(
            get_str(&parse_json_bytes(&out.stderr), "code"),
            "ERR_CAS_CORRUPT",
            "variant={variant}"
        );

        // Warm run also fails closed with ERR_CAS_CORRUPT
        let run_out = run_cli(&[
            "run",
            "--workspace",
            ws.path().to_str().unwrap(),
            "--manifest",
            mp.to_str().unwrap(),
            "--cas",
            cas_dir.path().to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(run_out.status.code(), Some(1), "warm run variant={variant}");
        assert_eq!(
            get_str(&parse_json_bytes(&run_out.stderr), "code"),
            "ERR_CAS_CORRUPT"
        );

        #[cfg(feature = "mutants")]
        if variant == "hex_case_flip" {
            let lenient = merkle_task_cas::cas::verify_cas_mutant_lenient_receipt(
                &CasStore::open(cas_dir.path()),
                &limits,
            )
            .expect("d06 lenient");
            assert!(
                lenient.is_ok(),
                "lenient hex decoder misses XOR 0x20 case flip"
            );
        }
    }

    // 5. dangling_blob_ref across verify-cas, plan, and run
    {
        let (ws, cas_dir, _md, mp) = build_clean_cas();
        fs::remove_file(blob_path(cas_dir.path(), hdr_hex)).expect("delete blob");
        for args in [
            vec![
                "verify-cas",
                "--cas",
                cas_dir.path().to_str().unwrap(),
                "--json",
            ],
            vec![
                "plan",
                "--workspace",
                ws.path().to_str().unwrap(),
                "--manifest",
                mp.to_str().unwrap(),
                "--cas",
                cas_dir.path().to_str().unwrap(),
                "--json",
            ],
            vec![
                "run",
                "--workspace",
                ws.path().to_str().unwrap(),
                "--manifest",
                mp.to_str().unwrap(),
                "--cas",
                cas_dir.path().to_str().unwrap(),
                "--json",
            ],
        ] {
            let out = run_cli(&args);
            assert_eq!(out.status.code(), Some(1), "args={args:?}");
            assert_eq!(
                get_str(&parse_json_bytes(&out.stderr), "code"),
                "ERR_CAS_CORRUPT",
                "args={args:?}"
            );
        }
    }

    // 6. version_mismatch across ALL 4 subcommands -> ERR_CAS_VERSION_MISMATCH (exit 2)
    {
        let (ws, cas_dir, _md, mp) = build_clean_cas();
        let bad_ver = get_str(get_val(ci, "version_mismatch"), "cas_version_bytes_utf8");
        fs::write(cas_dir.path().join("VERSION"), bad_ver.as_bytes()).expect("overwrite VERSION");

        for sub in ["plan", "run", "verify-cas", "audit-hermetic"] {
            let out = if sub == "verify-cas" {
                run_cli(&[
                    "verify-cas",
                    "--cas",
                    cas_dir.path().to_str().unwrap(),
                    "--json",
                ])
            } else {
                run_cli(&[
                    sub,
                    "--workspace",
                    ws.path().to_str().unwrap(),
                    "--manifest",
                    mp.to_str().unwrap(),
                    "--cas",
                    cas_dir.path().to_str().unwrap(),
                    "--json",
                ])
            };
            assert_eq!(out.status.code(), Some(2), "version_mismatch sub={sub}");
            assert_eq!(
                get_str(&parse_json_bytes(&out.stderr), "code"),
                "ERR_CAS_VERSION_MISMATCH",
                "version_mismatch sub={sub}"
            );
        }
    }

    // 7. corruption_laundering_blocked (D-07)
    {
        let cl = get_val(ci, "corruption_laundering_blocked");
        let mid_left_action = get_str(cl, "expected_mid_left_action_digest");
        let truth_tree = get_str(cl, "truth_mid_left_output_tree_digest");
        #[cfg(feature = "mutants")]
        let laundered_tree = get_str(cl, "mutant_laundered_mid_left_output_tree_digest");

        for cmd in ["plan", "run"] {
            let (ws, cas_dir, _md, mp) = build_clean_cas();
            // Flip byte 6 XOR 0x01 ('v' -> 'w') in hdr blob
            let bp = blob_path(cas_dir.path(), hdr_hex);
            let mut b = fs::read(&bp).expect("read hdr");
            assert_eq!(b[6], b'v');
            b[6] ^= 0x01;
            assert_eq!(b[6], b'w');
            fs::write(&bp, &b).expect("corrupt hdr blob");

            // Edit src/left.txt
            write_ws_files(ws.path(), get_val(cl, "workspace_edit"));

            let out = run_cli(&[
                cmd,
                "--workspace",
                ws.path().to_str().unwrap(),
                "--manifest",
                mp.to_str().unwrap(),
                "--cas",
                cas_dir.path().to_str().unwrap(),
                "--json",
            ]);
            assert_eq!(out.status.code(), Some(1), "D-07 {cmd} must fail closed");
            assert_eq!(
                get_str(&parse_json_bytes(&out.stderr), "code"),
                "ERR_CAS_CORRUPT"
            );
            assert!(
                !receipt_path(cas_dir.path(), mid_left_action).exists(),
                "D-07 {cmd} must write ZERO poisoned mid_left receipt"
            );
        }

        // Verify truth output tree digest on clean rebuild
        let truth_ws = temp_dir("mtc-d07-truth-ws");
        let truth_cas_dir = temp_dir("mtc-d07-truth-cas");
        write_ws_files(truth_ws.path(), get_val(dd, "workspace_v1"));
        write_ws_files(truth_ws.path(), get_val(cl, "workspace_edit"));
        let truth_res = run_dag(
            truth_ws.path(),
            &CasStore::open(truth_cas_dir.path()),
            &manifest,
            RunOptions::default(),
        )
        .expect("truth run");
        let ml_truth = truth_res.iter().find(|e| e.task_id == "mid_left").unwrap();
        assert_eq!(ml_truth.action_digest.to_hex(), mid_left_action);
        assert_eq!(ml_truth.output_tree_digest.to_hex(), truth_tree);

        // D-07 controlled mutant reproduces exact corruption laundering
        #[cfg(feature = "mutants")]
        {
            let (ws, cas_dir, _md, _mp) = build_clean_cas();
            let bp = blob_path(cas_dir.path(), hdr_hex);
            let mut b = fs::read(&bp).expect("read hdr");
            b[6] ^= 0x01;
            fs::write(&bp, &b).expect("corrupt hdr blob");
            write_ws_files(ws.path(), get_val(cl, "workspace_edit"));

            let mres = merkle_task_cas::engine::run_dag_mutant_no_verify_on_read(
                ws.path(),
                &CasStore::open(cas_dir.path()),
                &manifest,
                RunOptions::default(),
            )
            .expect("D-07 mutant succeeds and launders corruption");
            let ml_mut = mres.iter().find(|e| e.task_id == "mid_left").unwrap();
            assert_eq!(ml_mut.action_digest.to_hex(), mid_left_action);
            assert_eq!(ml_mut.output_tree_digest.to_hex(), laundered_tree);
            assert_ne!(ml_mut.output_tree_digest.to_hex(), truth_tree);
            assert!(receipt_path(cas_dir.path(), mid_left_action).exists());
        }
    }

    // 8. Forged self-consistent tree with extra path rejected by output path-set binding
    {
        let (ws, cas_dir, _md, _mp) = build_clean_cas();
        let cas = CasStore::open(cas_dir.path());
        let canon = fs::canonicalize(cas_dir.path()).unwrap();
        let hdr_digest = Digest::from_hex_lower(hdr_hex).unwrap();
        let leaf_action_hex = get_str(
            &get_val(get_val(dd, "v1_cold_run"), "tasks")
                .as_object()
                .unwrap()["leaf_hdr"],
            "expected_action_digest",
        );
        let leaf_action = Digest::from_hex_lower(leaf_action_hex).unwrap();

        let mut evil_listing = BTreeMap::new();
        evil_listing.insert(
            RelPath::parse("out/hdr.txt").unwrap(),
            (ModeTag::RegularFile, hdr_digest),
        );
        evil_listing.insert(
            RelPath::parse("out/extra.txt").unwrap(),
            (ModeTag::ExecutableFile, hdr_digest),
        );
        let built = build_tree_hierarchy(&evil_listing, &limits).unwrap();
        for (td, tb) in &built.objects {
            cas.put_tree(&canon, *td, tb, &limits).unwrap();
        }
        let forged_rcpt = Receipt {
            action_digest: leaf_action,
            output_tree_digest: built.root_digest,
            exit_code: 0,
            output_file_count: 2,
            output_total_bytes: 18,
            receipt_sha256: compute_receipt_sha256(leaf_action, built.root_digest, 0, 2, 18),
        };
        fs::write(
            receipt_path(cas_dir.path(), leaf_action_hex),
            encode_receipt_json(&forged_rcpt),
        )
        .unwrap();

        let err = plan_dag(ws.path(), &cas, &manifest, &limits)
            .expect_err("forged extra output path must fail binding check");
        assert_eq!(err.code, ErrorCode::CasCorrupt);
    }
}

#[test]
fn f1_binding_max_action_bytes_1599_task_boundary_and_write_read_consistency() {
    // 1. Build exact 1,599-task / 1,598-dep 128-byte-ID manifest encoding 262,219 B (> old 256 KiB cap).
    let n_deps = 1_598usize;
    let id_len = 128usize;
    let pad = "x".repeat(id_len - 6);
    let ids: Vec<String> = (0..n_deps).map(|i| format!("d{i:05}{pad}")).collect();
    assert_eq!(ids[0].len(), 128);

    // Confirm exact encoded preimage size == 262,219 bytes
    let dummy_deps: BTreeMap<String, Digest> = ids
        .iter()
        .map(|id| (id.clone(), Digest([0u8; 32])))
        .collect();
    let agg_argv = vec![
        "builtin:copy".to_owned(),
        "--in".to_owned(),
        "out/00000.txt".to_owned(),
        "--out".to_owned(),
        "out/all.txt".to_owned(),
    ];
    let agg_outs = vec![RelPath::parse("out/all.txt").unwrap()];
    let limits = ResourceLimits::default();
    let pre = encode_action_preimage(
        "all",
        &agg_argv,
        &BTreeMap::new(),
        Digest([0u8; 32]),
        &dummy_deps,
        &agg_outs,
        &limits,
    )
    .expect("F1 2 MiB cap must accept 262,219 B preimage");
    assert_eq!(pre.len(), 262_219);
    assert!(pre.len() > 262_144);

    // Construct full 1,599-task JSON manifest
    let mut tasks_json = Vec::with_capacity(n_deps + 1);
    for (i, id) in ids.iter().enumerate() {
        let out_rel = format!("out/{i:05}.txt");
        let mut obj = BTreeMap::new();
        obj.insert("id".to_owned(), JsonValue::String(id.clone()));
        obj.insert("deps".to_owned(), JsonValue::Array(Vec::new()));
        obj.insert(
            "inputs".to_owned(),
            JsonValue::Array(vec![JsonValue::String("src/s.txt".to_owned())]),
        );
        obj.insert(
            "outputs".to_owned(),
            JsonValue::Array(vec![JsonValue::String(out_rel.clone())]),
        );
        obj.insert("env".to_owned(), JsonValue::Object(BTreeMap::new()));
        obj.insert(
            "argv".to_owned(),
            JsonValue::Array(vec![
                JsonValue::String("builtin:copy".to_owned()),
                JsonValue::String("--in".to_owned()),
                JsonValue::String("src/s.txt".to_owned()),
                JsonValue::String("--out".to_owned()),
                JsonValue::String(out_rel),
            ]),
        );
        tasks_json.push(JsonValue::Object(obj));
    }
    let mut all_obj = BTreeMap::new();
    all_obj.insert("id".to_owned(), JsonValue::String("all".to_owned()));
    all_obj.insert(
        "deps".to_owned(),
        JsonValue::Array(ids.iter().cloned().map(JsonValue::String).collect()),
    );
    all_obj.insert("inputs".to_owned(), JsonValue::Array(Vec::new()));
    all_obj.insert(
        "outputs".to_owned(),
        JsonValue::Array(vec![JsonValue::String("out/all.txt".to_owned())]),
    );
    all_obj.insert("env".to_owned(), JsonValue::Object(BTreeMap::new()));
    all_obj.insert(
        "argv".to_owned(),
        JsonValue::Array(agg_argv.into_iter().map(JsonValue::String).collect()),
    );
    tasks_json.push(JsonValue::Object(all_obj));

    let mut root_obj = BTreeMap::new();
    root_obj.insert(
        "schema".to_owned(),
        JsonValue::String("mtc.manifest.v1".to_owned()),
    );
    root_obj.insert("tasks".to_owned(), JsonValue::Array(tasks_json));
    let manifest_raw = json::to_canonical_string(&JsonValue::Object(root_obj));
    let manifest =
        parse_manifest(manifest_raw.as_bytes(), &limits).expect("parse 1599-task manifest");

    let ws = temp_dir("mtc-f1-ws");
    let cas_dir = temp_dir("mtc-f1-cas");
    write_file(ws.path(), "src/s.txt", b"s\n");
    let cas = CasStore::open(cas_dir.path());

    // Cold run
    let cold = run_dag(
        ws.path(),
        &cas,
        &manifest,
        RunOptions {
            no_cache: false,
            cas_only: true,
            limits: limits.clone(),
        },
    )
    .expect("F1 cold run must succeed");
    assert_eq!(cold.len(), 1_599);
    assert!(cold.iter().all(|e| e.status == RunStatus::Executed));

    // Plan (must report 100% cache_hit, zero ERR_CAS_CORRUPT!)
    let plan = plan_dag(ws.path(), &cas, &manifest, &limits).expect("F1 plan must succeed");
    assert_eq!(plan.len(), 1_599);
    assert!(
        plan.iter()
            .all(|e| matches!(e.status, PlanStatus::CacheHit { .. }))
    );

    // Warm run (must report 100% cache_hit!)
    let warm = run_dag(
        ws.path(),
        &cas,
        &manifest,
        RunOptions {
            no_cache: false,
            cas_only: true,
            limits: limits.clone(),
        },
    )
    .expect("F1 warm run must succeed");
    assert!(warm.iter().all(|e| e.status == RunStatus::CacheHit));

    // verify-cas (must pass cleanly with 0 corrupt objects!)
    let rep = verify_cas(&cas, &limits).expect("F1 verify-cas must succeed");
    assert!(rep.is_ok(), "corrupt={:?}", rep.corrupt);
    assert_eq!(rep.actions, 1_599);
    assert_eq!(rep.receipts, 1_599);
    assert_eq!(rep.tmp_leftovers, 0);

    // 2. Write/read cap consistency: a tighter custom max_action_bytes fails on WRITE with
    // ERR_RESOURCE_LIMIT (exit 2) so run can NEVER store an action verify-on-read would reject!
    let tiny_limits = ResourceLimits {
        max_action_bytes: 64,
        ..ResourceLimits::default()
    };
    let simple_m = parse_manifest(
        br#"{
          "schema": "mtc.manifest.v1",
          "tasks": [{
            "id": "t1",
            "deps": [],
            "inputs": ["src/s.txt"],
            "outputs": ["out/s.txt"],
            "env": {},
            "argv": ["builtin:copy", "--in", "src/s.txt", "--out", "out/s.txt"]
          }]
        }"#,
        &tiny_limits,
    )
    .unwrap();
    let cas2_dir = temp_dir("mtc-f1-cap-cas");
    let cas2 = CasStore::open(cas2_dir.path());
    let err = run_dag(
        ws.path(),
        &cas2,
        &simple_m,
        RunOptions {
            no_cache: false,
            cas_only: true,
            limits: tiny_limits.clone(),
        },
    )
    .expect_err("oversized action must fail closed on write");
    assert_eq!(err.code, ErrorCode::ResourceLimit);
    assert_eq!(err.exit_code().as_u8(), 2);
    // CAS remains valid with zero stored actions/receipts!
    let rep2 = verify_cas(&cas2, &tiny_limits).expect("verify intact empty CAS");
    assert!(rep2.is_ok());
    assert_eq!(rep2.actions, 0);
    assert_eq!(rep2.receipts, 0);
}

#[test]
fn f4_dedicated_sandboxes_crash_safe_init_and_stale_tmp_reporting() {
    let limits = ResourceLimits::default();
    let ws = temp_dir("mtc-f4-ws");
    write_file(ws.path(), "src/a.txt", b"hello\n");
    let manifest = parse_manifest(
        br#"{
          "schema": "mtc.manifest.v1",
          "tasks": [{
            "id": "t",
            "deps": [],
            "inputs": ["src/a.txt"],
            "outputs": ["out/a.txt"],
            "env": {},
            "argv": ["builtin:copy", "--in", "src/a.txt", "--out", "out/a.txt"]
          }]
        }"#,
        &limits,
    )
    .unwrap();

    // 1. Simulated interrupted init: empty tmp/ + interrupted version-*.tmp without VERSION
    let cas_dir = temp_dir("mtc-f4-cas");
    fs::create_dir(cas_dir.path().join("tmp")).unwrap();
    fs::write(cas_dir.path().join("tmp/version-99999-1.tmp"), b"MTC1\n").unwrap();
    let cas = CasStore::open(cas_dir.path());

    // check_version_readonly treats it as Uninitialized (NOT false corruption)
    assert_eq!(
        cas.check_version_readonly().unwrap(),
        CasState::Uninitialized
    );

    // plan succeeds without mutating disk
    let p = plan_dag(ws.path(), &cas, &manifest, &limits).expect("plan on interrupted init");
    assert!(matches!(p[0].status, PlanStatus::DirtyDirect { .. }));
    assert!(!cas_dir.path().join("VERSION").exists());

    // run recovers crash-safely, creates VERSION, dedicated sandboxes/, and leaves tmp/ clean
    let r = run_dag(ws.path(), &cas, &manifest, RunOptions::default()).expect("run init");
    assert_eq!(r[0].status, RunStatus::Executed);
    assert_eq!(fs::read(cas_dir.path().join("VERSION")).unwrap(), b"MTC1\n");
    assert!(cas_dir.path().join("sandboxes").is_dir());

    let rep_clean = verify_cas(&cas, &limits).expect("clean verify");
    assert!(rep_clean.is_ok());
    assert_eq!(rep_clean.tmp_leftovers, 0);

    // 2. Stale tmp/ entry unrelated to committed objects is reported cleanly without falsely
    // branding the intact CAS corrupt!
    fs::write(cas_dir.path().join("tmp/stale-interrupted.tmp"), b"partial").unwrap();
    let rep_stale = verify_cas(&cas, &limits).expect("verify with stale tmp");
    assert!(
        rep_stale.is_ok(),
        "stale tmp must not mark intact CAS corrupt"
    );
    assert_eq!(rep_stale.tmp_leftovers, 1);

    let cli_out = run_cli(&[
        "verify-cas",
        "--cas",
        cas_dir.path().to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(cli_out.status.code(), Some(0));
    let cj = parse_json_bytes(&cli_out.stdout);
    assert_eq!(get_str(&cj, "status"), "ok");
    assert_eq!(get_u64(&cj, "tmp_leftovers"), 1);

    // 3. Committed objects/ without VERSION STILL fails closed with ERR_CAS_CORRUPT!
    let bad_cas_dir = temp_dir("mtc-f4-bad-cas");
    fs::create_dir_all(bad_cas_dir.path().join("objects/sha256")).unwrap();
    let bad_cas = CasStore::open(bad_cas_dir.path());
    assert_eq!(
        bad_cas.check_version_readonly().unwrap_err().code,
        ErrorCode::CasCorrupt
    );
}

#[test]
fn f5_golden_vectors_for_every_frozen_mtc1_builtin() {
    let limits = ResourceLimits::default();
    let run_op = |files: &[(&str, &[u8])], env: &[(&str, &str)], argv: &[&str], nonce: u64| {
        let sb = temp_dir("mtc-f5-sb");
        for &(rel, data) in files {
            write_file(sb.path(), rel, data);
        }
        let argv_vec: Vec<String> = argv.iter().map(|s| (*s).to_owned()).collect();
        let parsed = parse_builtin_argv(&argv_vec).expect("parse builtin");
        let mut env_map = BTreeMap::new();
        for &(k, v) in env {
            env_map.insert(k.to_owned(), v.to_owned());
        }
        let ctx = ActionContext {
            sandbox_root: sb.path().to_path_buf(),
            env: env_map,
            run_nonce: nonce,
            limits: limits.clone(),
        };
        execute_builtin(&parsed, &ctx).map(|()| {
            let out_rel = argv_vec
                .windows(2)
                .find(|w| w[0] == "--out")
                .map(|w| w[1].clone())
                .unwrap();
            let full = sb.path().join(&out_rel);
            let bytes = fs::read(&full).unwrap();
            let mode = fs::metadata(&full).unwrap().mode();
            (bytes, mode)
        })
    };

    // 1. builtin:copy (regular & --exec)
    let (b, m) = run_op(
        &[("in.bin", b"\x00\xffhello\n")],
        &[],
        &["builtin:copy", "--in", "in.bin", "--out", "out.bin"],
        1,
    )
    .unwrap();
    assert_eq!(b, b"\x00\xffhello\n");
    assert_eq!(m & 0o111, 0);

    let (b, m) = run_op(
        &[("in.sh", b"#!/bin/sh\n")],
        &[],
        &["builtin:copy", "--in", "in.sh", "--out", "out.sh", "--exec"],
        1,
    )
    .unwrap();
    assert_eq!(b, b"#!/bin/sh\n");
    assert_ne!(m & 0o111, 0);

    // 2. builtin:concat (sep strictly between present slices; 0 present inputs -> 0 bytes)
    let (b, _) = run_op(
        &[("a", b"A"), ("c", b"C")],
        &[],
        &[
            "builtin:concat",
            "--sep",
            "|",
            "--in-if-exists",
            "missing0",
            "--in",
            "a",
            "--in-if-exists",
            "missing1",
            "--in",
            "c",
            "--in-if-exists",
            "missing2",
            "--out",
            "out",
        ],
        1,
    )
    .unwrap();
    assert_eq!(b, b"A|C");

    let (b, _) = run_op(
        &[],
        &[],
        &[
            "builtin:concat",
            "--sep",
            "---",
            "--in-if-exists",
            "none1",
            "--in-if-exists",
            "none2",
            "--out",
            "out",
        ],
        1,
    )
    .unwrap();
    assert_eq!(b, b"");

    // 3. builtin:replace (literal, --to-env, invalid UTF-8)
    let (b, _) = run_op(
        &[("t.txt", b"a@@X@@b@@X@@c")],
        &[("VAL", "42")],
        &[
            "builtin:replace",
            "--in",
            "t.txt",
            "--out",
            "o.txt",
            "--from",
            "@@X@@",
            "--to-env",
            "VAL",
        ],
        1,
    )
    .unwrap();
    assert_eq!(b, b"a42b42c");

    let err_utf8 = run_op(
        &[("bad", &[0xff, 0xfe])],
        &[],
        &[
            "builtin:replace",
            "--in",
            "bad",
            "--out",
            "o",
            "--from",
            "a",
            "--to",
            "b",
        ],
        1,
    )
    .unwrap_err();
    assert_eq!(err_utf8.code, ErrorCode::ActionFailed);

    // 4. builtin:sort-lines (empty, single newline, no trailing newline, internal empty lines, --unique)
    let (b, _) = run_op(
        &[("e", b"")],
        &[],
        &["builtin:sort-lines", "--in", "e", "--out", "o"],
        1,
    )
    .unwrap();
    assert_eq!(b, b"");

    let (b, _) = run_op(
        &[("nl", b"\n")],
        &[],
        &["builtin:sort-lines", "--in", "nl", "--out", "o"],
        1,
    )
    .unwrap();
    assert_eq!(b, b"\n");

    let (b, _) = run_op(
        &[("s", b"b\n\na\nb\n")],
        &[],
        &["builtin:sort-lines", "--in", "s", "--out", "o"],
        1,
    )
    .unwrap();
    assert_eq!(b, b"\na\nb\nb\n");

    let (b, _) = run_op(
        &[("s", b"b\n\na\nb")],
        &[],
        &["builtin:sort-lines", "--unique", "--in", "s", "--out", "o"],
        1,
    )
    .unwrap();
    assert_eq!(b, b"\na\nb\n");

    // 5. builtin:hash-manifest (dedup + sorted ascending by RelPath + raw FIPS 180-4 SHA-256 + 2 spaces)
    let (b, _) = run_op(
        &[("z.txt", b"abc"), ("a.txt", b"")],
        &[],
        &[
            "builtin:hash-manifest",
            "--in",
            "z.txt",
            "--in",
            "a.txt",
            "--in",
            "z.txt",
            "--out",
            "m.txt",
        ],
        1,
    )
    .unwrap();
    let expected_hm = concat!(
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  a.txt\n",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  z.txt\n"
    );
    assert_eq!(b, expected_hm.as_bytes());

    // 6. builtin:count-bytes (full + bytes-only + exact 0x0A line counting with/without trailing \n)
    let (b, _) = run_op(
        &[("f", b"abc")],
        &[],
        &["builtin:count-bytes", "--in", "f", "--out", "o"],
        1,
    )
    .unwrap();
    assert_eq!(
        b,
        b"{\"bytes\":3,\"lines\":0,\"sha256\":\"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\"}\n"
    );

    let (b, _) = run_op(
        &[("f", b"a\nb\nc")],
        &[],
        &[
            "builtin:count-bytes",
            "--mode",
            "full",
            "--in",
            "f",
            "--out",
            "o",
        ],
        1,
    )
    .unwrap();
    let expected_sha = Sha256::digest(b"a\nb\nc").to_hex();
    assert_eq!(
        b,
        format!("{{\"bytes\":5,\"lines\":2,\"sha256\":\"{expected_sha}\"}}\n").as_bytes()
    );

    let (b, _) = run_op(
        &[("f", b"aaaa\n")],
        &[],
        &[
            "builtin:count-bytes",
            "--mode",
            "bytes-only",
            "--in",
            "f",
            "--out",
            "o",
        ],
        1,
    )
    .unwrap();
    assert_eq!(b, b"{\"bytes\":5}\n");

    // 7. builtin:audit-nondet (run-nonce)
    let (b, _) = run_op(
        &[("f", b"base\n")],
        &[],
        &[
            "builtin:audit-nondet",
            "--mode",
            "run-nonce",
            "--in",
            "f",
            "--out",
            "o",
        ],
        2,
    )
    .unwrap();
    assert_eq!(b, b"base\nnonce=2\n");
}

#[test]
fn f7_sandbox_blob_isolation_copy_only_create_new_and_static_out_binding() {
    let limits = ResourceLimits::default();

    // 1. Static validation refuses --out that is not in task.outputs (ERR_INVALID_ARGV, exit 2).
    let bad_out = r#"{
      "schema": "mtc.manifest.v1",
      "tasks": [
        {
          "id": "dep",
          "deps": [],
          "inputs": ["src/a.txt"],
          "outputs": ["out/dep.txt"],
          "env": {},
          "argv": ["builtin:copy", "--in", "src/a.txt", "--out", "out/dep.txt"]
        },
        {
          "id": "consumer",
          "deps": ["dep"],
          "inputs": [],
          "outputs": ["out/final.txt"],
          "env": {},
          "argv": ["builtin:copy", "--in", "out/dep.txt", "--out", "out/dep.txt"]
        }
      ]
    }"#;
    let err = parse_manifest(bad_out.as_bytes(), &limits)
        .expect_err("F7 must statically reject --out pointing to dependency output");
    assert_eq!(err.code, ErrorCode::InvalidArgv);
    assert_eq!(err.exit_code().as_u8(), 2);

    // 2. Runtime staging copies CAS blobs (distinct inode) and create_new prevents overwriting staged dep.
    let ws = temp_dir("mtc-f7-ws");
    let cas_dir = temp_dir("mtc-f7-cas");
    write_file(ws.path(), "src/a.txt", b"immutable-cas-payload\n");
    let m = parse_manifest(
        br#"{
          "schema": "mtc.manifest.v1",
          "tasks": [{
            "id": "dep",
            "deps": [],
            "inputs": ["src/a.txt"],
            "outputs": ["out/dep.txt"],
            "env": {},
            "argv": ["builtin:copy", "--in", "src/a.txt", "--out", "out/dep.txt"]
          }]
        }"#,
        &limits,
    )
    .unwrap();
    let cas = CasStore::open(cas_dir.path());
    run_dag(ws.path(), &cas, &m, RunOptions::default()).unwrap();

    let canon = fs::canonicalize(cas_dir.path()).unwrap();
    let dig = hash_blob_bytes(b"immutable-cas-payload\n");
    let cas_blob = blob_path(&canon, &dig.to_hex());
    let cas_meta = fs::metadata(&cas_blob).unwrap();

    // Stage into a sandbox via stage_cas_blob_by_copy and verify inode != CAS blob inode.
    let sb = temp_dir("mtc-f7-sb");
    let dep_rel = RelPath::parse("out/dep.txt").unwrap();
    stage_cas_blob_by_copy(
        &cas,
        &canon,
        sb.path(),
        &dep_rel,
        ModeTag::RegularFile,
        dig,
        &limits,
    )
    .unwrap();
    let staged_file = sb.path().join("out/dep.txt");
    let staged_meta = fs::metadata(&staged_file).unwrap();
    assert_ne!(
        (staged_meta.dev(), staged_meta.ino()),
        (cas_meta.dev(), cas_meta.ino()),
        "F7: staged sandbox file must NEVER hard-link a CAS blob"
    );

    // Even if someone mutates the staged sandbox file directly, CAS blob stays 100% untouched!
    fs::write(&staged_file, b"MUTATED-IN-SANDBOX").unwrap();
    assert_eq!(fs::read(&cas_blob).unwrap(), b"immutable-cas-payload\n");

    // Attempting execute_builtin with --out pointing at already-staged file fails via create_new!
    let overwrite_op = parse_builtin_argv(&[
        "builtin:copy".to_owned(),
        "--in".to_owned(),
        "out/dep.txt".to_owned(),
        "--out".to_owned(),
        "out/dep.txt".to_owned(),
    ])
    .unwrap();
    let ctx = ActionContext {
        sandbox_root: sb.path().to_path_buf(),
        env: BTreeMap::new(),
        run_nonce: 1,
        limits: limits.clone(),
    };
    let ow_err = execute_builtin(&overwrite_op, &ctx)
        .expect_err("create_new must refuse overwriting an existing staged file");
    assert_eq!(ow_err.code, ErrorCode::ActionFailed);

    // CAS still verifies 100% clean.
    assert!(verify_cas(&cas, &limits).unwrap().is_ok());

    // Also verify post-action runtime checks catch ERR_UNDECLARED_OUTPUT and ERR_MISSING_OUTPUT.
    let sb2 = temp_dir("mtc-f7-post");
    write_file(sb2.path(), "out/a.txt", b"ok");
    write_file(sb2.path(), "out/stray.txt", b"extra");
    let u_err = verify_sandbox_outputs(
        sb2.path(),
        &[RelPath::parse("out/a.txt").unwrap()],
        &BTreeSet::new(),
        &limits,
    )
    .expect_err("extra file must fail");
    assert_eq!(u_err.code, ErrorCode::UndeclaredOutput);
    assert_eq!(u_err.exit_code().as_u8(), 1);

    let m_err = verify_sandbox_outputs(
        sb2.path(),
        &[
            RelPath::parse("out/a.txt").unwrap(),
            RelPath::parse("out/missing.txt").unwrap(),
        ],
        &BTreeSet::new(),
        &limits,
    )
    .expect_err("missing declared output must fail");
    assert_eq!(m_err.code, ErrorCode::MissingOutput);
    assert_eq!(m_err.exit_code().as_u8(), 1);
}

#[test]
fn cas_no_cache_nondeterministic_receipt_conflict_and_uninitialized_verify_cas() {
    let limits = ResourceLimits::default();

    // 1. verify-cas on an uninitialized/empty CAS fails closed with ERR_CAS_CORRUPT (exit 1).
    let empty_cas = temp_dir("mtc-empty-cas");
    let v_out = run_cli(&[
        "verify-cas",
        "--cas",
        empty_cas.path().to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(v_out.status.code(), Some(1));
    assert_eq!(
        get_str(&parse_json_bytes(&v_out.stderr), "code"),
        "ERR_CAS_CORRUPT"
    );

    // 2. --no-cache on a nondeterministic action (sandbox-path) detects existing receipt mismatch
    // and fails closed with ERR_NONDETERMINISTIC_ACTION (exit 1).
    let ws = temp_dir("mtc-nc-nondet-ws");
    let cas_dir = temp_dir("mtc-nc-nondet-cas");
    write_file(ws.path(), "src/a.txt", b"base\n");
    let m = parse_manifest(
        br#"{
          "schema": "mtc.manifest.v1",
          "tasks": [{
            "id": "nd",
            "deps": [],
            "inputs": ["src/a.txt"],
            "outputs": ["out/x.txt"],
            "env": {},
            "argv": ["builtin:audit-nondet", "--mode", "sandbox-path", "--in", "src/a.txt", "--out", "out/x.txt"]
          }]
        }"#,
        &limits,
    )
    .unwrap();
    let cas = CasStore::open(cas_dir.path());
    run_dag(ws.path(), &cas, &m, RunOptions::default()).expect("first run");
    let err = run_dag(
        ws.path(),
        &cas,
        &m,
        RunOptions {
            no_cache: true,
            cas_only: true,
            limits,
        },
    )
    .expect_err("second --no-cache run with different output must fail nondet");
    assert_eq!(err.code, ErrorCode::NonDeterministicAction);
    assert_eq!(err.exit_code().as_u8(), 1);
}
