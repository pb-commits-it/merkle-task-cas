mod common;

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::symlink;
use std::process::Command;

use merkle_task_cas::cas::{CasStore, CasVerifyReport, CorruptEntry, verify_cas};
use merkle_task_cas::engine::{RunOptions, RunStatus, run_dag};
use merkle_task_cas::error::ErrorCode;
use merkle_task_cas::gc::{pin_list, pin_manifest_receipts, pin_set_actions};
use merkle_task_cas::json::{self, JsonValue};
use merkle_task_cas::limits::ResourceLimits;
use merkle_task_cas::manifest::parse_manifest;
use merkle_task_cas::pack::{
    PACK_FOOTER_TAG, PACK_MAGIC, PACK_RECORD_TAG, PackOptions, UnpackOptions, pack_cas, unpack_cas,
};
use merkle_task_cas::sarif::{
    classify_corrupt_rule, format_verify_cas_sarif, percent_encode_uri_bytes,
};
use merkle_task_cas::sha256::Sha256;

use common::{get_arr, get_str, get_u64, parse_json_bytes, run_cli, temp_dir, write_file};

fn deep_nested_manifest() -> Vec<u8> {
    br#"{
  "schema": "mtc.manifest.v1",
  "tasks": [
    {
      "id": "deep_leaf",
      "deps": [],
      "inputs": ["src/in.txt"],
      "outputs": ["a/b/c/d/leaf.txt"],
      "env": {},
      "argv": ["builtin:copy", "--in", "src/in.txt", "--out", "a/b/c/d/leaf.txt"]
    },
    {
      "id": "side_task",
      "deps": [],
      "inputs": ["src/side.txt"],
      "outputs": ["out/side.txt"],
      "env": {},
      "argv": ["builtin:copy", "--in", "src/side.txt", "--out", "out/side.txt"]
    }
  ]
}"#
    .to_vec()
}

/// Parses raw MTCP1 record headers from an archive byte slice, returning `(kind, id_digest, payload)`.
fn parse_raw_mtcp1_records(bytes: &[u8]) -> Vec<(u8, String, [u8; 32], Vec<u8>)> {
    assert_eq!(&bytes[..8], PACK_MAGIC);
    let count = u64::from_le_bytes(bytes[8..16].try_into().unwrap()) as usize;
    let mut pos = 16usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let kind = bytes[pos];
        pos += 1;
        let nlen = u16::from_le_bytes(bytes[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        let name = std::str::from_utf8(&bytes[pos..pos + nlen])
            .unwrap()
            .to_owned();
        pos += nlen;
        let mut id = [0u8; 32];
        id.copy_from_slice(&bytes[pos..pos + 32]);
        pos += 32;
        let plen = u64::from_le_bytes(bytes[pos..pos + 8].try_into().unwrap()) as usize;
        pos += 8;
        let payload = bytes[pos..pos + plen].to_vec();
        pos += plen;
        pos += 32; // record_sha256
        out.push((kind, name, id, payload));
    }
    out
}

fn rebuild_mtcp1(records: &[(u8, String, [u8; 32], Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(PACK_MAGIC);
    out.extend_from_slice(&(records.len() as u64).to_le_bytes());
    for (kind, name, id, payload) in records {
        let mut rh = Sha256::new();
        rh.update(PACK_RECORD_TAG);
        let kb = [*kind];
        let nb = (name.len() as u16).to_le_bytes();
        let pb = (payload.len() as u64).to_le_bytes();
        out.extend_from_slice(&kb);
        out.extend_from_slice(&nb);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(id);
        out.extend_from_slice(&pb);
        out.extend_from_slice(payload);
        rh.update(&kb);
        rh.update(&nb);
        rh.update(name.as_bytes());
        rh.update(id);
        rh.update(&pb);
        rh.update(payload);
        out.extend_from_slice(rh.finalize().as_bytes());
    }
    out.extend_from_slice(PACK_FOOTER_TAG);
    let arch_sha = Sha256::digest(&out);
    out.extend_from_slice(arch_sha.as_bytes());
    out
}

#[test]
fn nested_depth4_trees_pack_deterministically_in_height_order_and_reject_parent_before_child() {
    let limits = ResourceLimits::default();
    let manifest = parse_manifest(&deep_nested_manifest(), &limits).unwrap();

    // Build two independent CAS directories from identical inputs.
    let mut pack_bytes_pair = Vec::new();
    let mut sha_pair = Vec::new();
    let scratch = temp_dir("mtc-pack-det");

    for i in 0..2usize {
        let ws = temp_dir("mtc-pack-ws");
        let cas_dir = temp_dir("mtc-pack-cas");
        write_file(ws.path(), "src/in.txt", b"deep-leaf-payload\n");
        write_file(ws.path(), "src/side.txt", b"side-payload\n");
        let cas = CasStore::open(cas_dir.path());
        run_dag(
            ws.path(),
            &cas,
            &manifest,
            RunOptions {
                no_cache: false,
                cas_only: true,
                limits: limits.clone(),
            },
        )
        .unwrap();
        pin_manifest_receipts(&cas, ws.path(), &manifest, "v1", &limits).unwrap();

        let pfile = scratch.path().join(format!("out_{i}.mtcp"));
        let rep = pack_cas(
            &cas,
            &pfile,
            PackOptions {
                limits: limits.clone(),
                ..PackOptions::default()
            },
        )
        .unwrap();
        assert!(
            rep.trees >= 5,
            "a/b/c/d/leaf.txt produces >= 5 nested trees"
        );
        assert_eq!(rep.pins, 1);
        sha_pair.push(rep.archive_sha256);
        pack_bytes_pair.push(fs::read(&pfile).unwrap());
    }

    assert_eq!(sha_pair[0], sha_pair[1]);
    assert_eq!(
        pack_bytes_pair[0], pack_bytes_pair[1],
        "MTCP1 archives must be byte-for-byte deterministic across independent CAS dirs"
    );

    // Reverse tree records so parent tree precedes child tree (while keeping valid record & archive SHA-256!)
    // Pass 1 MUST fail closed with ERR_PACK_CORRUPT!
    let mut recs = parse_raw_mtcp1_records(&pack_bytes_pair[0]);
    let tree_indices: Vec<usize> = recs
        .iter()
        .enumerate()
        .filter_map(|(idx, r)| if r.0 == 2 { Some(idx) } else { None })
        .collect();
    assert!(tree_indices.len() >= 5);
    let first_t = tree_indices[0];
    let last_t = *tree_indices.last().unwrap();
    recs.swap(first_t, last_t);
    let bad_pack = scratch.path().join("parent_before_child.mtcp");
    fs::write(&bad_pack, rebuild_mtcp1(&recs)).unwrap();

    let err = unpack_cas(
        &bad_pack,
        None,
        UnpackOptions {
            verify_only: true,
            overwrite_pins: false,
            limits: limits.clone(),
        },
    )
    .expect_err("parent tree before child tree must fail Pass 1");
    assert_eq!(err.code, ErrorCode::PackCorrupt);
    assert_eq!(err.exit_code().as_u8(), 1);
}

#[test]
fn pin_subset_pack_roundtrip_warm_cache_hit_conflict_handling_and_fifo_refusal() {
    let ws = temp_dir("mtc-pack-sub-ws");
    let src_cas_dir = temp_dir("mtc-pack-sub-src");
    let dst_cas_dir = temp_dir("mtc-pack-sub-dst");
    let tmp = temp_dir("mtc-pack-sub-tmp");
    let limits = ResourceLimits::default();

    write_file(ws.path(), "src/in.txt", b"subset-leaf\n");
    write_file(ws.path(), "src/side.txt", b"excluded-side\n");
    let manifest = parse_manifest(&deep_nested_manifest(), &limits).unwrap();
    let src_cas = CasStore::open(src_cas_dir.path());
    let run_res = run_dag(
        ws.path(),
        &src_cas,
        &manifest,
        RunOptions {
            no_cache: false,
            cas_only: true,
            limits: limits.clone(),
        },
    )
    .unwrap();
    let deep_act = run_res
        .iter()
        .find(|r| r.task_id == "deep_leaf")
        .unwrap()
        .action_digest;
    let side_act = run_res
        .iter()
        .find(|r| r.task_id == "side_task")
        .unwrap()
        .action_digest;

    pin_set_actions(&src_cas, "only-deep", &[deep_act], &limits).unwrap();

    // Subset pack via CLI --pin only-deep
    let pack_file = tmp.path().join("only_deep.mtcp");
    let p_out = run_cli(&[
        "pack",
        "--cas",
        src_cas_dir.path().to_str().unwrap(),
        "--out",
        pack_file.to_str().unwrap(),
        "--pin",
        "only-deep",
        "--json",
    ]);
    assert_eq!(p_out.status.code(), Some(0));
    let pj = parse_json_bytes(&p_out.stdout);
    assert_eq!(get_str(&pj, "schema"), "mtc.pack.v1");
    assert_eq!(get_u64(&pj, "receipts"), 1);
    assert_eq!(get_u64(&pj, "pins"), 1);

    // --verify-only mutates ZERO bytes on disk.
    let v_out = run_cli(&[
        "unpack",
        "--in",
        pack_file.to_str().unwrap(),
        "--verify-only",
        "--json",
    ]);
    assert_eq!(v_out.status.code(), Some(0));
    assert_eq!(
        get_str(&parse_json_bytes(&v_out.stdout), "schema"),
        "mtc.unpack.v1"
    );

    // Conflicting --verify-only --cas rejected with ERR_CLI_USAGE (exit 2).
    let bad_cli = run_cli(&[
        "unpack",
        "--in",
        pack_file.to_str().unwrap(),
        "--verify-only",
        "--cas",
        dst_cas_dir.path().to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(bad_cli.status.code(), Some(2));
    assert_eq!(
        get_str(&parse_json_bytes(&bad_cli.stderr), "code"),
        "ERR_CLI_USAGE"
    );

    // Unpack into fresh destination CAS via CLI.
    let u_out = run_cli(&[
        "unpack",
        "--in",
        pack_file.to_str().unwrap(),
        "--cas",
        dst_cas_dir.path().to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(u_out.status.code(), Some(0));

    let dst_cas = CasStore::open(dst_cas_dir.path());
    let vrep = verify_cas(&dst_cas, &limits).unwrap();
    assert!(vrep.is_ok(), "corrupt={:?}", vrep.corrupt);
    assert_eq!(vrep.receipts, 1);
    assert_eq!(pin_list(&dst_cas, &limits).unwrap().len(), 1);

    // Warm run of `deep_leaf` in destination CAS hits cache 100%!
    let deep_only_man = parse_manifest(
        br#"{"schema":"mtc.manifest.v1","tasks":[{"id":"deep_leaf","deps":[],"inputs":["src/in.txt"],"outputs":["a/b/c/d/leaf.txt"],"env":{},"argv":["builtin:copy","--in","src/in.txt","--out","a/b/c/d/leaf.txt"]}]}"#,
        &limits,
    )
    .unwrap();
    let warm = run_dag(
        ws.path(),
        &dst_cas,
        &deep_only_man,
        RunOptions {
            no_cache: false,
            cas_only: false,
            limits: limits.clone(),
        },
    )
    .unwrap();
    assert_eq!(warm[0].status, RunStatus::CacheHit);
    assert_eq!(
        fs::read(ws.path().join("a/b/c/d/leaf.txt")).unwrap(),
        b"subset-leaf\n"
    );

    // Pin conflict test: create a second pack with same pin name "only-deep" pointing to both actions.
    pin_set_actions(&src_cas, "only-deep", &[deep_act, side_act], &limits).unwrap();
    let pack_file_v2 = tmp.path().join("only_deep_v2.mtcp");
    pack_cas(
        &src_cas,
        &pack_file_v2,
        PackOptions {
            pin_name: Some("only-deep".to_owned()),
            limits: limits.clone(),
            ..PackOptions::default()
        },
    )
    .unwrap();

    // Without --overwrite-pins: fails in Pass 1 with distinct pin-conflict message AND writes ZERO objects!
    let conflict_err = unpack_cas(
        &pack_file_v2,
        Some(&dst_cas),
        UnpackOptions {
            verify_only: false,
            overwrite_pins: false,
            limits: limits.clone(),
        },
    )
    .expect_err("conflicting pin must fail without --overwrite-pins");
    assert_eq!(conflict_err.code, ErrorCode::PackCorrupt);
    assert!(
        conflict_err.detail.contains("pin conflict")
            && conflict_err.detail.contains("--overwrite-pins"),
        "expected distinct pin-conflict diagnostic, got: {}",
        conflict_err.detail
    );
    assert_eq!(
        verify_cas(&dst_cas, &limits).unwrap().receipts,
        1,
        "Pass 1 pin conflict must commit zero new objects"
    );

    // With --overwrite-pins: succeeds and updates pin cleanly!
    let u2 = unpack_cas(
        &pack_file_v2,
        Some(&dst_cas),
        UnpackOptions {
            verify_only: false,
            overwrite_pins: true,
            limits: limits.clone(),
        },
    )
    .unwrap();
    assert!(u2.inserted > 0);
    assert_eq!(verify_cas(&dst_cas, &limits).unwrap().receipts, 2);

    // FIFO pack input refusal (ERR_SPECIAL_FILE_FORBIDDEN, exit 2).
    let fifo_path = tmp.path().join("input.fifo");
    let mkfifo_status = Command::new("mkfifo")
        .arg(&fifo_path)
        .status()
        .expect("run mkfifo");
    assert!(mkfifo_status.success());
    let fifo_err = unpack_cas(
        &fifo_path,
        None,
        UnpackOptions {
            verify_only: true,
            overwrite_pins: false,
            limits: limits.clone(),
        },
    )
    .expect_err("FIFO pack input must fail closed");
    assert_eq!(fifo_err.code, ErrorCode::SpecialFileForbidden);
    assert_eq!(fifo_err.exit_code().as_u8(), 2);
}

#[test]
fn pack_1bit_corruption_truncation_trailing_cap_and_footer_mutant_leave_zero_dest_objects() {
    let ws = temp_dir("mtc-pack-corrupt-ws");
    let src_dir = temp_dir("mtc-pack-corrupt-src");
    let tmp = temp_dir("mtc-pack-corrupt-tmp");
    let limits = ResourceLimits::default();

    write_file(ws.path(), "src/in.txt", b"integrity-bytes\n");
    write_file(ws.path(), "src/side.txt", b"more-bytes\n");
    let manifest = parse_manifest(&deep_nested_manifest(), &limits).unwrap();
    let src_cas = CasStore::open(src_dir.path());
    run_dag(
        ws.path(),
        &src_cas,
        &manifest,
        RunOptions {
            no_cache: false,
            cas_only: true,
            limits: limits.clone(),
        },
    )
    .unwrap();

    let good_pack = tmp.path().join("good.mtcp");
    pack_cas(
        &src_cas,
        &good_pack,
        PackOptions {
            limits: limits.clone(),
            ..PackOptions::default()
        },
    )
    .unwrap();
    let good_bytes = fs::read(&good_pack).unwrap();
    let n = good_bytes.len();

    // Test 1-bit flips at header, record kind, payload, footer tag, footer digest + trailing byte + truncation!
    let mut bad_cases: Vec<(&str, Vec<u8>)> = Vec::new();
    for (label, offset) in [
        ("header_magic", 0usize),
        ("entry_count", 8),
        ("first_record_kind", 16),
        ("middle_payload", n / 2),
        ("footer_tag", n - 36),
        ("footer_digest", n - 1),
    ] {
        let mut mut_b = good_bytes.clone();
        mut_b[offset] ^= 0x01;
        bad_cases.push((label, mut_b));
    }
    let mut with_trailing = good_bytes.clone();
    with_trailing.push(0x00);
    bad_cases.push(("trailing_byte", with_trailing));
    bad_cases.push(("truncated_eof", good_bytes[..n - 10].to_vec()));

    for (label, bytes) in bad_cases {
        let p = tmp.path().join(format!("bad_{label}.mtcp"));
        fs::write(&p, &bytes).unwrap();
        let dst_dir = temp_dir("mtc-pack-zero-dst");
        let dst_cas = CasStore::open(dst_dir.path());
        let err = unpack_cas(
            &p,
            Some(&dst_cas),
            UnpackOptions {
                verify_only: false,
                overwrite_pins: false,
                limits: limits.clone(),
            },
        )
        .expect_err(&format!("{label} must fail unpack"));
        assert_eq!(
            err.code,
            ErrorCode::PackCorrupt,
            "{label} expected ERR_PACK_CORRUPT, got {err}"
        );
        // Zero objects committed to destination CAS!
        let rep = verify_cas(&dst_cas, &limits).unwrap();
        assert_eq!(rep.blobs, 0, "{label} must write 0 blobs");
        assert_eq!(rep.trees, 0, "{label} must write 0 trees");
        assert_eq!(rep.actions, 0, "{label} must write 0 actions");
        assert_eq!(rep.receipts, 0, "{label} must write 0 receipts");
    }

    // MAX_PACK_BYTES cap refusal -> ERR_RESOURCE_LIMIT (exit 2).
    let tiny_cap = ResourceLimits {
        max_pack_bytes: (n as u64) - 1,
        ..ResourceLimits::default()
    };
    let cap_err = unpack_cas(
        &good_pack,
        None,
        UnpackOptions {
            verify_only: true,
            overwrite_pins: false,
            limits: tiny_cap,
        },
    )
    .expect_err("MAX_PACK_BYTES cap must fail closed");
    assert_eq!(cap_err.code, ErrorCode::ResourceLimit);
    assert_eq!(cap_err.exit_code().as_u8(), 2);

    // Mutant check: skipping footer hash lets footer 1-bit flip pass while real unpack rejects it.
    #[cfg(feature = "mutants")]
    {
        let mut flipped_footer = good_bytes.clone();
        flipped_footer[n - 1] ^= 0x01;
        let fp = tmp.path().join("flipped_footer.mtcp");
        fs::write(&fp, &flipped_footer).unwrap();
        assert!(
            unpack_cas(
                &fp,
                None,
                UnpackOptions {
                    verify_only: true,
                    overwrite_pins: false,
                    limits: limits.clone(),
                }
            )
            .is_err()
        );
        let m_ok = merkle_task_cas::pack::unpack_cas_mutant_skip_footer_hash(
            &fp,
            None,
            UnpackOptions {
                verify_only: true,
                overwrite_pins: false,
                limits: limits.clone(),
            },
        );
        assert!(
            m_ok.is_ok(),
            "footer-skip mutant must miss 1-bit footer tampering"
        );
    }
}

#[test]
fn sarif_2_1_0_structural_validity_single_pass_rfc3986_encoding_and_cli_exit_semantics() {
    // 1. Unit check single-pass RFC 3986 encoding (spaces, ?, #, %, non-UTF-8 bytes).
    assert_eq!(
        percent_encode_uri_bytes(b"dir/file #1?%20.bin"),
        "dir/file%20%231%3F%2520.bin"
    );
    assert_eq!(
        percent_encode_uri_bytes(b"bad \xff?.bin"),
        "bad%20%FF%3F.bin"
    );

    // 2. Construct a synthetic report covering ALL 7 rule categories (MTC-CAS-001..007)
    // including a raw non-UTF-8 root filename encoded ONCE (never double-encoded!).
    let raw_non_utf8 = b"poison \xff?.bin".to_vec();
    let report = CasVerifyReport {
        blobs: 1,
        trees: 1,
        actions: 1,
        receipts: 1,
        total_bytes: 100,
        tmp_leftovers: 0,
        pending_gc_journal: false,
        stale_gc_lock: false,
        corrupt: vec![
            CorruptEntry::new("objects/sha256/aa/bb/aabb.blob", "blob digest mismatch"),
            CorruptEntry::new("objects/sha256/aa/bb/aabb.tree", "tree decode failed"),
            CorruptEntry::new("objects/sha256/aa/bb/aabb.action", "action decode failed"),
            CorruptEntry::new("actions/sha256/aa/bb/aabb.receipt", "receipt mismatch"),
            CorruptEntry::new("missing-blob:0011", "dangling blob"),
            CorruptEntry::with_raw_uri_bytes(
                percent_encode_uri_bytes(&raw_non_utf8),
                "unexpected root file",
                raw_non_utf8,
            ),
            CorruptEntry::new("journal/gc.journal", "torn journal"),
        ],
    };

    let sarif_str = format_verify_cas_sarif(&report);
    assert!(sarif_str.ends_with('\n'));
    let parsed = json::parse(sarif_str.as_bytes(), &ResourceLimits::default()).unwrap();
    let root = parsed.as_object().unwrap();
    assert_eq!(
        root.get("$schema").and_then(JsonValue::as_str),
        Some("https://json.schemastore.org/sarif-2.1.0.json")
    );
    assert_eq!(
        root.get("version").and_then(JsonValue::as_str),
        Some("2.1.0")
    );
    let runs = get_arr(&parsed, "runs");
    assert_eq!(runs.len(), 1);
    let driver = runs[0].as_object().unwrap()["tool"].as_object().unwrap()["driver"]
        .as_object()
        .unwrap();
    assert_eq!(
        driver.get("name").and_then(JsonValue::as_str),
        Some("merkle-task-cas")
    );
    let rules = driver["rules"].as_array().unwrap();
    assert_eq!(rules.len(), 7);
    let mut rule_ids = BTreeSet::new();
    for (idx, r) in rules.iter().enumerate() {
        let rid = get_str(r, "id");
        assert_eq!(rid, format!("MTC-CAS-{:03}", idx + 1));
        assert!(rule_ids.insert(rid.to_owned()), "rule IDs must be unique");
    }

    let results = get_arr(&runs[0], "results");
    assert_eq!(results.len(), 7);
    for (idx, res) in results.iter().enumerate() {
        let expected_id = format!("MTC-CAS-{:03}", idx + 1);
        assert_eq!(get_str(res, "level"), "error");
        assert_eq!(get_str(res, "ruleId"), expected_id);
        assert_eq!(get_u64(res, "ruleIndex"), idx as u64);
        let uri = get_str(
            &res.as_object().unwrap()["locations"].as_array().unwrap()[0]
                .as_object()
                .unwrap()["physicalLocation"]
                .as_object()
                .unwrap()["artifactLocation"],
            "uri",
        );
        if idx == 5 {
            // Single-pass encoded! Must be poison%20%FF%3F.bin, NEVER poison%2520%25FF%253F.bin!
            assert_eq!(uri, "poison%20%FF%3F.bin");
        }
    }
    assert_eq!(
        classify_corrupt_rule(&CorruptEntry::new("pins/bad.pin", "bad")),
        ("MTC-CAS-007", 6)
    );

    // 3. CLI verify-cas --format sarif on corrupt CAS (exit 1 -> SARIF stdout + mtc.error.v1 stderr),
    // clean CAS (exit 0), conflicting flags (exit 2), and root symlink (exit 2 -> empty stdout + mtc.error.v1 stderr).
    let ws = temp_dir("mtc-sarif-cli-ws");
    let cas_dir = temp_dir("mtc-sarif-cli-cas");
    let limits = ResourceLimits::default();
    write_file(ws.path(), "src/in.txt", b"ok\n");
    write_file(ws.path(), "src/side.txt", b"ok2\n");
    let manifest = parse_manifest(&deep_nested_manifest(), &limits).unwrap();
    run_dag(
        ws.path(),
        &CasStore::open(cas_dir.path()),
        &manifest,
        RunOptions {
            no_cache: false,
            cas_only: true,
            limits,
        },
    )
    .unwrap();

    // Clean SARIF -> exit 0, empty results.
    let ok_out = run_cli(&[
        "verify-cas",
        "--cas",
        cas_dir.path().to_str().unwrap(),
        "--format",
        "sarif",
    ]);
    assert_eq!(ok_out.status.code(), Some(0));
    let ok_sarif = parse_json_bytes(&ok_out.stdout);
    assert_eq!(get_arr(&get_arr(&ok_sarif, "runs")[0], "results").len(), 0);

    // Conflicting --json + --format sarif -> exit 2 ERR_CLI_USAGE.
    let conflict = run_cli(&[
        "verify-cas",
        "--cas",
        cas_dir.path().to_str().unwrap(),
        "--format",
        "sarif",
        "--json",
    ]);
    assert_eq!(conflict.status.code(), Some(2));
    assert_eq!(
        get_str(&parse_json_bytes(&conflict.stderr), "code"),
        "ERR_CLI_USAGE"
    );

    // Corrupt torn journal -> exit 1 with SARIF on stdout + mtc.error.v1 on stderr.
    fs::create_dir_all(cas_dir.path().join("journal")).unwrap();
    fs::write(cas_dir.path().join("journal/gc.journal"), b"broken").unwrap();
    let bad_out = run_cli(&[
        "verify-cas",
        "--cas",
        cas_dir.path().to_str().unwrap(),
        "--format",
        "sarif",
    ]);
    assert_eq!(bad_out.status.code(), Some(1));
    let bad_sarif = parse_json_bytes(&bad_out.stdout);
    let bad_results = get_arr(&get_arr(&bad_sarif, "runs")[0], "results");
    assert_eq!(bad_results.len(), 1);
    assert_eq!(get_str(&bad_results[0], "ruleId"), "MTC-CAS-007");
    let bad_err = parse_json_bytes(&bad_out.stderr);
    assert_eq!(get_str(&bad_err, "schema"), "mtc.error.v1");
    assert_eq!(get_str(&bad_err, "code"), "ERR_CAS_CORRUPT");

    // Root symlink -> exit 2, EMPTY stdout, mtc.error.v1 JSON on stderr!
    let sym_parent = temp_dir("mtc-sarif-sym");
    let sym_cas = sym_parent.path().join("cas_link");
    symlink(cas_dir.path(), &sym_cas).unwrap();
    let sym_out = run_cli(&[
        "verify-cas",
        "--cas",
        sym_cas.to_str().unwrap(),
        "--format",
        "sarif",
    ]);
    assert_eq!(sym_out.status.code(), Some(2));
    assert!(
        sym_out.stdout.is_empty(),
        "exit-2 hard error under --format sarif must emit empty stdout"
    );
    let sym_err = parse_json_bytes(&sym_out.stderr);
    assert_eq!(get_str(&sym_err, "schema"), "mtc.error.v1");
    assert_eq!(get_str(&sym_err, "code"), "ERR_SYMLINK_FORBIDDEN");
}

#[test]
fn full_store_pack_rejects_dangling_tree_blob_and_leaves_no_output() {
    let limits = ResourceLimits::default();
    let ws = temp_dir("mtc-pack-dangling-ws");
    write_file(ws.path(), "src/in.txt", b"deep-blob-payload\n");
    write_file(ws.path(), "src/side.txt", b"side-blob-payload\n");
    let manifest = parse_manifest(&deep_nested_manifest(), &limits).unwrap();

    let cas_dir = temp_dir("mtc-pack-dangling-cas");
    let cas = CasStore::open(cas_dir.path());
    run_dag(
        ws.path(),
        &cas,
        &manifest,
        RunOptions {
            no_cache: false,
            cas_only: true,
            limits: limits.clone(),
        },
    )
    .unwrap();
    assert!(verify_cas(&cas, &limits).unwrap().is_ok());

    // Delete the blob referenced by a valid tree.
    let blob_digest = merkle_task_cas::merkle::hash_blob_bytes(b"deep-blob-payload\n");
    let blob_hex = blob_digest.to_hex();
    let blob_path = cas_dir
        .path()
        .join("objects/sha256")
        .join(&blob_hex[0..2])
        .join(&blob_hex[2..4])
        .join(format!("{blob_hex}.blob"));
    assert!(blob_path.exists());
    fs::remove_file(&blob_path).unwrap();

    assert!(
        !verify_cas(&cas, &limits).unwrap().is_ok(),
        "store with deleted referenced blob must fail verify_cas"
    );

    let out_dir = temp_dir("mtc-pack-dangling-out");
    let out_lib = out_dir.path().join("damaged_lib.mtcp");
    let err = pack_cas(
        &cas,
        &out_lib,
        PackOptions {
            pin_name: None,
            action_roots: Vec::new(),
            limits: limits.clone(),
        },
    )
    .expect_err("full-store pack must reject tree referencing missing blob");
    assert_eq!(err.code, ErrorCode::CasCorrupt);
    assert!(!out_lib.exists(), "failed pack must not create output file");

    // Also verify CLI exits 1 with ERR_CAS_CORRUPT and leaves no output or temp files.
    let out_cli = out_dir.path().join("damaged_cli.mtcp");
    let res = run_cli(&[
        "pack",
        "--cas",
        cas_dir.path().to_str().unwrap(),
        "--out",
        out_cli.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(res.status.code(), Some(1));
    assert_eq!(
        get_str(&parse_json_bytes(&res.stderr), "code"),
        "ERR_CAS_CORRUPT"
    );
    assert!(
        !out_cli.exists(),
        "failed CLI pack must not leave output file"
    );
    assert_eq!(
        fs::read_dir(out_dir.path()).unwrap().count(),
        0,
        "failed pack must not leave sibling temp files"
    );

    // Also test file-entry-referencing-.tree type confusion on an otherwise intact store.
    let cas_tc_dir = temp_dir("mtc-pack-typeconf-cas");
    let cas_tc = CasStore::open(cas_tc_dir.path());
    run_dag(
        ws.path(),
        &cas_tc,
        &manifest,
        RunOptions {
            no_cache: false,
            cas_only: true,
            limits: limits.clone(),
        },
    )
    .unwrap();
    let canon_tc = cas_tc.ensure_initialized(&limits).unwrap();
    // Create an empty child tree and a bogus tree whose RegularFile entry points at that .tree digest.
    let empty_tree_bytes = merkle_task_cas::merkle::encode_tree_entries(&[], &limits).unwrap();
    let empty_tree_digest = Sha256::digest(&empty_tree_bytes);
    cas_tc
        .put_tree(&canon_tc, empty_tree_digest, &empty_tree_bytes, &limits)
        .unwrap();
    let bogus_tree_bytes = merkle_task_cas::merkle::encode_tree_entries(
        &[merkle_task_cas::merkle::TreeEntry {
            name: "confused.txt".to_owned(),
            mode_tag: merkle_task_cas::merkle::ModeTag::RegularFile,
            child_digest: empty_tree_digest,
        }],
        &limits,
    )
    .unwrap();
    let bogus_tree_digest = Sha256::digest(&bogus_tree_bytes);
    cas_tc
        .put_tree(&canon_tc, bogus_tree_digest, &bogus_tree_bytes, &limits)
        .unwrap();
    let out_tc = out_dir.path().join("typeconf.mtcp");
    let err_tc = pack_cas(
        &cas_tc,
        &out_tc,
        PackOptions {
            pin_name: None,
            action_roots: Vec::new(),
            limits,
        },
    )
    .expect_err("full-store pack must reject file entry pointing to .tree digest");
    assert_eq!(err_tc.code, ErrorCode::CasCorrupt);
    assert!(
        !out_tc.exists(),
        "failed type-confusion pack must not create output file"
    );
}

#[test]
fn human_verify_cas_and_errors_escape_terminal_control_sequences() {
    let limits = ResourceLimits::default();
    let ws = temp_dir("mtc-ctrl-esc-ws");
    write_file(ws.path(), "src/in.txt", b"ok\n");
    write_file(ws.path(), "src/side.txt", b"side\n");
    let manifest = parse_manifest(&deep_nested_manifest(), &limits).unwrap();

    let cas_dir = temp_dir("mtc-ctrl-esc-cas");
    let cas = CasStore::open(cas_dir.path());
    run_dag(
        ws.path(),
        &cas,
        &manifest,
        RunOptions {
            no_cache: false,
            cas_only: true,
            limits,
        },
    )
    .unwrap();

    // Plant a CAS root entry whose name contains ANSI CSI clear-screen, OSC title + BEL, and newline.
    let evil_name = "bad\x1b[2J\x1b]0;pwned\x07\nforged_line";
    fs::write(cas_dir.path().join(evil_name), b"x").unwrap();

    let out = run_cli(&["verify-cas", "--cas", cas_dir.path().to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));

    let stdout_s = String::from_utf8(out.stdout.clone()).expect("UTF-8 stdout");
    let stderr_s = String::from_utf8(out.stderr.clone()).expect("UTF-8 stderr");

    assert!(stdout_s.starts_with("status=corrupt "));
    assert!(
        !stdout_s
            .bytes()
            .any(|b| b == 0x1b || b == 0x07 || b == 0x0d),
        "human verify-cas stdout must not emit raw ESC/BEL/CR: {stdout_s:?}"
    );
    assert!(
        stdout_s.contains("\\x1B") && stdout_s.contains("\\x07") && stdout_s.contains("\\x0A"),
        "human verify-cas stdout must escape control bytes visibly: {stdout_s:?}"
    );
    for line in stdout_s.lines() {
        assert!(
            line.starts_with("status=") || line.starts_with("corrupt "),
            "embedded newline must not forge an extra output line: {line:?}"
        );
    }

    assert!(stderr_s.starts_with("error[ERR_CAS_CORRUPT]: "));
    assert!(
        !stderr_s
            .bytes()
            .any(|b| b == 0x1b || b == 0x07 || b == 0x0d),
        "human stderr must not emit raw ESC/BEL/CR: {stderr_s:?}"
    );
    assert_eq!(
        stderr_s.lines().count(),
        1,
        "human stderr error must stay on a single line: {stderr_s:?}"
    );

    // Also verify emit_error escapes control sequences embedded in symlink paths.
    let sym_parent = temp_dir("mtc-ctrl-sym");
    let evil_link = sym_parent.path().join("link\x1b[31m\x07\nforged_err");
    symlink(cas_dir.path(), &evil_link).unwrap();
    let sym_out = run_cli(&["verify-cas", "--cas", evil_link.to_str().unwrap()]);
    assert_eq!(sym_out.status.code(), Some(2));
    let sym_err_s = String::from_utf8(sym_out.stderr).expect("UTF-8 stderr");
    assert!(sym_err_s.starts_with("error[ERR_SYMLINK_FORBIDDEN]: "));
    assert!(
        !sym_err_s
            .bytes()
            .any(|b| b == 0x1b || b == 0x07 || b == 0x0d),
        "emit_error must escape ESC/BEL/CR in error details: {sym_err_s:?}"
    );
    assert!(
        sym_err_s.contains("\\x1B") && sym_err_s.contains("\\x07") && sym_err_s.contains("\\x0A"),
        "emit_error must escape control bytes visibly: {sym_err_s:?}"
    );
    assert_eq!(
        sym_err_s.lines().count(),
        1,
        "emit_error must never allow embedded newlines to forge lines: {sym_err_s:?}"
    );
}
