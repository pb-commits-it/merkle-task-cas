mod common;

use std::collections::BTreeMap;
use std::fs;

use merkle_task_cas::cas::CasStore;
use merkle_task_cas::engine::{
    AuditPassOutcome, AuditVerdict, RunOptions, audit_hermetic, classify_audit_passes, run_dag,
};
use merkle_task_cas::error::ErrorCode;
use merkle_task_cas::json::{self, JsonValue};
use merkle_task_cas::limits::ResourceLimits;
use merkle_task_cas::manifest::{parse_manifest, parse_manifest_with_cas};
use merkle_task_cas::merkle::hash_blob_bytes;
use merkle_task_cas::sha256::Digest;

use common::{
    get_arr, get_str, get_val, load_fixtures, parse_json_bytes, run_cli, run_cli_with_env,
    temp_dir, write_file, write_ws_files,
};

fn single_task_manifest_json(task: &JsonValue) -> String {
    let mut obj = BTreeMap::new();
    obj.insert(
        "schema".to_owned(),
        JsonValue::String("mtc.manifest.v1".to_owned()),
    );
    obj.insert("tasks".to_owned(), JsonValue::Array(vec![task.clone()]));
    json::to_canonical_string(&JsonValue::Object(obj))
}

#[test]
fn classify_audit_passes_is_total_over_all_32_states() {
    let d1 = Digest([1u8; 32]);
    let d2 = Digest([2u8; 32]);
    let d3 = Digest([3u8; 32]);

    let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut total = 0usize;

    for ok1 in [true, false] {
        for ok2 in [true, false] {
            for ok3 in [true, false] {
                for same12 in [true, false] {
                    for same13 in [true, false] {
                        let r1 = if ok1 {
                            AuditPassOutcome::Ok {
                                output_tree: d1,
                                leaf_blobs: BTreeMap::new(),
                            }
                        } else {
                            AuditPassOutcome::Err(ErrorCode::InputNotFound)
                        };
                        let r2 = if ok2 {
                            AuditPassOutcome::Ok {
                                output_tree: if same12 { d1 } else { d2 },
                                leaf_blobs: BTreeMap::new(),
                            }
                        } else {
                            AuditPassOutcome::Err(ErrorCode::InputNotFound)
                        };
                        let r3 = if ok3 {
                            AuditPassOutcome::Ok {
                                output_tree: if same13 { d1 } else { d3 },
                                leaf_blobs: BTreeMap::new(),
                            }
                        } else {
                            AuditPassOutcome::Err(ErrorCode::InputNotFound)
                        };

                        let verdict = classify_audit_passes(&r1, &r2, &r3, Some(d1));
                        *counts.entry(verdict.as_str()).or_insert(0) += 1;
                        total += 1;
                    }
                }
            }
        }
    }

    assert_eq!(total, 32);
    assert_eq!(counts.get("hermetic_ok"), Some(&1));
    assert_eq!(counts.get("action_failed"), Some(&4));
    assert_eq!(counts.get("undeclared_input"), Some(&7));
    assert_eq!(counts.get("nondeterministic"), Some(&20));

    // Explicit checks for the 3 edge states: Ok/Err/Err, Ok/Err/Ok, Ok/Ok/Err
    let ok_d1 = AuditPassOutcome::Ok {
        output_tree: d1,
        leaf_blobs: BTreeMap::new(),
    };
    let err_e = AuditPassOutcome::Err(ErrorCode::ActionFailed);
    assert_eq!(
        classify_audit_passes(&ok_d1, &err_e, &err_e, Some(d1)).as_str(),
        "nondeterministic"
    );
    assert_eq!(
        classify_audit_passes(&ok_d1, &err_e, &ok_d1, Some(d1)).as_str(),
        "nondeterministic"
    );
    assert_eq!(
        classify_audit_passes(&ok_d1, &ok_d1, &err_e, Some(d1)).as_str(),
        "undeclared_input"
    );
}

#[test]
fn audit_hermetic_all_8_fixtures_and_single_pass_fault() {
    let fx = load_fixtures();
    let ah = get_val(&fx, "audit_hermetic");
    let dd = get_val(&fx, "dag_diamond_incremental");
    let limits = ResourceLimits::default();

    // 1. hermetic_clean (also verifies .git, .hg, .mtc-cas, declared outputs, and non-ASCII
    // ambient files in workspace are cleanly excluded from Pass 3 mirror!)
    {
        let ws = temp_dir("mtc-ah-clean-ws");
        let man_dir = temp_dir("mtc-ah-clean-man");
        let mp = man_dir.path().join("manifest.json");
        fs::write(&mp, json::to_canonical_string(get_val(dd, "manifest"))).unwrap();
        write_ws_files(ws.path(), get_val(dd, "workspace_v1"));
        // Plant ambient excluded directories & stale declared output
        write_file(ws.path(), ".git/config", b"[core]\n");
        write_file(ws.path(), ".hg/hgrc", b"[hooks]\n");
        write_file(ws.path(), ".MTC-CAS/VERSION", b"MTC1\n");
        write_file(ws.path(), "OUT/BUNDLE.TXT", b"stale-previous-run\n");
        write_file(ws.path(), "src/caf\u{00e9}.txt", b"non-ascii\n");

        let out = run_cli(&[
            "audit-hermetic",
            "--workspace",
            ws.path().to_str().unwrap(),
            "--manifest",
            mp.to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let j = parse_json_bytes(&out.stdout);
        assert_eq!(get_str(&j, "schema"), "mtc.audit.v1");
        assert_eq!(get_str(&j, "status"), "ok");
        assert!(get_val(&j, "error_code").as_str().is_none());
        for t in get_arr(&j, "tasks") {
            assert_eq!(get_str(t, "verdict"), "hermetic_ok");
        }
    }

    // 2. undeclared_input_hard_fail
    {
        let case = get_val(ah, "undeclared_input_hard_fail");
        let ws = temp_dir("mtc-ah-hard");
        let md = temp_dir("mtc-ah-hard-man");
        let mp = md.path().join("m.json");
        write_ws_files(ws.path(), get_val(case, "workspace_files"));
        let raw = single_task_manifest_json(get_val(case, "task"));
        fs::write(&mp, &raw).unwrap();

        let out = run_cli(&[
            "audit-hermetic",
            "--workspace",
            ws.path().to_str().unwrap(),
            "--manifest",
            mp.to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(out.status.code(), Some(1));
        let j = parse_json_bytes(&out.stdout);
        assert_eq!(get_str(&j, "status"), "failed");
        assert_eq!(get_str(&j, "error_code"), "ERR_UNDECLARED_INPUT");
        assert_eq!(
            get_str(&parse_json_bytes(&out.stderr), "code"),
            "ERR_UNDECLARED_INPUT"
        );

        #[cfg(feature = "mutants")]
        {
            let m = parse_manifest(raw.as_bytes(), &limits).unwrap();
            let mv = merkle_task_cas::engine::audit_hermetic_mutant_single_pass_in_workspace(
                ws.path(),
                &m,
                &limits,
            )
            .unwrap();
            assert_eq!(
                mv[0].1.as_str(),
                "hermetic_ok",
                "single-pass fault-injection variant misses hard leak"
            );
        }
    }

    // 3. undeclared_input_silent_drift (pin exact clean & full tree digests!)
    {
        let case = get_val(ah, "undeclared_input_silent_drift");
        let ws = temp_dir("mtc-ah-silent");
        write_ws_files(ws.path(), get_val(case, "workspace_files"));
        let raw = single_task_manifest_json(get_val(case, "task"));
        let m = parse_manifest(raw.as_bytes(), &limits).unwrap();
        let verdicts = audit_hermetic(ws.path(), None, &m, &limits).unwrap();
        assert_eq!(verdicts.len(), 1);
        match &verdicts[0].1 {
            AuditVerdict::UndeclaredInput {
                clean_digest,
                full_digest,
                ..
            } => {
                assert_eq!(
                    clean_digest.unwrap().to_hex(),
                    get_str(case, "expected_clean_tree_digest")
                );
                assert_eq!(
                    full_digest.unwrap().to_hex(),
                    get_str(case, "expected_full_tree_digest")
                );
            }
            other => panic!("expected UndeclaredInput, got {other:?}"),
        }
        assert_eq!(
            hash_blob_bytes(b"base\n").to_hex(),
            get_str(case, "expected_clean_blob_digest")
        );
        assert_eq!(
            hash_blob_bytes(b"base\nambient-extra\n").to_hex(),
            get_str(case, "expected_full_blob_digest")
        );

        #[cfg(feature = "mutants")]
        {
            let mv = merkle_task_cas::engine::audit_hermetic_mutant_single_pass_in_workspace(
                ws.path(),
                &m,
                &limits,
            )
            .unwrap();
            assert_eq!(
                mv[0].1.as_str(),
                "hermetic_ok",
                "single-pass fault-injection variant misses silent drift"
            );
        }
    }

    // 4. undeclared_grandparent_output (caught on a fresh workspace via all-prior-Pass-1 overlay!)
    {
        let case = get_val(ah, "undeclared_grandparent_output");
        let ws = temp_dir("mtc-ah-gp");
        write_ws_files(ws.path(), get_val(case, "workspace_files"));
        let raw = json::to_canonical_string(get_val(case, "manifest"));
        let m = parse_manifest(raw.as_bytes(), &limits).unwrap();
        let verdicts = audit_hermetic(ws.path(), None, &m, &limits).unwrap();
        let map: BTreeMap<&str, &AuditVerdict> =
            verdicts.iter().map(|(id, v)| (id.as_str(), v)).collect();
        assert_eq!(map["g_a"].as_str(), "hermetic_ok");
        assert_eq!(map["g_b"].as_str(), "hermetic_ok");
        assert_eq!(map["g_c"].as_str(), "undeclared_input");
        assert_eq!(map["g_c"].error_code(), Some(ErrorCode::UndeclaredInput));

        #[cfg(feature = "mutants")]
        {
            let mv = merkle_task_cas::engine::audit_hermetic_mutant_single_pass_in_workspace(
                ws.path(),
                &m,
                &limits,
            )
            .unwrap();
            assert!(mv.iter().all(|(_, v)| v.as_str() == "hermetic_ok"));
        }
    }

    // 5. nondet_run_nonce (pin exact run1 & run2 tree/blob digests!)
    {
        let case = get_val(ah, "nondet_run_nonce");
        let ws = temp_dir("mtc-ah-nonce");
        write_ws_files(ws.path(), get_val(case, "workspace_files"));
        let raw = single_task_manifest_json(get_val(case, "task"));
        let m = parse_manifest(raw.as_bytes(), &limits).unwrap();
        let verdicts = audit_hermetic(ws.path(), None, &m, &limits).unwrap();
        match &verdicts[0].1 {
            AuditVerdict::NonDeterministic {
                run1_digest,
                run2_digest,
                differing_paths,
            } => {
                assert_eq!(
                    run1_digest.unwrap().to_hex(),
                    get_str(case, "expected_run1_tree_digest")
                );
                assert_eq!(
                    run2_digest.unwrap().to_hex(),
                    get_str(case, "expected_run2_tree_digest")
                );
                assert_eq!(differing_paths.len(), 1);
                assert_eq!(differing_paths[0].as_str(), "out/x.txt");
            }
            other => panic!("expected NonDeterministic, got {other:?}"),
        }
        assert_eq!(
            hash_blob_bytes(b"base\nnonce=1\n").to_hex(),
            get_str(case, "expected_run1_blob_digest")
        );
        assert_eq!(
            hash_blob_bytes(b"base\nnonce=2\n").to_hex(),
            get_str(case, "expected_run2_blob_digest")
        );

        #[cfg(feature = "mutants")]
        {
            let mv = merkle_task_cas::engine::audit_hermetic_mutant_single_pass_in_workspace(
                ws.path(),
                &m,
                &limits,
            )
            .unwrap();
            assert_eq!(mv[0].1.as_str(), "hermetic_ok");
        }
    }

    // 6. nondet_sandbox_path
    {
        let case = get_val(ah, "nondet_sandbox_path");
        let ws = temp_dir("mtc-ah-path");
        write_ws_files(ws.path(), get_val(case, "workspace_files"));
        let raw = single_task_manifest_json(get_val(case, "task"));
        let m = parse_manifest(raw.as_bytes(), &limits).unwrap();
        let verdicts = audit_hermetic(ws.path(), None, &m, &limits).unwrap();
        assert_eq!(verdicts[0].1.as_str(), "nondeterministic");
        assert_eq!(
            verdicts[0].1.error_code(),
            Some(ErrorCode::NonDeterministicAction)
        );
    }

    // 7 & 8. ambient_env_not_inherited (via `run`) AND ambient_env_not_inherited_audit (via `audit-hermetic`)
    {
        let amb = get_val(ah, "ambient_env_not_inherited");
        let amb_audit = get_val(ah, "ambient_env_not_inherited_audit");
        let ws = temp_dir("mtc-ah-env");
        let md = temp_dir("mtc-ah-env-man");
        let mp = md.path().join("m.json");
        write_ws_files(ws.path(), get_val(amb, "workspace_files"));
        fs::write(&mp, single_task_manifest_json(get_val(amb, "task"))).unwrap();

        let run_out = run_cli_with_env(
            &[
                "run",
                "--workspace",
                ws.path().to_str().unwrap(),
                "--manifest",
                mp.to_str().unwrap(),
                "--json",
            ],
            &[("AMBIENT_ONLY", "should-never-leak")],
        );
        assert_eq!(run_out.status.code(), Some(1));
        assert_eq!(
            get_str(&parse_json_bytes(&run_out.stderr), "code"),
            get_str(amb, "expected_error_code")
        );

        let audit_out = run_cli_with_env(
            &[
                "audit-hermetic",
                "--workspace",
                ws.path().to_str().unwrap(),
                "--manifest",
                mp.to_str().unwrap(),
                "--json",
            ],
            &[("AMBIENT_ONLY", "should-never-leak")],
        );
        assert_eq!(audit_out.status.code(), Some(1));
        let aj = parse_json_bytes(&audit_out.stdout);
        assert_eq!(
            get_str(&aj, "error_code"),
            get_str(amb_audit, "expected_error_code")
        );
        let task0 = &get_arr(&aj, "tasks")[0];
        assert_eq!(
            get_str(task0, "verdict"),
            get_str(amb_audit, "expected_verdict")
        );
        assert_eq!(
            get_str(task0, "pass1_code"),
            get_str(amb_audit, "expected_pass1_error")
        );
        let err_j = parse_json_bytes(&audit_out.stderr);
        assert_eq!(get_str(&err_j, "code"), "ERR_ACTION_FAILED");
        assert_eq!(get_str(&err_j, "pass1_code"), "ERR_MISSING_ENV");
    }
}

#[test]
fn audit_hermetic_skips_dependents_of_failed_tasks_and_detects_cas_mismatch() {
    let limits = ResourceLimits::default();
    let ws = temp_dir("mtc-ah-skip");
    write_file(ws.path(), "src/ok.txt", b"ok\n");
    write_file(ws.path(), "src/bad.txt", b"x=@@MISSING@@\n");

    let m = parse_manifest(
        br#"{
          "schema": "mtc.manifest.v1",
          "tasks": [
            {
              "id": "a_fail",
              "deps": [],
              "inputs": ["src/bad.txt"],
              "outputs": ["out/fail.txt"],
              "env": {},
              "argv": ["builtin:replace", "--in", "src/bad.txt", "--out", "out/fail.txt", "--from", "@@MISSING@@", "--to-env", "UNSET"]
            },
            {
              "id": "b_child",
              "deps": ["a_fail"],
              "inputs": [],
              "outputs": ["out/child.txt"],
              "env": {},
              "argv": ["builtin:copy", "--in", "out/fail.txt", "--out", "out/child.txt"]
            },
            {
              "id": "c_indep",
              "deps": [],
              "inputs": ["src/ok.txt"],
              "outputs": ["out/indep.txt"],
              "env": {},
              "argv": ["builtin:copy", "--in", "src/ok.txt", "--out", "out/indep.txt"]
            }
          ]
        }"#,
        &limits,
    )
    .unwrap();

    let verdicts = audit_hermetic(ws.path(), None, &m, &limits).unwrap();
    let map: BTreeMap<&str, &AuditVerdict> =
        verdicts.iter().map(|(id, v)| (id.as_str(), v)).collect();
    assert_eq!(map["a_fail"].as_str(), "action_failed");
    assert_eq!(map["b_child"].as_str(), "skipped_upstream_failed");
    assert_eq!(map["c_indep"].as_str(), "hermetic_ok");

    // CAS mismatch detection in audit-hermetic --cas when cached blob is corrupted
    let ws2 = temp_dir("mtc-ah-casmis-ws");
    let cas2_dir = temp_dir("mtc-ah-casmis-cas");
    write_file(ws2.path(), "src/a.txt", b"hello\n");
    let m2 = parse_manifest(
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
    let cas2 = CasStore::open(cas2_dir.path());
    run_dag(ws2.path(), &cas2, &m2, RunOptions::default()).unwrap();
    let h = hash_blob_bytes(b"hello\n").to_hex();
    let bp = cas2_dir
        .path()
        .join("objects/sha256")
        .join(&h[0..2])
        .join(&h[2..4])
        .join(format!("{h}.blob"));
    fs::write(&bp, b"corru\n").unwrap();

    let v2 = audit_hermetic(ws2.path(), Some(&cas2), &m2, &limits).unwrap();
    assert_eq!(v2[0].1.as_str(), "cas_mismatch");
    assert_eq!(v2[0].1.error_code(), Some(ErrorCode::CasCorrupt));
}

#[test]
fn audit_hermetic_external_cas_does_not_exclude_dot_mtc_cas() {
    let limits = ResourceLimits::default();
    let ws = temp_dir("mtc-extcas-ws");
    let ext_cas_dir = temp_dir("mtc-extcas-ext-cas");
    let man_dir = temp_dir("mtc-extcas-man");
    let mp = man_dir.path().join("manifest.json");

    write_file(ws.path(), "src/declared.txt", b"base\n");
    // Ambient file living under `.mtc-cas/` inside workspace while active `--cas` is EXTERNAL.
    write_file(ws.path(), ".mtc-cas/ambient.txt", b"ambient-dot-mtc-cas\n");

    let raw = br#"{
      "schema": "mtc.manifest.v1",
      "tasks": [{
        "id": "t_ext_cas_leak",
        "deps": [],
        "inputs": ["src/declared.txt"],
        "outputs": ["out/x.txt"],
        "env": {},
        "argv": [
          "builtin:concat",
          "--in", "src/declared.txt",
          "--in-if-exists", ".mtc-cas/ambient.txt",
          "--out", "out/x.txt"
        ]
      }]
    }"#;
    fs::write(&mp, raw).unwrap();

    // 1. Black-box CLI with external --cas must NOT exclude workspace `.mtc-cas/` from Pass 3,
    // so the undeclared ambient read MUST be caught as ERR_UNDECLARED_INPUT (exit 1).
    let cli_out = run_cli(&[
        "audit-hermetic",
        "--workspace",
        ws.path().to_str().unwrap(),
        "--manifest",
        mp.to_str().unwrap(),
        "--cas",
        ext_cas_dir.path().to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        cli_out.status.code(),
        Some(1),
        "external --cas must detect undeclared read under .mtc-cas/; stdout={} stderr={}",
        String::from_utf8_lossy(&cli_out.stdout),
        String::from_utf8_lossy(&cli_out.stderr)
    );
    let aj = parse_json_bytes(&cli_out.stdout);
    assert_eq!(get_str(&aj, "status"), "failed");
    assert_eq!(get_str(&aj, "error_code"), "ERR_UNDECLARED_INPUT");
    let err_j = parse_json_bytes(&cli_out.stderr);
    assert_eq!(get_str(&err_j, "code"), "ERR_UNDECLARED_INPUT");

    // 2. Library call with external CasStore matches identically.
    let m = parse_manifest_with_cas(raw, None, &limits).expect("external CAS allows .mtc-cas path");
    let ext_cas = CasStore::open(ext_cas_dir.path());
    let verdicts = audit_hermetic(ws.path(), Some(&ext_cas), &m, &limits).unwrap();
    assert_eq!(verdicts[0].1.as_str(), "undeclared_input");
    assert_eq!(verdicts[0].1.error_code(), Some(ErrorCode::UndeclaredInput));

    // 3. Custom in-workspace --cas excludes ONLY that custom dir, still catching `.mtc-cas/`.
    let custom_cas_dir = ws.path().join("custom-cas");
    write_file(ws.path(), "custom-cas/VERSION", b"MTC1\n");
    let custom_out = run_cli(&[
        "audit-hermetic",
        "--workspace",
        ws.path().to_str().unwrap(),
        "--manifest",
        mp.to_str().unwrap(),
        "--cas",
        custom_cas_dir.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(custom_out.status.code(), Some(1));
    assert_eq!(
        get_str(&parse_json_bytes(&custom_out.stderr), "code"),
        "ERR_UNDECLARED_INPUT"
    );
}
