mod common;

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;

use merkle_task_cas::cas::{CasStore, verify_cas};
use merkle_task_cas::engine::{
    RunOptions, run_dag, run_dag_checked_inputs, run_dag_checked_inputs_with_hook,
};
use merkle_task_cas::error::ErrorCode;
use merkle_task_cas::fingerprint::{
    ActionKeyChange, ExplainCacheStatus, InputFileFingerprint, compute_fingerprint_digest,
    diff_decoded_action, explain_task, fingerprint_workspace_inputs,
    verify_workspace_inputs_unchanged,
};
use merkle_task_cas::limits::ResourceLimits;
use merkle_task_cas::manifest::parse_manifest;
use merkle_task_cas::merkle::{
    DecodedAction, ModeTag, hash_argv_canonical, hash_blob_bytes, hash_env_canonical,
};
use merkle_task_cas::path::RelPath;
use merkle_task_cas::sha256::Digest;

use common::{get_arr, get_str, parse_json_bytes, run_cli, temp_dir, write_file};

fn two_task_manifest(env_val: &str, sep: &str) -> Vec<u8> {
    let sep_escaped = sep.replace('\\', "\\\\").replace('\n', "\\n");
    format!(
        r#"{{
  "schema": "mtc.manifest.v1",
  "tasks": [
    {{
      "id": "leaf",
      "deps": [],
      "inputs": ["src/in.txt"],
      "outputs": ["out/leaf.txt"],
      "env": {{}},
      "argv": ["builtin:copy", "--in", "src/in.txt", "--out", "out/leaf.txt"]
    }},
    {{
      "id": "join",
      "deps": ["leaf"],
      "inputs": ["src/extra.txt"],
      "outputs": ["out/join.txt"],
      "env": {{"MODE": "{env_val}"}},
      "argv": ["builtin:concat", "--sep", "{sep_escaped}", "--in", "out/leaf.txt", "--in", "src/extra.txt", "--out", "out/join.txt"]
    }}
  ]
}}"#
    )
    .into_bytes()
}

#[test]
fn fingerprint_excludes_host_dev_ino_and_detects_mode_change() {
    let ws = temp_dir("mtc-fp-mode-ws");
    let p_a = write_file(ws.path(), "src/a.txt", b"hello\n");
    let _ = write_file(ws.path(), "src/b.txt", b"world\n");
    let limits = ResourceLimits::default();
    let inputs = vec![
        RelPath::parse("src/b.txt").unwrap(),
        RelPath::parse("src/a.txt").unwrap(),
    ];

    let (fps1, tree1) = fingerprint_workspace_inputs(ws.path(), &inputs, &limits).unwrap();
    assert_eq!(fps1.len(), 2);
    assert_eq!(fps1[0].path.as_str(), "src/a.txt");
    assert_eq!(fps1[1].path.as_str(), "src/b.txt");

    let mut env = BTreeMap::new();
    env.insert("KEY".to_owned(), "VAL".to_owned());
    let mut deps = BTreeMap::new();
    deps.insert("upstream".to_owned(), hash_blob_bytes(b"dep-tree"));

    let d1 = compute_fingerprint_digest(&fps1, &env, &deps);

    // Mutate host dev/ino and reverse slice order: cryptographic digest must remain identical.
    let mut cloned = fps1.clone();
    cloned[0].dev = cloned[0].dev.wrapping_add(777);
    cloned[0].ino = cloned[0].ino.wrapping_add(999);
    cloned.reverse();
    let d1_alt = compute_fingerprint_digest(&cloned, &env, &deps);
    assert_eq!(d1, d1_alt);

    // Executable bit flip must alter both tree digest and fingerprint digest.
    fs::set_permissions(&p_a, fs::Permissions::from_mode(0o755)).unwrap();
    let (fps2, tree2) = fingerprint_workspace_inputs(ws.path(), &inputs, &limits).unwrap();
    assert_eq!(fps2[0].mode_tag, ModeTag::ExecutableFile);
    assert_ne!(tree1, tree2);
    let d2 = compute_fingerprint_digest(&fps2, &env, &deps);
    assert_ne!(d1, d2);

    // Canonical argv/env framing prevents boundary collisions.
    let a1 = vec!["ab".to_owned(), "c".to_owned()];
    let a2 = vec!["a".to_owned(), "bc".to_owned()];
    assert_ne!(hash_argv_canonical(&a1), hash_argv_canonical(&a2));

    let mut e1 = BTreeMap::new();
    e1.insert("AB".to_owned(), "C".to_owned());
    let mut e2 = BTreeMap::new();
    e2.insert("A".to_owned(), "BC".to_owned());
    assert_ne!(hash_env_canonical(&e1), hash_env_canonical(&e2));

    #[cfg(feature = "mutants")]
    {
        let m1 = merkle_task_cas::fingerprint::compute_fingerprint_digest_mutant_ignore_mode(
            &fps1, &env, &deps,
        );
        let m2 = merkle_task_cas::fingerprint::compute_fingerprint_digest_mutant_ignore_mode(
            &fps2, &env, &deps,
        );
        assert_eq!(
            m1, m2,
            "mutant ignoring mode must collide across regular vs executable mode"
        );
    }
}

#[test]
fn verify_workspace_inputs_unchanged_catches_edit_mode_and_delete() {
    let ws = temp_dir("mtc-drift-unit-ws");
    let p = write_file(ws.path(), "src/data.txt", b"original\n");
    let limits = ResourceLimits::default();
    let rels = vec![RelPath::parse("src/data.txt").unwrap()];
    let (baseline, _) = fingerprint_workspace_inputs(ws.path(), &rels, &limits).unwrap();

    verify_workspace_inputs_unchanged(ws.path(), &baseline, &limits).unwrap();

    // Mode drift
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    let err = verify_workspace_inputs_unchanged(ws.path(), &baseline, &limits)
        .expect_err("mode change must fail");
    assert_eq!(err.code, ErrorCode::InputModifiedDuringRun);
    assert_eq!(err.exit_code().as_u8(), 1);
    fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();

    // Same-size content drift
    fs::write(&p, b"MODIFIED\n").unwrap();
    let err = verify_workspace_inputs_unchanged(ws.path(), &baseline, &limits)
        .expect_err("content change must fail");
    assert_eq!(err.code, ErrorCode::InputModifiedDuringRun);

    // Length drift
    fs::write(&p, b"longer content\n").unwrap();
    let err = verify_workspace_inputs_unchanged(ws.path(), &baseline, &limits)
        .expect_err("length change must fail");
    assert_eq!(err.code, ErrorCode::InputModifiedDuringRun);

    // Deletion drift
    fs::remove_file(&p).unwrap();
    let err = verify_workspace_inputs_unchanged(ws.path(), &baseline, &limits)
        .expect_err("deletion must fail");
    assert_eq!(err.code, ErrorCode::InputModifiedDuringRun);
}

#[test]
fn run_dag_checked_inputs_aborts_before_cas_commit_on_external_drift() {
    let ws = temp_dir("mtc-drift-run-ws");
    let cas_dir = temp_dir("mtc-drift-run-cas");
    let in_path = write_file(ws.path(), "src/in.txt", b"initial\n");
    write_file(ws.path(), "src/extra.txt", b"extra\n");

    let limits = ResourceLimits::default();
    let manifest = parse_manifest(&two_task_manifest("prod", "\n"), &limits).unwrap();
    let cas = CasStore::open(cas_dir.path());

    // Mutate src/in.txt right after `leaf` finishes executing in its sandbox, before CAS commit.
    let mut mutated = false;
    let err = run_dag_checked_inputs_with_hook(
        ws.path(),
        &cas,
        &manifest,
        RunOptions {
            no_cache: false,
            cas_only: false,
            limits: limits.clone(),
        },
        |tid| {
            if tid == "leaf" && !mutated {
                mutated = true;
                fs::write(&in_path, b"changed-mid-run\n").unwrap();
            }
        },
    )
    .expect_err("mid-run edit must abort");

    assert_eq!(err.code, ErrorCode::InputModifiedDuringRun);
    assert_eq!(err.exit_code().as_u8(), 1);

    // Zero receipts or objects were committed for `leaf`, and no workspace output was materialized.
    let rep = verify_cas(&cas, &limits).unwrap();
    assert!(rep.is_ok());
    assert_eq!(rep.receipts, 0);
    assert_eq!(rep.actions, 0);
    assert_eq!(rep.blobs, 0);
    assert_eq!(rep.trees, 0);
    assert!(!ws.path().join("out/leaf.txt").exists());

    // Delete src/in.txt mid-run: also aborts with zero CAS mutations.
    fs::write(&in_path, b"fresh\n").unwrap();
    let err_del = run_dag_checked_inputs_with_hook(
        ws.path(),
        &cas,
        &manifest,
        RunOptions {
            no_cache: false,
            cas_only: true,
            limits: limits.clone(),
        },
        |tid| {
            if tid == "leaf" {
                fs::remove_file(&in_path).unwrap();
            }
        },
    )
    .expect_err("mid-run deletion must abort");
    assert_eq!(err_del.code, ErrorCode::InputModifiedDuringRun);
    assert_eq!(verify_cas(&cas, &limits).unwrap().receipts, 0);

    // Clean checked run succeeds and commits both tasks.
    fs::write(&in_path, b"stable\n").unwrap();
    let entries = run_dag_checked_inputs(
        ws.path(),
        &cas,
        &manifest,
        RunOptions {
            no_cache: false,
            cas_only: false,
            limits: limits.clone(),
        },
    )
    .unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(verify_cas(&cas, &limits).unwrap().receipts, 2);
}

#[test]
fn explain_cli_and_library_pinpoint_exact_cache_miss_causes_readonly() {
    let ws = temp_dir("mtc-explain-ws");
    let cas_root = temp_dir("mtc-explain-cas-parent");
    let cas_path = cas_root.path().join("store");
    let man_dir = temp_dir("mtc-explain-man");

    write_file(ws.path(), "src/in.txt", b"leaf-v1\n");
    write_file(ws.path(), "src/extra.txt", b"extra-v1\n");

    let man_v1_path = man_dir.path().join("v1.json");
    fs::write(&man_v1_path, two_task_manifest("prod", "\n")).unwrap();

    // Explain on uninitialized CAS must stay strictly read-only (never creates store directory).
    let out_ro = run_cli(&[
        "explain",
        "--workspace",
        ws.path().to_str().unwrap(),
        "--manifest",
        man_v1_path.to_str().unwrap(),
        "--cas",
        cas_path.to_str().unwrap(),
        "--task",
        "join",
        "--json",
    ]);
    assert_eq!(out_ro.status.code(), Some(0));
    assert!(
        !cas_path.exists(),
        "explain must never create an uninitialized CAS directory"
    );
    let ro_json = parse_json_bytes(&out_ro.stdout);
    assert_eq!(get_str(&ro_json, "schema"), "mtc.explain.v1");
    assert_eq!(get_str(&ro_json, "cache_status"), "dirty_transitive");
    assert_eq!(get_arr(&ro_json, "dirty_deps").len(), 1);

    // Run cold build with --verify-inputs.
    let out_run = run_cli(&[
        "run",
        "--workspace",
        ws.path().to_str().unwrap(),
        "--manifest",
        man_v1_path.to_str().unwrap(),
        "--cas",
        cas_path.to_str().unwrap(),
        "--verify-inputs",
        "--json",
    ]);
    assert_eq!(out_run.status.code(), Some(0));
    let run_json = parse_json_bytes(&out_run.stdout);
    let tasks = get_arr(&run_json, "tasks");
    let leaf_v1_action = get_str(&tasks[0], "action_digest").to_owned();
    let join_v1_action = get_str(&tasks[1], "action_digest").to_owned();

    // Warm explain -> cache_hit with 0 changes against itself.
    let out_hit = run_cli(&[
        "explain",
        "--workspace",
        ws.path().to_str().unwrap(),
        "--manifest",
        man_v1_path.to_str().unwrap(),
        "--cas",
        cas_path.to_str().unwrap(),
        "--task",
        "join",
        "--against-action",
        &join_v1_action,
        "--json",
    ]);
    assert_eq!(out_hit.status.code(), Some(0));
    let hit_json = parse_json_bytes(&out_hit.stdout);
    assert_eq!(get_str(&hit_json, "cache_status"), "cache_hit");
    assert_eq!(get_arr(&hit_json, "changes").len(), 0);

    // Mutate env + argv + input on `join`, and update upstream `leaf` and re-run `leaf` so `DepChanged` is observed!
    write_file(ws.path(), "src/in.txt", b"leaf-v2\n");
    write_file(ws.path(), "src/extra.txt", b"extra-v2\n");

    let man_leaf_only = man_dir.path().join("leaf_only.json");
    fs::write(
        &man_leaf_only,
        br#"{
  "schema": "mtc.manifest.v1",
  "tasks": [
    {
      "id": "leaf",
      "deps": [],
      "inputs": ["src/in.txt"],
      "outputs": ["out/leaf.txt"],
      "env": {},
      "argv": ["builtin:copy", "--in", "src/in.txt", "--out", "out/leaf.txt"]
    }
  ]
}"#,
    )
    .unwrap();
    let out_leaf_v2 = run_cli(&[
        "run",
        "--workspace",
        ws.path().to_str().unwrap(),
        "--manifest",
        man_leaf_only.to_str().unwrap(),
        "--cas",
        cas_path.to_str().unwrap(),
        "--cas-only",
        "--json",
    ]);
    assert_eq!(out_leaf_v2.status.code(), Some(0));

    let man_v2_path = man_dir.path().join("v2.json");
    fs::write(&man_v2_path, two_task_manifest("staging", "---")).unwrap();

    let out_diff = run_cli(&[
        "explain",
        "--workspace",
        ws.path().to_str().unwrap(),
        "--manifest",
        man_v2_path.to_str().unwrap(),
        "--cas",
        cas_path.to_str().unwrap(),
        "--task",
        "join",
        "--against-action",
        &join_v1_action,
        "--json",
    ]);
    assert_eq!(out_diff.status.code(), Some(0));
    let diff_json = parse_json_bytes(&out_diff.stdout);
    assert_eq!(get_str(&diff_json, "cache_status"), "dirty_direct");
    let kinds: Vec<&str> = get_arr(&diff_json, "changes")
        .iter()
        .map(|c| get_str(c, "kind"))
        .collect();
    assert_eq!(
        kinds,
        vec![
            "argv_changed",
            "env_changed",
            "input_tree_changed",
            "dep_changed"
        ]
    );

    // Explain `leaf` against leaf_v1_action -> InputTreeChanged only.
    let limits = ResourceLimits::default();
    let m_v2 = parse_manifest(&fs::read(&man_v2_path).unwrap(), &limits).unwrap();
    let cas = CasStore::open(&cas_path);
    let rep_leaf = explain_task(
        ws.path(),
        &cas,
        &m_v2,
        "leaf",
        Some(Digest::from_hex_lower(&leaf_v1_action).unwrap()),
        &limits,
    )
    .unwrap();
    assert!(matches!(
        rep_leaf.cache_status,
        ExplainCacheStatus::CacheHit { .. }
    ));
    assert_eq!(rep_leaf.changes.len(), 1);
    assert!(matches!(
        rep_leaf.changes[0],
        ActionKeyChange::InputTreeChanged { .. }
    ));

    // Human output mode succeeds.
    let out_human = run_cli(&[
        "explain",
        "--workspace",
        ws.path().to_str().unwrap(),
        "--manifest",
        man_v2_path.to_str().unwrap(),
        "--cas",
        cas_path.to_str().unwrap(),
        "--task",
        "join",
        "--against-action",
        &join_v1_action,
    ]);
    assert_eq!(out_human.status.code(), Some(0));
    let htxt = String::from_utf8(out_human.stdout).unwrap();
    assert!(htxt.contains("task_id=join"));
    assert!(htxt.contains("changes=4"));

    // Unknown task -> ERR_UNKNOWN_TASK (exit 2).
    let out_unknown = run_cli(&[
        "explain",
        "--workspace",
        ws.path().to_str().unwrap(),
        "--manifest",
        man_v2_path.to_str().unwrap(),
        "--cas",
        cas_path.to_str().unwrap(),
        "--task",
        "does_not_exist",
        "--json",
    ]);
    assert_eq!(out_unknown.status.code(), Some(2));
    assert_eq!(
        get_str(&parse_json_bytes(&out_unknown.stderr), "code"),
        "ERR_UNKNOWN_TASK"
    );

    // Invalid --against-action hex -> ERR_CLI_USAGE (exit 2).
    let out_bad_hex = run_cli(&[
        "explain",
        "--workspace",
        ws.path().to_str().unwrap(),
        "--manifest",
        man_v2_path.to_str().unwrap(),
        "--cas",
        cas_path.to_str().unwrap(),
        "--task",
        "join",
        "--against-action",
        "not-a-digest",
        "--json",
    ]);
    assert_eq!(out_bad_hex.status.code(), Some(2));
    assert_eq!(
        get_str(&parse_json_bytes(&out_bad_hex.stderr), "code"),
        "ERR_CLI_USAGE"
    );
}

#[test]
fn diff_decoded_action_covers_all_change_variants() {
    let mut env1 = BTreeMap::new();
    env1.insert("A".to_owned(), "1".to_owned());
    env1.insert("B".to_owned(), "old".to_owned());
    let mut env2 = BTreeMap::new();
    env2.insert("B".to_owned(), "new".to_owned());
    env2.insert("C".to_owned(), "3".to_owned());

    let mut deps1 = BTreeMap::new();
    deps1.insert("d_old".to_owned(), hash_blob_bytes(b"1"));
    deps1.insert("d_same".to_owned(), hash_blob_bytes(b"2"));
    let mut deps2 = BTreeMap::new();
    deps2.insert("d_new".to_owned(), hash_blob_bytes(b"3"));
    deps2.insert("d_same".to_owned(), hash_blob_bytes(b"4"));

    let old = DecodedAction {
        task_id: "t_old".to_owned(),
        argv: vec!["builtin:copy".to_owned()],
        env: env1,
        input_tree_digest: hash_blob_bytes(b"in1"),
        dep_output_digests: deps1,
        declared_output_paths: vec!["out/a.txt".to_owned(), "out/keep.txt".to_owned()],
    };
    let new = DecodedAction {
        task_id: "t_new".to_owned(),
        argv: vec!["builtin:concat".to_owned()],
        env: env2,
        input_tree_digest: hash_blob_bytes(b"in2"),
        dep_output_digests: deps2,
        declared_output_paths: vec!["out/b.txt".to_owned(), "out/keep.txt".to_owned()],
    };
    let changes = diff_decoded_action(&old, &new);
    assert_eq!(changes.len(), 10);
    assert!(matches!(changes[0], ActionKeyChange::TaskIdChanged { .. }));
    assert!(matches!(changes[1], ActionKeyChange::ArgvChanged { .. }));
    assert!(matches!(changes[2], ActionKeyChange::EnvRemoved { .. }));
    assert!(matches!(changes[3], ActionKeyChange::EnvChanged { .. }));
    assert!(matches!(changes[4], ActionKeyChange::EnvAdded { .. }));
    assert!(matches!(
        changes[5],
        ActionKeyChange::InputTreeChanged { .. }
    ));
    assert!(matches!(changes[6], ActionKeyChange::DepAdded { .. }));
    assert!(matches!(changes[7], ActionKeyChange::DepRemoved { .. }));
    assert!(matches!(changes[8], ActionKeyChange::DepChanged { .. }));
    assert!(matches!(
        changes[9],
        ActionKeyChange::DeclaredOutputsChanged { .. }
    ));

    // Also verify run_dag remains untouched and source-compatible with RunOptions 3-field literal.
    let ws = temp_dir("mtc-compat-ws");
    let cas_dir = temp_dir("mtc-compat-cas");
    write_file(ws.path(), "src/in.txt", b"ok\n");
    write_file(ws.path(), "src/extra.txt", b"ok2\n");
    let limits = ResourceLimits::default();
    let m = parse_manifest(&two_task_manifest("prod", "\n"), &limits).unwrap();
    let res = run_dag(
        ws.path(),
        &CasStore::open(cas_dir.path()),
        &m,
        RunOptions {
            no_cache: false,
            cas_only: true,
            limits,
        },
    )
    .unwrap();
    assert_eq!(res.len(), 2);

    // Ensure InputFileFingerprint fields are accessible.
    let fp = InputFileFingerprint {
        path: RelPath::parse("src/in.txt").unwrap(),
        mode_tag: ModeTag::RegularFile,
        byte_len: 3,
        blob_digest: hash_blob_bytes(b"ok\n"),
        dev: 1,
        ino: 2,
    };
    assert_eq!(fp.byte_len, 3);
}
