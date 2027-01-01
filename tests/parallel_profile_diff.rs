mod common;

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::symlink;

use merkle_task_cas::cas::{CasStore, verify_cas};
use merkle_task_cas::engine::RunOptions;
use merkle_task_cas::error::ErrorCode;
use merkle_task_cas::fingerprint::ActionKeyChange;
use merkle_task_cas::json::{self, JsonValue};
use merkle_task_cas::limits::ResourceLimits;
use merkle_task_cas::manifest::parse_manifest;
use merkle_task_cas::scheduler::{
    DiffKind, ParallelRunOptions, WeightModel, analyze_critical_path, compute_replay_digest,
    decode_trace_json, diff_traces, encode_trace_json, run_dag_parallel, verify_replay_equivalence,
};

use common::{get_arr, get_str, get_u64, parse_json_bytes, run_cli, temp_dir, write_file};

/// Builds a 20-task wide multi-wave diamond DAG:
/// Wave 0: `w0_00..w0_07` (8 leaf copy tasks)
/// Wave 1: `w1_00..w1_07` (8 concat tasks joining pairs of wave 0)
/// Wave 2: `w2_00..w2_02` (3 fan-in concat tasks)
/// Wave 3: `w3_final` (1 root concat joining all 3 wave 2 outputs)
fn build_20_task_diamond_manifest(env_mode: &str) -> Vec<u8> {
    let mut tasks = Vec::new();
    for i in 0..8usize {
        let mut t = BTreeMap::new();
        t.insert("id".to_owned(), JsonValue::String(format!("w0_{i:02}")));
        t.insert("deps".to_owned(), JsonValue::Array(Vec::new()));
        t.insert(
            "inputs".to_owned(),
            JsonValue::Array(vec![JsonValue::String(format!("src/in_{i:02}.txt"))]),
        );
        t.insert(
            "outputs".to_owned(),
            JsonValue::Array(vec![JsonValue::String(format!("out/w0_{i:02}.txt"))]),
        );
        let mut env = BTreeMap::new();
        env.insert("STAGE".to_owned(), JsonValue::String(env_mode.to_owned()));
        t.insert("env".to_owned(), JsonValue::Object(env));
        t.insert(
            "argv".to_owned(),
            JsonValue::Array(vec![
                JsonValue::String("builtin:copy".to_owned()),
                JsonValue::String("--in".to_owned()),
                JsonValue::String(format!("src/in_{i:02}.txt")),
                JsonValue::String("--out".to_owned()),
                JsonValue::String(format!("out/w0_{i:02}.txt")),
            ]),
        );
        tasks.push(JsonValue::Object(t));
    }
    for i in 0..8usize {
        let d1 = format!("w0_{i:02}");
        let d2 = format!("w0_{:02}", (i + 1) % 8);
        let mut t = BTreeMap::new();
        t.insert("id".to_owned(), JsonValue::String(format!("w1_{i:02}")));
        t.insert(
            "deps".to_owned(),
            JsonValue::Array(vec![
                JsonValue::String(d1.clone()),
                JsonValue::String(d2.clone()),
            ]),
        );
        t.insert("inputs".to_owned(), JsonValue::Array(Vec::new()));
        t.insert(
            "outputs".to_owned(),
            JsonValue::Array(vec![JsonValue::String(format!("out/w1_{i:02}.txt"))]),
        );
        t.insert("env".to_owned(), JsonValue::Object(BTreeMap::new()));
        t.insert(
            "argv".to_owned(),
            JsonValue::Array(vec![
                JsonValue::String("builtin:concat".to_owned()),
                JsonValue::String("--sep".to_owned()),
                JsonValue::String("|".to_owned()),
                JsonValue::String("--in".to_owned()),
                JsonValue::String(format!("out/{d1}.txt")),
                JsonValue::String("--in".to_owned()),
                JsonValue::String(format!("out/{d2}.txt")),
                JsonValue::String("--out".to_owned()),
                JsonValue::String(format!("out/w1_{i:02}.txt")),
            ]),
        );
        tasks.push(JsonValue::Object(t));
    }
    for (g, deps) in [
        (0usize, &["w1_00", "w1_01", "w1_02"][..]),
        (1usize, &["w1_03", "w1_04", "w1_05"][..]),
        (2usize, &["w1_06", "w1_07"][..]),
    ] {
        let mut argv = vec![JsonValue::String("builtin:concat".to_owned())];
        for d in deps {
            argv.push(JsonValue::String("--in".to_owned()));
            argv.push(JsonValue::String(format!("out/{d}.txt")));
        }
        argv.push(JsonValue::String("--out".to_owned()));
        argv.push(JsonValue::String(format!("out/w2_{g:02}.txt")));

        let mut t = BTreeMap::new();
        t.insert("id".to_owned(), JsonValue::String(format!("w2_{g:02}")));
        t.insert(
            "deps".to_owned(),
            JsonValue::Array(
                deps.iter()
                    .map(|s| JsonValue::String((*s).to_owned()))
                    .collect(),
            ),
        );
        t.insert("inputs".to_owned(), JsonValue::Array(Vec::new()));
        t.insert(
            "outputs".to_owned(),
            JsonValue::Array(vec![JsonValue::String(format!("out/w2_{g:02}.txt"))]),
        );
        t.insert("env".to_owned(), JsonValue::Object(BTreeMap::new()));
        t.insert("argv".to_owned(), JsonValue::Array(argv));
        tasks.push(JsonValue::Object(t));
    }
    {
        let mut t = BTreeMap::new();
        t.insert("id".to_owned(), JsonValue::String("w3_final".to_owned()));
        t.insert(
            "deps".to_owned(),
            JsonValue::Array(vec![
                JsonValue::String("w2_00".to_owned()),
                JsonValue::String("w2_01".to_owned()),
                JsonValue::String("w2_02".to_owned()),
            ]),
        );
        t.insert("inputs".to_owned(), JsonValue::Array(Vec::new()));
        t.insert(
            "outputs".to_owned(),
            JsonValue::Array(vec![JsonValue::String("out/final.txt".to_owned())]),
        );
        t.insert("env".to_owned(), JsonValue::Object(BTreeMap::new()));
        t.insert(
            "argv".to_owned(),
            JsonValue::Array(vec![
                JsonValue::String("builtin:concat".to_owned()),
                JsonValue::String("--in".to_owned()),
                JsonValue::String("out/w2_00.txt".to_owned()),
                JsonValue::String("--in".to_owned()),
                JsonValue::String("out/w2_01.txt".to_owned()),
                JsonValue::String("--in".to_owned()),
                JsonValue::String("out/w2_02.txt".to_owned()),
                JsonValue::String("--out".to_owned()),
                JsonValue::String("out/final.txt".to_owned()),
            ]),
        );
        tasks.push(JsonValue::Object(t));
    }

    let mut root = BTreeMap::new();
    root.insert(
        "schema".to_owned(),
        JsonValue::String("mtc.manifest.v1".to_owned()),
    );
    root.insert("tasks".to_owned(), JsonValue::Array(tasks));
    json::to_canonical_line(&JsonValue::Object(root)).into_bytes()
}

#[test]
fn wide_20_task_diamond_bit_identical_across_jobs_1_2_4_cold_and_warm() {
    let limits = ResourceLimits::default();
    let man_bytes = build_20_task_diamond_manifest("prod");
    let manifest = parse_manifest(&man_bytes, &limits).unwrap();
    assert_eq!(manifest.tasks.len(), 20);

    let mut runs = Vec::new();
    let mut traces = Vec::new();
    let mut final_bytes = Vec::new();

    for jobs in [1usize, 2, 4] {
        let ws = temp_dir("mtc-par-diamond-ws");
        let cas_dir = temp_dir("mtc-par-diamond-cas");
        for i in 0..8usize {
            write_file(
                ws.path(),
                &format!("src/in_{i:02}.txt"),
                format!("lane-{i:02}\n").as_bytes(),
            );
        }
        let cas = CasStore::open(cas_dir.path());
        let (entries_cold, trace_cold) = run_dag_parallel(
            ws.path(),
            &cas,
            &manifest,
            ParallelRunOptions {
                base: RunOptions {
                    no_cache: false,
                    cas_only: false,
                    limits: limits.clone(),
                },
                jobs,
                verify_input_stability: true,
            },
        )
        .unwrap();
        assert_eq!(entries_cold.len(), 20);
        assert!(verify_cas(&cas, &limits).unwrap().is_ok());

        // Warm run must match replay_digest byte-for-byte even though all statuses are CacheHit!
        let (_, trace_warm) = run_dag_parallel(
            ws.path(),
            &cas,
            &manifest,
            ParallelRunOptions {
                base: RunOptions {
                    no_cache: false,
                    cas_only: false,
                    limits: limits.clone(),
                },
                jobs,
                verify_input_stability: false,
            },
        )
        .unwrap();
        verify_replay_equivalence(&trace_cold, &trace_warm).unwrap();
        assert_eq!(trace_cold.replay_digest, trace_warm.replay_digest);

        // Round-trip trace JSON codec.
        let encoded = encode_trace_json(&trace_cold);
        let decoded = decode_trace_json(&encoded, &limits).unwrap();
        assert_eq!(decoded, trace_cold);

        final_bytes.push(fs::read(ws.path().join("out/final.txt")).unwrap());
        runs.push(entries_cold);
        traces.push(trace_cold);
    }

    assert_eq!(runs[0], runs[1]);
    assert_eq!(runs[0], runs[2]);
    assert_eq!(final_bytes[0], final_bytes[1]);
    assert_eq!(final_bytes[0], final_bytes[2]);
    verify_replay_equivalence(&traces[0], &traces[1]).unwrap();
    verify_replay_equivalence(&traces[0], &traces[2]).unwrap();
    assert_eq!(traces[0].replay_digest, traces[1].replay_digest);
    assert_eq!(traces[0].replay_digest, traces[2].replay_digest);

    // Mutant check: completion-order reversal must fail verify_replay_equivalence.
    #[cfg(feature = "mutants")]
    {
        let ws = temp_dir("mtc-par-mut-ws");
        let cas_dir = temp_dir("mtc-par-mut-cas");
        for i in 0..8usize {
            write_file(
                ws.path(),
                &format!("src/in_{i:02}.txt"),
                format!("lane-{i:02}\n").as_bytes(),
            );
        }
        let (_, m_trace) = merkle_task_cas::scheduler::run_dag_parallel_mutant_completion_order(
            ws.path(),
            &CasStore::open(cas_dir.path()),
            &manifest,
            ParallelRunOptions {
                base: RunOptions {
                    no_cache: false,
                    cas_only: true,
                    limits: limits.clone(),
                },
                jobs: 2,
                verify_input_stability: false,
            },
        )
        .unwrap();
        let err = verify_replay_equivalence(&traces[0], &m_trace)
            .expect_err("reversed completion-order mutant must fail replay equivalence");
        assert_eq!(err.code, ErrorCode::NonDeterministicAction);
    }
}

#[test]
fn deterministic_error_equivalence_counterexample_and_materialization_rank_order() {
    // Exact 3-task counterexample:
    // Kahn order: a (rank 0) -> b (rank 1, fails with MissingEnv), c (rank 2, fails fast with InputNotFound).
    // `a` processes a large 1 MiB file so `c` fails first in wall-clock time under --jobs 2;
    // BOTH --jobs 1 and --jobs 2 MUST return `b`'s error (ERR_MISSING_ENV) and materialize ONLY `a`!
    let manifest_bytes = br#"{
  "schema": "mtc.manifest.v1",
  "tasks": [
    {
      "id": "a",
      "deps": [],
      "inputs": ["src/big.txt"],
      "outputs": ["out/a.txt"],
      "env": {},
      "argv": ["builtin:copy", "--in", "src/big.txt", "--out", "out/a.txt"]
    },
    {
      "id": "b",
      "deps": ["a"],
      "inputs": ["src/b.txt"],
      "outputs": ["out/b.txt"],
      "env": {},
      "argv": ["builtin:replace", "--in", "src/b.txt", "--from", "X", "--to-env", "UNSET_KEY", "--out", "out/b.txt"]
    },
    {
      "id": "c",
      "deps": [],
      "inputs": ["src/missing_c.txt"],
      "outputs": ["out/c.txt"],
      "env": {},
      "argv": ["builtin:copy", "--in", "src/missing_c.txt", "--out", "out/c.txt"]
    }
  ]
}"#;
    let limits = ResourceLimits::default();
    let manifest = parse_manifest(manifest_bytes, &limits).unwrap();
    let big_payload = vec![b'A'; 1024 * 1024];

    for jobs in [1usize, 2, 4] {
        let ws = temp_dir("mtc-par-ce-ws");
        let cas_dir = temp_dir("mtc-par-ce-cas");
        write_file(ws.path(), "src/big.txt", &big_payload);
        write_file(ws.path(), "src/b.txt", b"hello X\n");
        // src/missing_c.txt intentionally absent so `c` fails immediately!

        let err = run_dag_parallel(
            ws.path(),
            &CasStore::open(cas_dir.path()),
            &manifest,
            ParallelRunOptions {
                base: RunOptions {
                    no_cache: false,
                    cas_only: false,
                    limits: limits.clone(),
                },
                jobs,
                verify_input_stability: false,
            },
        )
        .expect_err("must fail with b's MissingEnv error");

        assert_eq!(
            err.code,
            ErrorCode::MissingEnv,
            "jobs={jobs} must return rank-1 task b's MissingEnv error, not rank-2 c's InputNotFound"
        );
        assert!(
            ws.path().join("out/a.txt").exists(),
            "jobs={jobs}: rank 0 task a output must be materialized"
        );
        assert!(
            !ws.path().join("out/b.txt").exists(),
            "jobs={jobs}: failing rank 1 task b output must not exist"
        );
        assert!(
            !ws.path().join("out/c.txt").exists(),
            "jobs={jobs}: higher-rank task c output must not be materialized"
        );
    }

    // Materialization error at rank 0 (symlink at out/a.txt) MUST beat execution error at rank 2 (c)!
    for jobs in [1usize, 2] {
        let ws = temp_dir("mtc-par-mat-err-ws");
        let cas_dir = temp_dir("mtc-par-mat-err-cas");
        write_file(ws.path(), "src/big.txt", b"small\n");
        write_file(ws.path(), "src/b.txt", b"hello X\n");
        let decoy = write_file(ws.path(), "src/decoy.txt", b"decoy\n");
        fs::create_dir_all(ws.path().join("out")).unwrap();
        symlink(&decoy, ws.path().join("out/a.txt")).unwrap();

        let err = run_dag_parallel(
            ws.path(),
            &CasStore::open(cas_dir.path()),
            &manifest,
            ParallelRunOptions {
                base: RunOptions {
                    no_cache: false,
                    cas_only: false,
                    limits: limits.clone(),
                },
                jobs,
                verify_input_stability: false,
            },
        )
        .expect_err("rank-0 materialization symlink refusal must win");
        assert_eq!(
            err.code,
            ErrorCode::SymlinkForbidden,
            "jobs={jobs}: rank-0 materialization error must beat rank-1/rank-2 execution errors"
        );
        assert!(!ws.path().join("out/b.txt").exists());
        assert!(!ws.path().join("out/c.txt").exists());
    }
}

#[test]
fn critical_path_profiler_exact_dp_and_u64_overflow_refusal() {
    let ws = temp_dir("mtc-prof-ws");
    let man_dir = temp_dir("mtc-prof-man");
    let limits = ResourceLimits::default();

    // Asymmetric diamond:
    // root (10 B) -> fast (5 B) -> sink (1 B)
    // root (10 B) -> slow_a (100 B) -> slow_b (200 B) -> sink (1 B)
    write_file(ws.path(), "src/root.txt", &[b'r'; 10]);
    write_file(ws.path(), "src/fast.txt", &[b'f'; 5]);
    write_file(ws.path(), "src/slow_a.txt", &[b'a'; 100]);
    write_file(ws.path(), "src/slow_b.txt", &[b'b'; 200]);
    write_file(ws.path(), "src/sink.txt", &[b's'; 1]);

    let man_bytes = br#"{
  "schema": "mtc.manifest.v1",
  "tasks": [
    {"id":"root","deps":[],"inputs":["src/root.txt"],"outputs":["out/r.txt"],"env":{},"argv":["builtin:copy","--in","src/root.txt","--out","out/r.txt"]},
    {"id":"fast","deps":["root"],"inputs":["src/fast.txt"],"outputs":["out/f.txt"],"env":{},"argv":["builtin:copy","--in","src/fast.txt","--out","out/f.txt"]},
    {"id":"slow_a","deps":["root"],"inputs":["src/slow_a.txt"],"outputs":["out/sa.txt"],"env":{},"argv":["builtin:copy","--in","src/slow_a.txt","--out","out/sa.txt"]},
    {"id":"slow_b","deps":["slow_a"],"inputs":["src/slow_b.txt"],"outputs":["out/sb.txt"],"env":{},"argv":["builtin:copy","--in","src/slow_b.txt","--out","out/sb.txt"]},
    {"id":"sink","deps":["fast","slow_b"],"inputs":["src/sink.txt"],"outputs":["out/s.txt"],"env":{},"argv":["builtin:copy","--in","src/sink.txt","--out","out/s.txt"]}
  ]
}"#;
    let man_path = man_dir.path().join("m.json");
    fs::write(&man_path, man_bytes).unwrap();
    let manifest = parse_manifest(man_bytes, &limits).unwrap();

    // Hops model: critical path is root -> slow_a -> slow_b -> sink (weight 4), total_work 5, fast slack = 1.
    let hops =
        analyze_critical_path(ws.path(), &manifest, WeightModel::Hops, None, &limits).unwrap();
    assert_eq!(hops.total_tasks, 5);
    assert_eq!(hops.total_edges, 5);
    assert_eq!(hops.wave_count, 4);
    assert_eq!(hops.max_wave_width, 2);
    assert_eq!(hops.total_work, 5);
    assert_eq!(hops.critical_path_weight, 4);
    assert_eq!(hops.milli_parallelism, 1250);
    assert_eq!(hops.critical_path, vec!["root", "slow_a", "slow_b", "sink"]);
    let fast_hop = hops.tasks.iter().find(|t| t.task_id == "fast").unwrap();
    assert_eq!(fast_hop.slack, 1);
    assert!(!fast_hop.on_critical_path);

    // Bytes model: critical path weight = 10 + 100 + 200 + 1 = 311, fast slack = 295.
    let bytes_rep =
        analyze_critical_path(ws.path(), &manifest, WeightModel::Bytes, None, &limits).unwrap();
    assert_eq!(bytes_rep.critical_path_weight, 311);
    assert_eq!(bytes_rep.total_work, 316);
    assert_eq!(
        bytes_rep.critical_path,
        vec!["root", "slow_a", "slow_b", "sink"]
    );
    let fast_bytes = bytes_rep
        .tasks
        .iter()
        .find(|t| t.task_id == "fast")
        .unwrap();
    assert_eq!(fast_bytes.slack, 295);

    // CLI profile --weight bytes --json
    let cli_prof = run_cli(&[
        "profile",
        "--workspace",
        ws.path().to_str().unwrap(),
        "--manifest",
        man_path.to_str().unwrap(),
        "--weight",
        "bytes",
        "--json",
    ]);
    assert_eq!(cli_prof.status.code(), Some(0));
    let pj = parse_json_bytes(&cli_prof.stdout);
    assert_eq!(get_str(&pj, "schema"), "mtc.profile.v1");
    assert_eq!(get_u64(&pj, "critical_path_weight"), 311);

    // Overflow test: attacker-supplied trace with duration_us = u64::MAX must fail closed with
    // ERR_RESOURCE_LIMIT (exit 2), NEVER wrap or panic!
    let cas_dir = temp_dir("mtc-prof-cas");
    let (_, mut trace) = run_dag_parallel(
        ws.path(),
        &CasStore::open(cas_dir.path()),
        &manifest,
        ParallelRunOptions {
            base: RunOptions {
                no_cache: false,
                cas_only: true,
                limits: limits.clone(),
            },
            jobs: 2,
            verify_input_stability: false,
        },
    )
    .unwrap();
    trace.tasks[0].duration_us = u64::MAX;
    trace.tasks[1].duration_us = 10;
    trace.replay_digest = compute_replay_digest(&trace.tasks);

    let err_ovf = analyze_critical_path(
        ws.path(),
        &manifest,
        WeightModel::TraceDuration,
        Some(&trace),
        &limits,
    )
    .expect_err("duration_us = u64::MAX must fail closed on DP overflow");
    assert_eq!(err_ovf.code, ErrorCode::ResourceLimit);
    assert_eq!(err_ovf.exit_code().as_u8(), 2);

    // Also test total_work * 1000 overflow when DP sums themselves fit in u64!
    for t in &mut trace.tasks {
        t.duration_us = 0;
    }
    trace.tasks[0].duration_us = u64::MAX / 500;
    trace.replay_digest = compute_replay_digest(&trace.tasks);
    let err_mul = analyze_critical_path(
        ws.path(),
        &manifest,
        WeightModel::TraceDuration,
        Some(&trace),
        &limits,
    )
    .expect_err("total_work * 1000 overflow must fail closed");
    assert_eq!(err_mul.code, ErrorCode::ResourceLimit);
}

#[test]
fn cli_run_trace_out_and_diff_with_cas_root_cause_explanation() {
    let ws = temp_dir("mtc-diff-ws");
    let cas_dir = temp_dir("mtc-diff-cas");
    let tmp = temp_dir("mtc-diff-files");
    for i in 0..8usize {
        write_file(
            ws.path(),
            &format!("src/in_{i:02}.txt"),
            format!("v1-{i:02}\n").as_bytes(),
        );
    }

    let man_v1 = tmp.path().join("v1.json");
    let man_v2 = tmp.path().join("v2.json");
    let tr_v1 = tmp.path().join("trace_v1.json");
    let tr_v2 = tmp.path().join("trace_v2.json");
    fs::write(&man_v1, build_20_task_diamond_manifest("prod")).unwrap();
    fs::write(&man_v2, build_20_task_diamond_manifest("staging")).unwrap();

    let out1 = run_cli(&[
        "run",
        "--workspace",
        ws.path().to_str().unwrap(),
        "--manifest",
        man_v1.to_str().unwrap(),
        "--cas",
        cas_dir.path().to_str().unwrap(),
        "--jobs",
        "2",
        "--trace-out",
        tr_v1.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(out1.status.code(), Some(0));
    assert!(tr_v1.exists());

    let out2 = run_cli(&[
        "run",
        "--workspace",
        ws.path().to_str().unwrap(),
        "--manifest",
        man_v2.to_str().unwrap(),
        "--cas",
        cas_dir.path().to_str().unwrap(),
        "--jobs",
        "2",
        "--trace-out",
        tr_v2.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(out2.status.code(), Some(0));

    let diff_out = run_cli(&[
        "diff",
        "--base",
        tr_v1.to_str().unwrap(),
        "--target",
        tr_v2.to_str().unwrap(),
        "--cas",
        cas_dir.path().to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(diff_out.status.code(), Some(0));
    let dj = parse_json_bytes(&diff_out.stdout);
    assert_eq!(get_str(&dj, "schema"), "mtc.diff.v1");
    // All 8 wave-0 tasks changed action_digest (env STAGE prod->staging), while all 12 downstream
    // tasks hit early cutoff and transitioned executed -> cache_hit (StatusChanged).
    assert_eq!(get_u64(&dj, "changed"), 20);
    assert_eq!(get_u64(&dj, "unchanged"), 0);

    // Library diff verifies exact EnvChanged root cause from CAS action preimages and exact counts!
    let limits = ResourceLimits::default();
    let t1 = decode_trace_json(&fs::read(&tr_v1).unwrap(), &limits).unwrap();
    let t2 = decode_trace_json(&fs::read(&tr_v2).unwrap(), &limits).unwrap();
    let rep = diff_traces(&t1, &t2, Some(&CasStore::open(cas_dir.path())), &limits).unwrap();
    let act_changed = rep
        .tasks
        .iter()
        .filter(|t| t.kind == DiffKind::ActionDigestChanged)
        .count();
    let status_changed = rep
        .tasks
        .iter()
        .filter(|t| t.kind == DiffKind::StatusChanged)
        .count();
    assert_eq!(act_changed, 8);
    assert_eq!(status_changed, 12);
    let w0 = rep.tasks.iter().find(|t| t.task_id == "w0_00").unwrap();
    assert_eq!(w0.kind, DiffKind::ActionDigestChanged);
    assert_eq!(
        w0.action_changes,
        vec![ActionKeyChange::EnvChanged {
            key: "STAGE".to_owned(),
            from: "prod".to_owned(),
            to: "staging".to_owned(),
        }]
    );

    // Comparing warm v1 trace (all CacheHit) against v2 shows 12 Unchanged + 8 ActionDigestChanged.
    let tr_v1_warm = tmp.path().join("trace_v1_warm.json");
    let out1_warm = run_cli(&[
        "run",
        "--workspace",
        ws.path().to_str().unwrap(),
        "--manifest",
        man_v1.to_str().unwrap(),
        "--cas",
        cas_dir.path().to_str().unwrap(),
        "--jobs",
        "2",
        "--trace-out",
        tr_v1_warm.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(out1_warm.status.code(), Some(0));
    let t1_warm = decode_trace_json(&fs::read(&tr_v1_warm).unwrap(), &limits).unwrap();
    let rep_warm = diff_traces(
        &t1_warm,
        &t2,
        Some(&CasStore::open(cas_dir.path())),
        &limits,
    )
    .unwrap();
    assert_eq!(rep_warm.unchanged, 12);
    assert_eq!(rep_warm.changed, 8);

    // Symlink at --trace-out must fail closed with ERR_SYMLINK_FORBIDDEN (exit 2).
    let link_trace = tmp.path().join("link_trace.json");
    symlink(&tr_v1, &link_trace).unwrap();
    let out_sym = run_cli(&[
        "run",
        "--workspace",
        ws.path().to_str().unwrap(),
        "--manifest",
        man_v1.to_str().unwrap(),
        "--cas",
        cas_dir.path().to_str().unwrap(),
        "--trace-out",
        link_trace.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(out_sym.status.code(), Some(2));
    assert_eq!(
        get_str(&parse_json_bytes(&out_sym.stderr), "code"),
        "ERR_SYMLINK_FORBIDDEN"
    );

    // Also verify `profile --weight trace --trace <file>` works via CLI.
    let out_pt = run_cli(&[
        "profile",
        "--workspace",
        ws.path().to_str().unwrap(),
        "--manifest",
        man_v1.to_str().unwrap(),
        "--weight",
        "trace",
        "--trace",
        tr_v1.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(out_pt.status.code(), Some(0));
    assert_eq!(
        get_arr(&parse_json_bytes(&out_pt.stdout), "tasks").len(),
        20
    );
}

fn count_cas_files_and_bytes(cas_root: &std::path::Path) -> (usize, u64) {
    let mut count = 0usize;
    let mut bytes = 0u64;
    for sub in ["objects/sha256", "actions/sha256"] {
        let base = cas_root.join(sub);
        if !base.exists() {
            continue;
        }
        let mut stack = vec![base];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(&dir).unwrap() {
                let entry = entry.unwrap();
                let meta = fs::symlink_metadata(entry.path()).unwrap();
                if meta.file_type().is_dir() {
                    stack.push(entry.path());
                } else if meta.file_type().is_file() {
                    count += 1;
                    bytes += meta.len();
                }
            }
        }
    }
    (count, bytes)
}

fn build_independent_copy_manifest(n: usize) -> Vec<u8> {
    let mut tasks = Vec::new();
    for i in 0..n {
        let mut t = BTreeMap::new();
        t.insert("id".to_owned(), JsonValue::String(format!("task_{i:02}")));
        t.insert("deps".to_owned(), JsonValue::Array(Vec::new()));
        t.insert(
            "inputs".to_owned(),
            JsonValue::Array(vec![JsonValue::String(format!("src/f_{i:02}.txt"))]),
        );
        t.insert(
            "outputs".to_owned(),
            JsonValue::Array(vec![JsonValue::String(format!("out/f_{i:02}.txt"))]),
        );
        t.insert("env".to_owned(), JsonValue::Object(BTreeMap::new()));
        t.insert(
            "argv".to_owned(),
            JsonValue::Array(vec![
                JsonValue::String("builtin:copy".to_owned()),
                JsonValue::String("--in".to_owned()),
                JsonValue::String(format!("src/f_{i:02}.txt")),
                JsonValue::String("--out".to_owned()),
                JsonValue::String(format!("out/f_{i:02}.txt")),
            ]),
        );
        tasks.push(JsonValue::Object(t));
    }
    let mut root = BTreeMap::new();
    root.insert(
        "schema".to_owned(),
        JsonValue::String("mtc.manifest.v1".to_owned()),
    );
    root.insert("tasks".to_owned(), JsonValue::Array(tasks));
    json::to_canonical_line(&JsonValue::Object(root)).into_bytes()
}

#[test]
fn parallel_budget_reservation_never_exceeds_cas_caps() {
    // 1. Object count cap under repeated parallel --jobs 8 and --jobs 2 runs.
    let manifest_bytes = build_independent_copy_manifest(8);
    let manifest = parse_manifest(&manifest_bytes, &ResourceLimits::default()).unwrap();

    let obj_cap = 17usize;
    let obj_limits = ResourceLimits {
        max_cas_objects: obj_cap,
        ..ResourceLimits::default()
    };

    for (jobs, rounds) in [(8usize, 24usize), (2usize, 12usize)] {
        for round in 0..rounds {
            let ws = temp_dir(&format!("mtc-cap-obj-ws-{jobs}-{round}"));
            let cas_dir = temp_dir(&format!("mtc-cap-obj-cas-{jobs}-{round}"));
            for i in 0..8usize {
                write_file(
                    ws.path(),
                    &format!("src/f_{i:02}.txt"),
                    format!("unique-payload-round-{round}-task-{i:02}\n").as_bytes(),
                );
            }
            let cas = CasStore::open(cas_dir.path());
            let err = run_dag_parallel(
                ws.path(),
                &cas,
                &manifest,
                ParallelRunOptions {
                    base: RunOptions {
                        no_cache: false,
                        cas_only: false,
                        limits: obj_limits.clone(),
                    },
                    jobs,
                    verify_input_stability: false,
                },
            )
            .expect_err("parallel run exceeding max_cas_objects must fail");
            assert_eq!(err.code, ErrorCode::ResourceLimit);

            let (objs, _) = count_cas_files_and_bytes(cas_dir.path());
            assert!(
                objs <= obj_cap,
                "jobs={jobs} round={round}: on-disk CAS objects ({objs}) exceeded cap ({obj_cap})"
            );
            let vrep = verify_cas(&cas, &obj_limits).expect("verify_cas on capped store");
            assert!(vrep.is_ok(), "capped store must remain intact: {vrep:?}");
            assert_eq!(vrep.tmp_leftovers, 0, "no staged temp files may leak");
        }
    }

    // 2. Total bytes cap under repeated parallel --jobs 8 runs.
    let byte_cap = 3_500u64;
    let byte_limits = ResourceLimits {
        max_cas_total_bytes: byte_cap,
        ..ResourceLimits::default()
    };
    for round in 0..12usize {
        let ws = temp_dir(&format!("mtc-cap-bytes-ws-{round}"));
        let cas_dir = temp_dir(&format!("mtc-cap-bytes-cas-{round}"));
        for i in 0..8usize {
            let mut payload = vec![b'a' + (i as u8); 1_024];
            payload[0] = (round as u8).wrapping_add(b'0');
            write_file(ws.path(), &format!("src/f_{i:02}.txt"), &payload);
        }
        let cas = CasStore::open(cas_dir.path());
        let err = run_dag_parallel(
            ws.path(),
            &cas,
            &manifest,
            ParallelRunOptions {
                base: RunOptions {
                    no_cache: false,
                    cas_only: false,
                    limits: byte_limits.clone(),
                },
                jobs: 8,
                verify_input_stability: false,
            },
        )
        .expect_err("parallel run exceeding max_cas_total_bytes must fail");
        assert_eq!(err.code, ErrorCode::ResourceLimit);

        let (_, bytes) = count_cas_files_and_bytes(cas_dir.path());
        assert!(
            bytes <= byte_cap,
            "round={round}: on-disk CAS bytes ({bytes}) exceeded cap ({byte_cap})"
        );
        let vrep = verify_cas(&cas, &byte_limits).expect("verify_cas on byte-capped store");
        assert!(
            vrep.is_ok(),
            "byte-capped store must remain intact: {vrep:?}"
        );
        assert_eq!(vrep.tmp_leftovers, 0);
    }
}
