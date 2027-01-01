#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::time::Instant;

use merkle_task_cas::cas::CasStore;
use merkle_task_cas::dag::topo_sort_lex;
use merkle_task_cas::engine::RunOptions;
use merkle_task_cas::json::{self, JsonValue};
use merkle_task_cas::limits::ResourceLimits;
use merkle_task_cas::manifest::parse_manifest;
use merkle_task_cas::pack::{PackOptions, UnpackOptions, pack_cas, unpack_cas};
use merkle_task_cas::path::TempDirGuard;
use merkle_task_cas::scheduler::{
    ParallelRunOptions, WeightModel, analyze_critical_path, run_dag_parallel,
};
use merkle_task_cas::sha256::Sha256;
use merkle_task_cas::svg::{SvgOptions, render_dag_svg};

fn build_layered_manifest(num_tasks: usize, fanin: usize) -> Vec<u8> {
    let mut tasks = Vec::with_capacity(num_tasks);
    for i in 0..num_tasks {
        let mut deps = Vec::new();
        if i > 0 && fanin > 0 {
            let start = i.saturating_sub(fanin);
            for d in start..i {
                if d % 4 == i % 4 || d + 1 == i {
                    deps.push(JsonValue::String(format!("task_{d:04}")));
                }
            }
        }
        let mut t = BTreeMap::new();
        t.insert("id".to_owned(), JsonValue::String(format!("task_{i:04}")));
        t.insert("deps".to_owned(), JsonValue::Array(deps));
        t.insert(
            "inputs".to_owned(),
            JsonValue::Array(vec![JsonValue::String("src/base.txt".to_owned())]),
        );
        t.insert(
            "outputs".to_owned(),
            JsonValue::Array(vec![JsonValue::String(format!("out/t_{i:04}.txt"))]),
        );
        t.insert("env".to_owned(), JsonValue::Object(BTreeMap::new()));
        t.insert(
            "argv".to_owned(),
            JsonValue::Array(vec![
                JsonValue::String("builtin:copy".to_owned()),
                JsonValue::String("--in".to_owned()),
                JsonValue::String("src/base.txt".to_owned()),
                JsonValue::String("--out".to_owned()),
                JsonValue::String(format!("out/t_{i:04}.txt")),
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

fn main() {
    let check_budget = std::env::var("MTC_PERF_BUDGET").as_deref() == Ok("1");
    let limits = ResourceLimits::default();

    // 1. SHA-256 streaming throughput (4 MiB payload)
    let payload = vec![0x5Au8; 4 * 1024 * 1024];
    let t0 = Instant::now();
    let mut hasher = Sha256::new();
    for chunk in payload.chunks(64 * 1024) {
        hasher.update(chunk);
    }
    let sha = hasher.finalize();
    let sha_ms = t0.elapsed().as_millis();
    println!(
        "bench=sha256_4mib elapsed_ms={sha_ms} digest={}",
        &sha.to_hex()[..12]
    );

    // 2. 500-task JSON + manifest static validation
    let raw_500 = build_layered_manifest(500, 4);
    let t1 = Instant::now();
    let m500 = parse_manifest(&raw_500, &limits).expect("parse 500-task manifest");
    let parse_ms = t1.elapsed().as_millis();
    println!(
        "bench=manifest_parse_500 elapsed_ms={parse_ms} bytes={} tasks={}",
        raw_500.len(),
        m500.tasks.len()
    );

    // 3. 1,000-task Kahn topological sort + critical-path DP
    let raw_1000 = build_layered_manifest(1_000, 4);
    let m1000 = parse_manifest(&raw_1000, &limits).expect("parse 1000-task manifest");
    let scratch =
        TempDirGuard::create_in(&std::env::temp_dir(), "mtc-bench").expect("bench tmpdir");
    let ws = scratch.path().join("ws");
    fs::create_dir_all(ws.join("src")).expect("mkdir ws/src");
    fs::write(ws.join("src/base.txt"), b"benchmark input payload\n").expect("write input");

    let t2 = Instant::now();
    let order = topo_sort_lex(&m1000).expect("topo_sort_lex 1000");
    let prof =
        analyze_critical_path(&ws, &m1000, WeightModel::Hops, None, &limits).expect("profile 1000");
    let dag_ms = t2.elapsed().as_millis();
    println!(
        "bench=dag_kahn_profile_1000 elapsed_ms={dag_ms} tasks={} cp_weight={}",
        order.len(),
        prof.critical_path_weight
    );

    // 4. Parallel --jobs 1 vs --jobs 2 DAG run (16 tasks)
    let raw_16 = build_layered_manifest(16, 2);
    let m16 = parse_manifest(&raw_16, &limits).expect("parse 16-task manifest");
    let cas1_path = scratch.path().join("cas_j1");
    let cas2_path = scratch.path().join("cas_j2");
    let cas1 = CasStore::open(&cas1_path);
    let cas2 = CasStore::open(&cas2_path);

    let t3 = Instant::now();
    let (_, tr1) = run_dag_parallel(
        &ws,
        &cas1,
        &m16,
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
    .expect("run jobs=1");
    let j1_ms = t3.elapsed().as_millis();

    let t4 = Instant::now();
    let (_, tr2) = run_dag_parallel(
        &ws,
        &cas2,
        &m16,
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
    .expect("run jobs=2");
    let j2_ms = t4.elapsed().as_millis();
    assert_eq!(tr1.replay_digest, tr2.replay_digest);
    println!("bench=dag_run_16 jobs1_ms={j1_ms} jobs2_ms={j2_ms}");

    // 5. MTCP1 pack + unpack round-trip
    let pack_file = scratch.path().join("bench.mtcp");
    let cas_unpack_path = scratch.path().join("cas_unpacked");
    let cas_unpack = CasStore::open(&cas_unpack_path);
    let t5 = Instant::now();
    let prep = pack_cas(
        &cas1,
        &pack_file,
        PackOptions {
            limits: limits.clone(),
            ..PackOptions::default()
        },
    )
    .expect("pack_cas");
    let urep = unpack_cas(
        &pack_file,
        Some(&cas_unpack),
        UnpackOptions {
            verify_only: false,
            overwrite_pins: false,
            limits: limits.clone(),
        },
    )
    .expect("unpack_cas");
    let pack_ms = t5.elapsed().as_millis();
    println!(
        "bench=mtcp1_pack_unpack elapsed_ms={pack_ms} entries={} archive_bytes={}",
        urep.entries, prep.archive_bytes
    );

    // 6. 64-task SVG render
    let raw_64 = build_layered_manifest(64, 4);
    let m64 = parse_manifest(&raw_64, &limits).expect("parse 64-task manifest");
    let prof64 =
        analyze_critical_path(&ws, &m64, WeightModel::Hops, None, &limits).expect("profile 64");
    let t6 = Instant::now();
    let (_, svg_rep) = render_dag_svg(
        &m64,
        &prof64,
        None,
        None,
        &SvgOptions {
            title: "64-task benchmark DAG".to_owned(),
            limits,
        },
    )
    .expect("render_dag_svg 64");
    let svg_ms = t6.elapsed().as_millis();
    println!(
        "bench=svg_render_64 elapsed_ms={svg_ms} bytes={}",
        svg_rep.bytes
    );

    if check_budget {
        assert!(sha_ms < 5_000, "sha256_4mib exceeded 5s budget: {sha_ms}ms");
        assert!(
            parse_ms < 10_000,
            "manifest_parse_500 exceeded 10s budget: {parse_ms}ms"
        );
        assert!(
            dag_ms < 10_000,
            "dag_kahn_profile_1000 exceeded 10s budget: {dag_ms}ms"
        );
        assert!(
            svg_ms < 5_000,
            "svg_render_64 exceeded 5s budget: {svg_ms}ms"
        );
    }
}
