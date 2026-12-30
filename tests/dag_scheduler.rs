mod common;

use std::collections::BTreeMap;

use merkle_task_cas::cas::CasStore;
use merkle_task_cas::dag::topo_sort_lex;
use merkle_task_cas::engine::{RunOptions, run_dag};
use merkle_task_cas::error::ErrorCode;
use merkle_task_cas::json::{self, JsonValue};
use merkle_task_cas::limits::ResourceLimits;
use merkle_task_cas::manifest::{Manifest, TaskSpec, parse_manifest};
use merkle_task_cas::path::RelPath;

use common::{
    SplitMix64, all_permutations, get_arr, get_str, get_val, load_fixtures, temp_dir,
    write_ws_files,
};

fn build_cycle_manifest(edges: &BTreeMap<String, Vec<String>>, order: &[String]) -> Manifest {
    let tasks = order
        .iter()
        .enumerate()
        .map(|(i, id)| TaskSpec {
            id: id.clone(),
            deps: edges[id].clone(),
            inputs: Vec::new(),
            outputs: vec![RelPath::parse(&format!("out/{i}.txt")).expect("rel")],
            env: BTreeMap::new(),
            argv: vec![
                "builtin:copy".to_owned(),
                "--in".to_owned(),
                "src/a.txt".to_owned(),
                "--out".to_owned(),
                format!("out/{i}.txt"),
            ],
        })
        .collect();
    Manifest {
        schema: "mtc.manifest.v1".to_owned(),
        tasks,
    }
}

#[test]
fn dag_diamond_all_240_permutations_invariant() {
    let fx = load_fixtures();
    let dd = get_val(&fx, "dag_diamond_incremental");
    let pi = get_val(&fx, "dag_permutation_invariance");
    let expected_order: Vec<String> = get_arr(dd, "expected_kahn_lex_order")
        .iter()
        .map(|v| v.as_str().expect("str").to_owned())
        .collect();
    assert_eq!(
        expected_order,
        get_arr(pi, "expected_kahn_lex_order")
            .iter()
            .map(|v| v.as_str().expect("str").to_owned())
            .collect::<Vec<_>>()
    );

    let ws_dir = temp_dir("mtc-perm-ws");
    write_ws_files(ws_dir.path(), get_val(dd, "workspace_v1"));

    let limits = ResourceLimits::default();
    let base_raw = json::to_canonical_string(get_val(dd, "manifest"));
    let base_manifest = parse_manifest(base_raw.as_bytes(), &limits).expect("parse diamond");
    assert_eq!(topo_sort_lex(&base_manifest).expect("topo"), expected_order);

    let base_cas_dir = temp_dir("mtc-perm-base-cas");
    let base_cas = CasStore::open(base_cas_dir.path());
    let base_run = run_dag(
        ws_dir.path(),
        &base_cas,
        &base_manifest,
        RunOptions {
            no_cache: false,
            cas_only: true,
            limits: limits.clone(),
        },
    )
    .expect("base cold run");

    let mut tasks_by_id: BTreeMap<String, JsonValue> = BTreeMap::new();
    for t in get_arr(get_val(dd, "manifest"), "tasks") {
        tasks_by_id.insert(get_str(t, "id").to_owned(), t.clone());
    }

    let sorted_ids: Vec<String> = tasks_by_id.keys().cloned().collect();
    let perms = all_permutations(&sorted_ids);
    assert_eq!(perms.len(), 120);

    let mut checked = 0usize;
    for perm in &perms {
        for reverse_lists in [false, true] {
            let mut perm_tasks = Vec::with_capacity(5);
            for tid in perm {
                let mut obj = tasks_by_id[tid].as_object().expect("obj").clone();
                if reverse_lists {
                    for field in ["deps", "inputs", "outputs"] {
                        let mut arr = obj[field].as_array().expect("arr").to_vec();
                        arr.reverse();
                        obj.insert(field.to_owned(), JsonValue::Array(arr));
                    }
                }
                perm_tasks.push(JsonValue::Object(obj));
            }
            let mut mobj = BTreeMap::new();
            mobj.insert(
                "schema".to_owned(),
                JsonValue::String("mtc.manifest.v1".to_owned()),
            );
            mobj.insert("tasks".to_owned(), JsonValue::Array(perm_tasks));
            let raw = json::to_canonical_string(&JsonValue::Object(mobj));
            let parsed = parse_manifest(raw.as_bytes(), &limits).expect("parse perm");
            let order = topo_sort_lex(&parsed).expect("topo");
            assert_eq!(order, expected_order);

            // Execute on a sample of permutations (including all 3 listed + 15 more) against
            // a fresh CAS to verify full action/output digest equality without redundant disk churn.
            if checked < 18 {
                let cdir = temp_dir("mtc-perm-run-cas");
                let cas = CasStore::open(cdir.path());
                let res = run_dag(
                    ws_dir.path(),
                    &cas,
                    &parsed,
                    RunOptions {
                        no_cache: false,
                        cas_only: true,
                        limits: limits.clone(),
                    },
                )
                .expect("perm run");
                assert_eq!(res, base_run);
            }
            checked += 1;
        }
    }
    assert_eq!(checked, 240);
}

#[test]
fn dag_cycle_detection_all_24_orders_self_loop_multi_branch_and_cycle_faults() {
    let fx = load_fixtures();
    let cy = get_val(&fx, "dag_cycle_detection");

    // 1. cycle_3node across all 24 permutations
    let c3 = get_val(cy, "cycle_3node");
    let mut g3 = BTreeMap::new();
    for (k, v) in get_val(c3, "tasks_edges_depends_on")
        .as_object()
        .expect("edges")
    {
        let deps: Vec<String> = v
            .as_array()
            .expect("arr")
            .iter()
            .map(|x| x.as_str().expect("s").to_owned())
            .collect();
        g3.insert(k.clone(), deps);
    }
    let want3: Vec<String> = get_arr(c3, "expected_canonical_witness")
        .iter()
        .map(|x| x.as_str().expect("s").to_owned())
        .collect();
    let ids3: Vec<String> = g3.keys().cloned().collect();
    let perms3 = all_permutations(&ids3);
    assert_eq!(perms3.len(), 24);
    for perm in &perms3 {
        let m = build_cycle_manifest(&g3, perm);
        let err = topo_sort_lex(&m).expect_err("must detect cycle");
        assert_eq!(err.code, ErrorCode::TaskCycle);
        assert_eq!(err.exit_code().as_u8(), 2);
        assert_eq!(err.cycle.as_deref(), Some(want3.as_slice()));
    }

    // 2. cycle_self_loop
    let sl = get_val(cy, "cycle_self_loop");
    let want_sl: Vec<String> = get_arr(sl, "expected_canonical_witness")
        .iter()
        .map(|x| x.as_str().expect("s").to_owned())
        .collect();
    let mut gsl = BTreeMap::new();
    gsl.insert("t_self".to_owned(), vec!["t_self".to_owned()]);
    let m_sl = build_cycle_manifest(&gsl, &["t_self".to_owned()]);
    let err_sl = topo_sort_lex(&m_sl).expect_err("self-loop cycle");
    assert_eq!(err_sl.code, ErrorCode::TaskCycle);
    assert_eq!(err_sl.cycle.as_deref(), Some(want_sl.as_slice()));

    // 3. cycle_multi_branch across all 6 orders (pins ascending iterative DFS)
    let mb = get_val(cy, "cycle_multi_branch");
    let mut gmb = BTreeMap::new();
    for (k, v) in get_val(mb, "tasks_edges_depends_on")
        .as_object()
        .expect("edges")
    {
        let deps: Vec<String> = v
            .as_array()
            .expect("arr")
            .iter()
            .map(|x| x.as_str().expect("s").to_owned())
            .collect();
        gmb.insert(k.clone(), deps);
    }
    let want_mb: Vec<String> = get_arr(mb, "expected_canonical_witness")
        .iter()
        .map(|x| x.as_str().expect("s").to_owned())
        .collect();
    let ids_mb: Vec<String> = gmb.keys().cloned().collect();
    let perms_mb = all_permutations(&ids_mb);
    assert_eq!(perms_mb.len(), 6);
    for perm in &perms_mb {
        let m = build_cycle_manifest(&gmb, perm);
        let err = topo_sort_lex(&m).expect_err("multi-branch cycle");
        assert_eq!(err.code, ErrorCode::TaskCycle);
        assert_eq!(err.cycle.as_deref(), Some(want_mb.as_slice()));
    }

    // Cycle fault-injection variants
    #[cfg(feature = "mutants")]
    {
        let m3 = build_cycle_manifest(&g3, &ids3);
        let partial = merkle_task_cas::dag::topo_sort_lex_mutant_skip_len_check(&m3)
            .expect("skip-len-check fault skips cycle check");
        assert_eq!(partial, vec!["t_ok".to_owned()]);

        let m_mb = build_cycle_manifest(&gmb, &ids_mb);
        let desc_err = merkle_task_cas::dag::topo_sort_lex_mutant_descending_dfs(&m_mb)
            .expect_err("descending-DFS fault witness");
        let want_mut: Vec<String> = get_arr(mb, "mutant_descending_dfs_witness")
            .iter()
            .map(|x| x.as_str().expect("s").to_owned())
            .collect();
        assert_eq!(desc_err.cycle.as_deref(), Some(want_mut.as_slice()));
        assert_ne!(want_mut, want_mb);
    }
}

#[test]
fn directory_prefix_case_folding_rejected_statically_in_rule8() {
    let limits = ResourceLimits::default();

    // Same-task inputs: src/Sub/a.txt + src/sub/b.txt -> ERR_PATH_CONFLICT (exit 2)
    let m1 = r#"{
      "schema": "mtc.manifest.v1",
      "tasks": [{
        "id": "u",
        "deps": [],
        "inputs": ["src/Sub/a.txt", "src/sub/b.txt"],
        "outputs": ["out/u.txt"],
        "env": {},
        "argv": ["builtin:concat", "--in", "src/Sub/a.txt", "--in", "src/sub/b.txt", "--out", "out/u.txt"]
      }]
    }"#;
    let err1 = parse_manifest(m1.as_bytes(), &limits)
        .expect_err("directory-prefix case folding same-task must fail");
    assert_eq!(err1.code, ErrorCode::PathConflict);
    assert_eq!(err1.exit_code().as_u8(), 2);

    // Cross-task outputs with distinct filenames under case-colliding directories
    let m2 = r#"{
      "schema": "mtc.manifest.v1",
      "tasks": [
        {
          "id": "t1",
          "deps": [],
          "inputs": ["src/a.txt"],
          "outputs": ["out/Dir/a.txt"],
          "env": {},
          "argv": ["builtin:copy", "--in", "src/a.txt", "--out", "out/Dir/a.txt"]
        },
        {
          "id": "t2",
          "deps": [],
          "inputs": ["src/a.txt"],
          "outputs": ["out/dir/b.txt"],
          "env": {},
          "argv": ["builtin:copy", "--in", "src/a.txt", "--out", "out/dir/b.txt"]
        }
      ]
    }"#;
    let err2 = parse_manifest(m2.as_bytes(), &limits)
        .expect_err("directory-prefix case folding cross-task must fail");
    assert_eq!(err2.code, ErrorCode::PathConflict);
    assert_eq!(err2.exit_code().as_u8(), 2);
}

#[test]
fn rule2_shape_only_so_rule4_reports_reserved_path_for_full_argv() {
    let limits = ResourceLimits::default();
    for reserved_out in [
        ".git/hooks/pre-commit",
        ".GIT/config",
        ".hg/hgrc",
        "sub/.Hg/hgrc",
    ] {
        let m = format!(
            r#"{{
              "schema": "mtc.manifest.v1",
              "tasks": [{{
                "id": "plant",
                "deps": [],
                "inputs": ["src/a.txt"],
                "outputs": ["{reserved_out}"],
                "env": {{}},
                "argv": ["builtin:copy", "--in", "src/a.txt", "--out", "{reserved_out}"]
              }}]
            }}"#
        );
        let err = parse_manifest(m.as_bytes(), &limits).expect_err("reserved path must fail");
        assert_eq!(
            err.code,
            ErrorCode::ReservedPath,
            "Rule 2 shape-only / Rule 4 path ordering requires ERR_RESERVED_PATH (not ERR_INVALID_ARGV) for {reserved_out}"
        );
        assert_eq!(err.exit_code().as_u8(), 2);
    }
}

#[test]
fn property_splitmix64_random_dag_permutation_invariance() {
    let mut prng = SplitMix64::new(0x0075_DA60_1234_5678u64);
    for trial in 0..24 {
        let n = 4 + prng.gen_range(16);
        let mut base_tasks = Vec::with_capacity(n);
        for i in 0..n {
            let mut deps = Vec::new();
            for j in 0..i {
                if prng.gen_range(3) == 0 {
                    deps.push(format!("n_{trial:02}_{j:02}"));
                }
            }
            base_tasks.push(TaskSpec {
                id: format!("n_{trial:02}_{i:02}"),
                deps,
                inputs: Vec::new(),
                outputs: vec![RelPath::parse(&format!("out/{i}.txt")).expect("rel")],
                env: BTreeMap::new(),
                argv: vec![
                    "builtin:copy".to_owned(),
                    "--in".to_owned(),
                    "src/a.txt".to_owned(),
                    "--out".to_owned(),
                    format!("out/{i}.txt"),
                ],
            });
        }
        let baseline = topo_sort_lex(&Manifest {
            schema: "mtc.manifest.v1".to_owned(),
            tasks: base_tasks.clone(),
        })
        .expect("acyclic");

        let mut permuted = base_tasks;
        prng.shuffle(&mut permuted);
        for t in &mut permuted {
            prng.shuffle(&mut t.deps);
        }
        let got = topo_sort_lex(&Manifest {
            schema: "mtc.manifest.v1".to_owned(),
            tasks: permuted,
        })
        .expect("permuted acyclic");
        assert_eq!(got, baseline, "trial {trial}");
    }
}
