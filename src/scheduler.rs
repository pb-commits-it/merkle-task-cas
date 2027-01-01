use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;

use crate::action::{
    ActionContext, execute_task_in_sandbox, materialize_outputs_to_workspace,
    snapshot_input_into_sandbox_fingerprinted, stage_cas_blob_by_copy,
};
use crate::cas::{CasState, CasStore, CasWriterHandle, TreeLeafMap};
use crate::dag;
use crate::engine::{RunOptions, RunStatus, TaskRunEntry};
use crate::error::{ErrorCode, MtcError};
use crate::fingerprint::{
    ActionKeyChange, InputFileFingerprint, diff_decoded_action, verify_workspace_inputs_unchanged,
};
use crate::gc::CasWriterLease;
use crate::json::{self, JsonNumber, JsonValue};
use crate::limits::ResourceLimits;
use crate::manifest::{Manifest, TaskSpec, validate_manifest_cas_exclusion};
use crate::merkle::{
    ModeTag, Receipt, build_tree_hierarchy, compute_receipt_sha256, encode_action_preimage,
};
use crate::path::{
    RelPath, TempDirGuard, TempFileGuard, canonicalize_dir, check_regular_target_if_exists,
    ensure_parent_dirs_no_symlink, fsync_dir_best_effort, next_temp_seq, open_regular_jailed,
    resolve_cas_rel_within_workspace, verify_open_flags_self_test,
};
use crate::sha256::{Digest, Sha256};

pub const TAG_TRACE: &[u8] = b"MTC1:trace\0";

/// Options controlling `run_dag_parallel`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParallelRunOptions {
    pub base: RunOptions,
    pub jobs: usize,
    pub verify_input_stability: bool,
}

impl Default for ParallelRunOptions {
    fn default() -> Self {
        Self {
            base: RunOptions::default(),
            jobs: 1,
            verify_input_stability: false,
        }
    }
}

/// Canonical per-task replay trace record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskTraceEntry {
    pub task_id: String,
    pub wave: usize,
    pub kahn_rank: usize,
    pub status: RunStatus,
    pub input_tree_digest: Digest,
    pub action_digest: Digest,
    pub output_tree_digest: Digest,
    pub receipt_sha256: Digest,
    pub input_bytes: u64,
    pub output_bytes: u64,
    pub duration_us: u64,
}

/// Canonical deterministic replay trace (`mtc.trace.v1`).
///
/// `replay_digest` deliberately excludes `duration_us`, `jobs`, and `status` (`cache_hit` vs
/// `executed`) so cold/warm and `--jobs 1` vs `--jobs N` runs produce the exact same digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayTrace {
    pub order: Vec<String>,
    pub jobs: usize,
    pub tasks: Vec<TaskTraceEntry>,
    pub replay_digest: Digest,
}

/// Weight model used by `analyze_critical_path`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WeightModel {
    Hops,
    Bytes,
    TraceDuration,
}

impl WeightModel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hops => "hops",
            Self::Bytes => "bytes",
            Self::TraceDuration => "trace",
        }
    }
}

/// Per-task critical-path schedule metrics returned by `analyze_critical_path`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskProfileEntry {
    pub task_id: String,
    pub wave: usize,
    pub weight: u64,
    pub earliest_start: u64,
    pub earliest_finish: u64,
    pub latest_start: u64,
    pub latest_finish: u64,
    pub slack: u64,
    pub on_critical_path: bool,
}

/// Aggregate critical-path and parallelism profile report (`mtc.profile.v1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileReport {
    pub weight_model: WeightModel,
    pub total_tasks: usize,
    pub total_edges: usize,
    pub wave_count: usize,
    pub max_wave_width: usize,
    pub total_work: u64,
    pub critical_path_weight: u64,
    pub milli_parallelism: u64,
    pub critical_path: Vec<String>,
    pub tasks: Vec<TaskProfileEntry>,
}

/// Classification of one task in `diff_traces`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiffKind {
    Unchanged,
    StatusChanged,
    ActionDigestChanged,
    OutputDigestChanged,
    Added,
    Removed,
}

impl DiffKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unchanged => "unchanged",
            Self::StatusChanged => "status_changed",
            Self::ActionDigestChanged => "action_digest_changed",
            Self::OutputDigestChanged => "output_digest_changed",
            Self::Added => "added",
            Self::Removed => "removed",
        }
    }
}

/// Per-task diff entry returned by `diff_traces`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskDiffEntry {
    pub task_id: String,
    pub kind: DiffKind,
    pub base_action: Option<Digest>,
    pub target_action: Option<Digest>,
    pub base_output: Option<Digest>,
    pub target_output: Option<Digest>,
    pub action_changes: Vec<ActionKeyChange>,
}

/// Aggregate trace diff report (`mtc.diff.v1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceDiffReport {
    pub unchanged: usize,
    pub changed: usize,
    pub added: usize,
    pub removed: usize,
    pub tasks: Vec<TaskDiffEntry>,
}

/// Computes `SHA256(b"MTC1:trace\0" || u32_le(n) || (str(task_id) || u32_le(wave) ||
/// u32_le(kahn_rank) || digest32(action) || digest32(input_tree) || digest32(output_tree) ||
/// digest32(receipt))*)`.
pub fn compute_replay_digest(tasks: &[TaskTraceEntry]) -> Digest {
    let mut hasher = Sha256::new();
    hasher.update(TAG_TRACE);
    hasher.update(&(tasks.len() as u32).to_le_bytes());
    for t in tasks {
        hasher.update(&(t.task_id.len() as u32).to_le_bytes());
        hasher.update(t.task_id.as_bytes());
        hasher.update(&(t.wave as u32).to_le_bytes());
        hasher.update(&(t.kahn_rank as u32).to_le_bytes());
        hasher.update(t.action_digest.as_bytes());
        hasher.update(t.input_tree_digest.as_bytes());
        hasher.update(t.output_tree_digest.as_bytes());
        hasher.update(t.receipt_sha256.as_bytes());
    }
    hasher.finalize()
}

struct CompletedTask {
    run_entry: TaskRunEntry,
    trace_entry: TaskTraceEntry,
    leaves: TreeLeafMap,
}

struct WorkerJob {
    rank: usize,
    dep_trees: BTreeMap<String, Digest>,
    dep_leaves: BTreeMap<String, TreeLeafMap>,
}

struct SchedulerState {
    ready: BinaryHeap<Reverse<usize>>,
    in_degree: Vec<usize>,
    in_flight: BTreeSet<usize>,
    completed: Vec<Option<CompletedTask>>,
    min_failed: Option<(usize, MtcError)>,
}

/// Executes a manifest DAG concurrently up to `opts.jobs` worker threads while preserving:
/// - Dekker `CasWriterLease` mutual exclusion against GC,
/// - Exact `--jobs 1` error equivalence for BOTH execution and materialization failures (via the
///   `min_failed_rank` dispatch rule and strict Kahn-prefix materialization),
/// - Panic-safe worker execution (`catch_unwind`), and
/// - Bit-for-bit identical `Vec<TaskRunEntry>`, workspace outputs, and `ReplayTrace.replay_digest`
///   across `--jobs 1..=64`.
///
/// Note on in-flight higher-rank tasks: when a lower-rank task fails, an already-in-flight
/// higher-rank task may commit valid immutable content-addressed objects to CAS before joining,
/// while zero workspace outputs are materialized for any task at or above the minimum failing rank.
pub fn run_dag_parallel(
    workspace: &Path,
    cas: &CasStore,
    manifest: &Manifest,
    opts: ParallelRunOptions,
) -> Result<(Vec<TaskRunEntry>, ReplayTrace), MtcError> {
    verify_open_flags_self_test()?;
    if opts.jobs == 0 {
        return Err(MtcError::new(
            ErrorCode::CliUsage,
            "--jobs must be at least 1",
        ));
    }
    if opts.jobs > opts.base.limits.max_parallel_jobs {
        return Err(MtcError::new(
            ErrorCode::ResourceLimit,
            format!(
                "--jobs {} exceeds MAX_PARALLEL_JOBS ({})",
                opts.jobs, opts.base.limits.max_parallel_jobs
            ),
        ));
    }

    let ws_canon = canonicalize_dir(workspace)?;
    if let Some(cas_rel) = resolve_cas_rel_within_workspace(&ws_canon, cas.root())? {
        validate_manifest_cas_exclusion(manifest, &cas_rel)?;
    }

    let lease = CasWriterLease::acquire(cas, &opts.base.limits)?;
    let cas_canon = lease.canon_root().to_path_buf();
    let writer = cas.writer(&lease);
    let sandbox_parent = cas.sandbox_dir(&opts.base.limits)?;

    let order = dag::topo_sort_lex(manifest)?;
    let n = order.len();
    let tasks_by_id: BTreeMap<&str, &TaskSpec> =
        manifest.tasks.iter().map(|t| (t.id.as_str(), t)).collect();
    let rank_of: BTreeMap<&str, usize> = order
        .iter()
        .enumerate()
        .map(|(r, tid)| (tid.as_str(), r))
        .collect();

    let mut ordered_tasks: Vec<&TaskSpec> = Vec::with_capacity(n);
    let mut waves: Vec<usize> = vec![0; n];
    let mut dep_ranks: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut in_degree: Vec<usize> = vec![0; n];

    for (r, tid) in order.iter().enumerate() {
        let task = *tasks_by_id.get(tid.as_str()).ok_or_else(|| {
            MtcError::new(ErrorCode::Io, format!("missing task {tid:?} in manifest"))
        })?;
        ordered_tasks.push(task);
        in_degree[r] = task.deps.len();
        let mut max_dep_wave = 0usize;
        for dep in &task.deps {
            let dr = *rank_of.get(dep.as_str()).ok_or_else(|| {
                MtcError::new(ErrorCode::UnknownDep, format!("unknown dep {dep:?}"))
            })?;
            dep_ranks[r].push(dr);
            dependents[dr].push(r);
            max_dep_wave = max_dep_wave.max(waves[dr] + 1);
        }
        waves[r] = if task.deps.is_empty() {
            0
        } else {
            max_dep_wave
        };
    }

    // Fast path for --jobs 1 (or empty DAG): zero thread-spawn overhead.
    if opts.jobs == 1 || n <= 1 {
        let mut completed: Vec<Option<CompletedTask>> = (0..n).map(|_| None).collect();
        for r in 0..n {
            let mut dep_trees = BTreeMap::new();
            let mut dep_leaves = BTreeMap::new();
            for &dr in &dep_ranks[r] {
                let upstream = completed[dr]
                    .as_ref()
                    .ok_or_else(|| MtcError::new(ErrorCode::Io, "missing completed dependency"))?;
                dep_trees.insert(
                    ordered_tasks[dr].id.clone(),
                    upstream.run_entry.output_tree_digest,
                );
                dep_leaves.insert(ordered_tasks[dr].id.clone(), upstream.leaves.clone());
            }
            let done = execute_single_task(
                &ws_canon,
                cas,
                &cas_canon,
                &writer,
                &sandbox_parent,
                ordered_tasks[r],
                waves[r],
                r,
                &dep_trees,
                &dep_leaves,
                &opts,
            )?;
            if !opts.base.cas_only {
                materialize_outputs_to_workspace(
                    &ws_canon,
                    cas,
                    &cas_canon,
                    &done.leaves,
                    &opts.base.limits,
                )?;
            }
            completed[r] = Some(done);
        }
        return finalize_parallel_outputs(order, opts.jobs, completed);
    }

    // Parallel bounded worker pool using std::thread::scope.
    let mut ready = BinaryHeap::new();
    for (r, &deg) in in_degree.iter().enumerate() {
        if deg == 0 {
            ready.push(Reverse(r));
        }
    }

    let shared = Arc::new((
        Mutex::new(SchedulerState {
            ready,
            in_degree,
            in_flight: BTreeSet::new(),
            completed: (0..n).map(|_| None).collect(),
            min_failed: None,
        }),
        Condvar::new(),
    ));

    let worker_count = opts.jobs.min(n).max(1);
    let ordered_tasks_ref = &ordered_tasks;
    let waves_ref = &waves;
    let dep_ranks_ref = &dep_ranks;
    let dependents_ref = &dependents;
    let ws_ref = &ws_canon;
    let cas_canon_ref = &cas_canon;
    let writer_ref = &writer;
    let sb_ref = &sandbox_parent;
    let opts_ref = &opts;

    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            let shared_w = Arc::clone(&shared);
            scope.spawn(move || {
                let (lock, cvar) = &*shared_w;
                loop {
                    let next_job: Option<WorkerJob> = {
                        let mut st = match lock.lock() {
                            Ok(g) => g,
                            Err(poisoned) => poisoned.into_inner(),
                        };
                        loop {
                            let limit = st.min_failed.as_ref().map_or(n, |(r, _)| *r);
                            if let Some(&Reverse(top_rank)) = st.ready.peek() {
                                if top_rank < limit {
                                    let _ = st.ready.pop();
                                    st.in_flight.insert(top_rank);
                                    let mut d_trees = BTreeMap::new();
                                    let mut d_leaves = BTreeMap::new();
                                    for &dr in &dep_ranks_ref[top_rank] {
                                        if let Some(up) = st.completed[dr].as_ref() {
                                            d_trees.insert(
                                                ordered_tasks_ref[dr].id.clone(),
                                                up.run_entry.output_tree_digest,
                                            );
                                            d_leaves.insert(
                                                ordered_tasks_ref[dr].id.clone(),
                                                up.leaves.clone(),
                                            );
                                        }
                                    }
                                    break Some(WorkerJob {
                                        rank: top_rank,
                                        dep_trees: d_trees,
                                        dep_leaves: d_leaves,
                                    });
                                }
                            }
                            let any_in_flight_below = st.in_flight.iter().any(|&r| r < limit);
                            if !any_in_flight_below {
                                break None;
                            }
                            st = match cvar.wait(st) {
                                Ok(g) => g,
                                Err(poisoned) => poisoned.into_inner(),
                            };
                        }
                    };

                    let Some(job) = next_job else {
                        break;
                    };
                    let rank = job.rank;
                    let d_trees = job.dep_trees;
                    let d_leaves = job.dep_leaves;

                    let outcome = catch_unwind(AssertUnwindSafe(|| {
                        execute_single_task(
                            ws_ref,
                            cas,
                            cas_canon_ref,
                            writer_ref,
                            sb_ref,
                            ordered_tasks_ref[rank],
                            waves_ref[rank],
                            rank,
                            &d_trees,
                            &d_leaves,
                            opts_ref,
                        )
                    }));
                    let task_res = match outcome {
                        Ok(res) => res,
                        Err(_) => Err(MtcError::new(
                            ErrorCode::Io,
                            format!(
                                "worker thread panicked while executing task {:?}",
                                ordered_tasks_ref[rank].id
                            ),
                        )),
                    };

                    let mut st = match lock.lock() {
                        Ok(g) => g,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    st.in_flight.remove(&rank);
                    match task_res {
                        Ok(done) => {
                            st.completed[rank] = Some(done);
                            for &dep_target in &dependents_ref[rank] {
                                st.in_degree[dep_target] =
                                    st.in_degree[dep_target].saturating_sub(1);
                                if st.in_degree[dep_target] == 0 {
                                    st.ready.push(Reverse(dep_target));
                                }
                            }
                        }
                        Err(err) => {
                            let replace = match &st.min_failed {
                                None => true,
                                Some((cur_r, _)) => rank < *cur_r,
                            };
                            if replace {
                                st.min_failed = Some((rank, err));
                            }
                        }
                    }
                    cvar.notify_all();
                }
            });
        }
    });

    let mut st = match shared.0.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    let exec_limit = st.min_failed.as_ref().map_or(n, |(r, _)| *r);

    // Strict Kahn-prefix workspace materialization:
    // Any materialization failure at rank k < exec_limit stops immediately and beats any
    // higher-rank execution error, guaranteeing exact --jobs 1 error & workspace equivalence.
    if !opts.base.cas_only {
        for done in st.completed.iter().take(exec_limit).flatten() {
            materialize_outputs_to_workspace(
                &ws_canon,
                cas,
                &cas_canon,
                &done.leaves,
                &opts.base.limits,
            )?;
        }
    }

    if let Some((_, err)) = st.min_failed.take() {
        return Err(err);
    }

    let completed = std::mem::take(&mut st.completed);
    drop(st);
    finalize_parallel_outputs(order, opts.jobs, completed)
}

/// Fault-injection variant (`mutants` feature): returns parallel entries and trace in reversed
/// order instead of canonical Kahn order so replay-equivalence tests catch ordering drift.
#[cfg(feature = "mutants")]
#[doc(hidden)]
pub fn run_dag_parallel_mutant_completion_order(
    workspace: &Path,
    cas: &CasStore,
    manifest: &Manifest,
    opts: ParallelRunOptions,
) -> Result<(Vec<TaskRunEntry>, ReplayTrace), MtcError> {
    let (mut entries, mut trace) = run_dag_parallel(workspace, cas, manifest, opts)?;
    if entries.len() >= 2 {
        entries.reverse();
        trace.order.reverse();
        trace.tasks.reverse();
        trace.replay_digest = compute_replay_digest(&trace.tasks);
    }
    Ok((entries, trace))
}

fn finalize_parallel_outputs(
    order: Vec<String>,
    jobs: usize,
    completed: Vec<Option<CompletedTask>>,
) -> Result<(Vec<TaskRunEntry>, ReplayTrace), MtcError> {
    let mut run_entries = Vec::with_capacity(completed.len());
    let mut trace_entries = Vec::with_capacity(completed.len());
    for slot in completed {
        let done = slot.ok_or_else(|| {
            MtcError::new(
                ErrorCode::Io,
                "incomplete task result in parallel scheduler",
            )
        })?;
        run_entries.push(done.run_entry);
        trace_entries.push(done.trace_entry);
    }
    let replay_digest = compute_replay_digest(&trace_entries);
    let trace = ReplayTrace {
        order,
        jobs,
        tasks: trace_entries,
        replay_digest,
    };
    Ok((run_entries, trace))
}

#[allow(clippy::too_many_arguments)]
fn execute_single_task(
    ws_canon: &Path,
    cas: &CasStore,
    cas_canon: &Path,
    writer: &CasWriterHandle<'_>,
    sandbox_parent: &Path,
    task: &TaskSpec,
    wave: usize,
    kahn_rank: usize,
    dep_trees: &BTreeMap<String, Digest>,
    dep_leaves: &BTreeMap<String, TreeLeafMap>,
    opts: &ParallelRunOptions,
) -> Result<CompletedTask, MtcError> {
    let started = Instant::now();
    let sandbox = TempDirGuard::create_in(sandbox_parent, "run")?;
    let mut input_map: BTreeMap<RelPath, (ModeTag, Digest)> = BTreeMap::new();
    let mut input_fps: Vec<InputFileFingerprint> = Vec::with_capacity(task.inputs.len());
    let mut staged_paths: BTreeSet<RelPath> = BTreeSet::new();
    let mut input_bytes: u64 = 0;

    for rel in &task.inputs {
        let fp = snapshot_input_into_sandbox_fingerprinted(
            ws_canon,
            sandbox.path(),
            rel,
            &opts.base.limits,
        )?;
        input_bytes = input_bytes.saturating_add(fp.byte_len);
        input_map.insert(rel.clone(), (fp.mode_tag, fp.blob_digest));
        input_fps.push(fp);
        staged_paths.insert(rel.clone());
    }
    let input_tree_digest = build_tree_hierarchy(&input_map, &opts.base.limits)?.root_digest;

    let preimage = encode_action_preimage(
        &task.id,
        &task.argv,
        &task.env,
        input_tree_digest,
        dep_trees,
        &task.outputs,
        &opts.base.limits,
    )?;
    let action_digest = Sha256::digest(&preimage);

    if !opts.base.no_cache && cas.has_receipt(cas_canon, action_digest)? {
        let (receipt, leaves) =
            cas.verify_cache_hit(cas_canon, action_digest, &task.outputs, &opts.base.limits)?;
        drop(sandbox);
        let duration_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        let run_entry = TaskRunEntry {
            task_id: task.id.clone(),
            status: RunStatus::CacheHit,
            input_tree_digest,
            action_digest,
            output_tree_digest: receipt.output_tree_digest,
            receipt_sha256: receipt.receipt_sha256,
        };
        let trace_entry = TaskTraceEntry {
            task_id: task.id.clone(),
            wave,
            kahn_rank,
            status: RunStatus::CacheHit,
            input_tree_digest,
            action_digest,
            output_tree_digest: receipt.output_tree_digest,
            receipt_sha256: receipt.receipt_sha256,
            input_bytes,
            output_bytes: receipt.output_total_bytes,
            duration_us,
        };
        return Ok(CompletedTask {
            run_entry,
            trace_entry,
            leaves,
        });
    }

    // Cache miss or --no-cache: stage direct deps outputs by copy.
    for dep in &task.deps {
        let leaves = dep_leaves.get(dep.as_str()).ok_or_else(|| {
            MtcError::new(ErrorCode::Io, format!("missing dep outputs for {dep:?}"))
        })?;
        for (rel, &(mode_tag, blob_digest)) in leaves {
            let _ = stage_cas_blob_by_copy(
                cas,
                cas_canon,
                sandbox.path(),
                rel,
                mode_tag,
                blob_digest,
                &opts.base.limits,
            )?;
            staged_paths.insert(rel.clone());
        }
    }

    let ctx = ActionContext {
        sandbox_root: sandbox.path().to_path_buf(),
        env: task.env.clone(),
        run_nonce: 1,
        limits: opts.base.limits.clone(),
    };
    let produced = execute_task_in_sandbox(task, &ctx, &staged_paths)?;

    if opts.verify_input_stability {
        verify_workspace_inputs_unchanged(ws_canon, &input_fps, &opts.base.limits)?;
    }

    let mut out_listing: BTreeMap<RelPath, (ModeTag, Digest)> = BTreeMap::new();
    let mut total_out_bytes: u64 = 0;
    for (rel, prod) in &produced {
        writer.put_blob_from_file(
            prod.blob_digest,
            &prod.sandbox_path,
            prod.byte_len,
            &opts.base.limits,
        )?;
        out_listing.insert(rel.clone(), (prod.mode_tag, prod.blob_digest));
        total_out_bytes = total_out_bytes.saturating_add(prod.byte_len);
    }

    let built = build_tree_hierarchy(&out_listing, &opts.base.limits)?;
    let output_tree_digest = built.root_digest;
    for (td, tbytes) in &built.objects {
        writer.put_tree(*td, tbytes, &opts.base.limits)?;
    }
    writer.put_action(action_digest, &preimage, &opts.base.limits)?;

    let receipt_sha256 = compute_receipt_sha256(
        action_digest,
        output_tree_digest,
        0,
        out_listing.len() as u64,
        total_out_bytes,
    );
    let receipt = Receipt {
        action_digest,
        output_tree_digest,
        exit_code: 0,
        output_file_count: out_listing.len() as u64,
        output_total_bytes: total_out_bytes,
        receipt_sha256,
    };
    writer.put_receipt(&receipt, &opts.base.limits)?;
    drop(sandbox);

    let duration_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    let run_entry = TaskRunEntry {
        task_id: task.id.clone(),
        status: RunStatus::Executed,
        input_tree_digest,
        action_digest,
        output_tree_digest,
        receipt_sha256,
    };
    let trace_entry = TaskTraceEntry {
        task_id: task.id.clone(),
        wave,
        kahn_rank,
        status: RunStatus::Executed,
        input_tree_digest,
        action_digest,
        output_tree_digest,
        receipt_sha256,
        input_bytes,
        output_bytes: total_out_bytes,
        duration_us,
    };
    Ok(CompletedTask {
        run_entry,
        trace_entry,
        leaves: out_listing,
    })
}

/// Serializes a `ReplayTrace` as canonical single-line `mtc.trace.v1` JSON + `\n`.
pub fn encode_trace_json(trace: &ReplayTrace) -> Vec<u8> {
    let order = trace.order.iter().cloned().map(JsonValue::String).collect();
    let tasks = trace
        .tasks
        .iter()
        .map(|t| {
            let status_str = match t.status {
                RunStatus::CacheHit => "cache_hit",
                RunStatus::Executed => "executed",
            };
            let mut m = BTreeMap::new();
            m.insert(
                "action_digest".to_owned(),
                JsonValue::String(t.action_digest.to_hex()),
            );
            m.insert(
                "duration_us".to_owned(),
                JsonValue::Number(JsonNumber::U64(t.duration_us)),
            );
            m.insert(
                "input_bytes".to_owned(),
                JsonValue::Number(JsonNumber::U64(t.input_bytes)),
            );
            m.insert(
                "input_tree_digest".to_owned(),
                JsonValue::String(t.input_tree_digest.to_hex()),
            );
            m.insert(
                "kahn_rank".to_owned(),
                JsonValue::Number(JsonNumber::U64(t.kahn_rank as u64)),
            );
            m.insert(
                "output_bytes".to_owned(),
                JsonValue::Number(JsonNumber::U64(t.output_bytes)),
            );
            m.insert(
                "output_tree_digest".to_owned(),
                JsonValue::String(t.output_tree_digest.to_hex()),
            );
            m.insert(
                "receipt_sha256".to_owned(),
                JsonValue::String(t.receipt_sha256.to_hex()),
            );
            m.insert(
                "status".to_owned(),
                JsonValue::String(status_str.to_owned()),
            );
            m.insert("task_id".to_owned(), JsonValue::String(t.task_id.clone()));
            m.insert(
                "wave".to_owned(),
                JsonValue::Number(JsonNumber::U64(t.wave as u64)),
            );
            JsonValue::Object(m)
        })
        .collect();

    let mut root = BTreeMap::new();
    root.insert(
        "jobs".to_owned(),
        JsonValue::Number(JsonNumber::U64(trace.jobs as u64)),
    );
    root.insert("order".to_owned(), JsonValue::Array(order));
    root.insert(
        "replay_digest".to_owned(),
        JsonValue::String(trace.replay_digest.to_hex()),
    );
    root.insert(
        "schema".to_owned(),
        JsonValue::String("mtc.trace.v1".to_owned()),
    );
    root.insert("tasks".to_owned(), JsonValue::Array(tasks));
    json::to_canonical_line(&JsonValue::Object(root)).into_bytes()
}

/// Strictly decodes a `mtc.trace.v1` JSON document and verifies its `replay_digest`.
pub fn decode_trace_json(bytes: &[u8], limits: &ResourceLimits) -> Result<ReplayTrace, MtcError> {
    if bytes.len() > limits.max_trace_bytes {
        return Err(MtcError::new(
            ErrorCode::ResourceLimit,
            format!(
                "trace size {} exceeds MAX_TRACE_BYTES ({})",
                bytes.len(),
                limits.max_trace_bytes
            ),
        ));
    }
    let parsed = json::parse(bytes, limits)?;
    let map = parsed
        .as_object()
        .ok_or_else(|| MtcError::new(ErrorCode::JsonSchema, "trace JSON root must be an object"))?;
    if map.len() != 5 {
        return Err(MtcError::new(
            ErrorCode::JsonSchema,
            format!("trace root must have 5 keys, found {}", map.len()),
        ));
    }
    let schema = map
        .get("schema")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| MtcError::new(ErrorCode::JsonSchema, "missing trace schema"))?;
    if schema != "mtc.trace.v1" {
        return Err(MtcError::new(
            ErrorCode::UnsupportedSchema,
            format!("unsupported trace schema {schema:?}"),
        ));
    }
    let jobs_u64 = map
        .get("jobs")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| MtcError::new(ErrorCode::JsonSchema, "missing trace jobs"))?;
    let jobs = usize::try_from(jobs_u64)
        .map_err(|_| MtcError::new(ErrorCode::ResourceLimit, "trace jobs exceeds usize"))?;
    if jobs == 0 || jobs > limits.max_parallel_jobs {
        return Err(MtcError::new(
            ErrorCode::ResourceLimit,
            format!("trace jobs {jobs} outside 1..={}", limits.max_parallel_jobs),
        ));
    }
    let order_arr = map
        .get("order")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| MtcError::new(ErrorCode::JsonSchema, "missing trace order array"))?;
    if order_arr.len() > limits.max_tasks {
        return Err(MtcError::new(
            ErrorCode::ResourceLimit,
            "trace order exceeds MAX_TASKS",
        ));
    }
    let mut order = Vec::with_capacity(order_arr.len());
    for v in order_arr {
        let s = v
            .as_str()
            .ok_or_else(|| MtcError::new(ErrorCode::JsonSchema, "non-string entry in order"))?;
        order.push(s.to_owned());
    }

    let rhex = map
        .get("replay_digest")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| MtcError::new(ErrorCode::JsonSchema, "missing replay_digest"))?;
    let replay_digest = Digest::from_hex_lower(rhex)
        .ok_or_else(|| MtcError::new(ErrorCode::JsonSchema, "invalid replay_digest hex"))?;

    let tasks_arr = map
        .get("tasks")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| MtcError::new(ErrorCode::JsonSchema, "missing trace tasks array"))?;
    if tasks_arr.len() != order.len() {
        return Err(MtcError::new(
            ErrorCode::JsonSchema,
            "trace tasks length does not match order length",
        ));
    }

    let mut tasks = Vec::with_capacity(tasks_arr.len());
    for (idx, item) in tasks_arr.iter().enumerate() {
        let tm = item.as_object().ok_or_else(|| {
            MtcError::new(ErrorCode::JsonSchema, "trace task entry must be an object")
        })?;
        if tm.len() != 11 {
            return Err(MtcError::new(
                ErrorCode::JsonSchema,
                format!("trace task entry must have 11 keys, found {}", tm.len()),
            ));
        }
        let task_id = tm
            .get("task_id")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| MtcError::new(ErrorCode::JsonSchema, "missing task_id"))?
            .to_owned();
        if task_id != order[idx] {
            return Err(MtcError::new(
                ErrorCode::JsonSchema,
                format!("trace task_id {task_id:?} does not match order[{idx}]"),
            ));
        }
        let wave_u64 = tm
            .get("wave")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| MtcError::new(ErrorCode::JsonSchema, "missing wave"))?;
        let wave = usize::try_from(wave_u64)
            .map_err(|_| MtcError::new(ErrorCode::ResourceLimit, "wave exceeds usize"))?;
        let rank_u64 = tm
            .get("kahn_rank")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| MtcError::new(ErrorCode::JsonSchema, "missing kahn_rank"))?;
        let kahn_rank = usize::try_from(rank_u64)
            .map_err(|_| MtcError::new(ErrorCode::ResourceLimit, "kahn_rank exceeds usize"))?;
        let status = match tm.get("status").and_then(JsonValue::as_str) {
            Some("cache_hit") => RunStatus::CacheHit,
            Some("executed") => RunStatus::Executed,
            _ => {
                return Err(MtcError::new(
                    ErrorCode::JsonSchema,
                    "invalid trace task status",
                ));
            }
        };
        let input_tree_digest = parse_trace_digest(tm, "input_tree_digest")?;
        let action_digest = parse_trace_digest(tm, "action_digest")?;
        let output_tree_digest = parse_trace_digest(tm, "output_tree_digest")?;
        let receipt_sha256 = parse_trace_digest(tm, "receipt_sha256")?;
        let input_bytes = tm
            .get("input_bytes")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| MtcError::new(ErrorCode::JsonSchema, "missing input_bytes"))?;
        let output_bytes = tm
            .get("output_bytes")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| MtcError::new(ErrorCode::JsonSchema, "missing output_bytes"))?;
        let duration_us = tm
            .get("duration_us")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| MtcError::new(ErrorCode::JsonSchema, "missing duration_us"))?;

        tasks.push(TaskTraceEntry {
            task_id,
            wave,
            kahn_rank,
            status,
            input_tree_digest,
            action_digest,
            output_tree_digest,
            receipt_sha256,
            input_bytes,
            output_bytes,
            duration_us,
        });
    }

    let recomputed = compute_replay_digest(&tasks);
    if recomputed != replay_digest {
        return Err(MtcError::new(
            ErrorCode::JsonSchema,
            format!(
                "trace replay_digest mismatch: expected {}, observed {}",
                recomputed.to_hex(),
                replay_digest.to_hex()
            ),
        ));
    }

    Ok(ReplayTrace {
        order,
        jobs,
        tasks,
        replay_digest,
    })
}

fn parse_trace_digest(map: &BTreeMap<String, JsonValue>, key: &str) -> Result<Digest, MtcError> {
    let hex = map
        .get(key)
        .and_then(JsonValue::as_str)
        .ok_or_else(|| MtcError::new(ErrorCode::JsonSchema, format!("missing {key}")))?;
    Digest::from_hex_lower(hex)
        .ok_or_else(|| MtcError::new(ErrorCode::JsonSchema, format!("invalid hex in {key}")))
}

/// Atomically writes a trace file via `O_EXCL` sibling temp + `sync_all` + `rename`, refusing
/// a symlink at the immediate parent directory or target path (and walking newly created parent
/// segments without following symlinks; existing higher ancestors are canonicalized before rename).
pub fn write_trace_atomic(out_path: &Path, trace: &ReplayTrace) -> Result<(), MtcError> {
    let payload = encode_trace_json(trace);
    write_output_file_atomic(out_path, &payload, "trace")
}

pub(crate) fn write_output_file_atomic(
    out_path: &Path,
    payload: &[u8],
    label: &str,
) -> Result<(), MtcError> {
    let abs = if out_path.is_absolute() {
        out_path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| MtcError::new(ErrorCode::Io, format!("current_dir failed: {e}")))?
            .join(out_path)
    };
    let parent = abs.parent().ok_or_else(|| {
        MtcError::new(
            ErrorCode::InvalidPath,
            format!(
                "{label} path {} has no parent directory",
                out_path.display()
            ),
        )
    })?;
    let file_name = abs.file_name().ok_or_else(|| {
        MtcError::new(
            ErrorCode::InvalidPath,
            format!("{label} path {} has no filename", out_path.display()),
        )
    })?;

    // Check parent exists as non-symlink directory (or create missing segments without symlinks).
    let parent_canon = if parent.exists() {
        let pmeta = fs::symlink_metadata(parent).map_err(|e| {
            MtcError::new(
                ErrorCode::Io,
                format!("lstat failed for parent {}: {e}", parent.display()),
            )
        })?;
        if pmeta.file_type().is_symlink() {
            return Err(MtcError::new(
                ErrorCode::SymlinkForbidden,
                format!("symlink forbidden in parent directory {}", parent.display()),
            ));
        }
        canonicalize_dir(parent)?
    } else {
        // Walk back to deepest existing ancestor and create tail via ensure_parent_dirs_no_symlink.
        let mut tail: Vec<String> = Vec::new();
        let mut cur = parent;
        while !cur.exists() {
            let seg = cur
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| {
                    MtcError::new(
                        ErrorCode::InvalidPath,
                        format!("non-UTF-8 parent segment in {}", out_path.display()),
                    )
                })?
                .to_owned();
            tail.push(seg);
            cur = cur.parent().ok_or_else(|| {
                MtcError::new(ErrorCode::Io, "cannot find existing ancestor directory")
            })?;
        }
        let base_canon = canonicalize_dir(cur)?;
        tail.reverse();
        let tail_refs: Vec<&str> = tail.iter().map(String::as_str).collect();
        ensure_parent_dirs_no_symlink(&base_canon, &tail_refs, 0o755)?
    };

    let target = parent_canon.join(file_name);
    check_regular_target_if_exists(&target)?;

    let pid = std::process::id();
    let seq = next_temp_seq();
    let tmp_path = parent_canon.join(format!(".mtc-{label}-{pid}-{seq}.tmp"));
    let guard = TempFileGuard::new(tmp_path.clone());

    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| {
            MtcError::new(
                ErrorCode::Io,
                format!("failed creating temp {label} file: {e}"),
            )
        })?;
    f.write_all(payload)
        .map_err(|e| MtcError::new(ErrorCode::Io, format!("failed writing {label} file: {e}")))?;
    f.sync_all().map_err(|e| {
        MtcError::new(
            ErrorCode::Io,
            format!("sync_all failed on {label} file: {e}"),
        )
    })?;
    drop(f);

    fs::rename(&tmp_path, &target).map_err(|e| {
        MtcError::new(
            ErrorCode::Io,
            format!("atomic rename failed writing {label} file: {e}"),
        )
    })?;
    guard.disarm();
    fsync_dir_best_effort(&parent_canon);
    Ok(())
}

/// Verifies deterministic replay equivalence across two traces (order, task IDs, waves, ranks,
/// action/input/output/receipt digests, and `replay_digest`), ignoring timing and cache status.
pub fn verify_replay_equivalence(left: &ReplayTrace, right: &ReplayTrace) -> Result<(), MtcError> {
    if left.order != right.order {
        return Err(MtcError::new(
            ErrorCode::NonDeterministicAction,
            "replay trace execution order differs",
        ));
    }
    if left.tasks.len() != right.tasks.len() {
        return Err(MtcError::new(
            ErrorCode::NonDeterministicAction,
            "replay trace task count differs",
        ));
    }
    for (a, b) in left.tasks.iter().zip(right.tasks.iter()) {
        if a.task_id != b.task_id
            || a.wave != b.wave
            || a.kahn_rank != b.kahn_rank
            || a.input_tree_digest != b.input_tree_digest
            || a.action_digest != b.action_digest
            || a.output_tree_digest != b.output_tree_digest
            || a.receipt_sha256 != b.receipt_sha256
        {
            return Err(MtcError::new(
                ErrorCode::NonDeterministicAction,
                format!("replay trace mismatch at task {:?}", a.task_id),
            ));
        }
    }
    if left.replay_digest != right.replay_digest {
        return Err(MtcError::new(
            ErrorCode::NonDeterministicAction,
            "replay_digest mismatch between traces",
        ));
    }
    Ok(())
}

/// Computes overflow-safe forward/backward critical-path DP, wave width, slack, and fixed-point
/// `milli_parallelism` (`total_work * 1000 / critical_path_weight`, zero floats).
///
/// Any `u64` arithmetic overflow maps fail-closed to `ERR_RESOURCE_LIMIT` (exit `2`).
pub fn analyze_critical_path(
    workspace: &Path,
    manifest: &Manifest,
    model: WeightModel,
    trace: Option<&ReplayTrace>,
    limits: &ResourceLimits,
) -> Result<ProfileReport, MtcError> {
    verify_open_flags_self_test()?;
    let ws_canon = if model == WeightModel::Bytes {
        Some(canonicalize_dir(workspace)?)
    } else {
        None
    };

    let order = dag::topo_sort_lex(manifest)?;
    let n = order.len();
    let tasks_by_id: BTreeMap<&str, &TaskSpec> =
        manifest.tasks.iter().map(|t| (t.id.as_str(), t)).collect();
    let rank_of: BTreeMap<&str, usize> = order
        .iter()
        .enumerate()
        .map(|(r, tid)| (tid.as_str(), r))
        .collect();

    let trace_by_id: Option<BTreeMap<&str, &TaskTraceEntry>> = match (model, trace) {
        (WeightModel::TraceDuration, Some(tr)) => {
            Some(tr.tasks.iter().map(|t| (t.task_id.as_str(), t)).collect())
        }
        (WeightModel::TraceDuration, None) => {
            return Err(MtcError::new(
                ErrorCode::CliUsage,
                "--weight trace requires --trace <file>",
            ));
        }
        _ => None,
    };

    let mut waves = vec![0usize; n];
    let mut weights = vec![0u64; n];
    let mut dep_ranks: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut total_edges = 0usize;

    for (r, tid) in order.iter().enumerate() {
        let task = *tasks_by_id.get(tid.as_str()).ok_or_else(|| {
            MtcError::new(ErrorCode::Io, format!("missing task {tid:?} in manifest"))
        })?;
        total_edges = total_edges.saturating_add(task.deps.len());
        let mut max_w = 0usize;
        for dep in &task.deps {
            let dr = *rank_of.get(dep.as_str()).ok_or_else(|| {
                MtcError::new(ErrorCode::UnknownDep, format!("unknown dep {dep:?}"))
            })?;
            dep_ranks[r].push(dr);
            dependents[dr].push(r);
            max_w = max_w.max(waves[dr] + 1);
        }
        waves[r] = if task.deps.is_empty() { 0 } else { max_w };

        weights[r] = match model {
            WeightModel::Hops => 1,
            WeightModel::Bytes => {
                let ws_c = ws_canon.as_deref().unwrap_or(workspace);
                let mut sum: u64 = 0;
                for rel in &task.inputs {
                    let (_, fmeta, _) = open_regular_jailed(ws_c, rel)?;
                    let len = fmeta.len();
                    if len > limits.max_file_bytes {
                        return Err(MtcError::new(
                            ErrorCode::ResourceLimit,
                            format!("input {} exceeds MAX_FILE_BYTES", rel.as_str()),
                        ));
                    }
                    sum = sum.checked_add(len).ok_or_else(|| {
                        MtcError::new(
                            ErrorCode::ResourceLimit,
                            "byte weight sum overflowed u64 in profile",
                        )
                    })?;
                }
                sum
            }
            WeightModel::TraceDuration => {
                let tmap = trace_by_id.as_ref().ok_or_else(|| {
                    MtcError::new(ErrorCode::CliUsage, "--weight trace requires --trace")
                })?;
                let te = tmap.get(tid.as_str()).ok_or_else(|| {
                    MtcError::new(
                        ErrorCode::JsonSchema,
                        format!("task {tid:?} missing from supplied replay trace"),
                    )
                })?;
                te.duration_us
            }
        };
    }

    // Forward DP (strict checked arithmetic -> ERR_RESOURCE_LIMIT on u64 overflow)
    let mut es = vec![0u64; n];
    let mut ef = vec![0u64; n];
    let mut total_work: u64 = 0;
    let mut critical_path_weight: u64 = 0;

    for r in 0..n {
        let mut start: u64 = 0;
        for &dr in &dep_ranks[r] {
            start = start.max(ef[dr]);
        }
        es[r] = start;
        ef[r] = start.checked_add(weights[r]).ok_or_else(|| {
            MtcError::new(
                ErrorCode::ResourceLimit,
                format!(
                    "critical-path earliest_finish overflowed u64 at task {:?}",
                    order[r]
                ),
            )
        })?;
        total_work = total_work.checked_add(weights[r]).ok_or_else(|| {
            MtcError::new(
                ErrorCode::ResourceLimit,
                "critical-path total_work overflowed u64",
            )
        })?;
        critical_path_weight = critical_path_weight.max(ef[r]);
    }

    // Backward DP
    let mut ls = vec![0u64; n];
    let mut lf = vec![critical_path_weight; n];
    for r in (0..n).rev() {
        if !dependents[r].is_empty() {
            let mut min_next = u64::MAX;
            for &vr in &dependents[r] {
                min_next = min_next.min(ls[vr]);
            }
            lf[r] = min_next;
        }
        ls[r] = lf[r].checked_sub(weights[r]).ok_or_else(|| {
            MtcError::new(
                ErrorCode::ResourceLimit,
                "critical-path latest_start underflow",
            )
        })?;
    }

    let mut wave_counts: BTreeMap<usize, usize> = BTreeMap::new();
    let mut entries = Vec::with_capacity(n);
    for r in 0..n {
        *wave_counts.entry(waves[r]).or_insert(0) += 1;
        let slack = ls[r].saturating_sub(es[r]);
        entries.push(TaskProfileEntry {
            task_id: order[r].clone(),
            wave: waves[r],
            weight: weights[r],
            earliest_start: es[r],
            earliest_finish: ef[r],
            latest_start: ls[r],
            latest_finish: lf[r],
            slack,
            on_critical_path: slack == 0,
        });
    }

    let wave_count = if n == 0 {
        0
    } else {
        waves.iter().copied().max().unwrap_or(0) + 1
    };
    let max_wave_width = wave_counts.values().copied().max().unwrap_or(0);

    let milli_parallelism = if critical_path_weight == 0 {
        if n > 0 { 1000 } else { 0 }
    } else {
        let scaled = total_work.checked_mul(1000).ok_or_else(|| {
            MtcError::new(
                ErrorCode::ResourceLimit,
                "milli_parallelism multiplication (total_work * 1000) overflowed u64",
            )
        })?;
        scaled.checked_div(critical_path_weight).unwrap_or(0)
    };

    // Extract deterministic lexicographically smallest complete critical path.
    let mut can_reach_sink = vec![false; n];
    for r in (0..n).rev() {
        if entries[r].slack != 0 {
            continue;
        }
        let has_tight_succ = dependents[r]
            .iter()
            .any(|&v| can_reach_sink[v] && es[v] == ef[r]);
        if has_tight_succ || ef[r] == critical_path_weight {
            can_reach_sink[r] = true;
        }
    }

    let mut critical_path = Vec::new();
    let start_node = (0..n)
        .filter(|&r| can_reach_sink[r] && es[r] == 0)
        .min_by(|&a, &b| order[a].as_bytes().cmp(order[b].as_bytes()));

    if let Some(mut cur) = start_node {
        critical_path.push(order[cur].clone());
        loop {
            let next = dependents[cur]
                .iter()
                .copied()
                .filter(|&v| can_reach_sink[v] && es[v] == ef[cur])
                .min_by(|&a, &b| order[a].as_bytes().cmp(order[b].as_bytes()));
            match next {
                Some(v) => {
                    critical_path.push(order[v].clone());
                    cur = v;
                }
                None => break,
            }
        }
    }

    Ok(ProfileReport {
        weight_model: model,
        total_tasks: n,
        total_edges,
        wave_count,
        max_wave_width,
        total_work,
        critical_path_weight,
        milli_parallelism,
        critical_path,
        tasks: entries,
    })
}

/// Diffs two `ReplayTrace` documents with optional CAS action-preimage decoding for exact
/// `ActionKeyChange` root-cause attribution.
pub fn diff_traces(
    base: &ReplayTrace,
    target: &ReplayTrace,
    cas: Option<&CasStore>,
    limits: &ResourceLimits,
) -> Result<TraceDiffReport, MtcError> {
    let cas_canon = match cas {
        Some(store) => match store.check_version_readonly()? {
            CasState::Initialized(c) => Some((store, c)),
            CasState::Uninitialized => None,
        },
        None => None,
    };

    let base_map: BTreeMap<&str, &TaskTraceEntry> =
        base.tasks.iter().map(|t| (t.task_id.as_str(), t)).collect();
    let target_map: BTreeMap<&str, &TaskTraceEntry> = target
        .tasks
        .iter()
        .map(|t| (t.task_id.as_str(), t))
        .collect();

    let mut all_ids: BTreeSet<&str> = base_map.keys().copied().collect();
    all_ids.extend(target_map.keys().copied());

    let mut unchanged = 0usize;
    let mut changed = 0usize;
    let mut added = 0usize;
    let mut removed = 0usize;
    let mut entries = Vec::with_capacity(all_ids.len());

    for tid in all_ids {
        match (base_map.get(tid), target_map.get(tid)) {
            (None, Some(t)) => {
                added += 1;
                entries.push(TaskDiffEntry {
                    task_id: tid.to_owned(),
                    kind: DiffKind::Added,
                    base_action: None,
                    target_action: Some(t.action_digest),
                    base_output: None,
                    target_output: Some(t.output_tree_digest),
                    action_changes: Vec::new(),
                });
            }
            (Some(b), None) => {
                removed += 1;
                entries.push(TaskDiffEntry {
                    task_id: tid.to_owned(),
                    kind: DiffKind::Removed,
                    base_action: Some(b.action_digest),
                    target_action: None,
                    base_output: Some(b.output_tree_digest),
                    target_output: None,
                    action_changes: Vec::new(),
                });
            }
            (Some(b), Some(t)) => {
                if b.action_digest != t.action_digest {
                    changed += 1;
                    let mut action_changes = Vec::new();
                    if let Some((store, c_root)) = cas_canon.as_ref() {
                        if let (Ok(old_a), Ok(new_a)) = (
                            store.get_action_verified(c_root, b.action_digest, limits),
                            store.get_action_verified(c_root, t.action_digest, limits),
                        ) {
                            action_changes = diff_decoded_action(&old_a, &new_a);
                        }
                    }
                    entries.push(TaskDiffEntry {
                        task_id: tid.to_owned(),
                        kind: DiffKind::ActionDigestChanged,
                        base_action: Some(b.action_digest),
                        target_action: Some(t.action_digest),
                        base_output: Some(b.output_tree_digest),
                        target_output: Some(t.output_tree_digest),
                        action_changes,
                    });
                } else if b.output_tree_digest != t.output_tree_digest {
                    changed += 1;
                    entries.push(TaskDiffEntry {
                        task_id: tid.to_owned(),
                        kind: DiffKind::OutputDigestChanged,
                        base_action: Some(b.action_digest),
                        target_action: Some(t.action_digest),
                        base_output: Some(b.output_tree_digest),
                        target_output: Some(t.output_tree_digest),
                        action_changes: Vec::new(),
                    });
                } else if b.status != t.status {
                    changed += 1;
                    entries.push(TaskDiffEntry {
                        task_id: tid.to_owned(),
                        kind: DiffKind::StatusChanged,
                        base_action: Some(b.action_digest),
                        target_action: Some(t.action_digest),
                        base_output: Some(b.output_tree_digest),
                        target_output: Some(t.output_tree_digest),
                        action_changes: Vec::new(),
                    });
                } else {
                    unchanged += 1;
                    entries.push(TaskDiffEntry {
                        task_id: tid.to_owned(),
                        kind: DiffKind::Unchanged,
                        base_action: Some(b.action_digest),
                        target_action: Some(t.action_digest),
                        base_output: Some(b.output_tree_digest),
                        target_output: Some(t.output_tree_digest),
                        action_changes: Vec::new(),
                    });
                }
            }
            (None, None) => {}
        }
    }

    Ok(TraceDiffReport {
        unchanged,
        changed,
        added,
        removed,
        tasks: entries,
    })
}
