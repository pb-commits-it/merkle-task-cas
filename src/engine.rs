use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::action::{
    ActionContext, ProducedOutput, copy_file_into_sandbox, execute_task_in_sandbox,
    materialize_outputs_to_workspace, snapshot_input_into_sandbox,
    snapshot_input_into_sandbox_fingerprinted, stage_cas_blob_by_copy,
};
use crate::cas::{CasState, CasStore};
use crate::dag;
use crate::error::{ErrorCode, MtcError};
use crate::fingerprint::{InputFileFingerprint, verify_workspace_inputs_unchanged};
use crate::gc::CasWriterLease;
use crate::limits::ResourceLimits;
use crate::manifest::{DEFAULT_CAS_REL, Manifest, TaskSpec, validate_manifest_cas_exclusion};
use crate::merkle::{
    ModeTag, Receipt, build_tree_hierarchy, compute_receipt_sha256, encode_action_preimage,
    hash_blob_streaming,
};
use crate::path::{
    RelPath, TempDirGuard, canonicalize_dir, ensure_parent_dirs_no_symlink, is_reserved_component,
    is_valid_tree_component_lexical, open_regular_jailed, resolve_cas_rel_within_workspace,
    verify_open_flags_self_test,
};
use crate::sha256::{Digest, Sha256};

/// Options controlling `run_dag`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct RunOptions {
    pub no_cache: bool,
    pub cas_only: bool,
    pub limits: ResourceLimits,
}

/// Predicted cache status for one task from `plan_dag`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlanStatus {
    CacheHit {
        action_digest: Digest,
        cached_output_tree: Digest,
    },
    DirtyDirect {
        action_digest: Digest,
    },
    DirtyTransitive {
        dirty_deps: Vec<String>,
    },
}

/// Actual execution status for one task from `run_dag`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunStatus {
    CacheHit,
    Executed,
}

/// Per-task entry returned by `plan_dag` in Kahn topological order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskPlanEntry {
    pub task_id: String,
    pub status: PlanStatus,
}

/// Per-task entry returned by `run_dag` in Kahn topological order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskRunEntry {
    pub task_id: String,
    pub status: RunStatus,
    pub input_tree_digest: Digest,
    pub action_digest: Digest,
    pub output_tree_digest: Digest,
    pub receipt_sha256: Digest,
}

/// Per-task verdict returned by `audit_hermetic`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuditVerdict {
    HermeticOk {
        action_digest: Digest,
        output_tree_digest: Digest,
    },
    UndeclaredInput {
        detail: String,
        clean_digest: Option<Digest>,
        full_digest: Option<Digest>,
    },
    NonDeterministic {
        run1_digest: Option<Digest>,
        run2_digest: Option<Digest>,
        differing_paths: Vec<RelPath>,
    },
    CasMismatch {
        cached_digest: Digest,
        audited_digest: Digest,
    },
    ActionFailed {
        pass1_code: ErrorCode,
        pass3_code: ErrorCode,
    },
    SkippedUpstreamFailed {
        failed_deps: Vec<String>,
    },
}

impl AuditVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::HermeticOk { .. } => "hermetic_ok",
            Self::UndeclaredInput { .. } => "undeclared_input",
            Self::NonDeterministic { .. } => "nondeterministic",
            Self::CasMismatch { .. } => "cas_mismatch",
            Self::ActionFailed { .. } => "action_failed",
            Self::SkippedUpstreamFailed { .. } => "skipped_upstream_failed",
        }
    }

    pub fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::HermeticOk { .. } | Self::SkippedUpstreamFailed { .. } => None,
            Self::UndeclaredInput { .. } => Some(ErrorCode::UndeclaredInput),
            Self::NonDeterministic { .. } => Some(ErrorCode::NonDeterministicAction),
            Self::CasMismatch { .. } => Some(ErrorCode::CasCorrupt),
            Self::ActionFailed { .. } => Some(ErrorCode::ActionFailed),
        }
    }

    pub fn pass1_code(&self) -> Option<ErrorCode> {
        match self {
            Self::ActionFailed { pass1_code, .. } => Some(*pass1_code),
            _ => None,
        }
    }

    pub fn detail(&self) -> String {
        match self {
            Self::HermeticOk {
                action_digest,
                output_tree_digest,
            } => format!(
                "hermetic_ok action={} output_tree={}",
                action_digest.to_hex(),
                output_tree_digest.to_hex()
            ),
            Self::UndeclaredInput { detail, .. } => detail.clone(),
            Self::NonDeterministic {
                run1_digest,
                run2_digest,
                differing_paths,
            } => {
                let paths: Vec<&str> = differing_paths.iter().map(RelPath::as_str).collect();
                format!(
                    "pass1={:?} pass2={:?} differing_paths=[{}]",
                    run1_digest.map(|d| d.to_hex()),
                    run2_digest.map(|d| d.to_hex()),
                    paths.join(",")
                )
            }
            Self::CasMismatch {
                cached_digest,
                audited_digest,
            } => format!(
                "cached output_tree {} != audited output_tree {}",
                cached_digest.to_hex(),
                audited_digest.to_hex()
            ),
            Self::ActionFailed {
                pass1_code,
                pass3_code,
            } => format!("pass1={pass1_code} pass3={pass3_code}"),
            Self::SkippedUpstreamFailed { failed_deps } => {
                format!(
                    "skipped due to failed upstream deps: {}",
                    failed_deps.join(",")
                )
            }
        }
    }
}

/// Abstract pass outcome used for the total 32-state audit classification function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuditPassOutcome {
    Ok {
        output_tree: Digest,
        leaf_blobs: BTreeMap<RelPath, (ModeTag, Digest)>,
    },
    Err(ErrorCode),
}

/// Pure, total 6-rule classification function over all $2^5 = 32$ pass outcome states.
///
/// Rules: (1) Pass 1 and Pass 2 disagree (one fails, or both succeed with different output trees) ->
/// `NonDeterministic`; (2-4) Pass 1/3 exit or tree mismatch -> `UndeclaredInput`;
/// (5) both Pass 1 & Pass 3 fail -> `ActionFailed`; (6) all 3 match -> `HermeticOk`.
pub fn classify_audit_passes(
    r1: &AuditPassOutcome,
    r2: &AuditPassOutcome,
    r3: &AuditPassOutcome,
    action_digest: Option<Digest>,
) -> AuditVerdict {
    match (r1, r2) {
        (
            AuditPassOutcome::Ok {
                output_tree: t1,
                leaf_blobs: b1,
            },
            AuditPassOutcome::Ok {
                output_tree: t2,
                leaf_blobs: b2,
            },
        ) => {
            if t1 != t2 {
                let mut diff = Vec::new();
                let mut all_keys: BTreeSet<&RelPath> = b1.keys().collect();
                all_keys.extend(b2.keys());
                for k in all_keys {
                    if b1.get(k) != b2.get(k) {
                        diff.push(k.clone());
                    }
                }
                return AuditVerdict::NonDeterministic {
                    run1_digest: Some(*t1),
                    run2_digest: Some(*t2),
                    differing_paths: diff,
                };
            }
        }
        (
            AuditPassOutcome::Ok {
                output_tree: t1, ..
            },
            AuditPassOutcome::Err(_),
        ) => {
            return AuditVerdict::NonDeterministic {
                run1_digest: Some(*t1),
                run2_digest: None,
                differing_paths: Vec::new(),
            };
        }
        (
            AuditPassOutcome::Err(_),
            AuditPassOutcome::Ok {
                output_tree: t2, ..
            },
        ) => {
            return AuditVerdict::NonDeterministic {
                run1_digest: None,
                run2_digest: Some(*t2),
                differing_paths: Vec::new(),
            };
        }
        (AuditPassOutcome::Err(_), AuditPassOutcome::Err(_)) => {}
    }

    // Here r1 and r2 agree (both Err, or both Ok with t1 == t2).
    match (r1, r3) {
        (
            AuditPassOutcome::Err(e1),
            AuditPassOutcome::Ok {
                output_tree: t3, ..
            },
        ) => AuditVerdict::UndeclaredInput {
            detail: format!(
                "Pass 1 failed ({e1}) while Pass 3 succeeded with output_tree {}",
                t3.to_hex()
            ),
            clean_digest: None,
            full_digest: Some(*t3),
        },
        (
            AuditPassOutcome::Ok {
                output_tree: t1, ..
            },
            AuditPassOutcome::Err(e3),
        ) => AuditVerdict::UndeclaredInput {
            detail: format!(
                "Pass 1 succeeded ({}) while Pass 3 failed ({e3}) under ambient workspace",
                t1.to_hex()
            ),
            clean_digest: Some(*t1),
            full_digest: None,
        },
        (
            AuditPassOutcome::Ok {
                output_tree: t1, ..
            },
            AuditPassOutcome::Ok {
                output_tree: t3, ..
            },
        ) if t1 != t3 => AuditVerdict::UndeclaredInput {
            detail: format!(
                "silent ambient-file drift: clean output_tree {} != full output_tree {}",
                t1.to_hex(),
                t3.to_hex()
            ),
            clean_digest: Some(*t1),
            full_digest: Some(*t3),
        },
        (AuditPassOutcome::Err(e1), AuditPassOutcome::Err(e3)) => AuditVerdict::ActionFailed {
            pass1_code: *e1,
            pass3_code: *e3,
        },
        (
            AuditPassOutcome::Ok {
                output_tree: t1, ..
            },
            AuditPassOutcome::Ok { .. },
        ) => AuditVerdict::HermeticOk {
            action_digest: action_digest.unwrap_or(Digest([0u8; 32])),
            output_tree_digest: *t1,
        },
    }
}

/// Computes the exact incremental build plan without mutating disk or CAS.
pub fn plan_dag(
    workspace: &Path,
    cas: &CasStore,
    manifest: &Manifest,
    limits: &ResourceLimits,
) -> Result<Vec<TaskPlanEntry>, MtcError> {
    plan_dag_inner(workspace, cas, manifest, limits, true)
}

/// Fault-injection variant (`mutants` feature) of `plan_dag`: skips `.blob` SHA-256 verification on cache hit.
#[cfg(feature = "mutants")]
#[doc(hidden)]
pub fn plan_dag_mutant_no_verify_on_read(
    workspace: &Path,
    cas: &CasStore,
    manifest: &Manifest,
    limits: &ResourceLimits,
) -> Result<Vec<TaskPlanEntry>, MtcError> {
    plan_dag_inner(workspace, cas, manifest, limits, false)
}

fn plan_dag_inner(
    workspace: &Path,
    cas: &CasStore,
    manifest: &Manifest,
    limits: &ResourceLimits,
    verify_blobs_on_read: bool,
) -> Result<Vec<TaskPlanEntry>, MtcError> {
    verify_open_flags_self_test()?;
    let ws_canon = canonicalize_dir(workspace)?;
    if let Some(cas_rel) = resolve_cas_rel_within_workspace(&ws_canon, cas.root())? {
        validate_manifest_cas_exclusion(manifest, &cas_rel)?;
    }

    let cas_canon = match cas.check_version_readonly()? {
        CasState::Uninitialized => None,
        CasState::Initialized(c) => Some(c),
    };

    let order = dag::topo_sort_lex(manifest)?;
    let tasks_by_id: BTreeMap<&str, &TaskSpec> =
        manifest.tasks.iter().map(|t| (t.id.as_str(), t)).collect();

    let mut cached_out_trees: BTreeMap<String, Digest> = BTreeMap::new();
    let mut entries = Vec::with_capacity(order.len());

    for tid in order {
        let task = *tasks_by_id.get(tid.as_str()).ok_or_else(|| {
            MtcError::new(ErrorCode::Io, format!("missing task {tid:?} in manifest"))
        })?;

        let mut dirty_deps: Vec<String> = task
            .deps
            .iter()
            .filter(|d| !cached_out_trees.contains_key(d.as_str()))
            .cloned()
            .collect();
        if !dirty_deps.is_empty() {
            dirty_deps.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            entries.push(TaskPlanEntry {
                task_id: tid,
                status: PlanStatus::DirtyTransitive { dirty_deps },
            });
            continue;
        }

        let input_tree_digest = hash_workspace_inputs(&ws_canon, &task.inputs, limits)?;
        let mut dep_digests = BTreeMap::new();
        for dep in &task.deps {
            if let Some(&dt) = cached_out_trees.get(dep.as_str()) {
                dep_digests.insert(dep.clone(), dt);
            }
        }
        let preimage = encode_action_preimage(
            &task.id,
            &task.argv,
            &task.env,
            input_tree_digest,
            &dep_digests,
            &task.outputs,
            limits,
        )?;
        let action_digest = Sha256::digest(&preimage);

        let is_hit = match cas_canon.as_ref() {
            Some(c_root) => cas.has_receipt(c_root, action_digest)?,
            None => false,
        };
        if let (true, Some(c_root)) = (is_hit, cas_canon.as_ref()) {
            let receipt = if verify_blobs_on_read {
                cas.verify_cache_hit(c_root, action_digest, &task.outputs, limits)?
                    .0
            } else {
                #[cfg(feature = "mutants")]
                {
                    cas.load_cache_hit_mutant_no_blob_verify(
                        c_root,
                        action_digest,
                        &task.outputs,
                        limits,
                    )?
                    .0
                }
                #[cfg(not(feature = "mutants"))]
                {
                    cas.verify_cache_hit(c_root, action_digest, &task.outputs, limits)?
                        .0
                }
            };
            cached_out_trees.insert(tid.clone(), receipt.output_tree_digest);
            entries.push(TaskPlanEntry {
                task_id: tid,
                status: PlanStatus::CacheHit {
                    action_digest,
                    cached_output_tree: receipt.output_tree_digest,
                },
            });
        } else {
            entries.push(TaskPlanEntry {
                task_id: tid,
                status: PlanStatus::DirtyDirect { action_digest },
            });
        }
    }

    Ok(entries)
}

/// Executes the DAG in Kahn lexicographical order with single-read input snapshots, mandatory
/// verify-on-read cache hits, `MAX_ACTION_BYTES` enforcement, dedicated sandboxes,
/// copy-only sandbox staging, and atomic CAS children-before-parents commits.
pub fn run_dag(
    workspace: &Path,
    cas: &CasStore,
    manifest: &Manifest,
    opts: RunOptions,
) -> Result<Vec<TaskRunEntry>, MtcError> {
    run_dag_inner(workspace, cas, manifest, opts, false, true, false, |_| {})
}

/// Executes the DAG identically to `run_dag`, plus verifies after each executed task (and before
/// any CAS commit for that task) that no declared workspace input was modified or removed externally
/// during execution (`ERR_INPUT_MODIFIED_DURING_RUN`, exit `1`).
pub fn run_dag_checked_inputs(
    workspace: &Path,
    cas: &CasStore,
    manifest: &Manifest,
    opts: RunOptions,
) -> Result<Vec<TaskRunEntry>, MtcError> {
    run_dag_checked_inputs_with_hook(workspace, cas, manifest, opts, |_| {})
}

/// Executes the DAG with post-execution workspace-drift verification, invoking `after_task_exec`
/// with each executed task ID immediately after sandbox execution and prior to input-stability
/// verification and CAS commits.
pub fn run_dag_checked_inputs_with_hook<F: FnMut(&str)>(
    workspace: &Path,
    cas: &CasStore,
    manifest: &Manifest,
    opts: RunOptions,
    after_task_exec: F,
) -> Result<Vec<TaskRunEntry>, MtcError> {
    run_dag_inner(
        workspace,
        cas,
        manifest,
        opts,
        false,
        true,
        true,
        after_task_exec,
    )
}

/// Fault-injection variant (`mutants` feature) of `run_dag`: encodes `dep_output_digests` as `U32(0)` in `preimage_action`.
#[cfg(feature = "mutants")]
#[doc(hidden)]
pub fn run_dag_mutant_zero_deps(
    workspace: &Path,
    cas: &CasStore,
    manifest: &Manifest,
    opts: RunOptions,
) -> Result<Vec<TaskRunEntry>, MtcError> {
    run_dag_inner(workspace, cas, manifest, opts, true, true, false, |_| {})
}

/// Fault-injection variant (`mutants` feature) of `run_dag`: skips `.blob` SHA-256 verification on cache hit.
#[cfg(feature = "mutants")]
#[doc(hidden)]
pub fn run_dag_mutant_no_verify_on_read(
    workspace: &Path,
    cas: &CasStore,
    manifest: &Manifest,
    opts: RunOptions,
) -> Result<Vec<TaskRunEntry>, MtcError> {
    run_dag_inner(workspace, cas, manifest, opts, false, false, false, |_| {})
}

#[allow(clippy::too_many_arguments)]
fn run_dag_inner<F: FnMut(&str)>(
    workspace: &Path,
    cas: &CasStore,
    manifest: &Manifest,
    opts: RunOptions,
    mutant_zero_deps: bool,
    verify_blobs_on_read: bool,
    verify_inputs: bool,
    mut after_task_exec: F,
) -> Result<Vec<TaskRunEntry>, MtcError> {
    verify_open_flags_self_test()?;
    let ws_canon = canonicalize_dir(workspace)?;
    if let Some(cas_rel) = resolve_cas_rel_within_workspace(&ws_canon, cas.root())? {
        validate_manifest_cas_exclusion(manifest, &cas_rel)?;
    }

    let lease = CasWriterLease::acquire(cas, &opts.limits)?;
    let cas_canon = lease.canon_root().to_path_buf();
    let writer = cas.writer(&lease);
    let sandbox_parent = cas.sandbox_dir(&opts.limits)?;

    let order = dag::topo_sort_lex(manifest)?;
    let tasks_by_id: BTreeMap<&str, &TaskSpec> =
        manifest.tasks.iter().map(|t| (t.id.as_str(), t)).collect();

    let mut dep_trees: BTreeMap<String, Digest> = BTreeMap::new();
    let mut dep_leaves: BTreeMap<String, BTreeMap<RelPath, (ModeTag, Digest)>> = BTreeMap::new();
    let mut results = Vec::with_capacity(order.len());

    for tid in order {
        let task = *tasks_by_id.get(tid.as_str()).ok_or_else(|| {
            MtcError::new(ErrorCode::Io, format!("missing task {tid:?} in manifest"))
        })?;

        // Single-read hash-what-you-stage: create private 0o700 sandbox in <cas>/sandboxes/.
        let sandbox = TempDirGuard::create_in(&sandbox_parent, "run")?;
        let mut input_map: BTreeMap<RelPath, (ModeTag, Digest)> = BTreeMap::new();
        let mut input_fingerprints: Vec<InputFileFingerprint> =
            Vec::with_capacity(task.inputs.len());
        let mut staged_paths: BTreeSet<RelPath> = BTreeSet::new();

        for rel in &task.inputs {
            let fp = snapshot_input_into_sandbox_fingerprinted(
                &ws_canon,
                sandbox.path(),
                rel,
                &opts.limits,
            )?;
            input_map.insert(rel.clone(), (fp.mode_tag, fp.blob_digest));
            input_fingerprints.push(fp);
            staged_paths.insert(rel.clone());
        }
        let input_tree_digest = build_tree_hierarchy(&input_map, &opts.limits)?.root_digest;

        let mut dep_digests = BTreeMap::new();
        for dep in &task.deps {
            let &dt = dep_trees.get(dep.as_str()).ok_or_else(|| {
                MtcError::new(
                    ErrorCode::Io,
                    format!("missing upstream digest for {dep:?}"),
                )
            })?;
            dep_digests.insert(dep.clone(), dt);
        }

        let preimage = if mutant_zero_deps {
            #[cfg(feature = "mutants")]
            {
                crate::merkle::encode_action_preimage_mutant_zero_deps(
                    &task.id,
                    &task.argv,
                    &task.env,
                    input_tree_digest,
                    &task.outputs,
                    &opts.limits,
                )?
            }
            #[cfg(not(feature = "mutants"))]
            {
                encode_action_preimage(
                    &task.id,
                    &task.argv,
                    &task.env,
                    input_tree_digest,
                    &dep_digests,
                    &task.outputs,
                    &opts.limits,
                )?
            }
        } else {
            encode_action_preimage(
                &task.id,
                &task.argv,
                &task.env,
                input_tree_digest,
                &dep_digests,
                &task.outputs,
                &opts.limits,
            )?
        };
        let action_digest = Sha256::digest(&preimage);

        if !opts.no_cache && cas.has_receipt(&cas_canon, action_digest)? {
            let (receipt, leaves) = if verify_blobs_on_read {
                cas.verify_cache_hit(&cas_canon, action_digest, &task.outputs, &opts.limits)?
            } else {
                #[cfg(feature = "mutants")]
                {
                    cas.load_cache_hit_mutant_no_blob_verify(
                        &cas_canon,
                        action_digest,
                        &task.outputs,
                        &opts.limits,
                    )?
                }
                #[cfg(not(feature = "mutants"))]
                {
                    cas.verify_cache_hit(&cas_canon, action_digest, &task.outputs, &opts.limits)?
                }
            };
            drop(sandbox);

            if !opts.cas_only {
                if verify_blobs_on_read {
                    materialize_outputs_to_workspace(
                        &ws_canon,
                        cas,
                        &cas_canon,
                        &leaves,
                        &opts.limits,
                    )?;
                } else {
                    #[cfg(feature = "mutants")]
                    {
                        crate::action::materialize_outputs_to_workspace_mutant_unverified(
                            &ws_canon,
                            cas,
                            &cas_canon,
                            &leaves,
                            &opts.limits,
                        )?;
                    }
                    #[cfg(not(feature = "mutants"))]
                    {
                        materialize_outputs_to_workspace(
                            &ws_canon,
                            cas,
                            &cas_canon,
                            &leaves,
                            &opts.limits,
                        )?;
                    }
                }
            }

            dep_trees.insert(tid.clone(), receipt.output_tree_digest);
            dep_leaves.insert(tid.clone(), leaves);
            results.push(TaskRunEntry {
                task_id: tid,
                status: RunStatus::CacheHit,
                input_tree_digest,
                action_digest,
                output_tree_digest: receipt.output_tree_digest,
                receipt_sha256: receipt.receipt_sha256,
            });
            continue;
        }

        // Cache miss or --no-cache: stage direct deps outputs strictly by copy.
        for dep in &task.deps {
            let leaves = dep_leaves.get(dep.as_str()).ok_or_else(|| {
                MtcError::new(ErrorCode::Io, format!("missing dep outputs for {dep:?}"))
            })?;
            for (rel, &(mode_tag, blob_digest)) in leaves {
                if verify_blobs_on_read {
                    let _ = stage_cas_blob_by_copy(
                        cas,
                        &cas_canon,
                        sandbox.path(),
                        rel,
                        mode_tag,
                        blob_digest,
                        &opts.limits,
                    )?;
                } else {
                    #[cfg(feature = "mutants")]
                    {
                        let _ = crate::action::stage_cas_blob_by_copy_mutant_unverified(
                            cas,
                            &cas_canon,
                            sandbox.path(),
                            rel,
                            mode_tag,
                            blob_digest,
                            &opts.limits,
                        )?;
                    }
                    #[cfg(not(feature = "mutants"))]
                    {
                        let _ = stage_cas_blob_by_copy(
                            cas,
                            &cas_canon,
                            sandbox.path(),
                            rel,
                            mode_tag,
                            blob_digest,
                            &opts.limits,
                        )?;
                    }
                }
                staged_paths.insert(rel.clone());
            }
        }

        let ctx = ActionContext {
            sandbox_root: sandbox.path().to_path_buf(),
            env: task.env.clone(),
            run_nonce: 1,
            limits: opts.limits.clone(),
        };
        let produced = execute_task_in_sandbox(task, &ctx, &staged_paths)?;

        after_task_exec(&task.id);
        if verify_inputs {
            verify_workspace_inputs_unchanged(&ws_canon, &input_fingerprints, &opts.limits)?;
        }

        // Commit to CAS in strict children-before-parents order:
        // (a) all output .blobs -> (b) bottom-up .trees -> (c) .action -> (d) .receipt.
        let mut out_listing: BTreeMap<RelPath, (ModeTag, Digest)> = BTreeMap::new();
        let mut total_out_bytes: u64 = 0;
        for (rel, prod) in &produced {
            writer.put_blob_from_file(
                prod.blob_digest,
                &prod.sandbox_path,
                prod.byte_len,
                &opts.limits,
            )?;
            out_listing.insert(rel.clone(), (prod.mode_tag, prod.blob_digest));
            total_out_bytes = total_out_bytes.saturating_add(prod.byte_len);
        }

        let built = build_tree_hierarchy(&out_listing, &opts.limits)?;
        let output_tree_digest = built.root_digest;
        for (td, tbytes) in &built.objects {
            writer.put_tree(*td, tbytes, &opts.limits)?;
        }

        writer.put_action(action_digest, &preimage, &opts.limits)?;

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
        writer.put_receipt(&receipt, &opts.limits)?;
        drop(sandbox);

        if !opts.cas_only {
            materialize_outputs_to_workspace(
                &ws_canon,
                cas,
                &cas_canon,
                &out_listing,
                &opts.limits,
            )?;
        }

        dep_trees.insert(tid.clone(), output_tree_digest);
        dep_leaves.insert(tid.clone(), out_listing);
        results.push(TaskRunEntry {
            task_id: tid,
            status: RunStatus::Executed,
            input_tree_digest,
            action_digest,
            output_tree_digest,
            receipt_sha256,
        });
    }

    Ok(results)
}

struct Pass1Saved {
    output_tree: Digest,
    files: BTreeMap<RelPath, (ModeTag, Digest, PathBuf)>,
}

/// Three-pass hermeticity & non-determinism auditor (excluding `.git`, `.hg`, and active in-workspace `--cas` from the ambient workspace mirror).
pub fn audit_hermetic(
    workspace: &Path,
    cas: Option<&CasStore>,
    manifest: &Manifest,
    limits: &ResourceLimits,
) -> Result<Vec<(String, AuditVerdict)>, MtcError> {
    verify_open_flags_self_test()?;
    let ws_canon = canonicalize_dir(workspace)?;

    // External --cas exclusion: match static manifest validation identically (do NOT exclude `.mtc-cas`
    // when an external `--cas` outside `--workspace` is supplied).
    let cas_rel_exclude: Option<String> = match cas {
        Some(c) => {
            let cr = resolve_cas_rel_within_workspace(&ws_canon, c.root())?;
            if let Some(ref rel) = cr {
                validate_manifest_cas_exclusion(manifest, rel)?;
            }
            cr
        }
        None => Some(DEFAULT_CAS_REL.to_owned()),
    };
    let mut cas_canon_opt: Option<PathBuf> = None;
    let mut sandbox_parent = std::env::temp_dir();

    if let Some(c) = cas {
        match c.check_version_readonly()? {
            CasState::Uninitialized => {}
            CasState::Initialized(canon) => {
                if let Some(sb) = c.existing_sandbox_dir()? {
                    sandbox_parent = sb;
                }
                cas_canon_opt = Some(canon);
            }
        }
    }

    let order = dag::topo_sort_lex(manifest)?;
    let tasks_by_id: BTreeMap<&str, &TaskSpec> =
        manifest.tasks.iter().map(|t| (t.id.as_str(), t)).collect();

    let all_declared_outputs: BTreeSet<String> = manifest
        .tasks
        .iter()
        .flat_map(|t| t.outputs.iter().map(RelPath::folded))
        .collect();

    let audit_root = TempDirGuard::create_in(&sandbox_parent, "audit")?;
    let base_mirror_dir =
        ensure_parent_dirs_no_symlink(audit_root.path(), &["base-mirror"], 0o700)?;
    let pass1_store_dir = ensure_parent_dirs_no_symlink(audit_root.path(), &["pass1"], 0o700)?;

    let mut audit_total_bytes: u64 = 0;
    let mirror_entries = build_base_workspace_mirror(
        &ws_canon,
        &base_mirror_dir,
        cas_rel_exclude.as_deref(),
        &all_declared_outputs,
        limits,
        &mut audit_total_bytes,
    )?;

    let mut pass1_saved: BTreeMap<String, Pass1Saved> = BTreeMap::new();
    let mut verdicts: Vec<(String, AuditVerdict)> = Vec::with_capacity(order.len());

    for (task_idx, tid) in order.into_iter().enumerate() {
        let task = *tasks_by_id.get(tid.as_str()).ok_or_else(|| {
            MtcError::new(ErrorCode::Io, format!("missing task {tid:?} in manifest"))
        })?;

        let mut failed_deps: Vec<String> = task
            .deps
            .iter()
            .filter(|d| !pass1_saved.contains_key(d.as_str()))
            .cloned()
            .collect();
        if !failed_deps.is_empty() {
            failed_deps.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            verdicts.push((tid, AuditVerdict::SkippedUpstreamFailed { failed_deps }));
            continue;
        }

        // Single-read snapshot of declared inputs for this task (shared identically by Pass 1 & 2).
        let snap_dir = TempDirGuard::create_in(audit_root.path(), "snap")?;
        let mut input_tree_map: BTreeMap<RelPath, (ModeTag, Digest)> = BTreeMap::new();
        let mut snapped_inputs: BTreeMap<RelPath, (ModeTag, PathBuf)> = BTreeMap::new();
        let mut input_missing_err: Option<ErrorCode> = None;

        for rel in &task.inputs {
            match snapshot_input_into_sandbox(&ws_canon, snap_dir.path(), rel, limits) {
                Ok((mode_tag, blob_digest, len)) => {
                    charge_audit_bytes(&mut audit_total_bytes, len, limits)?;
                    let mut p = snap_dir.path().to_path_buf();
                    for comp in rel.components() {
                        p.push(comp);
                    }
                    input_tree_map.insert(rel.clone(), (mode_tag, blob_digest));
                    snapped_inputs.insert(rel.clone(), (mode_tag, p));
                }
                Err(e) if e.code == ErrorCode::InputNotFound => {
                    input_missing_err = Some(ErrorCode::InputNotFound);
                    break;
                }
                Err(e) => return Err(e),
            }
        }

        let input_tree_digest = if input_missing_err.is_none() {
            Some(build_tree_hierarchy(&input_tree_map, limits)?.root_digest)
        } else {
            None
        };

        // Pass 1 (isolated, run_nonce = 1)
        let r1_dir = TempDirGuard::create_in(audit_root.path(), "r1")?;
        let (res1, pass1_produced) = if let Some(code) = input_missing_err {
            (AuditPassOutcome::Err(code), None)
        } else {
            let mut staged = BTreeSet::new();
            stage_snapshot_and_direct_deps(
                &snapped_inputs,
                &task.deps,
                &pass1_saved,
                r1_dir.path(),
                limits,
                &mut audit_total_bytes,
                &mut staged,
            )?;
            run_audit_pass(task, r1_dir.path(), 1, &staged, limits)?
        };

        // Save Pass-1 outputs if Pass 1 succeeded (before r1_dir drops).
        if let (AuditPassOutcome::Ok { output_tree, .. }, Some(produced)) = (&res1, pass1_produced)
        {
            let task_p1_dir =
                ensure_parent_dirs_no_symlink(&pass1_store_dir, &[&format!("t{task_idx}")], 0o700)?;
            let mut saved_files = BTreeMap::new();
            for (rel, prod) in produced {
                let len = copy_file_into_sandbox(
                    &prod.sandbox_path,
                    &task_p1_dir,
                    &rel,
                    prod.mode_tag,
                    limits,
                )?;
                charge_audit_bytes(&mut audit_total_bytes, len, limits)?;
                let mut saved_path = task_p1_dir.clone();
                for comp in rel.components() {
                    saved_path.push(comp);
                }
                saved_files.insert(rel, (prod.mode_tag, prod.blob_digest, saved_path));
            }
            pass1_saved.insert(
                tid.clone(),
                Pass1Saved {
                    output_tree: *output_tree,
                    files: saved_files,
                },
            );
        }
        drop(r1_dir);

        // Pass 2 (isolated, run_nonce = 2)
        let r2_dir = TempDirGuard::create_in(audit_root.path(), "r2")?;
        let res2 = if let Some(code) = input_missing_err {
            AuditPassOutcome::Err(code)
        } else {
            let mut staged = BTreeSet::new();
            stage_snapshot_and_direct_deps(
                &snapped_inputs,
                &task.deps,
                &pass1_saved,
                r2_dir.path(),
                limits,
                &mut audit_total_bytes,
                &mut staged,
            )?;
            run_audit_pass(task, r2_dir.path(), 2, &staged, limits)?.0
        };
        drop(r2_dir);

        // Pass 3 (base workspace mirror + ALL prior tasks' Pass-1 outputs, run_nonce = 1)
        let r3_dir = TempDirGuard::create_in(audit_root.path(), "full")?;
        let mut staged3 = BTreeSet::new();
        for (rel, &(mode_tag, byte_len)) in &mirror_entries {
            let mut mirror_src = base_mirror_dir.clone();
            for comp in rel.components() {
                mirror_src.push(comp);
            }
            let comps: Vec<&str> = rel.components().collect();
            let dst_parent =
                ensure_parent_dirs_no_symlink(r3_dir.path(), &comps[..comps.len() - 1], 0o700)?;
            let dst_path = dst_parent.join(comps[comps.len() - 1]);
            // Private hard link into the private base mirror copy (never into live workspace or CAS);
            // fall back to bounded copy if hard link is unavailable.
            if fs::hard_link(&mirror_src, &dst_path).is_err() {
                let copied =
                    copy_file_into_sandbox(&mirror_src, r3_dir.path(), rel, mode_tag, limits)?;
                charge_audit_bytes(&mut audit_total_bytes, copied, limits)?;
            } else {
                let _ = byte_len;
            }
            staged3.insert(rel.clone());
        }
        // Overlay ALL prior tasks' Pass-1 outputs (except current task itself!).
        for (prior_id, saved) in &pass1_saved {
            if prior_id == &tid {
                continue;
            }
            for (rel, &(mode_tag, _, ref saved_path)) in &saved.files {
                let copied =
                    copy_file_into_sandbox(saved_path, r3_dir.path(), rel, mode_tag, limits)?;
                charge_audit_bytes(&mut audit_total_bytes, copied, limits)?;
                staged3.insert(rel.clone());
            }
        }
        let res3 = run_audit_pass(task, r3_dir.path(), 1, &staged3, limits)?.0;
        drop(r3_dir);
        drop(snap_dir);

        let action_digest_opt = if let Some(in_tree) = input_tree_digest {
            let mut dep_digests = BTreeMap::new();
            for dep in &task.deps {
                if let Some(saved) = pass1_saved.get(dep.as_str()) {
                    dep_digests.insert(dep.clone(), saved.output_tree);
                }
            }
            let preimage = encode_action_preimage(
                &task.id,
                &task.argv,
                &task.env,
                in_tree,
                &dep_digests,
                &task.outputs,
                limits,
            )?;
            Some(Sha256::digest(&preimage))
        } else {
            None
        };

        let mut verdict = classify_audit_passes(&res1, &res2, &res3, action_digest_opt);

        // Rule 6 optional CAS verify-on-read consistency check.
        if let AuditVerdict::HermeticOk {
            action_digest,
            output_tree_digest,
        } = verdict
        {
            if let (Some(c), Some(c_root)) = (cas, cas_canon_opt.as_ref()) {
                if c.has_receipt(c_root, action_digest)? {
                    match c.verify_cache_hit(c_root, action_digest, &task.outputs, limits) {
                        Ok((receipt, _)) => {
                            if receipt.output_tree_digest != output_tree_digest {
                                verdict = AuditVerdict::CasMismatch {
                                    cached_digest: receipt.output_tree_digest,
                                    audited_digest: output_tree_digest,
                                };
                            }
                        }
                        Err(e) if e.code == ErrorCode::CasCorrupt => {
                            verdict = AuditVerdict::CasMismatch {
                                cached_digest: Digest([0u8; 32]),
                                audited_digest: output_tree_digest,
                            };
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
        }

        verdicts.push((tid, verdict));
    }

    Ok(verdicts)
}

/// Fault-injection variant (`mutants` feature): runs every task once in a single shared mirror of the live workspace,
/// failing to detect undeclared inputs, grandparent outputs, or non-determinism.
#[cfg(feature = "mutants")]
#[doc(hidden)]
pub fn audit_hermetic_mutant_single_pass_in_workspace(
    workspace: &Path,
    manifest: &Manifest,
    limits: &ResourceLimits,
) -> Result<Vec<(String, AuditVerdict)>, MtcError> {
    verify_open_flags_self_test()?;
    let ws_canon = canonicalize_dir(workspace)?;
    let order = dag::topo_sort_lex(manifest)?;
    let tasks_by_id: BTreeMap<&str, &TaskSpec> =
        manifest.tasks.iter().map(|t| (t.id.as_str(), t)).collect();

    let all_declared_outputs: BTreeSet<String> = manifest
        .tasks
        .iter()
        .flat_map(|t| t.outputs.iter().map(RelPath::folded))
        .collect();

    let sandbox = TempDirGuard::create_in(&std::env::temp_dir(), "audit-mutant-single-pass")?;
    let mut total_bytes = 0u64;
    let mirror = build_base_workspace_mirror(
        &ws_canon,
        sandbox.path(),
        Some(DEFAULT_CAS_REL),
        &all_declared_outputs,
        limits,
        &mut total_bytes,
    )?;
    let mut staged: BTreeSet<RelPath> = mirror.keys().cloned().collect();
    let mut verdicts = Vec::new();

    for tid in order {
        let task = *tasks_by_id
            .get(tid.as_str())
            .ok_or_else(|| MtcError::new(ErrorCode::Io, "missing task"))?;
        let ctx = ActionContext {
            sandbox_root: sandbox.path().to_path_buf(),
            env: task.env.clone(),
            run_nonce: 1,
            limits: limits.clone(),
        };
        match execute_task_in_sandbox(task, &ctx, &staged) {
            Ok(produced) => {
                let mut listing = BTreeMap::new();
                for (rel, prod) in produced {
                    listing.insert(rel.clone(), (prod.mode_tag, prod.blob_digest));
                    staged.insert(rel);
                }
                let out_tree = build_tree_hierarchy(&listing, limits)?.root_digest;
                verdicts.push((
                    tid,
                    AuditVerdict::HermeticOk {
                        action_digest: Digest([0u8; 32]),
                        output_tree_digest: out_tree,
                    },
                ));
            }
            Err(e) => {
                verdicts.push((
                    tid,
                    AuditVerdict::ActionFailed {
                        pass1_code: e.code,
                        pass3_code: e.code,
                    },
                ));
            }
        }
    }
    Ok(verdicts)
}

#[allow(clippy::too_many_arguments)]
fn stage_snapshot_and_direct_deps(
    snapped_inputs: &BTreeMap<RelPath, (ModeTag, PathBuf)>,
    deps: &[String],
    pass1_saved: &BTreeMap<String, Pass1Saved>,
    sandbox_root: &Path,
    limits: &ResourceLimits,
    audit_total_bytes: &mut u64,
    staged: &mut BTreeSet<RelPath>,
) -> Result<(), MtcError> {
    for (rel, &(mode_tag, ref src_path)) in snapped_inputs {
        let len = copy_file_into_sandbox(src_path, sandbox_root, rel, mode_tag, limits)?;
        charge_audit_bytes(audit_total_bytes, len, limits)?;
        staged.insert(rel.clone());
    }
    for dep in deps {
        if let Some(saved) = pass1_saved.get(dep.as_str()) {
            for (rel, &(mode_tag, _, ref src_path)) in &saved.files {
                let len = copy_file_into_sandbox(src_path, sandbox_root, rel, mode_tag, limits)?;
                charge_audit_bytes(audit_total_bytes, len, limits)?;
                staged.insert(rel.clone());
            }
        }
    }
    Ok(())
}

fn run_audit_pass(
    task: &TaskSpec,
    sandbox_root: &Path,
    run_nonce: u64,
    staged: &BTreeSet<RelPath>,
    limits: &ResourceLimits,
) -> Result<(AuditPassOutcome, Option<BTreeMap<RelPath, ProducedOutput>>), MtcError> {
    let ctx = ActionContext {
        sandbox_root: sandbox_root.to_path_buf(),
        env: task.env.clone(),
        run_nonce,
        limits: limits.clone(),
    };
    match execute_task_in_sandbox(task, &ctx, staged) {
        Ok(produced) => {
            let mut listing = BTreeMap::new();
            for (rel, prod) in &produced {
                listing.insert(rel.clone(), (prod.mode_tag, prod.blob_digest));
            }
            let output_tree = build_tree_hierarchy(&listing, limits)?.root_digest;
            Ok((
                AuditPassOutcome::Ok {
                    output_tree,
                    leaf_blobs: listing,
                },
                Some(produced),
            ))
        }
        Err(e) if is_domain_action_error(e.code) => Ok((AuditPassOutcome::Err(e.code), None)),
        Err(e) => Err(e),
    }
}

fn is_domain_action_error(code: ErrorCode) -> bool {
    matches!(
        code,
        ErrorCode::InputNotFound
            | ErrorCode::MissingEnv
            | ErrorCode::ActionFailed
            | ErrorCode::MissingOutput
            | ErrorCode::UndeclaredOutput
    )
}

fn hash_workspace_inputs(
    ws_canon: &Path,
    inputs: &[RelPath],
    limits: &ResourceLimits,
) -> Result<Digest, MtcError> {
    let mut map: BTreeMap<RelPath, (ModeTag, Digest)> = BTreeMap::new();
    for rel in inputs {
        let (mut file, fmeta, mode_tag) = open_regular_jailed(ws_canon, rel)?;
        let (digest, _) = hash_blob_streaming::<File, std::io::Sink>(
            &mut file,
            fmeta.len(),
            limits.max_file_bytes,
            ErrorCode::ResourceLimit,
            ErrorCode::Io,
            None,
        )?;
        map.insert(rel.clone(), (mode_tag, digest));
    }
    Ok(build_tree_hierarchy(&map, limits)?.root_digest)
}

fn build_base_workspace_mirror(
    ws_canon: &Path,
    mirror_root: &Path,
    cas_rel: Option<&str>,
    declared_outputs_folded: &BTreeSet<String>,
    limits: &ResourceLimits,
    audit_total_bytes: &mut u64,
) -> Result<BTreeMap<RelPath, (ModeTag, u64)>, MtcError> {
    let mut mirrored: BTreeMap<RelPath, (ModeTag, u64)> = BTreeMap::new();
    let mut scan_files: usize = 0;
    let mut scan_bytes: u64 = 0;

    let mut stack: Vec<(PathBuf, String, usize)> = vec![(ws_canon.to_path_buf(), String::new(), 0)];

    while let Some((dir, prefix, depth)) = stack.pop() {
        let mut entries: Vec<fs::DirEntry> = Vec::new();
        for entry in fs::read_dir(&dir)
            .map_err(|e| MtcError::new(ErrorCode::Io, format!("read_dir workspace failed: {e}")))?
        {
            entries.push(
                entry.map_err(|e| MtcError::new(ErrorCode::Io, format!("read_dir failed: {e}")))?,
            );
        }
        entries.sort_by_key(|a| a.file_name());

        for entry in entries.into_iter().rev() {
            let os_name = entry.file_name();
            let Some(name_str) = os_name.to_str() else {
                // Non-UTF-8 ambient filename is unreachable by printable-ASCII RelPath built-ins.
                continue;
            };
            if !is_valid_tree_component_lexical(name_str) {
                // Unreachable non-ASCII / non-RelPath ambient filename.
                continue;
            }
            // Exclude .git and .hg case-insensitively (Rule 4).
            if is_reserved_component(name_str) {
                continue;
            }

            let rel_str = if prefix.is_empty() {
                name_str.to_owned()
            } else {
                format!("{prefix}/{name_str}")
            };

            if depth + 1 > limits.max_path_depth {
                continue;
            }

            let Ok(rel) = RelPath::parse_lexical_with_limits(&rel_str, limits) else {
                continue;
            };
            if let Some(cr) = cas_rel {
                if rel.is_in_cas(cr) {
                    continue;
                }
            }
            let folded = rel.folded();
            if declared_outputs_folded.contains(&folded) {
                continue;
            }

            let path = entry.path();
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| MtcError::new(ErrorCode::Io, format!("lstat failed: {e}")))?;
            if meta.file_type().is_symlink() {
                return Err(MtcError::new(
                    ErrorCode::SymlinkForbidden,
                    format!("symlink forbidden in workspace scan: {rel_str}"),
                ));
            }
            if meta.file_type().is_dir() {
                stack.push((path, rel_str, depth + 1));
            } else if meta.file_type().is_file() {
                scan_files = scan_files.saturating_add(1);
                if scan_files > limits.max_workspace_scan_files {
                    return Err(MtcError::new(
                        ErrorCode::ResourceLimit,
                        format!(
                            "workspace scan exceeded MAX_WORKSPACE_SCAN_FILES ({})",
                            limits.max_workspace_scan_files
                        ),
                    ));
                }
                let (mut src, fmeta, mode_tag) = open_regular_jailed(ws_canon, &rel)?;
                scan_bytes = scan_bytes.saturating_add(fmeta.len());
                if scan_bytes > limits.max_workspace_scan_bytes {
                    return Err(MtcError::new(
                        ErrorCode::ResourceLimit,
                        format!(
                            "workspace scan exceeded MAX_WORKSPACE_SCAN_BYTES ({})",
                            limits.max_workspace_scan_bytes
                        ),
                    ));
                }
                charge_audit_bytes(audit_total_bytes, fmeta.len(), limits)?;

                let comps: Vec<&str> = rel.components().collect();
                let dst_parent =
                    ensure_parent_dirs_no_symlink(mirror_root, &comps[..comps.len() - 1], 0o700)?;
                let dst_path = dst_parent.join(comps[comps.len() - 1]);
                let mut dst = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&dst_path)
                    .map_err(|e| {
                        MtcError::new(
                            ErrorCode::Io,
                            format!("failed writing base mirror {}: {e}", dst_path.display()),
                        )
                    })?;
                let (_, copied) = hash_blob_streaming(
                    &mut src,
                    fmeta.len(),
                    limits.max_file_bytes,
                    ErrorCode::ResourceLimit,
                    ErrorCode::Io,
                    Some(&mut dst),
                )?;
                dst.flush()
                    .map_err(|e| MtcError::new(ErrorCode::Io, format!("mirror flush: {e}")))?;
                let _ = fmeta.mode();
                mirrored.insert(rel, (mode_tag, copied));
            } else {
                return Err(MtcError::new(
                    ErrorCode::SpecialFileForbidden,
                    format!("special file forbidden in workspace scan: {rel_str}"),
                ));
            }
        }
    }

    Ok(mirrored)
}

fn charge_audit_bytes(total: &mut u64, add: u64, limits: &ResourceLimits) -> Result<(), MtcError> {
    *total = total.saturating_add(add);
    if *total > limits.max_audit_total_bytes {
        return Err(MtcError::new(
            ErrorCode::ResourceLimit,
            format!(
                "audit total bytes {total} exceeds MAX_AUDIT_TOTAL_BYTES ({})",
                limits.max_audit_total_bytes
            ),
        ));
    }
    Ok(())
}
