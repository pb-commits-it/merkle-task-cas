use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::cas::{CasState, CasStore};
use crate::dag;
use crate::error::{ErrorCode, MtcError};
use crate::limits::ResourceLimits;
use crate::manifest::{Manifest, TaskSpec, validate_manifest_cas_exclusion};
use crate::merkle::{
    DecodedAction, ModeTag, TAG_FINGERPRINT, build_tree_hierarchy, encode_action_preimage,
    hash_argv_canonical, hash_blob_streaming, hash_env_canonical,
};
use crate::path::{
    RelPath, canonicalize_dir, open_regular_jailed, resolve_cas_rel_within_workspace,
    verify_open_flags_self_test,
};
use crate::sha256::{Digest, Sha256};

/// Cryptographic and local-metadata fingerprint of a single declared workspace input file.
///
/// Host `dev` and `ino` are recorded strictly for local diagnostic inspection and are NEVER
/// hashed into any cryptographic digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InputFileFingerprint {
    pub path: RelPath,
    pub mode_tag: ModeTag,
    pub byte_len: u64,
    pub blob_digest: Digest,
    pub dev: u64,
    pub ino: u64,
}

/// Complete field-level breakdown of a task's action key and fingerprint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionKeyBreakdown {
    pub task_id: String,
    pub argv_digest: Digest,
    pub env_digest: Digest,
    pub input_tree_digest: Digest,
    pub inputs: Vec<InputFileFingerprint>,
    pub dep_output_digests: BTreeMap<String, Digest>,
    pub declared_outputs: Vec<RelPath>,
    pub action_preimage_bytes: usize,
    pub action_digest: Digest,
    pub fingerprint_digest: Digest,
}

/// Single canonical field-level difference between two decoded action preimages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActionKeyChange {
    TaskIdChanged {
        from: String,
        to: String,
    },
    ArgvChanged {
        from: Vec<String>,
        to: Vec<String>,
    },
    EnvAdded {
        key: String,
        value: String,
    },
    EnvRemoved {
        key: String,
        value: String,
    },
    EnvChanged {
        key: String,
        from: String,
        to: String,
    },
    InputTreeChanged {
        from: Digest,
        to: Digest,
    },
    DepAdded {
        dep_id: String,
        digest: Digest,
    },
    DepRemoved {
        dep_id: String,
        digest: Digest,
    },
    DepChanged {
        dep_id: String,
        from: Digest,
        to: Digest,
    },
    DeclaredOutputsChanged {
        added: Vec<String>,
        removed: Vec<String>,
    },
}

/// Cache status reported by `explain_task`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExplainCacheStatus {
    CacheHit { cached_output_tree: Digest },
    DirtyDirect,
    DirtyTransitive { dirty_deps: Vec<String> },
}

/// Full read-only explanation report returned by `explain_task`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExplainReport {
    pub breakdown: ActionKeyBreakdown,
    pub cache_status: ExplainCacheStatus,
    pub against_action: Option<Digest>,
    pub changes: Vec<ActionKeyChange>,
}

fn update_str(hasher: &mut Sha256, s: &str) {
    hasher.update(&(s.len() as u32).to_le_bytes());
    hasher.update(s.as_bytes());
}

fn compute_fingerprint_digest_inner(
    inputs: &[InputFileFingerprint],
    env: &BTreeMap<String, String>,
    dep_digests: &BTreeMap<String, Digest>,
    ignore_mode: bool,
) -> Digest {
    let mut sorted_inputs: Vec<&InputFileFingerprint> = inputs.iter().collect();
    sorted_inputs.sort_by(|a, b| a.path.as_str().as_bytes().cmp(b.path.as_str().as_bytes()));

    let mut hasher = Sha256::new();
    hasher.update(TAG_FINGERPRINT);
    hasher.update(&(sorted_inputs.len() as u32).to_le_bytes());
    for entry in sorted_inputs {
        update_str(&mut hasher, entry.path.as_str());
        let mode_byte = if ignore_mode {
            ModeTag::RegularFile.as_u8()
        } else {
            entry.mode_tag.as_u8()
        };
        hasher.update(&[mode_byte]);
        hasher.update(&entry.byte_len.to_le_bytes());
        hasher.update(entry.blob_digest.as_bytes());
    }

    hasher.update(&(env.len() as u32).to_le_bytes());
    for (k, v) in env {
        update_str(&mut hasher, k);
        update_str(&mut hasher, v);
    }

    hasher.update(&(dep_digests.len() as u32).to_le_bytes());
    for (dep_id, dep_digest) in dep_digests {
        update_str(&mut hasher, dep_id);
        hasher.update(dep_digest.as_bytes());
    }

    hasher.finalize()
}

/// Computes the canonical `MTC1:fingerprint\0` digest over sorted inputs (path, mode tag, byte
/// length, blob digest), sorted env pairs, and sorted dependency tree digests.
///
/// Host `dev` and `ino` fields are deliberately excluded so digests are portable across hosts.
pub fn compute_fingerprint_digest(
    inputs: &[InputFileFingerprint],
    env: &BTreeMap<String, String>,
    dep_digests: &BTreeMap<String, Digest>,
) -> Digest {
    compute_fingerprint_digest_inner(inputs, env, dep_digests, false)
}

/// Fault-injection variant (`mutants` feature): substitutes `ModeTag::RegularFile` for every
/// input entry so tests prove executable-bit sensitivity in `compute_fingerprint_digest`.
#[cfg(feature = "mutants")]
#[doc(hidden)]
pub fn compute_fingerprint_digest_mutant_ignore_mode(
    inputs: &[InputFileFingerprint],
    env: &BTreeMap<String, String>,
    dep_digests: &BTreeMap<String, Digest>,
) -> Digest {
    compute_fingerprint_digest_inner(inputs, env, dep_digests, true)
}

/// Opens each declared workspace input safely via `open_regular_jailed`, streams it through
/// `hash_blob_streaming`, and returns canonical sorted `InputFileFingerprint` entries alongside
/// the hierarchical `input_tree_digest`.
pub fn fingerprint_workspace_inputs(
    ws_canon: &Path,
    inputs: &[RelPath],
    limits: &ResourceLimits,
) -> Result<(Vec<InputFileFingerprint>, Digest), MtcError> {
    let mut sorted_paths: Vec<&RelPath> = inputs.iter().collect();
    sorted_paths.sort_by(|a, b| a.as_str().as_bytes().cmp(b.as_str().as_bytes()));

    let mut out = Vec::with_capacity(sorted_paths.len());
    let mut tree_map: BTreeMap<RelPath, (ModeTag, Digest)> = BTreeMap::new();

    for rel in sorted_paths {
        let (mut file, fmeta, mode_tag) = open_regular_jailed(ws_canon, rel)?;
        let (blob_digest, byte_len) = hash_blob_streaming::<File, std::io::Sink>(
            &mut file,
            fmeta.len(),
            limits.max_file_bytes,
            ErrorCode::ResourceLimit,
            ErrorCode::Io,
            None,
        )?;
        tree_map.insert(rel.clone(), (mode_tag, blob_digest));
        out.push(InputFileFingerprint {
            path: rel.clone(),
            mode_tag,
            byte_len,
            blob_digest,
            dev: fmeta.dev(),
            ino: fmeta.ino(),
        });
    }

    let input_tree_digest = build_tree_hierarchy(&tree_map, limits)?.root_digest;
    Ok((out, input_tree_digest))
}

/// Re-opens and re-hashes every baseline workspace input to detect external mid-run workspace
/// drift (file deletion, mode change, size change, or content modification).
///
/// Fails closed with `ERR_INPUT_MODIFIED_DURING_RUN` (exit `1`) on any drift.
pub fn verify_workspace_inputs_unchanged(
    ws_canon: &Path,
    baseline: &[InputFileFingerprint],
    limits: &ResourceLimits,
) -> Result<(), MtcError> {
    for expected in baseline {
        let (mut file, fmeta, observed_mode) = match open_regular_jailed(ws_canon, &expected.path) {
            Ok(v) => v,
            Err(e) if e.code == ErrorCode::InputNotFound => {
                return Err(MtcError::new(
                    ErrorCode::InputModifiedDuringRun,
                    format!(
                        "workspace input {} was removed during task execution",
                        expected.path.as_str()
                    ),
                ));
            }
            Err(e) if e.code == ErrorCode::InputIsDirectory => {
                return Err(MtcError::new(
                    ErrorCode::InputModifiedDuringRun,
                    format!(
                        "workspace input {} was replaced by a directory during task execution",
                        expected.path.as_str()
                    ),
                ));
            }
            Err(e) => return Err(e),
        };

        if observed_mode != expected.mode_tag {
            return Err(MtcError::new(
                ErrorCode::InputModifiedDuringRun,
                format!(
                    "workspace input {} mode changed during task execution",
                    expected.path.as_str()
                ),
            ));
        }

        let observed_stat_len = fmeta.len();
        if observed_stat_len != expected.byte_len {
            return Err(MtcError::new(
                ErrorCode::InputModifiedDuringRun,
                format!(
                    "workspace input {} length changed during task execution (was {}, now {})",
                    expected.path.as_str(),
                    expected.byte_len,
                    observed_stat_len
                ),
            ));
        }

        let (observed_digest, actual_len) = hash_blob_streaming::<File, std::io::Sink>(
            &mut file,
            observed_stat_len,
            limits.max_file_bytes,
            ErrorCode::ResourceLimit,
            ErrorCode::InputModifiedDuringRun,
            None,
        )?;

        if actual_len != expected.byte_len || observed_digest != expected.blob_digest {
            return Err(MtcError::new(
                ErrorCode::InputModifiedDuringRun,
                format!(
                    "workspace input {} content changed during task execution (was {}, now {})",
                    expected.path.as_str(),
                    expected.blob_digest.to_hex(),
                    observed_digest.to_hex()
                ),
            ));
        }
    }
    Ok(())
}

/// Computes deterministic canonical field-by-field differences between two decoded actions.
pub fn diff_decoded_action(old: &DecodedAction, new: &DecodedAction) -> Vec<ActionKeyChange> {
    let mut changes = Vec::new();

    if old.task_id != new.task_id {
        changes.push(ActionKeyChange::TaskIdChanged {
            from: old.task_id.clone(),
            to: new.task_id.clone(),
        });
    }

    if old.argv != new.argv {
        changes.push(ActionKeyChange::ArgvChanged {
            from: old.argv.clone(),
            to: new.argv.clone(),
        });
    }

    let mut env_keys: BTreeSet<&str> = old.env.keys().map(String::as_str).collect();
    env_keys.extend(new.env.keys().map(String::as_str));
    for key in env_keys {
        match (old.env.get(key), new.env.get(key)) {
            (None, Some(v)) => changes.push(ActionKeyChange::EnvAdded {
                key: key.to_owned(),
                value: v.clone(),
            }),
            (Some(v), None) => changes.push(ActionKeyChange::EnvRemoved {
                key: key.to_owned(),
                value: v.clone(),
            }),
            (Some(a), Some(b)) if a != b => changes.push(ActionKeyChange::EnvChanged {
                key: key.to_owned(),
                from: a.clone(),
                to: b.clone(),
            }),
            _ => {}
        }
    }

    if old.input_tree_digest != new.input_tree_digest {
        changes.push(ActionKeyChange::InputTreeChanged {
            from: old.input_tree_digest,
            to: new.input_tree_digest,
        });
    }

    let mut dep_keys: BTreeSet<&str> = old.dep_output_digests.keys().map(String::as_str).collect();
    dep_keys.extend(new.dep_output_digests.keys().map(String::as_str));
    for dep_id in dep_keys {
        match (
            old.dep_output_digests.get(dep_id),
            new.dep_output_digests.get(dep_id),
        ) {
            (None, Some(&d)) => changes.push(ActionKeyChange::DepAdded {
                dep_id: dep_id.to_owned(),
                digest: d,
            }),
            (Some(&d), None) => changes.push(ActionKeyChange::DepRemoved {
                dep_id: dep_id.to_owned(),
                digest: d,
            }),
            (Some(&a), Some(&b)) if a != b => changes.push(ActionKeyChange::DepChanged {
                dep_id: dep_id.to_owned(),
                from: a,
                to: b,
            }),
            _ => {}
        }
    }

    let old_outs: BTreeSet<&str> = old
        .declared_output_paths
        .iter()
        .map(String::as_str)
        .collect();
    let new_outs: BTreeSet<&str> = new
        .declared_output_paths
        .iter()
        .map(String::as_str)
        .collect();
    let added: Vec<String> = new_outs
        .difference(&old_outs)
        .map(|s| (*s).to_owned())
        .collect();
    let removed: Vec<String> = old_outs
        .difference(&new_outs)
        .map(|s| (*s).to_owned())
        .collect();
    if !added.is_empty() || !removed.is_empty() {
        changes.push(ActionKeyChange::DeclaredOutputsChanged { added, removed });
    }

    changes
}

/// Read-only task action-key explanation and optional diff against a previously stored `.action`
/// object. Never creates or mutates the CAS directory.
pub fn explain_task(
    workspace: &Path,
    cas: &CasStore,
    manifest: &Manifest,
    task_id: &str,
    against_action: Option<Digest>,
    limits: &ResourceLimits,
) -> Result<ExplainReport, MtcError> {
    verify_open_flags_self_test()?;
    let ws_canon = canonicalize_dir(workspace)?;
    if let Some(cas_rel) = resolve_cas_rel_within_workspace(&ws_canon, cas.root())? {
        validate_manifest_cas_exclusion(manifest, &cas_rel)?;
    }

    let cas_canon = match cas.check_version_readonly()? {
        CasState::Uninitialized => None,
        CasState::Initialized(c) => Some(c),
    };

    let tasks_by_id: BTreeMap<&str, &TaskSpec> =
        manifest.tasks.iter().map(|t| (t.id.as_str(), t)).collect();
    let target_task = *tasks_by_id.get(task_id).ok_or_else(|| {
        MtcError::new(
            ErrorCode::UnknownTask,
            format!("unknown task {task_id:?} in manifest"),
        )
    })?;

    let order = dag::topo_sort_lex(manifest)?;

    // Restrict upstream walk to the ancestor closure of `task_id`.
    let mut ancestors: BTreeSet<&str> = BTreeSet::new();
    let mut dfs: Vec<&str> = vec![task_id];
    while let Some(cur) = dfs.pop() {
        if let Some(spec) = tasks_by_id.get(cur) {
            for dep in &spec.deps {
                if ancestors.insert(dep.as_str()) {
                    dfs.push(dep.as_str());
                }
            }
        }
    }

    let mut cached_out_trees: BTreeMap<String, Digest> = BTreeMap::new();
    for tid in &order {
        if !ancestors.contains(tid.as_str()) {
            continue;
        }
        let task = *tasks_by_id.get(tid.as_str()).ok_or_else(|| {
            MtcError::new(ErrorCode::Io, format!("missing task {tid:?} in manifest"))
        })?;
        if task
            .deps
            .iter()
            .any(|d| !cached_out_trees.contains_key(d.as_str()))
        {
            continue;
        }
        let (_, in_tree) = fingerprint_workspace_inputs(&ws_canon, &task.inputs, limits)?;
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
            in_tree,
            &dep_digests,
            &task.outputs,
            limits,
        )?;
        let act_digest = Sha256::digest(&preimage);
        if let Some(c_root) = cas_canon.as_ref() {
            if cas.has_receipt(c_root, act_digest)? {
                let (receipt, _) =
                    cas.verify_cache_hit(c_root, act_digest, &task.outputs, limits)?;
                cached_out_trees.insert(tid.clone(), receipt.output_tree_digest);
            }
        }
    }

    let (inputs, input_tree_digest) =
        fingerprint_workspace_inputs(&ws_canon, &target_task.inputs, limits)?;
    let argv_digest = hash_argv_canonical(&target_task.argv);
    let env_digest = hash_env_canonical(&target_task.env);

    let mut dep_output_digests = BTreeMap::new();
    let mut dirty_deps = Vec::new();
    for dep in &target_task.deps {
        if let Some(&dt) = cached_out_trees.get(dep.as_str()) {
            dep_output_digests.insert(dep.clone(), dt);
        } else {
            dirty_deps.push(dep.clone());
        }
    }
    dirty_deps.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));

    let mut declared_outputs = target_task.outputs.clone();
    declared_outputs.sort_by(|a, b| a.as_str().as_bytes().cmp(b.as_str().as_bytes()));

    let preimage = encode_action_preimage(
        &target_task.id,
        &target_task.argv,
        &target_task.env,
        input_tree_digest,
        &dep_output_digests,
        &declared_outputs,
        limits,
    )?;
    let action_preimage_bytes = preimage.len();
    let action_digest = Sha256::digest(&preimage);
    let fingerprint_digest =
        compute_fingerprint_digest(&inputs, &target_task.env, &dep_output_digests);

    let cache_status = if !dirty_deps.is_empty() {
        ExplainCacheStatus::DirtyTransitive { dirty_deps }
    } else if let Some(c_root) = cas_canon.as_ref() {
        if cas.has_receipt(c_root, action_digest)? {
            let (receipt, _) =
                cas.verify_cache_hit(c_root, action_digest, &target_task.outputs, limits)?;
            ExplainCacheStatus::CacheHit {
                cached_output_tree: receipt.output_tree_digest,
            }
        } else {
            ExplainCacheStatus::DirtyDirect
        }
    } else {
        ExplainCacheStatus::DirtyDirect
    };

    let changes = match against_action {
        Some(prev_digest) => {
            let c_root = cas_canon.as_ref().ok_or_else(|| {
                MtcError::cas_corrupt(
                    format!("action:{}", prev_digest.to_hex()),
                    "CAS directory is uninitialized; cannot load --against-action",
                )
            })?;
            let old_action = cas.get_action_verified(c_root, prev_digest, limits)?;
            let new_action = DecodedAction {
                task_id: target_task.id.clone(),
                argv: target_task.argv.clone(),
                env: target_task.env.clone(),
                input_tree_digest,
                dep_output_digests: dep_output_digests.clone(),
                declared_output_paths: declared_outputs
                    .iter()
                    .map(|p| p.as_str().to_owned())
                    .collect(),
            };
            diff_decoded_action(&old_action, &new_action)
        }
        None => Vec::new(),
    };

    let breakdown = ActionKeyBreakdown {
        task_id: target_task.id.clone(),
        argv_digest,
        env_digest,
        input_tree_digest,
        inputs,
        dep_output_digests,
        declared_outputs,
        action_preimage_bytes,
        action_digest,
        fingerprint_digest,
    };

    Ok(ExplainReport {
        breakdown,
        cache_status,
        against_action,
        changes,
    })
}
