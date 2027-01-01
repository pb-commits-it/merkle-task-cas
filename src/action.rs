use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::cas::CasStore;
use crate::error::{ErrorCode, MtcError};
use crate::limits::ResourceLimits;
use crate::manifest::{
    AuditNondetMode, ConcatInput, CountBytesMode, ParsedBuiltin, ReplaceTarget, TaskSpec,
    parse_builtin_argv,
};
use crate::merkle::{ModeTag, hash_blob_streaming};
use crate::path::{
    RelPath, TempFileGuard, check_regular_target_if_exists, ensure_parent_dirs_no_symlink,
    next_temp_seq, open_regular_jailed, read_file_bounded,
};
use crate::sha256::{Digest, Sha256};

/// Isolated execution context for pure-Rust built-in actions.
#[derive(Clone, Debug)]
pub struct ActionContext {
    pub sandbox_root: PathBuf,
    pub env: BTreeMap<String, String>,
    pub run_nonce: u64,
    pub limits: ResourceLimits,
}

/// Verified output produced inside a sandbox before CAS commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProducedOutput {
    pub mode_tag: ModeTag,
    pub blob_digest: Digest,
    pub byte_len: u64,
    pub sandbox_path: PathBuf,
}

/// Executes a task's built-in action strictly inside `ctx.sandbox_root`, creates new outputs
/// using `create_new(true)`, and performs post-action verification (`ERR_MISSING_OUTPUT`,
/// `ERR_UNDECLARED_OUTPUT`, `MAX_ACTION_OUTPUT_BYTES`).
pub fn execute_task_in_sandbox(
    task: &TaskSpec,
    ctx: &ActionContext,
    staged_paths: &BTreeSet<RelPath>,
) -> Result<BTreeMap<RelPath, ProducedOutput>, MtcError> {
    let parsed = parse_builtin_argv(&task.argv)?;
    execute_builtin(&parsed, ctx)?;
    verify_sandbox_outputs(&ctx.sandbox_root, &task.outputs, staged_paths, &ctx.limits)
}

/// Executes a parsed built-in action inside `ctx.sandbox_root`.
pub fn execute_builtin(op: &ParsedBuiltin, ctx: &ActionContext) -> Result<(), MtcError> {
    match op {
        ParsedBuiltin::Copy {
            input,
            output,
            exec,
        } => {
            let (file, fmeta, _) = open_regular_jailed(&ctx.sandbox_root, input)?;
            let expected_len = fmeta.len();
            if expected_len > ctx.limits.max_file_bytes {
                return Err(MtcError::new(
                    ErrorCode::ResourceLimit,
                    format!(
                        "input {} size {expected_len} exceeds MAX_FILE_BYTES",
                        input.as_str()
                    ),
                ));
            }
            let out_path = prepare_new_output_path(&ctx.sandbox_root, output)?;
            let mut out_file = create_new_output_file(&out_path)?;
            let mut buf = [0u8; 64 * 1024];
            let mut limited = file.take(ctx.limits.max_file_bytes.saturating_add(1));
            let mut copied: u64 = 0;
            loop {
                let n = limited
                    .read(&mut buf)
                    .map_err(|e| MtcError::new(ErrorCode::Io, format!("copy read failed: {e}")))?;
                if n == 0 {
                    break;
                }
                copied = copied.saturating_add(n as u64);
                if copied > ctx.limits.max_file_bytes {
                    return Err(MtcError::new(
                        ErrorCode::ResourceLimit,
                        "copy exceeded MAX_FILE_BYTES",
                    ));
                }
                out_file
                    .write_all(&buf[..n])
                    .map_err(|e| MtcError::new(ErrorCode::Io, format!("copy write failed: {e}")))?;
            }
            if copied != expected_len {
                return Err(MtcError::new(
                    ErrorCode::Io,
                    "input length changed during builtin:copy",
                ));
            }
            set_output_mode(
                &out_path,
                if *exec {
                    ModeTag::ExecutableFile
                } else {
                    ModeTag::RegularFile
                },
            )?;
            Ok(())
        }

        ParsedBuiltin::Concat {
            sep,
            inputs,
            output,
        } => {
            let out_path = prepare_new_output_path(&ctx.sandbox_root, output)?;
            let mut out_file = create_new_output_file(&out_path)?;
            let sep_bytes = sep.as_bytes();
            let cap = ctx
                .limits
                .max_file_bytes
                .min(ctx.limits.max_action_output_bytes);
            let mut written: u64 = 0;
            let mut present_count: usize = 0;
            let mut buf = [0u8; 64 * 1024];

            for item in inputs {
                let (file, fmeta) = match item {
                    ConcatInput::Required(rel) => {
                        let (f, m, _) = open_regular_jailed(&ctx.sandbox_root, rel)?;
                        (f, m)
                    }
                    ConcatInput::IfExists(rel) => {
                        match open_regular_jailed(&ctx.sandbox_root, rel) {
                            Ok((f, m, _)) => (f, m),
                            Err(e) if e.code == ErrorCode::InputNotFound => continue,
                            Err(e) => return Err(e),
                        }
                    }
                };
                if fmeta.len() > ctx.limits.max_file_bytes {
                    return Err(MtcError::new(
                        ErrorCode::ResourceLimit,
                        "concat input exceeds MAX_FILE_BYTES",
                    ));
                }
                if present_count > 0 && !sep_bytes.is_empty() {
                    written = written.saturating_add(sep_bytes.len() as u64);
                    if written > cap {
                        return Err(MtcError::new(
                            ErrorCode::ResourceLimit,
                            "concat output exceeds byte limit",
                        ));
                    }
                    out_file.write_all(sep_bytes).map_err(|e| {
                        MtcError::new(ErrorCode::Io, format!("concat write failed: {e}"))
                    })?;
                }
                present_count += 1;

                let mut limited = file.take(ctx.limits.max_file_bytes.saturating_add(1));
                let mut file_read: u64 = 0;
                loop {
                    let n = limited.read(&mut buf).map_err(|e| {
                        MtcError::new(ErrorCode::Io, format!("concat read failed: {e}"))
                    })?;
                    if n == 0 {
                        break;
                    }
                    file_read = file_read.saturating_add(n as u64);
                    written = written.saturating_add(n as u64);
                    if file_read > ctx.limits.max_file_bytes || written > cap {
                        return Err(MtcError::new(
                            ErrorCode::ResourceLimit,
                            "concat output exceeds byte limit",
                        ));
                    }
                    out_file.write_all(&buf[..n]).map_err(|e| {
                        MtcError::new(ErrorCode::Io, format!("concat write failed: {e}"))
                    })?;
                }
                if file_read != fmeta.len() {
                    return Err(MtcError::new(
                        ErrorCode::Io,
                        "input length changed during builtin:concat",
                    ));
                }
            }
            set_output_mode(&out_path, ModeTag::RegularFile)?;
            Ok(())
        }

        ParsedBuiltin::Replace {
            input,
            output,
            from,
            target,
        } => {
            if from.is_empty() {
                return Err(MtcError::new(
                    ErrorCode::InvalidArgv,
                    "builtin:replace --from cannot be empty",
                ));
            }
            let (mut file, fmeta, _) = open_regular_jailed(&ctx.sandbox_root, input)?;
            let raw = read_file_bounded(
                &mut file,
                fmeta.len(),
                ctx.limits.max_file_bytes,
                ErrorCode::ResourceLimit,
                ErrorCode::Io,
            )?;
            let text = std::str::from_utf8(&raw).map_err(|e| {
                MtcError::new(
                    ErrorCode::ActionFailed,
                    format!("builtin:replace requires valid UTF-8 input: {e}"),
                )
            })?;

            let replacement: &str = match target {
                ReplaceTarget::Literal(s) => s.as_str(),
                ReplaceTarget::EnvKey(key) => {
                    ctx.env.get(key).map(String::as_str).ok_or_else(|| {
                        MtcError::new(
                            ErrorCode::MissingEnv,
                            format!("builtin:replace missing declared env variable {key:?}"),
                        )
                    })?
                }
            };

            let max_out = ctx
                .limits
                .max_replace_expansion
                .min(usize::try_from(ctx.limits.max_file_bytes).unwrap_or(usize::MAX));
            let mut result = String::with_capacity(text.len().min(max_out));
            let mut last = 0usize;
            for (idx, _) in text.match_indices(from.as_str()) {
                let prefix = &text[last..idx];
                let needed = result
                    .len()
                    .saturating_add(prefix.len())
                    .saturating_add(replacement.len());
                if needed > max_out {
                    return Err(MtcError::new(
                        ErrorCode::ResourceLimit,
                        format!("builtin:replace output exceeds MAX_REPLACE_EXPANSION ({max_out})"),
                    ));
                }
                result.push_str(prefix);
                result.push_str(replacement);
                last = idx + from.len();
            }
            let tail = &text[last..];
            if result.len().saturating_add(tail.len()) > max_out {
                return Err(MtcError::new(
                    ErrorCode::ResourceLimit,
                    format!("builtin:replace output exceeds MAX_REPLACE_EXPANSION ({max_out})"),
                ));
            }
            result.push_str(tail);

            write_new_output_bytes(
                &ctx.sandbox_root,
                output,
                result.as_bytes(),
                ModeTag::RegularFile,
            )
        }

        ParsedBuiltin::SortLines {
            unique,
            input,
            output,
        } => {
            let (mut file, fmeta, _) = open_regular_jailed(&ctx.sandbox_root, input)?;
            let raw = read_file_bounded(
                &mut file,
                fmeta.len(),
                ctx.limits.max_file_bytes,
                ErrorCode::ResourceLimit,
                ErrorCode::Io,
            )?;
            let text = std::str::from_utf8(&raw).map_err(|e| {
                MtcError::new(
                    ErrorCode::ActionFailed,
                    format!("builtin:sort-lines requires valid UTF-8 input: {e}"),
                )
            })?;

            if text.is_empty() {
                return write_new_output_bytes(
                    &ctx.sandbox_root,
                    output,
                    b"",
                    ModeTag::RegularFile,
                );
            }

            let trimmed = text.strip_suffix('\n').unwrap_or(text);
            let mut lines: Vec<&str> = Vec::new();
            for line in trimmed.split('\n') {
                if lines.len() >= ctx.limits.max_sort_lines {
                    return Err(MtcError::new(
                        ErrorCode::ResourceLimit,
                        format!(
                            "builtin:sort-lines line count exceeds MAX_SORT_LINES ({})",
                            ctx.limits.max_sort_lines
                        ),
                    ));
                }
                lines.push(line);
            }

            lines.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            if *unique {
                lines.dedup();
            }

            let max_out = usize::try_from(ctx.limits.max_file_bytes).unwrap_or(usize::MAX);
            let mut out = String::new();
            for line in lines {
                if out.len().saturating_add(line.len()).saturating_add(1) > max_out {
                    return Err(MtcError::new(
                        ErrorCode::ResourceLimit,
                        "builtin:sort-lines output exceeds MAX_FILE_BYTES",
                    ));
                }
                out.push_str(line);
                out.push('\n');
            }

            write_new_output_bytes(
                &ctx.sandbox_root,
                output,
                out.as_bytes(),
                ModeTag::RegularFile,
            )
        }

        ParsedBuiltin::HashManifest { inputs, output } => {
            let unique_sorted: BTreeSet<&RelPath> = inputs.iter().collect();
            let max_out = usize::try_from(ctx.limits.max_file_bytes).unwrap_or(usize::MAX);
            let mut out = String::new();
            let mut buf = [0u8; 64 * 1024];

            for rel in unique_sorted {
                let (file, fmeta, _) = open_regular_jailed(&ctx.sandbox_root, rel)?;
                if fmeta.len() > ctx.limits.max_file_bytes {
                    return Err(MtcError::new(
                        ErrorCode::ResourceLimit,
                        format!("input {} exceeds MAX_FILE_BYTES", rel.as_str()),
                    ));
                }
                let mut hasher = Sha256::new();
                let mut limited = file.take(ctx.limits.max_file_bytes.saturating_add(1));
                let mut total: u64 = 0;
                loop {
                    let n = limited.read(&mut buf).map_err(|e| {
                        MtcError::new(ErrorCode::Io, format!("hash-manifest read failed: {e}"))
                    })?;
                    if n == 0 {
                        break;
                    }
                    total = total.saturating_add(n as u64);
                    if total > ctx.limits.max_file_bytes {
                        return Err(MtcError::new(
                            ErrorCode::ResourceLimit,
                            "hash-manifest input exceeded MAX_FILE_BYTES",
                        ));
                    }
                    hasher.update(&buf[..n]);
                }
                if total != fmeta.len() {
                    return Err(MtcError::new(
                        ErrorCode::Io,
                        "input length changed during builtin:hash-manifest",
                    ));
                }
                let line = format!("{}  {}\n", hasher.finalize().to_hex(), rel.as_str());
                if out.len().saturating_add(line.len()) > max_out {
                    return Err(MtcError::new(
                        ErrorCode::ResourceLimit,
                        "builtin:hash-manifest output exceeds MAX_FILE_BYTES",
                    ));
                }
                out.push_str(&line);
            }

            write_new_output_bytes(
                &ctx.sandbox_root,
                output,
                out.as_bytes(),
                ModeTag::RegularFile,
            )
        }

        ParsedBuiltin::CountBytes {
            mode,
            input,
            output,
        } => {
            let (file, fmeta, _) = open_regular_jailed(&ctx.sandbox_root, input)?;
            if fmeta.len() > ctx.limits.max_file_bytes {
                return Err(MtcError::new(
                    ErrorCode::ResourceLimit,
                    "count-bytes input exceeds MAX_FILE_BYTES",
                ));
            }
            let mut hasher = Sha256::new();
            let mut limited = file.take(ctx.limits.max_file_bytes.saturating_add(1));
            let mut buf = [0u8; 64 * 1024];
            let mut bytes_count: u64 = 0;
            let mut lines_count: u64 = 0;

            loop {
                let n = limited.read(&mut buf).map_err(|e| {
                    MtcError::new(ErrorCode::Io, format!("count-bytes read failed: {e}"))
                })?;
                if n == 0 {
                    break;
                }
                bytes_count = bytes_count.saturating_add(n as u64);
                if bytes_count > ctx.limits.max_file_bytes {
                    return Err(MtcError::new(
                        ErrorCode::ResourceLimit,
                        "count-bytes input exceeded MAX_FILE_BYTES",
                    ));
                }
                let slice = &buf[..n];
                lines_count = lines_count
                    .saturating_add(slice.iter().filter(|&&b| b == b'\n').count() as u64);
                if *mode == CountBytesMode::Full {
                    hasher.update(slice);
                }
            }
            if bytes_count != fmeta.len() {
                return Err(MtcError::new(
                    ErrorCode::Io,
                    "input length changed during builtin:count-bytes",
                ));
            }

            let body = match mode {
                CountBytesMode::Full => format!(
                    "{{\"bytes\":{bytes_count},\"lines\":{lines_count},\"sha256\":\"{}\"}}\n",
                    hasher.finalize().to_hex()
                ),
                CountBytesMode::BytesOnly => format!("{{\"bytes\":{bytes_count}}}\n"),
            };

            write_new_output_bytes(
                &ctx.sandbox_root,
                output,
                body.as_bytes(),
                ModeTag::RegularFile,
            )
        }

        ParsedBuiltin::AuditNondet {
            mode,
            input,
            output,
        } => {
            let (mut file, fmeta, _) = open_regular_jailed(&ctx.sandbox_root, input)?;
            let mut data = read_file_bounded(
                &mut file,
                fmeta.len(),
                ctx.limits.max_file_bytes,
                ErrorCode::ResourceLimit,
                ErrorCode::Io,
            )?;
            let suffix = match mode {
                AuditNondetMode::RunNonce => format!("nonce={}\n", ctx.run_nonce),
                AuditNondetMode::SandboxPath => {
                    format!("root={}\n", ctx.sandbox_root.display())
                }
            };
            if (data.len() as u64).saturating_add(suffix.len() as u64) > ctx.limits.max_file_bytes {
                return Err(MtcError::new(
                    ErrorCode::ResourceLimit,
                    "builtin:audit-nondet output exceeds MAX_FILE_BYTES",
                ));
            }
            data.extend_from_slice(suffix.as_bytes());
            write_new_output_bytes(&ctx.sandbox_root, output, &data, ModeTag::RegularFile)
        }
    }
}

/// Verifies post-action sandbox outputs: every declared output exists as a non-symlink regular
/// file, total bytes stay within `MAX_ACTION_OUTPUT_BYTES`, and zero undeclared files exist.
pub fn verify_sandbox_outputs(
    sandbox_root: &Path,
    declared_outputs: &[RelPath],
    staged_paths: &BTreeSet<RelPath>,
    limits: &ResourceLimits,
) -> Result<BTreeMap<RelPath, ProducedOutput>, MtcError> {
    let declared_set: BTreeSet<&RelPath> = declared_outputs.iter().collect();
    let mut produced: BTreeMap<RelPath, ProducedOutput> = BTreeMap::new();
    let mut total_output_bytes: u64 = 0;

    for rel in declared_outputs {
        let (mut file, fmeta, mode_tag) = match open_regular_jailed(sandbox_root, rel) {
            Ok(v) => v,
            Err(e) if e.code == ErrorCode::InputNotFound => {
                return Err(MtcError::new(
                    ErrorCode::MissingOutput,
                    format!("declared output {} was not created by action", rel.as_str()),
                ));
            }
            Err(e) if e.code == ErrorCode::InputIsDirectory => {
                return Err(MtcError::new(
                    ErrorCode::SpecialFileForbidden,
                    format!("declared output {} is a directory", rel.as_str()),
                ));
            }
            Err(e) => return Err(e),
        };
        let (blob_digest, byte_len) = hash_blob_streaming::<File, std::io::Sink>(
            &mut file,
            fmeta.len(),
            limits.max_file_bytes,
            ErrorCode::ResourceLimit,
            ErrorCode::Io,
            None,
        )?;
        total_output_bytes = total_output_bytes.saturating_add(byte_len);
        if total_output_bytes > limits.max_action_output_bytes {
            return Err(MtcError::new(
                ErrorCode::ResourceLimit,
                format!(
                    "task output bytes {total_output_bytes} exceeds MAX_ACTION_OUTPUT_BYTES ({})",
                    limits.max_action_output_bytes
                ),
            ));
        }
        let mut sandbox_path = sandbox_root.to_path_buf();
        for comp in rel.components() {
            sandbox_path.push(comp);
        }
        produced.insert(
            rel.clone(),
            ProducedOutput {
                mode_tag,
                blob_digest,
                byte_len,
                sandbox_path,
            },
        );
    }

    // Walk entire sandbox to detect any unexpected extra file (ERR_UNDECLARED_OUTPUT).
    let mut stack: Vec<(PathBuf, String)> = vec![(sandbox_root.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = stack.pop() {
        for entry in fs::read_dir(&dir)
            .map_err(|e| MtcError::new(ErrorCode::Io, format!("read_dir sandbox failed: {e}")))?
        {
            let entry =
                entry.map_err(|e| MtcError::new(ErrorCode::Io, format!("read_dir: {e}")))?;
            let p = entry.path();
            let meta = fs::symlink_metadata(&p)
                .map_err(|e| MtcError::new(ErrorCode::Io, format!("lstat sandbox entry: {e}")))?;
            if meta.file_type().is_symlink() {
                return Err(MtcError::new(
                    ErrorCode::SymlinkForbidden,
                    format!("symlink forbidden in sandbox: {}", p.display()),
                ));
            }
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                return Err(MtcError::new(
                    ErrorCode::UndeclaredOutput,
                    "non-UTF-8 undeclared output created in sandbox",
                ));
            };
            let rel_str = if prefix.is_empty() {
                name_str.to_owned()
            } else {
                format!("{prefix}/{name_str}")
            };
            if meta.file_type().is_dir() {
                stack.push((p, rel_str));
            } else if meta.file_type().is_file() {
                let Ok(rel) = RelPath::parse(&rel_str) else {
                    return Err(MtcError::new(
                        ErrorCode::UndeclaredOutput,
                        format!("invalid undeclared file {rel_str:?} in sandbox"),
                    ));
                };
                if !staged_paths.contains(&rel) && !declared_set.contains(&rel) {
                    return Err(MtcError::new(
                        ErrorCode::UndeclaredOutput,
                        format!("action created undeclared output {rel_str:?}"),
                    ));
                }
            } else {
                return Err(MtcError::new(
                    ErrorCode::SpecialFileForbidden,
                    format!("special file created in sandbox at {rel_str:?}"),
                ));
            }
        }
    }

    Ok(produced)
}

/// Single-read hash-what-you-stage: opens `rel` once inside `ws_canon`, streams through
/// `MTC1:blob\0` SHA-256 while simultaneously writing the exact bytes into `sandbox_root` (copy).
pub fn snapshot_input_into_sandbox(
    ws_canon: &Path,
    sandbox_root: &Path,
    rel: &RelPath,
    limits: &ResourceLimits,
) -> Result<(ModeTag, Digest, u64), MtcError> {
    let fp = snapshot_input_into_sandbox_fingerprinted(ws_canon, sandbox_root, rel, limits)?;
    Ok((fp.mode_tag, fp.blob_digest, fp.byte_len))
}

/// Single-read hash-what-you-stage returning the full `InputFileFingerprint` (`dev`, `ino`, mode,
/// byte length, and blob digest) from the already-opened file descriptor with zero extra reads.
pub fn snapshot_input_into_sandbox_fingerprinted(
    ws_canon: &Path,
    sandbox_root: &Path,
    rel: &RelPath,
    limits: &ResourceLimits,
) -> Result<crate::fingerprint::InputFileFingerprint, MtcError> {
    let (mut src, fmeta, mode_tag) = open_regular_jailed(ws_canon, rel)?;
    let dst_path = prepare_new_output_path(sandbox_root, rel)?;
    let mut dst = create_new_output_file(&dst_path)?;
    let (digest, len) = hash_blob_streaming(
        &mut src,
        fmeta.len(),
        limits.max_file_bytes,
        ErrorCode::ResourceLimit,
        ErrorCode::Io,
        Some(&mut dst),
    )?;
    set_output_mode(&dst_path, mode_tag)?;
    Ok(crate::fingerprint::InputFileFingerprint {
        path: rel.clone(),
        mode_tag,
        byte_len: len,
        blob_digest: digest,
        dev: fmeta.dev(),
        ino: fmeta.ino(),
    })
}

/// Stages a verified CAS blob into `sandbox_root` strictly by **copy** (never hard-link CAS
/// blobs into a writable sandbox!).
pub fn stage_cas_blob_by_copy(
    cas: &CasStore,
    cas_canon: &Path,
    sandbox_root: &Path,
    rel: &RelPath,
    mode_tag: ModeTag,
    blob_digest: Digest,
    limits: &ResourceLimits,
) -> Result<u64, MtcError> {
    let dst_path = prepare_new_output_path(sandbox_root, rel)?;
    let mut dst = create_new_output_file(&dst_path)?;
    let len = cas.stream_blob_verified(cas_canon, blob_digest, limits, Some(&mut dst))?;
    set_output_mode(&dst_path, mode_tag)?;
    Ok(len)
}

/// Fault-injection variant (`mutants` feature): stages a CAS blob by copy WITHOUT verifying its SHA-256 digest.
#[cfg(feature = "mutants")]
#[doc(hidden)]
pub fn stage_cas_blob_by_copy_mutant_unverified(
    cas: &CasStore,
    cas_canon: &Path,
    sandbox_root: &Path,
    rel: &RelPath,
    mode_tag: ModeTag,
    blob_digest: Digest,
    limits: &ResourceLimits,
) -> Result<u64, MtcError> {
    let dst_path = prepare_new_output_path(sandbox_root, rel)?;
    let mut dst = create_new_output_file(&dst_path)?;
    let len = cas.stream_blob_unverified_mutant(cas_canon, blob_digest, limits, &mut dst)?;
    set_output_mode(&dst_path, mode_tag)?;
    Ok(len)
}

/// Materializes verified CAS blobs into `--workspace` via copy-only `O_EXCL` sibling temp +
/// `sync_all()` + atomic `fs::rename`, checking parent dirs & target with `symlink_metadata`.
pub fn materialize_outputs_to_workspace(
    ws_canon: &Path,
    cas: &CasStore,
    cas_canon: &Path,
    outputs: &BTreeMap<RelPath, (ModeTag, Digest)>,
    limits: &ResourceLimits,
) -> Result<(), MtcError> {
    materialize_outputs_inner(ws_canon, cas, cas_canon, outputs, limits, true)
}

/// Fault-injection variant (`mutants` feature): materializes outputs while skipping `.blob` SHA-256 verification.
#[cfg(feature = "mutants")]
#[doc(hidden)]
pub fn materialize_outputs_to_workspace_mutant_unverified(
    ws_canon: &Path,
    cas: &CasStore,
    cas_canon: &Path,
    outputs: &BTreeMap<RelPath, (ModeTag, Digest)>,
    limits: &ResourceLimits,
) -> Result<(), MtcError> {
    materialize_outputs_inner(ws_canon, cas, cas_canon, outputs, limits, false)
}

fn materialize_outputs_inner(
    ws_canon: &Path,
    cas: &CasStore,
    cas_canon: &Path,
    outputs: &BTreeMap<RelPath, (ModeTag, Digest)>,
    limits: &ResourceLimits,
    verify_blobs: bool,
) -> Result<(), MtcError> {
    for (rel, &(mode_tag, blob_digest)) in outputs {
        let comps: Vec<&str> = rel.components().collect();
        let parent_dir = ensure_parent_dirs_no_symlink(ws_canon, &comps[..comps.len() - 1], 0o755)?;
        let leaf = comps[comps.len() - 1];
        let target = parent_dir.join(leaf);
        check_regular_target_if_exists(&target)?;

        let pid = std::process::id();
        let seq = next_temp_seq();
        let tmp_path = parent_dir.join(format!(".mtc-out-{pid}-{seq}.tmp"));
        let guard = TempFileGuard::new(tmp_path.clone());

        let mut tmp_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| {
                MtcError::new(
                    ErrorCode::Io,
                    format!(
                        "failed creating materialization temp {}: {e}",
                        tmp_path.display()
                    ),
                )
            })?;

        if verify_blobs {
            cas.stream_blob_verified(cas_canon, blob_digest, limits, Some(&mut tmp_file))?;
        } else {
            #[cfg(feature = "mutants")]
            {
                cas.stream_blob_unverified_mutant(cas_canon, blob_digest, limits, &mut tmp_file)?;
            }
            #[cfg(not(feature = "mutants"))]
            {
                cas.stream_blob_verified(cas_canon, blob_digest, limits, Some(&mut tmp_file))?;
            }
        }
        let unix_mode = match mode_tag {
            ModeTag::ExecutableFile => 0o755,
            ModeTag::RegularFile | ModeTag::Directory => 0o644,
        };
        tmp_file
            .set_permissions(fs::Permissions::from_mode(unix_mode))
            .map_err(|e| {
                MtcError::new(
                    ErrorCode::Io,
                    format!("failed setting output permissions: {e}"),
                )
            })?;
        tmp_file.sync_all().map_err(|e| {
            MtcError::new(
                ErrorCode::Io,
                format!("sync_all failed on materialized output: {e}"),
            )
        })?;
        drop(tmp_file);

        fs::rename(&tmp_path, &target).map_err(|e| {
            MtcError::new(
                ErrorCode::Io,
                format!("atomic rename failed materializing {}: {e}", rel.as_str()),
            )
        })?;
        // Rename succeeded, so disarm TempFileGuard cleanly without unlinking target.
        guard.disarm();
    }
    Ok(())
}

/// Copies a regular file safely from `src` to `dst` inside a sandbox using `create_new(true)`.
pub fn copy_file_into_sandbox(
    src_path: &Path,
    sandbox_root: &Path,
    rel: &RelPath,
    mode_tag: ModeTag,
    limits: &ResourceLimits,
) -> Result<u64, MtcError> {
    let mut src = File::open(src_path).map_err(|e| {
        MtcError::new(
            ErrorCode::Io,
            format!("failed opening staged snapshot {}: {e}", src_path.display()),
        )
    })?;
    let fmeta = src
        .metadata()
        .map_err(|e| MtcError::new(ErrorCode::Io, format!("fstat failed: {e}")))?;
    let dst_path = prepare_new_output_path(sandbox_root, rel)?;
    let mut dst = create_new_output_file(&dst_path)?;
    let (_, len) = hash_blob_streaming(
        &mut src,
        fmeta.len(),
        limits.max_file_bytes,
        ErrorCode::ResourceLimit,
        ErrorCode::Io,
        Some(&mut dst),
    )?;
    set_output_mode(&dst_path, mode_tag)?;
    Ok(len)
}

fn prepare_new_output_path(sandbox_root: &Path, rel: &RelPath) -> Result<PathBuf, MtcError> {
    let comps: Vec<&str> = rel.components().collect();
    let parent = ensure_parent_dirs_no_symlink(sandbox_root, &comps[..comps.len() - 1], 0o700)?;
    Ok(parent.join(comps[comps.len() - 1]))
}

fn create_new_output_file(path: &Path) -> Result<File, MtcError> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| {
            MtcError::new(
                ErrorCode::ActionFailed,
                format!("failed creating new output {}: {e}", path.display()),
            )
        })
}

fn write_new_output_bytes(
    sandbox_root: &Path,
    rel: &RelPath,
    bytes: &[u8],
    mode_tag: ModeTag,
) -> Result<(), MtcError> {
    let out_path = prepare_new_output_path(sandbox_root, rel)?;
    let mut f = create_new_output_file(&out_path)?;
    f.write_all(bytes)
        .map_err(|e| MtcError::new(ErrorCode::Io, format!("output write failed: {e}")))?;
    drop(f);
    set_output_mode(&out_path, mode_tag)
}

fn set_output_mode(path: &Path, mode_tag: ModeTag) -> Result<(), MtcError> {
    let unix_mode = match mode_tag {
        ModeTag::ExecutableFile => 0o755,
        ModeTag::RegularFile | ModeTag::Directory => 0o644,
    };
    fs::set_permissions(path, fs::Permissions::from_mode(unix_mode))
        .map_err(|e| MtcError::new(ErrorCode::Io, format!("chmod failed: {e}")))
}
