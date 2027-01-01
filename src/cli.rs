use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use crate::cas::{CasStore, CasVerifyReport, verify_cas};
use crate::engine::{
    AuditVerdict, PlanStatus, RunOptions, RunStatus, TaskPlanEntry, TaskRunEntry, audit_hermetic,
    plan_dag, run_dag, run_dag_checked_inputs,
};
use crate::error::{ErrorCode, ExitCode, MtcError};
use crate::fingerprint::{ActionKeyChange, ExplainCacheStatus, ExplainReport, explain_task};
use crate::json::{self, JsonNumber, JsonValue};
use crate::limits::ResourceLimits;
use crate::manifest::{DEFAULT_CAS_REL, parse_manifest_with_cas};
use crate::merkle::ModeTag;
use crate::path::{
    O_NOFOLLOW, O_NONBLOCK, canonicalize_dir, read_file_bounded, resolve_cas_rel_within_workspace,
    verify_open_flags_self_test,
};
use crate::sha256::Digest;

#[derive(Debug)]
enum Command {
    Help,
    Version,
    Plan {
        workspace: PathBuf,
        manifest: PathBuf,
        cas: Option<PathBuf>,
        json: bool,
    },
    Run {
        workspace: PathBuf,
        manifest: PathBuf,
        cas: Option<PathBuf>,
        no_cache: bool,
        cas_only: bool,
        verify_inputs: bool,
        json: bool,
    },
    Explain {
        workspace: PathBuf,
        manifest: PathBuf,
        task: String,
        cas: Option<PathBuf>,
        against_action: Option<Digest>,
        json: bool,
    },
    VerifyCas {
        cas: PathBuf,
        json: bool,
    },
    AuditHermetic {
        workspace: PathBuf,
        manifest: PathBuf,
        cas: Option<PathBuf>,
        json: bool,
    },
}

/// CLI entrypoint operating directly on `OsString` argv (handling non-UTF-8 arguments cleanly
/// without panicking) and propagating all stdout write/flush errors cleanly (e.g. `/dev/full`).
pub fn run_os_args<W1: Write, W2: Write>(
    args: &[OsString],
    stdout: &mut W1,
    stderr: &mut W2,
) -> u8 {
    let want_json = args.iter().any(|a| a == OsStr::new("--json"));
    let cmd = match parse_cli_args(args) {
        Ok(c) => c,
        Err(e) => {
            emit_error(&e, want_json, stderr);
            return e.exit_code().as_u8();
        }
    };

    let limits = ResourceLimits::default();
    match cmd {
        Command::Help => {
            let text = usage_text();
            if let Err(e) = write_stdout_checked(stdout, text.as_bytes()) {
                emit_error(&e, want_json, stderr);
                return e.exit_code().as_u8();
            }
            ExitCode::Success.as_u8()
        }
        Command::Version => {
            let line = format!("merkle-task-cas {}\n", env!("CARGO_PKG_VERSION"));
            if let Err(e) = write_stdout_checked(stdout, line.as_bytes()) {
                emit_error(&e, want_json, stderr);
                return e.exit_code().as_u8();
            }
            ExitCode::Success.as_u8()
        }
        Command::Plan {
            workspace,
            manifest,
            cas,
            json,
        } => match exec_plan(&workspace, &manifest, cas.as_deref(), &limits) {
            Ok(entries) => {
                let output = if json {
                    format_plan_json(&entries)
                } else {
                    format_plan_human(&entries)
                };
                if let Err(e) = write_stdout_checked(stdout, output.as_bytes()) {
                    emit_error(&e, json, stderr);
                    return e.exit_code().as_u8();
                }
                ExitCode::Success.as_u8()
            }
            Err(e) => {
                emit_error(&e, json, stderr);
                e.exit_code().as_u8()
            }
        },
        Command::Run {
            workspace,
            manifest,
            cas,
            no_cache,
            cas_only,
            verify_inputs,
            json,
        } => match exec_run(
            &workspace,
            &manifest,
            cas.as_deref(),
            no_cache,
            cas_only,
            verify_inputs,
            &limits,
        ) {
            Ok(entries) => {
                let output = if json {
                    format_run_json(&entries)
                } else {
                    format_run_human(&entries)
                };
                if let Err(e) = write_stdout_checked(stdout, output.as_bytes()) {
                    emit_error(&e, json, stderr);
                    return e.exit_code().as_u8();
                }
                ExitCode::Success.as_u8()
            }
            Err(e) => {
                emit_error(&e, json, stderr);
                e.exit_code().as_u8()
            }
        },
        Command::Explain {
            workspace,
            manifest,
            task,
            cas,
            against_action,
            json,
        } => match exec_explain(
            &workspace,
            &manifest,
            &task,
            cas.as_deref(),
            against_action,
            &limits,
        ) {
            Ok(report) => {
                let output = if json {
                    format_explain_json(&report)
                } else {
                    format_explain_human(&report)
                };
                if let Err(e) = write_stdout_checked(stdout, output.as_bytes()) {
                    emit_error(&e, json, stderr);
                    return e.exit_code().as_u8();
                }
                ExitCode::Success.as_u8()
            }
            Err(e) => {
                emit_error(&e, json, stderr);
                e.exit_code().as_u8()
            }
        },
        Command::VerifyCas { cas, json } => {
            if let Err(e) = verify_open_flags_self_test() {
                emit_error(&e, json, stderr);
                return e.exit_code().as_u8();
            }
            let store = CasStore::new(cas);
            match verify_cas(&store, &limits) {
                Ok(report) => {
                    let output = if json {
                        format_verify_cas_json(&report)
                    } else {
                        format_verify_cas_human(&report)
                    };
                    if let Err(e) = write_stdout_checked(stdout, output.as_bytes()) {
                        emit_error(&e, json, stderr);
                        return e.exit_code().as_u8();
                    }
                    if report.is_ok() {
                        ExitCode::Success.as_u8()
                    } else {
                        let first = report.corrupt.first();
                        let err = match first {
                            Some(c) => MtcError::cas_corrupt(c.object.clone(), c.reason.clone()),
                            None => MtcError::cas_corrupt("cas", "CAS verification failed"),
                        };
                        emit_error(&err, json, stderr);
                        ExitCode::DomainFailure.as_u8()
                    }
                }
                Err(e) => {
                    emit_error(&e, json, stderr);
                    e.exit_code().as_u8()
                }
            }
        }
        Command::AuditHermetic {
            workspace,
            manifest,
            cas,
            json,
        } => match exec_audit(&workspace, &manifest, cas.as_deref(), &limits) {
            Ok(verdicts) => {
                let first_err = first_audit_error(&verdicts);
                let output = if json {
                    format_audit_json(&verdicts, first_err.as_ref())
                } else {
                    format_audit_human(&verdicts)
                };
                if let Err(e) = write_stdout_checked(stdout, output.as_bytes()) {
                    emit_error(&e, json, stderr);
                    return e.exit_code().as_u8();
                }
                if let Some(err) = first_err {
                    emit_error(&err, json, stderr);
                    ExitCode::DomainFailure.as_u8()
                } else {
                    ExitCode::Success.as_u8()
                }
            }
            Err(e) => {
                emit_error(&e, json, stderr);
                e.exit_code().as_u8()
            }
        },
    }
}

/// Convenience wrapper for UTF-8 `&str` slices (useful in library tests).
pub fn run_args<W1: Write, W2: Write>(args: &[&str], stdout: &mut W1, stderr: &mut W2) -> u8 {
    let os: Vec<OsString> = args.iter().map(OsString::from).collect();
    run_os_args(&os, stdout, stderr)
}

fn write_stdout_checked<W: Write>(stdout: &mut W, bytes: &[u8]) -> Result<(), MtcError> {
    stdout
        .write_all(bytes)
        .and_then(|()| stdout.flush())
        .map_err(|e| MtcError::new(ErrorCode::Io, format!("stdout write failed: {e}")))
}

fn emit_error<W: Write>(err: &MtcError, as_json: bool, stderr: &mut W) {
    let payload = if as_json {
        format_error_json(err)
    } else {
        format!("error[{}]: {}\n", err.code, err.detail)
    };
    // Best-effort stderr write; never panic if stderr is closed or /dev/full.
    let _ = stderr.write_all(payload.as_bytes());
    let _ = stderr.flush();
}

fn parse_cli_args(args: &[OsString]) -> Result<Command, MtcError> {
    if args.len() < 2 {
        return Err(MtcError::new(
            ErrorCode::CliUsage,
            "missing subcommand; expected plan | run | explain | verify-cas | audit-hermetic",
        ));
    }

    // Validate UTF-8 across all arguments (clean ERR_CLI_USAGE exit 2 on non-UTF-8 argv).
    let mut utf8_args = Vec::with_capacity(args.len().saturating_sub(1));
    for (idx, raw) in args.iter().enumerate().skip(1) {
        let s = raw.to_str().ok_or_else(|| {
            MtcError::new(
                ErrorCode::CliUsage,
                format!("non-UTF-8 argument at argv[{idx}]"),
            )
        })?;
        utf8_args.push(s);
    }

    let sub = utf8_args[0];
    if matches!(sub, "--help" | "-h") {
        return Ok(Command::Help);
    }
    if matches!(sub, "--version" | "-V") {
        return Ok(Command::Version);
    }

    let rest = &utf8_args[1..];
    match sub {
        "plan" => {
            let mut workspace: Option<PathBuf> = None;
            let mut manifest: Option<PathBuf> = None;
            let mut cas: Option<PathBuf> = None;
            let mut json = false;
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i] {
                    "--workspace" => {
                        set_once(
                            &mut workspace,
                            take_flag_val(rest, &mut i, "--workspace")?,
                            "--workspace",
                        )?;
                    }
                    "--manifest" => {
                        set_once(
                            &mut manifest,
                            take_flag_val(rest, &mut i, "--manifest")?,
                            "--manifest",
                        )?;
                    }
                    "--cas" => {
                        set_once(&mut cas, take_flag_val(rest, &mut i, "--cas")?, "--cas")?;
                    }
                    "--json" => {
                        json = true;
                        i += 1;
                    }
                    other => {
                        return Err(MtcError::new(
                            ErrorCode::CliUsage,
                            format!("plan: unexpected argument {other:?}"),
                        ));
                    }
                }
            }
            Ok(Command::Plan {
                workspace: workspace.ok_or_else(|| {
                    MtcError::new(ErrorCode::CliUsage, "plan: missing --workspace <dir>")
                })?,
                manifest: manifest.ok_or_else(|| {
                    MtcError::new(ErrorCode::CliUsage, "plan: missing --manifest <file>")
                })?,
                cas,
                json,
            })
        }

        "run" => {
            let mut workspace: Option<PathBuf> = None;
            let mut manifest: Option<PathBuf> = None;
            let mut cas: Option<PathBuf> = None;
            let mut no_cache = false;
            let mut cas_only = false;
            let mut verify_inputs = false;
            let mut json = false;
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i] {
                    "--workspace" => {
                        set_once(
                            &mut workspace,
                            take_flag_val(rest, &mut i, "--workspace")?,
                            "--workspace",
                        )?;
                    }
                    "--manifest" => {
                        set_once(
                            &mut manifest,
                            take_flag_val(rest, &mut i, "--manifest")?,
                            "--manifest",
                        )?;
                    }
                    "--cas" => {
                        set_once(&mut cas, take_flag_val(rest, &mut i, "--cas")?, "--cas")?;
                    }
                    "--no-cache" => {
                        no_cache = true;
                        i += 1;
                    }
                    "--cas-only" => {
                        cas_only = true;
                        i += 1;
                    }
                    "--verify-inputs" => {
                        verify_inputs = true;
                        i += 1;
                    }
                    "--json" => {
                        json = true;
                        i += 1;
                    }
                    other => {
                        return Err(MtcError::new(
                            ErrorCode::CliUsage,
                            format!("run: unexpected argument {other:?}"),
                        ));
                    }
                }
            }
            Ok(Command::Run {
                workspace: workspace.ok_or_else(|| {
                    MtcError::new(ErrorCode::CliUsage, "run: missing --workspace <dir>")
                })?,
                manifest: manifest.ok_or_else(|| {
                    MtcError::new(ErrorCode::CliUsage, "run: missing --manifest <file>")
                })?,
                cas,
                no_cache,
                cas_only,
                verify_inputs,
                json,
            })
        }

        "explain" => {
            let mut workspace: Option<PathBuf> = None;
            let mut manifest: Option<PathBuf> = None;
            let mut task: Option<String> = None;
            let mut cas: Option<PathBuf> = None;
            let mut against_action: Option<Digest> = None;
            let mut json = false;
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i] {
                    "--workspace" => {
                        set_once(
                            &mut workspace,
                            take_flag_val(rest, &mut i, "--workspace")?,
                            "--workspace",
                        )?;
                    }
                    "--manifest" => {
                        set_once(
                            &mut manifest,
                            take_flag_val(rest, &mut i, "--manifest")?,
                            "--manifest",
                        )?;
                    }
                    "--task" => {
                        let val = take_str_val(rest, &mut i, "--task")?;
                        set_once_str(&mut task, val, "--task")?;
                    }
                    "--cas" => {
                        set_once(&mut cas, take_flag_val(rest, &mut i, "--cas")?, "--cas")?;
                    }
                    "--against-action" => {
                        let hex = take_str_val(rest, &mut i, "--against-action")?;
                        let digest = Digest::from_hex_lower(&hex).ok_or_else(|| {
                            MtcError::new(
                                ErrorCode::CliUsage,
                                format!(
                                    "explain: invalid --against-action digest {hex:?}; expected 64 lowercase hex chars"
                                ),
                            )
                        })?;
                        if against_action.is_some() {
                            return Err(MtcError::new(
                                ErrorCode::CliUsage,
                                "duplicate flag --against-action",
                            ));
                        }
                        against_action = Some(digest);
                    }
                    "--json" => {
                        json = true;
                        i += 1;
                    }
                    other => {
                        return Err(MtcError::new(
                            ErrorCode::CliUsage,
                            format!("explain: unexpected argument {other:?}"),
                        ));
                    }
                }
            }
            Ok(Command::Explain {
                workspace: workspace.ok_or_else(|| {
                    MtcError::new(ErrorCode::CliUsage, "explain: missing --workspace <dir>")
                })?,
                manifest: manifest.ok_or_else(|| {
                    MtcError::new(ErrorCode::CliUsage, "explain: missing --manifest <file>")
                })?,
                task: task.ok_or_else(|| {
                    MtcError::new(ErrorCode::CliUsage, "explain: missing --task <id>")
                })?,
                cas,
                against_action,
                json,
            })
        }

        "verify-cas" => {
            let mut cas: Option<PathBuf> = None;
            let mut json = false;
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i] {
                    "--cas" => {
                        set_once(&mut cas, take_flag_val(rest, &mut i, "--cas")?, "--cas")?;
                    }
                    "--json" => {
                        json = true;
                        i += 1;
                    }
                    other => {
                        return Err(MtcError::new(
                            ErrorCode::CliUsage,
                            format!("verify-cas: unexpected argument {other:?}"),
                        ));
                    }
                }
            }
            Ok(Command::VerifyCas {
                cas: cas.ok_or_else(|| {
                    MtcError::new(ErrorCode::CliUsage, "verify-cas: missing --cas <dir>")
                })?,
                json,
            })
        }

        "audit-hermetic" => {
            let mut workspace: Option<PathBuf> = None;
            let mut manifest: Option<PathBuf> = None;
            let mut cas: Option<PathBuf> = None;
            let mut json = false;
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i] {
                    "--workspace" => {
                        set_once(
                            &mut workspace,
                            take_flag_val(rest, &mut i, "--workspace")?,
                            "--workspace",
                        )?;
                    }
                    "--manifest" => {
                        set_once(
                            &mut manifest,
                            take_flag_val(rest, &mut i, "--manifest")?,
                            "--manifest",
                        )?;
                    }
                    "--cas" => {
                        set_once(&mut cas, take_flag_val(rest, &mut i, "--cas")?, "--cas")?;
                    }
                    "--json" => {
                        json = true;
                        i += 1;
                    }
                    other => {
                        return Err(MtcError::new(
                            ErrorCode::CliUsage,
                            format!("audit-hermetic: unexpected argument {other:?}"),
                        ));
                    }
                }
            }
            Ok(Command::AuditHermetic {
                workspace: workspace.ok_or_else(|| {
                    MtcError::new(
                        ErrorCode::CliUsage,
                        "audit-hermetic: missing --workspace <dir>",
                    )
                })?,
                manifest: manifest.ok_or_else(|| {
                    MtcError::new(
                        ErrorCode::CliUsage,
                        "audit-hermetic: missing --manifest <file>",
                    )
                })?,
                cas,
                json,
            })
        }

        other => Err(MtcError::new(
            ErrorCode::CliUsage,
            format!("unknown subcommand {other:?}"),
        )),
    }
}

fn take_flag_val(rest: &[&str], idx: &mut usize, flag: &str) -> Result<PathBuf, MtcError> {
    let Some(&val) = rest.get(*idx + 1) else {
        return Err(MtcError::new(
            ErrorCode::CliUsage,
            format!("flag {flag} requires a value"),
        ));
    };
    *idx += 2;
    Ok(PathBuf::from(val))
}

fn take_str_val(rest: &[&str], idx: &mut usize, flag: &str) -> Result<String, MtcError> {
    let Some(&val) = rest.get(*idx + 1) else {
        return Err(MtcError::new(
            ErrorCode::CliUsage,
            format!("flag {flag} requires a value"),
        ));
    };
    *idx += 2;
    Ok(val.to_owned())
}

fn set_once(slot: &mut Option<PathBuf>, val: PathBuf, flag: &str) -> Result<(), MtcError> {
    if slot.is_some() {
        return Err(MtcError::new(
            ErrorCode::CliUsage,
            format!("duplicate flag {flag}"),
        ));
    }
    *slot = Some(val);
    Ok(())
}

fn set_once_str(slot: &mut Option<String>, val: String, flag: &str) -> Result<(), MtcError> {
    if slot.is_some() {
        return Err(MtcError::new(
            ErrorCode::CliUsage,
            format!("duplicate flag {flag}"),
        ));
    }
    *slot = Some(val);
    Ok(())
}

fn read_manifest_file(path: &Path, limits: &ResourceLimits) -> Result<Vec<u8>, MtcError> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        MtcError::new(
            ErrorCode::Io,
            format!("failed to stat manifest {}: {e}", path.display()),
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(MtcError::new(
            ErrorCode::SymlinkForbidden,
            format!("manifest {} must not be a symlink", path.display()),
        ));
    }
    if !meta.file_type().is_file() {
        return Err(MtcError::new(
            ErrorCode::SpecialFileForbidden,
            format!("manifest {} is not a regular file", path.display()),
        ));
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)
        .map_err(|e| {
            MtcError::new(
                ErrorCode::Io,
                format!("failed to open manifest {}: {e}", path.display()),
            )
        })?;
    let fmeta = file
        .metadata()
        .map_err(|e| MtcError::new(ErrorCode::Io, format!("manifest fstat failed: {e}")))?;
    if !fmeta.file_type().is_file() {
        return Err(MtcError::new(
            ErrorCode::SpecialFileForbidden,
            format!("manifest {} is not a regular file", path.display()),
        ));
    }
    read_file_bounded(
        &mut file,
        fmeta.len(),
        limits.max_manifest_bytes as u64,
        ErrorCode::ResourceLimit,
        ErrorCode::Io,
    )
}

fn exec_plan(
    workspace: &Path,
    manifest_path: &Path,
    cas_opt: Option<&Path>,
    limits: &ResourceLimits,
) -> Result<Vec<TaskPlanEntry>, MtcError> {
    verify_open_flags_self_test()?;
    let ws_canon = canonicalize_dir(workspace)?;
    let cas_path = cas_opt
        .map(Path::to_path_buf)
        .unwrap_or_else(|| ws_canon.join(DEFAULT_CAS_REL));
    let cas_rel = resolve_cas_rel_within_workspace(&ws_canon, &cas_path)?;
    let raw = read_manifest_file(manifest_path, limits)?;
    let manifest = parse_manifest_with_cas(&raw, cas_rel.as_deref(), limits)?;
    let store = CasStore::new(cas_path);
    plan_dag(&ws_canon, &store, &manifest, limits)
}

fn exec_run(
    workspace: &Path,
    manifest_path: &Path,
    cas_opt: Option<&Path>,
    no_cache: bool,
    cas_only: bool,
    verify_inputs: bool,
    limits: &ResourceLimits,
) -> Result<Vec<TaskRunEntry>, MtcError> {
    verify_open_flags_self_test()?;
    let ws_canon = canonicalize_dir(workspace)?;
    let cas_path = cas_opt
        .map(Path::to_path_buf)
        .unwrap_or_else(|| ws_canon.join(DEFAULT_CAS_REL));
    let cas_rel = resolve_cas_rel_within_workspace(&ws_canon, &cas_path)?;
    let raw = read_manifest_file(manifest_path, limits)?;
    let manifest = parse_manifest_with_cas(&raw, cas_rel.as_deref(), limits)?;
    let store = CasStore::new(cas_path);
    let opts = RunOptions {
        no_cache,
        cas_only,
        limits: limits.clone(),
    };
    if verify_inputs {
        run_dag_checked_inputs(&ws_canon, &store, &manifest, opts)
    } else {
        run_dag(&ws_canon, &store, &manifest, opts)
    }
}

fn exec_explain(
    workspace: &Path,
    manifest_path: &Path,
    task_id: &str,
    cas_opt: Option<&Path>,
    against_action: Option<Digest>,
    limits: &ResourceLimits,
) -> Result<ExplainReport, MtcError> {
    verify_open_flags_self_test()?;
    let ws_canon = canonicalize_dir(workspace)?;
    let cas_path = cas_opt
        .map(Path::to_path_buf)
        .unwrap_or_else(|| ws_canon.join(DEFAULT_CAS_REL));
    let cas_rel = resolve_cas_rel_within_workspace(&ws_canon, &cas_path)?;
    let raw = read_manifest_file(manifest_path, limits)?;
    let manifest = parse_manifest_with_cas(&raw, cas_rel.as_deref(), limits)?;
    let store = CasStore::new(cas_path);
    explain_task(
        &ws_canon,
        &store,
        &manifest,
        task_id,
        against_action,
        limits,
    )
}

fn exec_audit(
    workspace: &Path,
    manifest_path: &Path,
    cas_opt: Option<&Path>,
    limits: &ResourceLimits,
) -> Result<Vec<(String, AuditVerdict)>, MtcError> {
    verify_open_flags_self_test()?;
    let ws_canon = canonicalize_dir(workspace)?;
    let cas_rel = match cas_opt {
        Some(p) => resolve_cas_rel_within_workspace(&ws_canon, p)?,
        None => Some(DEFAULT_CAS_REL.to_owned()),
    };
    let raw = read_manifest_file(manifest_path, limits)?;
    let manifest = parse_manifest_with_cas(&raw, cas_rel.as_deref(), limits)?;
    let store_opt = cas_opt.map(CasStore::open);
    audit_hermetic(&ws_canon, store_opt.as_ref(), &manifest, limits)
}

fn first_audit_error(verdicts: &[(String, AuditVerdict)]) -> Option<MtcError> {
    for (tid, verdict) in verdicts {
        if let Some(code) = verdict.error_code() {
            let mut err = MtcError::new(code, format!("task {tid}: {}", verdict.detail()));
            if let Some(p1) = verdict.pass1_code() {
                err.pass1_code = Some(p1);
            }
            return Some(err);
        }
    }
    None
}

fn format_error_json(err: &MtcError) -> String {
    let mut obj = BTreeMap::new();
    obj.insert(
        "code".to_owned(),
        JsonValue::String(err.code.as_str().to_owned()),
    );
    if let Some(cycle) = &err.cycle {
        obj.insert(
            "cycle".to_owned(),
            JsonValue::Array(cycle.iter().cloned().map(JsonValue::String).collect()),
        );
    }
    obj.insert("detail".to_owned(), JsonValue::String(err.detail.clone()));
    obj.insert(
        "exit_code".to_owned(),
        JsonValue::Number(JsonNumber::U64(err.exit_code().as_u8() as u64)),
    );
    if let Some(object) = &err.object {
        obj.insert("object".to_owned(), JsonValue::String(object.clone()));
    }
    if let Some(p1) = err.pass1_code {
        obj.insert(
            "pass1_code".to_owned(),
            JsonValue::String(p1.as_str().to_owned()),
        );
    }
    obj.insert(
        "schema".to_owned(),
        JsonValue::String("mtc.error.v1".to_owned()),
    );
    json::to_canonical_line(&JsonValue::Object(obj))
}

fn format_plan_json(entries: &[TaskPlanEntry]) -> String {
    let order = entries
        .iter()
        .map(|e| JsonValue::String(e.task_id.clone()))
        .collect();
    let tasks = entries
        .iter()
        .map(|e| {
            let mut t = BTreeMap::new();
            match &e.status {
                PlanStatus::CacheHit {
                    action_digest,
                    cached_output_tree,
                } => {
                    t.insert(
                        "action_digest".to_owned(),
                        JsonValue::String(action_digest.to_hex()),
                    );
                    t.insert(
                        "cached_output_tree".to_owned(),
                        JsonValue::String(cached_output_tree.to_hex()),
                    );
                    t.insert("dirty_deps".to_owned(), JsonValue::Array(Vec::new()));
                    t.insert(
                        "status".to_owned(),
                        JsonValue::String("cache_hit".to_owned()),
                    );
                }
                PlanStatus::DirtyDirect { action_digest } => {
                    t.insert(
                        "action_digest".to_owned(),
                        JsonValue::String(action_digest.to_hex()),
                    );
                    t.insert("cached_output_tree".to_owned(), JsonValue::Null);
                    t.insert("dirty_deps".to_owned(), JsonValue::Array(Vec::new()));
                    t.insert(
                        "status".to_owned(),
                        JsonValue::String("dirty_direct".to_owned()),
                    );
                }
                PlanStatus::DirtyTransitive { dirty_deps } => {
                    t.insert("action_digest".to_owned(), JsonValue::Null);
                    t.insert("cached_output_tree".to_owned(), JsonValue::Null);
                    t.insert(
                        "dirty_deps".to_owned(),
                        JsonValue::Array(
                            dirty_deps.iter().cloned().map(JsonValue::String).collect(),
                        ),
                    );
                    t.insert(
                        "status".to_owned(),
                        JsonValue::String("dirty_transitive".to_owned()),
                    );
                }
            }
            t.insert("task_id".to_owned(), JsonValue::String(e.task_id.clone()));
            JsonValue::Object(t)
        })
        .collect();

    let mut root = BTreeMap::new();
    root.insert("order".to_owned(), JsonValue::Array(order));
    root.insert(
        "schema".to_owned(),
        JsonValue::String("mtc.plan.v1".to_owned()),
    );
    root.insert("tasks".to_owned(), JsonValue::Array(tasks));
    json::to_canonical_line(&JsonValue::Object(root))
}

fn format_plan_human(entries: &[TaskPlanEntry]) -> String {
    let mut out = String::new();
    for e in entries {
        use std::fmt::Write;
        let _ = match &e.status {
            PlanStatus::CacheHit {
                action_digest,
                cached_output_tree,
            } => writeln!(
                out,
                "cache_hit        {} action={} output_tree={}",
                e.task_id,
                action_digest.to_hex(),
                cached_output_tree.to_hex()
            ),
            PlanStatus::DirtyDirect { action_digest } => writeln!(
                out,
                "dirty_direct     {} action={}",
                e.task_id,
                action_digest.to_hex()
            ),
            PlanStatus::DirtyTransitive { dirty_deps } => writeln!(
                out,
                "dirty_transitive {} dirty_deps=[{}]",
                e.task_id,
                dirty_deps.join(",")
            ),
        };
    }
    out
}

fn format_run_json(entries: &[TaskRunEntry]) -> String {
    let order = entries
        .iter()
        .map(|e| JsonValue::String(e.task_id.clone()))
        .collect();
    let mut cache_hits = 0u64;
    let mut executed = 0u64;
    let tasks = entries
        .iter()
        .map(|e| {
            let status = match e.status {
                RunStatus::CacheHit => {
                    cache_hits += 1;
                    "cache_hit"
                }
                RunStatus::Executed => {
                    executed += 1;
                    "executed"
                }
            };
            let mut t = BTreeMap::new();
            t.insert(
                "action_digest".to_owned(),
                JsonValue::String(e.action_digest.to_hex()),
            );
            t.insert(
                "input_tree_digest".to_owned(),
                JsonValue::String(e.input_tree_digest.to_hex()),
            );
            t.insert(
                "output_tree_digest".to_owned(),
                JsonValue::String(e.output_tree_digest.to_hex()),
            );
            t.insert(
                "receipt_sha256".to_owned(),
                JsonValue::String(e.receipt_sha256.to_hex()),
            );
            t.insert("status".to_owned(), JsonValue::String(status.to_owned()));
            t.insert("task_id".to_owned(), JsonValue::String(e.task_id.clone()));
            JsonValue::Object(t)
        })
        .collect();

    let mut summary = BTreeMap::new();
    summary.insert(
        "cache_hits".to_owned(),
        JsonValue::Number(JsonNumber::U64(cache_hits)),
    );
    summary.insert(
        "executed".to_owned(),
        JsonValue::Number(JsonNumber::U64(executed)),
    );

    let mut root = BTreeMap::new();
    root.insert("order".to_owned(), JsonValue::Array(order));
    root.insert(
        "schema".to_owned(),
        JsonValue::String("mtc.run.v1".to_owned()),
    );
    root.insert("summary".to_owned(), JsonValue::Object(summary));
    root.insert("tasks".to_owned(), JsonValue::Array(tasks));
    json::to_canonical_line(&JsonValue::Object(root))
}

fn format_run_human(entries: &[TaskRunEntry]) -> String {
    let mut out = String::new();
    for e in entries {
        use std::fmt::Write;
        let status = match e.status {
            RunStatus::CacheHit => "cache_hit",
            RunStatus::Executed => "executed ",
        };
        let _ = writeln!(
            out,
            "{status} {} action={} output_tree={}",
            e.task_id,
            e.action_digest.to_hex(),
            e.output_tree_digest.to_hex()
        );
    }
    out
}

fn format_verify_cas_json(report: &CasVerifyReport) -> String {
    let corrupt_arr = report
        .corrupt
        .iter()
        .map(|c| {
            let mut m = BTreeMap::new();
            m.insert("object".to_owned(), JsonValue::String(c.object.clone()));
            m.insert("reason".to_owned(), JsonValue::String(c.reason.clone()));
            JsonValue::Object(m)
        })
        .collect();

    let mut root = BTreeMap::new();
    root.insert(
        "actions".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.actions as u64)),
    );
    root.insert(
        "blobs".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.blobs as u64)),
    );
    root.insert("corrupt".to_owned(), JsonValue::Array(corrupt_arr));
    root.insert(
        "receipts".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.receipts as u64)),
    );
    root.insert(
        "schema".to_owned(),
        JsonValue::String("mtc.verify-cas.v1".to_owned()),
    );
    root.insert(
        "status".to_owned(),
        JsonValue::String(if report.is_ok() { "ok" } else { "corrupt" }.to_owned()),
    );
    root.insert(
        "tmp_leftovers".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.tmp_leftovers as u64)),
    );
    root.insert(
        "total_bytes".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.total_bytes)),
    );
    root.insert(
        "trees".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.trees as u64)),
    );
    json::to_canonical_line(&JsonValue::Object(root))
}

fn format_verify_cas_human(report: &CasVerifyReport) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let status = if report.is_ok() { "ok" } else { "corrupt" };
    let _ = writeln!(
        out,
        "status={status} blobs={} trees={} actions={} receipts={} total_bytes={} tmp_leftovers={} corrupt={}",
        report.blobs,
        report.trees,
        report.actions,
        report.receipts,
        report.total_bytes,
        report.tmp_leftovers,
        report.corrupt.len()
    );
    for c in &report.corrupt {
        let _ = writeln!(out, "corrupt {}: {}", c.object, c.reason);
    }
    out
}

fn format_audit_json(verdicts: &[(String, AuditVerdict)], first_err: Option<&MtcError>) -> String {
    let order = verdicts
        .iter()
        .map(|(tid, _)| JsonValue::String(tid.clone()))
        .collect();
    let tasks = verdicts
        .iter()
        .map(|(tid, v)| {
            let mut t = BTreeMap::new();
            t.insert("detail".to_owned(), JsonValue::String(v.detail()));
            t.insert(
                "error_code".to_owned(),
                match v.error_code() {
                    Some(c) => JsonValue::String(c.as_str().to_owned()),
                    None => JsonValue::Null,
                },
            );
            t.insert(
                "pass1_code".to_owned(),
                match v.pass1_code() {
                    Some(c) => JsonValue::String(c.as_str().to_owned()),
                    None => JsonValue::Null,
                },
            );
            t.insert("task_id".to_owned(), JsonValue::String(tid.clone()));
            t.insert(
                "verdict".to_owned(),
                JsonValue::String(v.as_str().to_owned()),
            );
            JsonValue::Object(t)
        })
        .collect();

    let mut root = BTreeMap::new();
    root.insert(
        "error_code".to_owned(),
        match first_err {
            Some(e) => JsonValue::String(e.code.as_str().to_owned()),
            None => JsonValue::Null,
        },
    );
    root.insert("order".to_owned(), JsonValue::Array(order));
    root.insert(
        "schema".to_owned(),
        JsonValue::String("mtc.audit.v1".to_owned()),
    );
    root.insert(
        "status".to_owned(),
        JsonValue::String(if first_err.is_none() { "ok" } else { "failed" }.to_owned()),
    );
    root.insert("tasks".to_owned(), JsonValue::Array(tasks));
    json::to_canonical_line(&JsonValue::Object(root))
}

fn format_audit_human(verdicts: &[(String, AuditVerdict)]) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for (tid, v) in verdicts {
        let _ = writeln!(out, "{:<24} {} ({})", v.as_str(), tid, v.detail());
    }
    out
}

pub(crate) fn action_key_change_to_json(change: &ActionKeyChange) -> JsonValue {
    let mut obj = BTreeMap::new();
    match change {
        ActionKeyChange::TaskIdChanged { from, to } => {
            obj.insert("from".to_owned(), JsonValue::String(from.clone()));
            obj.insert(
                "kind".to_owned(),
                JsonValue::String("task_id_changed".to_owned()),
            );
            obj.insert("to".to_owned(), JsonValue::String(to.clone()));
        }
        ActionKeyChange::ArgvChanged { from, to } => {
            obj.insert(
                "from".to_owned(),
                JsonValue::Array(from.iter().cloned().map(JsonValue::String).collect()),
            );
            obj.insert(
                "kind".to_owned(),
                JsonValue::String("argv_changed".to_owned()),
            );
            obj.insert(
                "to".to_owned(),
                JsonValue::Array(to.iter().cloned().map(JsonValue::String).collect()),
            );
        }
        ActionKeyChange::EnvAdded { key, value } => {
            obj.insert("key".to_owned(), JsonValue::String(key.clone()));
            obj.insert("kind".to_owned(), JsonValue::String("env_added".to_owned()));
            obj.insert("value".to_owned(), JsonValue::String(value.clone()));
        }
        ActionKeyChange::EnvRemoved { key, value } => {
            obj.insert("key".to_owned(), JsonValue::String(key.clone()));
            obj.insert(
                "kind".to_owned(),
                JsonValue::String("env_removed".to_owned()),
            );
            obj.insert("value".to_owned(), JsonValue::String(value.clone()));
        }
        ActionKeyChange::EnvChanged { key, from, to } => {
            obj.insert("from".to_owned(), JsonValue::String(from.clone()));
            obj.insert("key".to_owned(), JsonValue::String(key.clone()));
            obj.insert(
                "kind".to_owned(),
                JsonValue::String("env_changed".to_owned()),
            );
            obj.insert("to".to_owned(), JsonValue::String(to.clone()));
        }
        ActionKeyChange::InputTreeChanged { from, to } => {
            obj.insert("from".to_owned(), JsonValue::String(from.to_hex()));
            obj.insert(
                "kind".to_owned(),
                JsonValue::String("input_tree_changed".to_owned()),
            );
            obj.insert("to".to_owned(), JsonValue::String(to.to_hex()));
        }
        ActionKeyChange::DepAdded { dep_id, digest } => {
            obj.insert("dep_id".to_owned(), JsonValue::String(dep_id.clone()));
            obj.insert("digest".to_owned(), JsonValue::String(digest.to_hex()));
            obj.insert("kind".to_owned(), JsonValue::String("dep_added".to_owned()));
        }
        ActionKeyChange::DepRemoved { dep_id, digest } => {
            obj.insert("dep_id".to_owned(), JsonValue::String(dep_id.clone()));
            obj.insert("digest".to_owned(), JsonValue::String(digest.to_hex()));
            obj.insert(
                "kind".to_owned(),
                JsonValue::String("dep_removed".to_owned()),
            );
        }
        ActionKeyChange::DepChanged { dep_id, from, to } => {
            obj.insert("dep_id".to_owned(), JsonValue::String(dep_id.clone()));
            obj.insert("from".to_owned(), JsonValue::String(from.to_hex()));
            obj.insert(
                "kind".to_owned(),
                JsonValue::String("dep_changed".to_owned()),
            );
            obj.insert("to".to_owned(), JsonValue::String(to.to_hex()));
        }
        ActionKeyChange::DeclaredOutputsChanged { added, removed } => {
            obj.insert(
                "added".to_owned(),
                JsonValue::Array(added.iter().cloned().map(JsonValue::String).collect()),
            );
            obj.insert(
                "kind".to_owned(),
                JsonValue::String("declared_outputs_changed".to_owned()),
            );
            obj.insert(
                "removed".to_owned(),
                JsonValue::Array(removed.iter().cloned().map(JsonValue::String).collect()),
            );
        }
    }
    JsonValue::Object(obj)
}

fn format_explain_json(report: &ExplainReport) -> String {
    let b = &report.breakdown;
    let inputs_arr = b
        .inputs
        .iter()
        .map(|fp| {
            let mode_str = match fp.mode_tag {
                ModeTag::RegularFile => "regular",
                ModeTag::ExecutableFile => "executable",
                ModeTag::Directory => "directory",
            };
            let mut m = BTreeMap::new();
            m.insert(
                "blob_digest".to_owned(),
                JsonValue::String(fp.blob_digest.to_hex()),
            );
            m.insert(
                "byte_len".to_owned(),
                JsonValue::Number(JsonNumber::U64(fp.byte_len)),
            );
            m.insert("mode".to_owned(), JsonValue::String(mode_str.to_owned()));
            m.insert(
                "path".to_owned(),
                JsonValue::String(fp.path.as_str().to_owned()),
            );
            JsonValue::Object(m)
        })
        .collect();

    let mut dep_map = BTreeMap::new();
    for (dep_id, d) in &b.dep_output_digests {
        dep_map.insert(dep_id.clone(), JsonValue::String(d.to_hex()));
    }

    let (status_str, cached_tree, dirty_deps) = match &report.cache_status {
        ExplainCacheStatus::CacheHit { cached_output_tree } => (
            "cache_hit",
            JsonValue::String(cached_output_tree.to_hex()),
            Vec::new(),
        ),
        ExplainCacheStatus::DirtyDirect => ("dirty_direct", JsonValue::Null, Vec::new()),
        ExplainCacheStatus::DirtyTransitive { dirty_deps } => (
            "dirty_transitive",
            JsonValue::Null,
            dirty_deps.iter().cloned().map(JsonValue::String).collect(),
        ),
    };

    let changes_arr = report
        .changes
        .iter()
        .map(action_key_change_to_json)
        .collect();

    let mut root = BTreeMap::new();
    root.insert(
        "action_digest".to_owned(),
        JsonValue::String(b.action_digest.to_hex()),
    );
    root.insert(
        "action_preimage_bytes".to_owned(),
        JsonValue::Number(JsonNumber::U64(b.action_preimage_bytes as u64)),
    );
    root.insert(
        "against_action".to_owned(),
        match report.against_action {
            Some(d) => JsonValue::String(d.to_hex()),
            None => JsonValue::Null,
        },
    );
    root.insert(
        "argv_digest".to_owned(),
        JsonValue::String(b.argv_digest.to_hex()),
    );
    root.insert(
        "cache_status".to_owned(),
        JsonValue::String(status_str.to_owned()),
    );
    root.insert("cached_output_tree".to_owned(), cached_tree);
    root.insert("changes".to_owned(), JsonValue::Array(changes_arr));
    root.insert("dep_output_digests".to_owned(), JsonValue::Object(dep_map));
    root.insert("dirty_deps".to_owned(), JsonValue::Array(dirty_deps));
    root.insert(
        "env_digest".to_owned(),
        JsonValue::String(b.env_digest.to_hex()),
    );
    root.insert(
        "fingerprint_digest".to_owned(),
        JsonValue::String(b.fingerprint_digest.to_hex()),
    );
    root.insert(
        "input_tree_digest".to_owned(),
        JsonValue::String(b.input_tree_digest.to_hex()),
    );
    root.insert("inputs".to_owned(), JsonValue::Array(inputs_arr));
    root.insert(
        "schema".to_owned(),
        JsonValue::String("mtc.explain.v1".to_owned()),
    );
    root.insert("task_id".to_owned(), JsonValue::String(b.task_id.clone()));
    json::to_canonical_line(&JsonValue::Object(root))
}

fn format_explain_human(report: &ExplainReport) -> String {
    use std::fmt::Write;
    let b = &report.breakdown;
    let mut out = String::new();
    let status = match &report.cache_status {
        ExplainCacheStatus::CacheHit { cached_output_tree } => {
            format!("cache_hit (output_tree={})", cached_output_tree.to_hex())
        }
        ExplainCacheStatus::DirtyDirect => "dirty_direct".to_owned(),
        ExplainCacheStatus::DirtyTransitive { dirty_deps } => {
            format!("dirty_transitive (dirty_deps=[{}])", dirty_deps.join(","))
        }
    };
    let _ = writeln!(out, "task_id={} cache_status={status}", b.task_id);
    let _ = writeln!(
        out,
        "action_digest={} preimage_bytes={}",
        b.action_digest.to_hex(),
        b.action_preimage_bytes
    );
    let _ = writeln!(out, "fingerprint_digest={}", b.fingerprint_digest.to_hex());
    let _ = writeln!(
        out,
        "argv_digest={} env_digest={} input_tree_digest={}",
        b.argv_digest.to_hex(),
        b.env_digest.to_hex(),
        b.input_tree_digest.to_hex()
    );
    for fp in &b.inputs {
        let mode = match fp.mode_tag {
            ModeTag::RegularFile => "regular",
            ModeTag::ExecutableFile => "executable",
            ModeTag::Directory => "directory",
        };
        let _ = writeln!(
            out,
            "input {} mode={mode} bytes={} blob={}",
            fp.path.as_str(),
            fp.byte_len,
            fp.blob_digest.to_hex()
        );
    }
    if let Some(prev) = report.against_action {
        let _ = writeln!(
            out,
            "against_action={} changes={}",
            prev.to_hex(),
            report.changes.len()
        );
        for c in &report.changes {
            let _ = writeln!(out, "change {c:?}");
        }
    }
    out
}

fn usage_text() -> &'static str {
    "Usage:\n\
     \x20 merkle-task-cas plan           --workspace <dir> --manifest <file> [--cas <dir>] [--json]\n\
     \x20 merkle-task-cas run            --workspace <dir> --manifest <file> [--cas <dir>] [--no-cache] [--cas-only] [--verify-inputs] [--json]\n\
     \x20 merkle-task-cas explain        --workspace <dir> --manifest <file> --task <id> [--cas <dir>] [--against-action <64hex>] [--json]\n\
     \x20 merkle-task-cas verify-cas     --cas <dir> [--json]\n\
     \x20 merkle-task-cas audit-hermetic --workspace <dir> --manifest <file> [--cas <dir>] [--json]\n"
}
