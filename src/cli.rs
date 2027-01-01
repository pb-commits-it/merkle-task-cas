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
use crate::gc::{
    GcOptions, GcReport, PinRecord, gc_cas, pin_list, pin_manifest_receipts, pin_remove,
    pin_set_actions,
};
use crate::json::{self, JsonNumber, JsonValue};
use crate::limits::ResourceLimits;
use crate::manifest::{DEFAULT_CAS_REL, parse_manifest_with_cas};
use crate::merkle::ModeTag;
use crate::pack::{PackOptions, PackReport, UnpackOptions, UnpackReport, pack_cas, unpack_cas};
use crate::path::{
    O_NOFOLLOW, O_NONBLOCK, canonicalize_dir, read_file_bounded, resolve_cas_rel_within_workspace,
    verify_open_flags_self_test,
};
use crate::sarif::format_verify_cas_sarif;
use crate::scheduler::{
    ParallelRunOptions, ProfileReport, TraceDiffReport, WeightModel, analyze_critical_path,
    decode_trace_json, diff_traces, run_dag_parallel, write_trace_atomic,
};
use crate::sha256::Digest;
use crate::svg::{SvgOptions, SvgRenderReport, render_dag_svg, write_svg_atomic};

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
        jobs: usize,
        trace_out: Option<PathBuf>,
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
    Profile {
        workspace: PathBuf,
        manifest: PathBuf,
        cas: Option<PathBuf>,
        weight: WeightModel,
        trace: Option<PathBuf>,
        json: bool,
    },
    Diff {
        base: PathBuf,
        target: PathBuf,
        cas: Option<PathBuf>,
        json: bool,
    },
    Pin {
        cas: PathBuf,
        mode: PinCliMode,
        json: bool,
    },
    Gc {
        cas: PathBuf,
        dry_run: bool,
        recover_journal: bool,
        break_stale_lock: bool,
        keep_actions: Vec<Digest>,
        json: bool,
    },
    Pack {
        cas: PathBuf,
        out: PathBuf,
        pin: Option<String>,
        actions: Vec<Digest>,
        json: bool,
    },
    Unpack {
        input: PathBuf,
        cas: Option<PathBuf>,
        verify_only: bool,
        overwrite_pins: bool,
        json: bool,
    },
    VerifyCas {
        cas: PathBuf,
        format: VerifyCasFormat,
    },
    RenderSvg {
        workspace: PathBuf,
        manifest: PathBuf,
        out: PathBuf,
        cas: Option<PathBuf>,
        trace: Option<PathBuf>,
        title: Option<String>,
        json: bool,
    },
    AuditHermetic {
        workspace: PathBuf,
        manifest: PathBuf,
        cas: Option<PathBuf>,
        json: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VerifyCasFormat {
    Human,
    Json,
    Sarif,
}

#[derive(Debug)]
enum PinCliMode {
    List,
    Remove {
        name: String,
    },
    SetActions {
        name: String,
        actions: Vec<Digest>,
    },
    SetManifest {
        name: String,
        workspace: PathBuf,
        manifest: PathBuf,
    },
}

/// CLI entrypoint operating directly on `OsString` argv (handling non-UTF-8 arguments cleanly
/// without panicking) and propagating all stdout write/flush errors cleanly (e.g. `/dev/full`).
pub fn run_os_args<W1: Write, W2: Write>(
    args: &[OsString],
    stdout: &mut W1,
    stderr: &mut W2,
) -> u8 {
    let want_json = args.iter().any(|a| a == OsStr::new("--json"))
        || args.windows(2).any(|w| {
            w[0] == OsStr::new("--format")
                && (w[1] == OsStr::new("json") || w[1] == OsStr::new("sarif"))
        });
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
            jobs,
            trace_out,
            json,
        } => match exec_run(
            &workspace,
            &manifest,
            cas.as_deref(),
            no_cache,
            cas_only,
            verify_inputs,
            jobs,
            trace_out.as_deref(),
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
        Command::Profile {
            workspace,
            manifest,
            cas,
            weight,
            trace,
            json,
        } => match exec_profile(
            &workspace,
            &manifest,
            cas.as_deref(),
            weight,
            trace.as_deref(),
            &limits,
        ) {
            Ok(report) => {
                let output = if json {
                    format_profile_json(&report)
                } else {
                    format_profile_human(&report)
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
        Command::Diff {
            base,
            target,
            cas,
            json,
        } => match exec_diff(&base, &target, cas.as_deref(), &limits) {
            Ok(report) => {
                let output = if json {
                    format_diff_json(&report)
                } else {
                    format_diff_human(&report)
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
        Command::Pin { cas, mode, json } => {
            if let Err(e) = verify_open_flags_self_test() {
                emit_error(&e, json, stderr);
                return e.exit_code().as_u8();
            }
            let store = CasStore::new(cas.clone());
            let res: Result<String, MtcError> = match mode {
                PinCliMode::List => pin_list(&store, &limits).map(|pins| {
                    if json {
                        format_pin_list_json(&pins)
                    } else {
                        format_pin_list_human(&pins)
                    }
                }),
                PinCliMode::Remove { name } => pin_remove(&store, &name, &limits).map(|()| {
                    if json {
                        format_pin_removed_json(&name)
                    } else {
                        format!("removed pin {name}\n")
                    }
                }),
                PinCliMode::SetActions { name, actions } => {
                    pin_set_actions(&store, &name, &actions, &limits).map(|rec| {
                        if json {
                            format_pin_record_json(&rec)
                        } else {
                            format_pin_record_human(&rec)
                        }
                    })
                }
                PinCliMode::SetManifest {
                    name,
                    workspace,
                    manifest,
                } => exec_pin_manifest(&store, &workspace, &manifest, &name, &limits).map(|rec| {
                    if json {
                        format_pin_record_json(&rec)
                    } else {
                        format_pin_record_human(&rec)
                    }
                }),
            };
            match res {
                Ok(output) => {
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
            }
        }
        Command::Gc {
            cas,
            dry_run,
            recover_journal,
            break_stale_lock,
            keep_actions,
            json,
        } => {
            if let Err(e) = verify_open_flags_self_test() {
                emit_error(&e, json, stderr);
                return e.exit_code().as_u8();
            }
            let store = CasStore::new(cas);
            let opts = GcOptions {
                dry_run,
                recover_journal,
                break_stale_lock,
                extra_keep_actions: keep_actions,
                limits: limits.clone(),
            };
            match gc_cas(&store, opts) {
                Ok(report) => {
                    let output = if json {
                        format_gc_json(&report)
                    } else {
                        format_gc_human(&report)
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
            }
        }
        Command::Pack {
            cas,
            out,
            pin,
            actions,
            json,
        } => {
            let store = CasStore::new(cas);
            let opts = PackOptions {
                pin_name: pin,
                action_roots: actions,
                limits: limits.clone(),
            };
            match pack_cas(&store, &out, opts) {
                Ok(report) => {
                    let output = if json {
                        format_pack_json(&report)
                    } else {
                        format_pack_human(&report)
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
            }
        }
        Command::Unpack {
            input,
            cas,
            verify_only,
            overwrite_pins,
            json,
        } => {
            let store_opt = cas.map(CasStore::new);
            let opts = UnpackOptions {
                verify_only,
                overwrite_pins,
                limits: limits.clone(),
            };
            match unpack_cas(&input, store_opt.as_ref(), opts) {
                Ok(report) => {
                    let output = if json {
                        format_unpack_json(&report)
                    } else {
                        format_unpack_human(&report)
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
            }
        }
        Command::VerifyCas { cas, format } => {
            let err_as_json = matches!(format, VerifyCasFormat::Json | VerifyCasFormat::Sarif);
            if let Err(e) = verify_open_flags_self_test() {
                emit_error(&e, err_as_json, stderr);
                return e.exit_code().as_u8();
            }
            let store = CasStore::new(cas);
            match verify_cas(&store, &limits) {
                Ok(report) => {
                    let output = match format {
                        VerifyCasFormat::Human => format_verify_cas_human(&report),
                        VerifyCasFormat::Json => format_verify_cas_json(&report),
                        VerifyCasFormat::Sarif => format_verify_cas_sarif(&report),
                    };
                    if let Err(e) = write_stdout_checked(stdout, output.as_bytes()) {
                        emit_error(&e, err_as_json, stderr);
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
                        emit_error(&err, err_as_json, stderr);
                        ExitCode::DomainFailure.as_u8()
                    }
                }
                Err(e) => {
                    emit_error(&e, err_as_json, stderr);
                    e.exit_code().as_u8()
                }
            }
        }
        Command::RenderSvg {
            workspace,
            manifest,
            out,
            cas,
            trace,
            title,
            json,
        } => match exec_render_svg(
            &workspace,
            &manifest,
            &out,
            cas.as_deref(),
            trace.as_deref(),
            title.as_deref(),
            &limits,
        ) {
            Ok(report) => {
                let output = if json {
                    format_render_svg_json(&report)
                } else {
                    format_render_svg_human(&report)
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

/// Escapes terminal control characters (ASCII 0x00..=0x1F including ESC and newlines, 0x7F DEL,
/// 8-bit 0x80..=0x9F control characters, and Unicode bidi/line-separator controls) so untrusted
/// filenames or diagnostic details cannot inject ANSI escapes or forge output lines in human mode.
fn sanitize_human_terminal_text(s: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let code = ch as u32;
        let is_bidi_or_sep = matches!(
            ch,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        );
        if code <= 0x1F || code == 0x7F {
            let _ = write!(out, "\\x{code:02X}");
        } else if (0x80..=0x9F).contains(&code) || is_bidi_or_sep {
            let _ = write!(out, "\\u{{{code:04X}}}");
        } else {
            out.push(ch);
        }
    }
    out
}

fn emit_error<W: Write>(err: &MtcError, as_json: bool, stderr: &mut W) {
    let payload = if as_json {
        format_error_json(err)
    } else {
        format!(
            "error[{}]: {}\n",
            err.code,
            sanitize_human_terminal_text(&err.detail)
        )
    };
    // Best-effort stderr write; never panic if stderr is closed or /dev/full.
    let _ = stderr.write_all(payload.as_bytes());
    let _ = stderr.flush();
}

fn parse_cli_args(args: &[OsString]) -> Result<Command, MtcError> {
    if args.len() < 2 {
        return Err(MtcError::new(
            ErrorCode::CliUsage,
            "missing subcommand; expected plan | run | explain | profile | diff | pin | gc | pack | unpack | verify-cas | render-svg | audit-hermetic",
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
            let mut jobs: Option<usize> = None;
            let mut trace_out: Option<PathBuf> = None;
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
                    "--jobs" => {
                        let raw = take_str_val(rest, &mut i, "--jobs")?;
                        let n: usize = raw.parse().map_err(|_| {
                            MtcError::new(
                                ErrorCode::CliUsage,
                                format!("run: invalid --jobs value {raw:?}"),
                            )
                        })?;
                        if jobs.is_some() {
                            return Err(MtcError::new(
                                ErrorCode::CliUsage,
                                "duplicate flag --jobs",
                            ));
                        }
                        if n == 0 {
                            return Err(MtcError::new(
                                ErrorCode::CliUsage,
                                "run: --jobs must be at least 1",
                            ));
                        }
                        jobs = Some(n);
                    }
                    "--trace-out" => {
                        set_once(
                            &mut trace_out,
                            take_flag_val(rest, &mut i, "--trace-out")?,
                            "--trace-out",
                        )?;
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
                jobs: jobs.unwrap_or(1),
                trace_out,
                json,
            })
        }

        "profile" => {
            let mut workspace: Option<PathBuf> = None;
            let mut manifest: Option<PathBuf> = None;
            let mut cas: Option<PathBuf> = None;
            let mut weight: Option<WeightModel> = None;
            let mut trace: Option<PathBuf> = None;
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
                    "--weight" => {
                        let raw = take_str_val(rest, &mut i, "--weight")?;
                        if weight.is_some() {
                            return Err(MtcError::new(
                                ErrorCode::CliUsage,
                                "duplicate flag --weight",
                            ));
                        }
                        weight = Some(match raw.as_str() {
                            "hops" => WeightModel::Hops,
                            "bytes" => WeightModel::Bytes,
                            "trace" => WeightModel::TraceDuration,
                            _ => {
                                return Err(MtcError::new(
                                    ErrorCode::CliUsage,
                                    format!(
                                        "profile: invalid --weight {raw:?}; expected hops | bytes | trace"
                                    ),
                                ));
                            }
                        });
                    }
                    "--trace" => {
                        set_once(
                            &mut trace,
                            take_flag_val(rest, &mut i, "--trace")?,
                            "--trace",
                        )?;
                    }
                    "--json" => {
                        json = true;
                        i += 1;
                    }
                    other => {
                        return Err(MtcError::new(
                            ErrorCode::CliUsage,
                            format!("profile: unexpected argument {other:?}"),
                        ));
                    }
                }
            }
            let model = weight.unwrap_or(WeightModel::Hops);
            if model == WeightModel::TraceDuration && trace.is_none() {
                return Err(MtcError::new(
                    ErrorCode::CliUsage,
                    "profile: --weight trace requires --trace <file>",
                ));
            }
            Ok(Command::Profile {
                workspace: workspace.ok_or_else(|| {
                    MtcError::new(ErrorCode::CliUsage, "profile: missing --workspace <dir>")
                })?,
                manifest: manifest.ok_or_else(|| {
                    MtcError::new(ErrorCode::CliUsage, "profile: missing --manifest <file>")
                })?,
                cas,
                weight: model,
                trace,
                json,
            })
        }

        "diff" => {
            let mut base: Option<PathBuf> = None;
            let mut target: Option<PathBuf> = None;
            let mut cas: Option<PathBuf> = None;
            let mut json = false;
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i] {
                    "--base" => {
                        set_once(&mut base, take_flag_val(rest, &mut i, "--base")?, "--base")?;
                    }
                    "--target" => {
                        set_once(
                            &mut target,
                            take_flag_val(rest, &mut i, "--target")?,
                            "--target",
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
                            format!("diff: unexpected argument {other:?}"),
                        ));
                    }
                }
            }
            Ok(Command::Diff {
                base: base.ok_or_else(|| {
                    MtcError::new(ErrorCode::CliUsage, "diff: missing --base <trace.json>")
                })?,
                target: target.ok_or_else(|| {
                    MtcError::new(ErrorCode::CliUsage, "diff: missing --target <trace.json>")
                })?,
                cas,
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

        "pin" => {
            let mut cas: Option<PathBuf> = None;
            let mut list = false;
            let mut name: Option<String> = None;
            let mut remove = false;
            let mut actions: Vec<Digest> = Vec::new();
            let mut workspace: Option<PathBuf> = None;
            let mut manifest: Option<PathBuf> = None;
            let mut json = false;
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i] {
                    "--cas" => {
                        set_once(&mut cas, take_flag_val(rest, &mut i, "--cas")?, "--cas")?;
                    }
                    "--list" => {
                        list = true;
                        i += 1;
                    }
                    "--name" => {
                        let val = take_str_val(rest, &mut i, "--name")?;
                        set_once_str(&mut name, val, "--name")?;
                    }
                    "--remove" => {
                        remove = true;
                        i += 1;
                    }
                    "--action" => {
                        let hex = take_str_val(rest, &mut i, "--action")?;
                        let d = Digest::from_hex_lower(&hex).ok_or_else(|| {
                            MtcError::new(
                                ErrorCode::CliUsage,
                                format!("pin: invalid --action digest {hex:?}"),
                            )
                        })?;
                        actions.push(d);
                    }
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
                    "--json" => {
                        json = true;
                        i += 1;
                    }
                    other => {
                        return Err(MtcError::new(
                            ErrorCode::CliUsage,
                            format!("pin: unexpected argument {other:?}"),
                        ));
                    }
                }
            }
            let cas_dir =
                cas.ok_or_else(|| MtcError::new(ErrorCode::CliUsage, "pin: missing --cas <dir>"))?;
            let mode = if list {
                if name.is_some()
                    || remove
                    || !actions.is_empty()
                    || workspace.is_some()
                    || manifest.is_some()
                {
                    return Err(MtcError::new(
                        ErrorCode::CliUsage,
                        "pin: --list cannot be combined with --name, --remove, --action, --workspace, or --manifest",
                    ));
                }
                PinCliMode::List
            } else {
                let pin_name = name.ok_or_else(|| {
                    MtcError::new(
                        ErrorCode::CliUsage,
                        "pin: expected either --list or --name <pin>",
                    )
                })?;
                let has_actions = !actions.is_empty();
                let has_manifest = workspace.is_some() || manifest.is_some();
                let selected =
                    usize::from(remove) + usize::from(has_actions) + usize::from(has_manifest);
                if selected != 1 {
                    return Err(MtcError::new(
                        ErrorCode::CliUsage,
                        "pin: with --name <pin>, specify exactly one of --remove, --action <64hex>..., or --workspace <dir> --manifest <file>",
                    ));
                }
                if remove {
                    PinCliMode::Remove { name: pin_name }
                } else if has_actions {
                    PinCliMode::SetActions {
                        name: pin_name,
                        actions,
                    }
                } else {
                    PinCliMode::SetManifest {
                        name: pin_name,
                        workspace: workspace.ok_or_else(|| {
                            MtcError::new(ErrorCode::CliUsage, "pin: missing --workspace <dir>")
                        })?,
                        manifest: manifest.ok_or_else(|| {
                            MtcError::new(ErrorCode::CliUsage, "pin: missing --manifest <file>")
                        })?,
                    }
                }
            };
            Ok(Command::Pin {
                cas: cas_dir,
                mode,
                json,
            })
        }

        "gc" => {
            let mut cas: Option<PathBuf> = None;
            let mut dry_run = false;
            let mut recover_journal = false;
            let mut break_stale_lock = false;
            let mut keep_actions: Vec<Digest> = Vec::new();
            let mut json = false;
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i] {
                    "--cas" => {
                        set_once(&mut cas, take_flag_val(rest, &mut i, "--cas")?, "--cas")?;
                    }
                    "--dry-run" => {
                        dry_run = true;
                        i += 1;
                    }
                    "--recover-journal" => {
                        recover_journal = true;
                        i += 1;
                    }
                    "--break-stale-lock" => {
                        break_stale_lock = true;
                        i += 1;
                    }
                    "--keep-action" => {
                        let hex = take_str_val(rest, &mut i, "--keep-action")?;
                        let d = Digest::from_hex_lower(&hex).ok_or_else(|| {
                            MtcError::new(
                                ErrorCode::CliUsage,
                                format!("gc: invalid --keep-action digest {hex:?}"),
                            )
                        })?;
                        keep_actions.push(d);
                    }
                    "--json" => {
                        json = true;
                        i += 1;
                    }
                    other => {
                        return Err(MtcError::new(
                            ErrorCode::CliUsage,
                            format!("gc: unexpected argument {other:?}"),
                        ));
                    }
                }
            }
            Ok(Command::Gc {
                cas: cas
                    .ok_or_else(|| MtcError::new(ErrorCode::CliUsage, "gc: missing --cas <dir>"))?,
                dry_run,
                recover_journal,
                break_stale_lock,
                keep_actions,
                json,
            })
        }

        "pack" => {
            let mut cas: Option<PathBuf> = None;
            let mut out: Option<PathBuf> = None;
            let mut pin: Option<String> = None;
            let mut actions: Vec<Digest> = Vec::new();
            let mut json = false;
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i] {
                    "--cas" => {
                        set_once(&mut cas, take_flag_val(rest, &mut i, "--cas")?, "--cas")?;
                    }
                    "--out" => {
                        set_once(&mut out, take_flag_val(rest, &mut i, "--out")?, "--out")?;
                    }
                    "--pin" => {
                        let val = take_str_val(rest, &mut i, "--pin")?;
                        set_once_str(&mut pin, val, "--pin")?;
                    }
                    "--action" => {
                        let hex = take_str_val(rest, &mut i, "--action")?;
                        let d = Digest::from_hex_lower(&hex).ok_or_else(|| {
                            MtcError::new(
                                ErrorCode::CliUsage,
                                format!("pack: invalid --action digest {hex:?}"),
                            )
                        })?;
                        actions.push(d);
                    }
                    "--json" => {
                        json = true;
                        i += 1;
                    }
                    other => {
                        return Err(MtcError::new(
                            ErrorCode::CliUsage,
                            format!("pack: unexpected argument {other:?}"),
                        ));
                    }
                }
            }
            Ok(Command::Pack {
                cas: cas.ok_or_else(|| {
                    MtcError::new(ErrorCode::CliUsage, "pack: missing --cas <dir>")
                })?,
                out: out.ok_or_else(|| {
                    MtcError::new(ErrorCode::CliUsage, "pack: missing --out <file>")
                })?,
                pin,
                actions,
                json,
            })
        }

        "unpack" => {
            let mut input: Option<PathBuf> = None;
            let mut cas: Option<PathBuf> = None;
            let mut verify_only = false;
            let mut overwrite_pins = false;
            let mut json = false;
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i] {
                    "--in" => {
                        set_once(&mut input, take_flag_val(rest, &mut i, "--in")?, "--in")?;
                    }
                    "--cas" => {
                        set_once(&mut cas, take_flag_val(rest, &mut i, "--cas")?, "--cas")?;
                    }
                    "--verify-only" => {
                        verify_only = true;
                        i += 1;
                    }
                    "--overwrite-pins" => {
                        overwrite_pins = true;
                        i += 1;
                    }
                    "--json" => {
                        json = true;
                        i += 1;
                    }
                    other => {
                        return Err(MtcError::new(
                            ErrorCode::CliUsage,
                            format!("unpack: unexpected argument {other:?}"),
                        ));
                    }
                }
            }
            let input_path = input
                .ok_or_else(|| MtcError::new(ErrorCode::CliUsage, "unpack: missing --in <file>"))?;
            if verify_only {
                if cas.is_some() {
                    return Err(MtcError::new(
                        ErrorCode::CliUsage,
                        "unpack: --verify-only cannot be combined with --cas <dir>",
                    ));
                }
                if overwrite_pins {
                    return Err(MtcError::new(
                        ErrorCode::CliUsage,
                        "unpack: --verify-only cannot be combined with --overwrite-pins",
                    ));
                }
            } else if cas.is_none() {
                return Err(MtcError::new(
                    ErrorCode::CliUsage,
                    "unpack: missing --cas <dir> (or pass --verify-only)",
                ));
            }
            Ok(Command::Unpack {
                input: input_path,
                cas,
                verify_only,
                overwrite_pins,
                json,
            })
        }

        "verify-cas" => {
            let mut cas: Option<PathBuf> = None;
            let mut format: Option<VerifyCasFormat> = None;
            let mut json = false;
            let mut i = 0usize;
            while i < rest.len() {
                match rest[i] {
                    "--cas" => {
                        set_once(&mut cas, take_flag_val(rest, &mut i, "--cas")?, "--cas")?;
                    }
                    "--format" => {
                        let raw = take_str_val(rest, &mut i, "--format")?;
                        if format.is_some() {
                            return Err(MtcError::new(
                                ErrorCode::CliUsage,
                                "duplicate flag --format",
                            ));
                        }
                        format = Some(match raw.as_str() {
                            "human" => VerifyCasFormat::Human,
                            "json" => VerifyCasFormat::Json,
                            "sarif" => VerifyCasFormat::Sarif,
                            _ => {
                                return Err(MtcError::new(
                                    ErrorCode::CliUsage,
                                    format!(
                                        "verify-cas: invalid --format {raw:?}; expected human | json | sarif"
                                    ),
                                ));
                            }
                        });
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
            if json
                && matches!(
                    format,
                    Some(VerifyCasFormat::Human | VerifyCasFormat::Sarif)
                )
            {
                return Err(MtcError::new(
                    ErrorCode::CliUsage,
                    "verify-cas: --json conflicts with --format human or --format sarif",
                ));
            }
            let eff_format = match (format, json) {
                (Some(f), _) => f,
                (None, true) => VerifyCasFormat::Json,
                (None, false) => VerifyCasFormat::Human,
            };
            Ok(Command::VerifyCas {
                cas: cas.ok_or_else(|| {
                    MtcError::new(ErrorCode::CliUsage, "verify-cas: missing --cas <dir>")
                })?,
                format: eff_format,
            })
        }

        "render-svg" => {
            let mut workspace: Option<PathBuf> = None;
            let mut manifest: Option<PathBuf> = None;
            let mut out: Option<PathBuf> = None;
            let mut cas: Option<PathBuf> = None;
            let mut trace: Option<PathBuf> = None;
            let mut title: Option<String> = None;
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
                    "--out" => {
                        set_once(&mut out, take_flag_val(rest, &mut i, "--out")?, "--out")?;
                    }
                    "--cas" => {
                        set_once(&mut cas, take_flag_val(rest, &mut i, "--cas")?, "--cas")?;
                    }
                    "--trace" => {
                        set_once(
                            &mut trace,
                            take_flag_val(rest, &mut i, "--trace")?,
                            "--trace",
                        )?;
                    }
                    "--title" => {
                        let val = take_str_val(rest, &mut i, "--title")?;
                        set_once_str(&mut title, val, "--title")?;
                    }
                    "--json" => {
                        json = true;
                        i += 1;
                    }
                    other => {
                        return Err(MtcError::new(
                            ErrorCode::CliUsage,
                            format!("render-svg: unexpected argument {other:?}"),
                        ));
                    }
                }
            }
            Ok(Command::RenderSvg {
                workspace: workspace.ok_or_else(|| {
                    MtcError::new(ErrorCode::CliUsage, "render-svg: missing --workspace <dir>")
                })?,
                manifest: manifest.ok_or_else(|| {
                    MtcError::new(ErrorCode::CliUsage, "render-svg: missing --manifest <file>")
                })?,
                out: out.ok_or_else(|| {
                    MtcError::new(ErrorCode::CliUsage, "render-svg: missing --out <file.svg>")
                })?,
                cas,
                trace,
                title,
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

fn read_regular_file_capped(path: &Path, max_bytes: u64, label: &str) -> Result<Vec<u8>, MtcError> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        MtcError::new(
            ErrorCode::Io,
            format!("failed to stat {label} {}: {e}", path.display()),
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(MtcError::new(
            ErrorCode::SymlinkForbidden,
            format!("{label} {} must not be a symlink", path.display()),
        ));
    }
    if !meta.file_type().is_file() {
        return Err(MtcError::new(
            ErrorCode::SpecialFileForbidden,
            format!("{label} {} is not a regular file", path.display()),
        ));
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)
        .map_err(|e| {
            MtcError::new(
                ErrorCode::Io,
                format!("failed to open {label} {}: {e}", path.display()),
            )
        })?;
    let fmeta = file
        .metadata()
        .map_err(|e| MtcError::new(ErrorCode::Io, format!("{label} fstat failed: {e}")))?;
    if !fmeta.file_type().is_file() {
        return Err(MtcError::new(
            ErrorCode::SpecialFileForbidden,
            format!("{label} {} is not a regular file", path.display()),
        ));
    }
    read_file_bounded(
        &mut file,
        fmeta.len(),
        max_bytes,
        ErrorCode::ResourceLimit,
        ErrorCode::Io,
    )
}

fn read_manifest_file(path: &Path, limits: &ResourceLimits) -> Result<Vec<u8>, MtcError> {
    read_regular_file_capped(path, limits.max_manifest_bytes as u64, "manifest")
}

fn read_trace_file(
    path: &Path,
    limits: &ResourceLimits,
) -> Result<crate::scheduler::ReplayTrace, MtcError> {
    let raw = read_regular_file_capped(path, limits.max_trace_bytes as u64, "trace")?;
    decode_trace_json(&raw, limits)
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

#[allow(clippy::too_many_arguments)]
fn exec_run(
    workspace: &Path,
    manifest_path: &Path,
    cas_opt: Option<&Path>,
    no_cache: bool,
    cas_only: bool,
    verify_inputs: bool,
    jobs: usize,
    trace_out: Option<&Path>,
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
    let base = RunOptions {
        no_cache,
        cas_only,
        limits: limits.clone(),
    };
    if jobs > 1 || trace_out.is_some() {
        let (entries, trace) = run_dag_parallel(
            &ws_canon,
            &store,
            &manifest,
            ParallelRunOptions {
                base,
                jobs,
                verify_input_stability: verify_inputs,
            },
        )?;
        if let Some(tp) = trace_out {
            write_trace_atomic(tp, &trace)?;
        }
        Ok(entries)
    } else if verify_inputs {
        run_dag_checked_inputs(&ws_canon, &store, &manifest, base)
    } else {
        run_dag(&ws_canon, &store, &manifest, base)
    }
}

fn exec_profile(
    workspace: &Path,
    manifest_path: &Path,
    cas_opt: Option<&Path>,
    weight: WeightModel,
    trace_path: Option<&Path>,
    limits: &ResourceLimits,
) -> Result<ProfileReport, MtcError> {
    verify_open_flags_self_test()?;
    let ws_canon = canonicalize_dir(workspace)?;
    let cas_path = cas_opt
        .map(Path::to_path_buf)
        .unwrap_or_else(|| ws_canon.join(DEFAULT_CAS_REL));
    let cas_rel = resolve_cas_rel_within_workspace(&ws_canon, &cas_path)?;
    let raw = read_manifest_file(manifest_path, limits)?;
    let manifest = parse_manifest_with_cas(&raw, cas_rel.as_deref(), limits)?;
    let trace_opt = match trace_path {
        Some(p) => Some(read_trace_file(p, limits)?),
        None => None,
    };
    analyze_critical_path(&ws_canon, &manifest, weight, trace_opt.as_ref(), limits)
}

fn exec_diff(
    base_path: &Path,
    target_path: &Path,
    cas_opt: Option<&Path>,
    limits: &ResourceLimits,
) -> Result<TraceDiffReport, MtcError> {
    verify_open_flags_self_test()?;
    let base = read_trace_file(base_path, limits)?;
    let target = read_trace_file(target_path, limits)?;
    let store_opt = cas_opt.map(CasStore::open);
    diff_traces(&base, &target, store_opt.as_ref(), limits)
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

fn exec_pin_manifest(
    store: &CasStore,
    workspace: &Path,
    manifest_path: &Path,
    name: &str,
    limits: &ResourceLimits,
) -> Result<PinRecord, MtcError> {
    let ws_canon = canonicalize_dir(workspace)?;
    let cas_rel = resolve_cas_rel_within_workspace(&ws_canon, store.root())?;
    let raw = read_manifest_file(manifest_path, limits)?;
    let manifest = parse_manifest_with_cas(&raw, cas_rel.as_deref(), limits)?;
    pin_manifest_receipts(store, &ws_canon, &manifest, name, limits)
}

#[allow(clippy::too_many_arguments)]
fn exec_render_svg(
    workspace: &Path,
    manifest_path: &Path,
    out_path: &Path,
    cas_opt: Option<&Path>,
    trace_path: Option<&Path>,
    title_opt: Option<&str>,
    limits: &ResourceLimits,
) -> Result<SvgRenderReport, MtcError> {
    verify_open_flags_self_test()?;
    let ws_canon = canonicalize_dir(workspace)?;
    let cas_path = cas_opt
        .map(Path::to_path_buf)
        .unwrap_or_else(|| ws_canon.join(DEFAULT_CAS_REL));
    let cas_rel = resolve_cas_rel_within_workspace(&ws_canon, &cas_path)?;
    let raw = read_manifest_file(manifest_path, limits)?;
    let manifest = parse_manifest_with_cas(&raw, cas_rel.as_deref(), limits)?;

    let trace_opt = match trace_path {
        Some(tp) => Some(read_trace_file(tp, limits)?),
        None => None,
    };
    let model = if trace_opt.is_some() {
        WeightModel::TraceDuration
    } else {
        WeightModel::Hops
    };
    let profile = analyze_critical_path(&ws_canon, &manifest, model, trace_opt.as_ref(), limits)?;
    let plan_opt = if trace_opt.is_none() {
        let store = CasStore::new(cas_path);
        plan_dag(&ws_canon, &store, &manifest, limits).ok()
    } else {
        None
    };

    let opts = SvgOptions {
        title: title_opt.unwrap_or("merkle-task-cas DAG").to_owned(),
        limits: limits.clone(),
    };
    let (svg, report) = render_dag_svg(
        &manifest,
        &profile,
        plan_opt.as_deref(),
        trace_opt.as_ref(),
        &opts,
    )?;
    write_svg_atomic(out_path, &svg)?;
    Ok(report)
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
        "pending_gc_journal".to_owned(),
        JsonValue::Bool(report.pending_gc_journal),
    );
    root.insert(
        "receipts".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.receipts as u64)),
    );
    root.insert(
        "schema".to_owned(),
        JsonValue::String("mtc.verify-cas.v1".to_owned()),
    );
    root.insert(
        "stale_gc_lock".to_owned(),
        JsonValue::Bool(report.stale_gc_lock),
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
        "status={status} blobs={} trees={} actions={} receipts={} total_bytes={} tmp_leftovers={} pending_gc_journal={} stale_gc_lock={} corrupt={}",
        report.blobs,
        report.trees,
        report.actions,
        report.receipts,
        report.total_bytes,
        report.tmp_leftovers,
        report.pending_gc_journal,
        report.stale_gc_lock,
        report.corrupt.len()
    );
    for c in &report.corrupt {
        let _ = writeln!(
            out,
            "corrupt {}: {}",
            sanitize_human_terminal_text(&c.object),
            sanitize_human_terminal_text(&c.reason)
        );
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
        let _ = writeln!(
            out,
            "{:<24} {} ({})",
            v.as_str(),
            tid,
            sanitize_human_terminal_text(&v.detail())
        );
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

fn pin_record_json_obj(rec: &PinRecord) -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert(
        "action_digests".to_owned(),
        JsonValue::Array(
            rec.action_digests
                .iter()
                .map(|d| JsonValue::String(d.to_hex()))
                .collect(),
        ),
    );
    m.insert("name".to_owned(), JsonValue::String(rec.name.clone()));
    m.insert(
        "pin_sha256".to_owned(),
        JsonValue::String(rec.pin_sha256.to_hex()),
    );
    JsonValue::Object(m)
}

fn format_pin_list_json(pins: &[PinRecord]) -> String {
    let mut root = BTreeMap::new();
    root.insert(
        "pins".to_owned(),
        JsonValue::Array(pins.iter().map(pin_record_json_obj).collect()),
    );
    root.insert(
        "schema".to_owned(),
        JsonValue::String("mtc.pin.v1".to_owned()),
    );
    root.insert("status".to_owned(), JsonValue::String("ok".to_owned()));
    json::to_canonical_line(&JsonValue::Object(root))
}

fn format_pin_list_human(pins: &[PinRecord]) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for p in pins {
        let _ = writeln!(
            out,
            "{} actions={} pin_sha256={}",
            p.name,
            p.action_digests.len(),
            p.pin_sha256.to_hex()
        );
    }
    out
}

fn format_pin_record_json(rec: &PinRecord) -> String {
    let mut root = BTreeMap::new();
    root.insert(
        "action_digests".to_owned(),
        JsonValue::Array(
            rec.action_digests
                .iter()
                .map(|d| JsonValue::String(d.to_hex()))
                .collect(),
        ),
    );
    root.insert("name".to_owned(), JsonValue::String(rec.name.clone()));
    root.insert(
        "pin_sha256".to_owned(),
        JsonValue::String(rec.pin_sha256.to_hex()),
    );
    root.insert(
        "schema".to_owned(),
        JsonValue::String("mtc.pin.v1".to_owned()),
    );
    root.insert("status".to_owned(), JsonValue::String("ok".to_owned()));
    json::to_canonical_line(&JsonValue::Object(root))
}

fn format_pin_record_human(rec: &PinRecord) -> String {
    format!(
        "pin {} actions={} pin_sha256={}\n",
        rec.name,
        rec.action_digests.len(),
        rec.pin_sha256.to_hex()
    )
}

fn format_pin_removed_json(name: &str) -> String {
    let mut root = BTreeMap::new();
    root.insert("name".to_owned(), JsonValue::String(name.to_owned()));
    root.insert("removed".to_owned(), JsonValue::Bool(true));
    root.insert(
        "schema".to_owned(),
        JsonValue::String("mtc.pin.v1".to_owned()),
    );
    root.insert("status".to_owned(), JsonValue::String("ok".to_owned()));
    json::to_canonical_line(&JsonValue::Object(root))
}

fn format_gc_json(report: &GcReport) -> String {
    let mut root = BTreeMap::new();
    root.insert("dry_run".to_owned(), JsonValue::Bool(report.dry_run));
    root.insert(
        "pinned_roots".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.pinned_roots as u64)),
    );
    root.insert(
        "reachable_objects".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.reachable_objects as u64)),
    );
    root.insert(
        "reclaimed_actions".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.reclaimed_actions as u64)),
    );
    root.insert(
        "reclaimed_blobs".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.reclaimed_blobs as u64)),
    );
    root.insert(
        "reclaimed_bytes".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.reclaimed_bytes)),
    );
    root.insert(
        "reclaimed_receipts".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.reclaimed_receipts as u64)),
    );
    root.insert(
        "reclaimed_stale_lock".to_owned(),
        JsonValue::Bool(report.reclaimed_stale_lock),
    );
    root.insert(
        "reclaimed_trees".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.reclaimed_trees as u64)),
    );
    root.insert(
        "recovered_journal".to_owned(),
        JsonValue::Bool(report.recovered_journal),
    );
    root.insert(
        "recovered_torn_journal".to_owned(),
        JsonValue::Bool(report.recovered_torn_journal),
    );
    root.insert(
        "remaining_bytes".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.remaining_bytes)),
    );
    root.insert(
        "remaining_objects".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.remaining_objects as u64)),
    );
    root.insert(
        "schema".to_owned(),
        JsonValue::String("mtc.gc.v1".to_owned()),
    );
    root.insert("status".to_owned(), JsonValue::String("ok".to_owned()));
    json::to_canonical_line(&JsonValue::Object(root))
}

fn format_gc_human(report: &GcReport) -> String {
    format!(
        "dry_run={} recovered_journal={} recovered_torn_journal={} reclaimed_stale_lock={} pinned_roots={} reachable_objects={} reclaimed_receipts={} reclaimed_actions={} reclaimed_trees={} reclaimed_blobs={} reclaimed_bytes={} remaining_objects={} remaining_bytes={}\n",
        report.dry_run,
        report.recovered_journal,
        report.recovered_torn_journal,
        report.reclaimed_stale_lock,
        report.pinned_roots,
        report.reachable_objects,
        report.reclaimed_receipts,
        report.reclaimed_actions,
        report.reclaimed_trees,
        report.reclaimed_blobs,
        report.reclaimed_bytes,
        report.remaining_objects,
        report.remaining_bytes,
    )
}

fn format_profile_json(report: &ProfileReport) -> String {
    let tasks = report
        .tasks
        .iter()
        .map(|t| {
            let mut m = BTreeMap::new();
            m.insert(
                "earliest_finish".to_owned(),
                JsonValue::Number(JsonNumber::U64(t.earliest_finish)),
            );
            m.insert(
                "earliest_start".to_owned(),
                JsonValue::Number(JsonNumber::U64(t.earliest_start)),
            );
            m.insert(
                "latest_finish".to_owned(),
                JsonValue::Number(JsonNumber::U64(t.latest_finish)),
            );
            m.insert(
                "latest_start".to_owned(),
                JsonValue::Number(JsonNumber::U64(t.latest_start)),
            );
            m.insert(
                "on_critical_path".to_owned(),
                JsonValue::Bool(t.on_critical_path),
            );
            m.insert(
                "slack".to_owned(),
                JsonValue::Number(JsonNumber::U64(t.slack)),
            );
            m.insert("task_id".to_owned(), JsonValue::String(t.task_id.clone()));
            m.insert(
                "wave".to_owned(),
                JsonValue::Number(JsonNumber::U64(t.wave as u64)),
            );
            m.insert(
                "weight".to_owned(),
                JsonValue::Number(JsonNumber::U64(t.weight)),
            );
            JsonValue::Object(m)
        })
        .collect();

    let mut root = BTreeMap::new();
    root.insert(
        "critical_path".to_owned(),
        JsonValue::Array(
            report
                .critical_path
                .iter()
                .cloned()
                .map(JsonValue::String)
                .collect(),
        ),
    );
    root.insert(
        "critical_path_weight".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.critical_path_weight)),
    );
    root.insert(
        "max_wave_width".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.max_wave_width as u64)),
    );
    root.insert(
        "milli_parallelism".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.milli_parallelism)),
    );
    root.insert(
        "schema".to_owned(),
        JsonValue::String("mtc.profile.v1".to_owned()),
    );
    root.insert("tasks".to_owned(), JsonValue::Array(tasks));
    root.insert(
        "total_edges".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.total_edges as u64)),
    );
    root.insert(
        "total_tasks".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.total_tasks as u64)),
    );
    root.insert(
        "total_work".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.total_work)),
    );
    root.insert(
        "wave_count".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.wave_count as u64)),
    );
    root.insert(
        "weight_model".to_owned(),
        JsonValue::String(report.weight_model.as_str().to_owned()),
    );
    json::to_canonical_line(&JsonValue::Object(root))
}

fn format_profile_human(report: &ProfileReport) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "weight_model={} tasks={} edges={} waves={} max_wave_width={} total_work={} critical_path_weight={} milli_parallelism={}",
        report.weight_model.as_str(),
        report.total_tasks,
        report.total_edges,
        report.wave_count,
        report.max_wave_width,
        report.total_work,
        report.critical_path_weight,
        report.milli_parallelism
    );
    let _ = writeln!(out, "critical_path={}", report.critical_path.join(" -> "));
    for t in &report.tasks {
        let _ = writeln!(
            out,
            "{} wave={} weight={} es={} ef={} ls={} lf={} slack={} critical={}",
            t.task_id,
            t.wave,
            t.weight,
            t.earliest_start,
            t.earliest_finish,
            t.latest_start,
            t.latest_finish,
            t.slack,
            t.on_critical_path
        );
    }
    out
}

fn format_diff_json(report: &TraceDiffReport) -> String {
    let tasks = report
        .tasks
        .iter()
        .map(|t| {
            let mut m = BTreeMap::new();
            m.insert(
                "action_changes".to_owned(),
                JsonValue::Array(
                    t.action_changes
                        .iter()
                        .map(action_key_change_to_json)
                        .collect(),
                ),
            );
            m.insert(
                "base_action".to_owned(),
                match t.base_action {
                    Some(d) => JsonValue::String(d.to_hex()),
                    None => JsonValue::Null,
                },
            );
            m.insert(
                "base_output".to_owned(),
                match t.base_output {
                    Some(d) => JsonValue::String(d.to_hex()),
                    None => JsonValue::Null,
                },
            );
            m.insert(
                "kind".to_owned(),
                JsonValue::String(t.kind.as_str().to_owned()),
            );
            m.insert(
                "target_action".to_owned(),
                match t.target_action {
                    Some(d) => JsonValue::String(d.to_hex()),
                    None => JsonValue::Null,
                },
            );
            m.insert(
                "target_output".to_owned(),
                match t.target_output {
                    Some(d) => JsonValue::String(d.to_hex()),
                    None => JsonValue::Null,
                },
            );
            m.insert("task_id".to_owned(), JsonValue::String(t.task_id.clone()));
            JsonValue::Object(m)
        })
        .collect();

    let mut root = BTreeMap::new();
    root.insert(
        "added".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.added as u64)),
    );
    root.insert(
        "changed".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.changed as u64)),
    );
    root.insert(
        "removed".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.removed as u64)),
    );
    root.insert(
        "schema".to_owned(),
        JsonValue::String("mtc.diff.v1".to_owned()),
    );
    root.insert("tasks".to_owned(), JsonValue::Array(tasks));
    root.insert(
        "unchanged".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.unchanged as u64)),
    );
    json::to_canonical_line(&JsonValue::Object(root))
}

fn format_diff_human(report: &TraceDiffReport) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "unchanged={} changed={} added={} removed={}",
        report.unchanged, report.changed, report.added, report.removed
    );
    for t in &report.tasks {
        let _ = writeln!(
            out,
            "{:<22} {} changes={}",
            t.kind.as_str(),
            t.task_id,
            t.action_changes.len()
        );
    }
    out
}

fn format_pack_json(report: &PackReport) -> String {
    let mut root = BTreeMap::new();
    root.insert(
        "actions".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.actions as u64)),
    );
    root.insert(
        "archive_bytes".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.archive_bytes)),
    );
    root.insert(
        "archive_sha256".to_owned(),
        JsonValue::String(report.archive_sha256.to_hex()),
    );
    root.insert(
        "blobs".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.blobs as u64)),
    );
    root.insert(
        "entries".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.entries as u64)),
    );
    root.insert(
        "pins".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.pins as u64)),
    );
    root.insert(
        "receipts".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.receipts as u64)),
    );
    root.insert(
        "schema".to_owned(),
        JsonValue::String("mtc.pack.v1".to_owned()),
    );
    root.insert("status".to_owned(), JsonValue::String("ok".to_owned()));
    root.insert(
        "trees".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.trees as u64)),
    );
    json::to_canonical_line(&JsonValue::Object(root))
}

fn format_pack_human(report: &PackReport) -> String {
    format!(
        "entries={} blobs={} trees={} actions={} receipts={} pins={} archive_bytes={} archive_sha256={}\n",
        report.entries,
        report.blobs,
        report.trees,
        report.actions,
        report.receipts,
        report.pins,
        report.archive_bytes,
        report.archive_sha256.to_hex(),
    )
}

fn format_unpack_json(report: &UnpackReport) -> String {
    let mut root = BTreeMap::new();
    root.insert(
        "archive_bytes".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.archive_bytes)),
    );
    root.insert(
        "archive_sha256".to_owned(),
        JsonValue::String(report.archive_sha256.to_hex()),
    );
    root.insert(
        "entries".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.entries as u64)),
    );
    root.insert(
        "existed".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.existed as u64)),
    );
    root.insert(
        "inserted".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.inserted as u64)),
    );
    root.insert(
        "schema".to_owned(),
        JsonValue::String("mtc.unpack.v1".to_owned()),
    );
    root.insert("status".to_owned(), JsonValue::String("ok".to_owned()));
    root.insert(
        "verify_only".to_owned(),
        JsonValue::Bool(report.verify_only),
    );
    json::to_canonical_line(&JsonValue::Object(root))
}

fn format_unpack_human(report: &UnpackReport) -> String {
    format!(
        "verify_only={} entries={} inserted={} existed={} archive_bytes={} archive_sha256={}\n",
        report.verify_only,
        report.entries,
        report.inserted,
        report.existed,
        report.archive_bytes,
        report.archive_sha256.to_hex(),
    )
}

fn format_render_svg_json(report: &SvgRenderReport) -> String {
    let mut root = BTreeMap::new();
    root.insert(
        "bytes".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.bytes as u64)),
    );
    root.insert(
        "critical_path".to_owned(),
        JsonValue::Array(
            report
                .critical_path
                .iter()
                .cloned()
                .map(JsonValue::String)
                .collect(),
        ),
    );
    root.insert(
        "edges".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.edges as u64)),
    );
    root.insert(
        "nodes".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.nodes as u64)),
    );
    root.insert(
        "schema".to_owned(),
        JsonValue::String("mtc.render-svg.v1".to_owned()),
    );
    root.insert(
        "sha256".to_owned(),
        JsonValue::String(report.sha256.to_hex()),
    );
    root.insert("status".to_owned(), JsonValue::String("ok".to_owned()));
    root.insert(
        "waves".to_owned(),
        JsonValue::Number(JsonNumber::U64(report.waves as u64)),
    );
    json::to_canonical_line(&JsonValue::Object(root))
}

fn format_render_svg_human(report: &SvgRenderReport) -> String {
    format!(
        "nodes={} edges={} waves={} bytes={} sha256={}\n",
        report.nodes,
        report.edges,
        report.waves,
        report.bytes,
        report.sha256.to_hex(),
    )
}

fn usage_text() -> &'static str {
    "Usage:\n\
     \x20 merkle-task-cas plan           --workspace <dir> --manifest <file> [--cas <dir>] [--json]\n\
     \x20 merkle-task-cas run            --workspace <dir> --manifest <file> [--cas <dir>] [--no-cache] [--cas-only] [--verify-inputs] [--jobs <n>] [--trace-out <file>] [--json]\n\
     \x20 merkle-task-cas explain        --workspace <dir> --manifest <file> --task <id> [--cas <dir>] [--against-action <64hex>] [--json]\n\
     \x20 merkle-task-cas profile        --workspace <dir> --manifest <file> [--cas <dir>] [--weight hops|bytes|trace] [--trace <file>] [--json]\n\
     \x20 merkle-task-cas diff           --base <trace.json> --target <trace.json> [--cas <dir>] [--json]\n\
     \x20 merkle-task-cas pin            --cas <dir> (--list | --name <pin> (--remove | --action <64hex>... | --workspace <dir> --manifest <file>)) [--json]\n\
     \x20 merkle-task-cas gc             --cas <dir> [--dry-run] [--recover-journal] [--break-stale-lock] [--keep-action <64hex>...] [--json]\n\
     \x20 merkle-task-cas pack           --cas <dir> --out <file> [--pin <name>] [--action <64hex>...] [--json]\n\
     \x20 merkle-task-cas unpack         --in <file> [--cas <dir>] [--verify-only] [--overwrite-pins] [--json]\n\
     \x20 merkle-task-cas verify-cas     --cas <dir> [--format human|json|sarif] [--json]\n\
     \x20 merkle-task-cas render-svg     --workspace <dir> --manifest <file> --out <file.svg> [--cas <dir>] [--trace <file>] [--title <text>] [--json]\n\
     \x20 merkle-task-cas audit-hermetic --workspace <dir> --manifest <file> [--cas <dir>] [--json]\n"
}
