#![forbid(unsafe_code)]

#[cfg(all(feature = "mutants", not(debug_assertions)))]
compile_error!("feature \"mutants\" is forbidden in release builds");

pub mod action;
pub mod cas;
pub mod cli;
pub mod dag;
pub mod engine;
pub mod error;
pub mod fingerprint;
pub mod gc;
pub mod json;
pub mod limits;
pub mod manifest;
pub mod merkle;
pub mod pack;
pub mod path;
pub mod sarif;
pub mod scheduler;
pub mod sha256;
pub mod svg;

pub use crate::cas::{CasState, CasStore, CasVerifyReport, CorruptEntry, PutStatus, verify_cas};
pub use crate::dag::topo_sort_lex;
pub use crate::engine::{
    AuditPassOutcome, AuditVerdict, PlanStatus, RunOptions, RunStatus, TaskPlanEntry, TaskRunEntry,
    audit_hermetic, classify_audit_passes, plan_dag, run_dag, run_dag_checked_inputs,
    run_dag_checked_inputs_with_hook,
};
pub use crate::error::{ErrorCode, ExitCode, MtcError};
pub use crate::fingerprint::{
    ActionKeyBreakdown, ActionKeyChange, ExplainCacheStatus, ExplainReport, InputFileFingerprint,
    compute_fingerprint_digest, diff_decoded_action, explain_task, fingerprint_workspace_inputs,
    verify_workspace_inputs_unchanged,
};
pub use crate::gc::{
    CasGcLock, CasWriterLease, GcEvent, GcOptions, GcReport, LockHolder, LockLiveness, LockRecord,
    PinRecord, classify_lock_liveness, gc_cas, gc_cas_with_observer, is_valid_pin_name, pin_list,
    pin_manifest_receipts, pin_remove, pin_set_actions,
};
pub use crate::limits::ResourceLimits;
pub use crate::manifest::{
    AuditNondetMode, ConcatInput, CountBytesMode, Manifest, ParsedBuiltin, ReplaceTarget, TaskSpec,
    parse_builtin_argv, parse_manifest, parse_manifest_with_cas,
};
pub use crate::merkle::{ModeTag, Receipt, TreeEntry};
pub use crate::pack::{PackOptions, PackReport, UnpackOptions, UnpackReport, pack_cas, unpack_cas};
pub use crate::path::RelPath;
pub use crate::sarif::{classify_corrupt_rule, format_verify_cas_sarif, percent_encode_uri_bytes};
pub use crate::scheduler::{
    DiffKind, ParallelRunOptions, ProfileReport, ReplayTrace, TaskDiffEntry, TaskProfileEntry,
    TaskTraceEntry, TraceDiffReport, WeightModel, analyze_critical_path, compute_replay_digest,
    decode_trace_json, diff_traces, encode_trace_json, run_dag_parallel, verify_replay_equivalence,
    write_trace_atomic,
};
pub use crate::sha256::{Digest, Sha256};
pub use crate::svg::{SvgOptions, SvgRenderReport, escape_xml, render_dag_svg, write_svg_atomic};
