use std::fmt;

/// Stable CLI exit codes defined by the MTC1 specification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ExitCode {
    Success = 0,
    DomainFailure = 1,
    ValidationOrSecurity = 2,
    IoFailure = 3,
}

impl ExitCode {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Stable `ERR_*` diagnostic codes mapped 1:1 to a single `ExitCode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    // Exit 1: domain, cache-integrity, or hermeticity failure
    CasCorrupt,
    UndeclaredInput,
    NonDeterministicAction,
    InputNotFound,
    MissingEnv,
    ActionFailed,
    MissingOutput,
    UndeclaredOutput,
    InputModifiedDuringRun,
    PinNotFound,
    JournalCorrupt,
    PackCorrupt,

    // Exit 2: CLI usage, JSON/schema/DAG validation, CAS version mismatch, security refusal, or resource cap
    CliUsage,
    UnknownTask,
    InvalidPinName,
    JsonSyntax,
    JsonDuplicateKey,
    JsonDepthLimit,
    JsonSchema,
    UnsupportedSchema,
    UnknownField,
    InvalidTaskId,
    DuplicateTaskId,
    DuplicateDep,
    DuplicatePath,
    UnknownDep,
    TaskCycle,
    InvalidPath,
    ReservedPath,
    PathInCas,
    PathConflict,
    OverlappingOutput,
    SelfIoOverlap,
    GeneratedPathInInputs,
    EmptyOutputs,
    EmptyArgv,
    InvalidEnvKey,
    UnknownAction,
    InvalidArgv,
    CasVersionMismatch,
    InputIsDirectory,
    SymlinkForbidden,
    SpecialFileForbidden,
    ResourceLimit,

    // Exit 3: OS I/O or atomic CAS persistence error
    Io,
    CasWriteFailed,
    CasLocked,
}

impl ErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CasCorrupt => "ERR_CAS_CORRUPT",
            Self::UndeclaredInput => "ERR_UNDECLARED_INPUT",
            Self::NonDeterministicAction => "ERR_NONDETERMINISTIC_ACTION",
            Self::InputNotFound => "ERR_INPUT_NOT_FOUND",
            Self::MissingEnv => "ERR_MISSING_ENV",
            Self::ActionFailed => "ERR_ACTION_FAILED",
            Self::MissingOutput => "ERR_MISSING_OUTPUT",
            Self::UndeclaredOutput => "ERR_UNDECLARED_OUTPUT",
            Self::InputModifiedDuringRun => "ERR_INPUT_MODIFIED_DURING_RUN",
            Self::PinNotFound => "ERR_PIN_NOT_FOUND",
            Self::JournalCorrupt => "ERR_JOURNAL_CORRUPT",
            Self::PackCorrupt => "ERR_PACK_CORRUPT",

            Self::CliUsage => "ERR_CLI_USAGE",
            Self::UnknownTask => "ERR_UNKNOWN_TASK",
            Self::InvalidPinName => "ERR_INVALID_PIN_NAME",
            Self::JsonSyntax => "ERR_JSON_SYNTAX",
            Self::JsonDuplicateKey => "ERR_JSON_DUPLICATE_KEY",
            Self::JsonDepthLimit => "ERR_JSON_DEPTH_LIMIT",
            Self::JsonSchema => "ERR_JSON_SCHEMA",
            Self::UnsupportedSchema => "ERR_UNSUPPORTED_SCHEMA",
            Self::UnknownField => "ERR_UNKNOWN_FIELD",
            Self::InvalidTaskId => "ERR_INVALID_TASK_ID",
            Self::DuplicateTaskId => "ERR_DUPLICATE_TASK_ID",
            Self::DuplicateDep => "ERR_DUPLICATE_DEP",
            Self::DuplicatePath => "ERR_DUPLICATE_PATH",
            Self::UnknownDep => "ERR_UNKNOWN_DEP",
            Self::TaskCycle => "ERR_TASK_CYCLE",
            Self::InvalidPath => "ERR_INVALID_PATH",
            Self::ReservedPath => "ERR_RESERVED_PATH",
            Self::PathInCas => "ERR_PATH_IN_CAS",
            Self::PathConflict => "ERR_PATH_CONFLICT",
            Self::OverlappingOutput => "ERR_OVERLAPPING_OUTPUT",
            Self::SelfIoOverlap => "ERR_SELF_IO_OVERLAP",
            Self::GeneratedPathInInputs => "ERR_GENERATED_PATH_IN_INPUTS",
            Self::EmptyOutputs => "ERR_EMPTY_OUTPUTS",
            Self::EmptyArgv => "ERR_EMPTY_ARGV",
            Self::InvalidEnvKey => "ERR_INVALID_ENV_KEY",
            Self::UnknownAction => "ERR_UNKNOWN_ACTION",
            Self::InvalidArgv => "ERR_INVALID_ARGV",
            Self::CasVersionMismatch => "ERR_CAS_VERSION_MISMATCH",
            Self::InputIsDirectory => "ERR_INPUT_IS_DIRECTORY",
            Self::SymlinkForbidden => "ERR_SYMLINK_FORBIDDEN",
            Self::SpecialFileForbidden => "ERR_SPECIAL_FILE_FORBIDDEN",
            Self::ResourceLimit => "ERR_RESOURCE_LIMIT",

            Self::Io => "ERR_IO",
            Self::CasWriteFailed => "ERR_CAS_WRITE_FAILED",
            Self::CasLocked => "ERR_CAS_LOCKED",
        }
    }

    pub const fn exit_code(self) -> ExitCode {
        match self {
            Self::CasCorrupt
            | Self::UndeclaredInput
            | Self::NonDeterministicAction
            | Self::InputNotFound
            | Self::MissingEnv
            | Self::ActionFailed
            | Self::MissingOutput
            | Self::UndeclaredOutput
            | Self::InputModifiedDuringRun
            | Self::PinNotFound
            | Self::JournalCorrupt
            | Self::PackCorrupt => ExitCode::DomainFailure,

            Self::CliUsage
            | Self::UnknownTask
            | Self::InvalidPinName
            | Self::JsonSyntax
            | Self::JsonDuplicateKey
            | Self::JsonDepthLimit
            | Self::JsonSchema
            | Self::UnsupportedSchema
            | Self::UnknownField
            | Self::InvalidTaskId
            | Self::DuplicateTaskId
            | Self::DuplicateDep
            | Self::DuplicatePath
            | Self::UnknownDep
            | Self::TaskCycle
            | Self::InvalidPath
            | Self::ReservedPath
            | Self::PathInCas
            | Self::PathConflict
            | Self::OverlappingOutput
            | Self::SelfIoOverlap
            | Self::GeneratedPathInInputs
            | Self::EmptyOutputs
            | Self::EmptyArgv
            | Self::InvalidEnvKey
            | Self::UnknownAction
            | Self::InvalidArgv
            | Self::CasVersionMismatch
            | Self::InputIsDirectory
            | Self::SymlinkForbidden
            | Self::SpecialFileForbidden
            | Self::ResourceLimit => ExitCode::ValidationOrSecurity,

            Self::Io | Self::CasWriteFailed | Self::CasLocked => ExitCode::IoFailure,
        }
    }

    pub fn from_str_code(s: &str) -> Option<Self> {
        match s {
            "ERR_CAS_CORRUPT" => Some(Self::CasCorrupt),
            "ERR_UNDECLARED_INPUT" => Some(Self::UndeclaredInput),
            "ERR_NONDETERMINISTIC_ACTION" => Some(Self::NonDeterministicAction),
            "ERR_INPUT_NOT_FOUND" => Some(Self::InputNotFound),
            "ERR_MISSING_ENV" => Some(Self::MissingEnv),
            "ERR_ACTION_FAILED" => Some(Self::ActionFailed),
            "ERR_MISSING_OUTPUT" => Some(Self::MissingOutput),
            "ERR_UNDECLARED_OUTPUT" => Some(Self::UndeclaredOutput),
            "ERR_INPUT_MODIFIED_DURING_RUN" => Some(Self::InputModifiedDuringRun),
            "ERR_PIN_NOT_FOUND" => Some(Self::PinNotFound),
            "ERR_JOURNAL_CORRUPT" => Some(Self::JournalCorrupt),
            "ERR_PACK_CORRUPT" => Some(Self::PackCorrupt),

            "ERR_CLI_USAGE" => Some(Self::CliUsage),
            "ERR_UNKNOWN_TASK" => Some(Self::UnknownTask),
            "ERR_INVALID_PIN_NAME" => Some(Self::InvalidPinName),
            "ERR_JSON_SYNTAX" => Some(Self::JsonSyntax),
            "ERR_JSON_DUPLICATE_KEY" => Some(Self::JsonDuplicateKey),
            "ERR_JSON_DEPTH_LIMIT" => Some(Self::JsonDepthLimit),
            "ERR_JSON_SCHEMA" => Some(Self::JsonSchema),
            "ERR_UNSUPPORTED_SCHEMA" => Some(Self::UnsupportedSchema),
            "ERR_UNKNOWN_FIELD" => Some(Self::UnknownField),
            "ERR_INVALID_TASK_ID" => Some(Self::InvalidTaskId),
            "ERR_DUPLICATE_TASK_ID" => Some(Self::DuplicateTaskId),
            "ERR_DUPLICATE_DEP" => Some(Self::DuplicateDep),
            "ERR_DUPLICATE_PATH" => Some(Self::DuplicatePath),
            "ERR_UNKNOWN_DEP" => Some(Self::UnknownDep),
            "ERR_TASK_CYCLE" => Some(Self::TaskCycle),
            "ERR_INVALID_PATH" => Some(Self::InvalidPath),
            "ERR_RESERVED_PATH" => Some(Self::ReservedPath),
            "ERR_PATH_IN_CAS" => Some(Self::PathInCas),
            "ERR_PATH_CONFLICT" => Some(Self::PathConflict),
            "ERR_OVERLAPPING_OUTPUT" => Some(Self::OverlappingOutput),
            "ERR_SELF_IO_OVERLAP" => Some(Self::SelfIoOverlap),
            "ERR_GENERATED_PATH_IN_INPUTS" => Some(Self::GeneratedPathInInputs),
            "ERR_EMPTY_OUTPUTS" => Some(Self::EmptyOutputs),
            "ERR_EMPTY_ARGV" => Some(Self::EmptyArgv),
            "ERR_INVALID_ENV_KEY" => Some(Self::InvalidEnvKey),
            "ERR_UNKNOWN_ACTION" => Some(Self::UnknownAction),
            "ERR_INVALID_ARGV" => Some(Self::InvalidArgv),
            "ERR_CAS_VERSION_MISMATCH" => Some(Self::CasVersionMismatch),
            "ERR_INPUT_IS_DIRECTORY" => Some(Self::InputIsDirectory),
            "ERR_SYMLINK_FORBIDDEN" => Some(Self::SymlinkForbidden),
            "ERR_SPECIAL_FILE_FORBIDDEN" => Some(Self::SpecialFileForbidden),
            "ERR_RESOURCE_LIMIT" => Some(Self::ResourceLimit),

            "ERR_IO" => Some(Self::Io),
            "ERR_CAS_WRITE_FAILED" => Some(Self::CasWriteFailed),
            "ERR_CAS_LOCKED" => Some(Self::CasLocked),
            _ => None,
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured error returned by all library operations and rendered by the CLI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MtcError {
    pub code: ErrorCode,
    pub detail: String,
    pub cycle: Option<Vec<String>>,
    pub object: Option<String>,
    pub pass1_code: Option<ErrorCode>,
}

impl MtcError {
    pub fn new(code: ErrorCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
            cycle: None,
            object: None,
            pass1_code: None,
        }
    }

    pub fn task_cycle(witness: Vec<String>) -> Self {
        let joined = witness.join(" -> ");
        Self {
            code: ErrorCode::TaskCycle,
            detail: format!("dependency cycle detected: {joined}"),
            cycle: Some(witness),
            object: None,
            pass1_code: None,
        }
    }

    pub fn cas_corrupt(object: impl Into<String>, detail: impl Into<String>) -> Self {
        let obj = object.into();
        let det = detail.into();
        Self {
            code: ErrorCode::CasCorrupt,
            detail: format!("{obj}: {det}"),
            cycle: None,
            object: Some(obj),
            pass1_code: None,
        }
    }

    pub fn action_failed_with_pass1(pass1: ErrorCode, detail: impl Into<String>) -> Self {
        Self {
            code: ErrorCode::ActionFailed,
            detail: detail.into(),
            cycle: None,
            object: None,
            pass1_code: Some(pass1),
        }
    }

    pub const fn exit_code(&self) -> ExitCode {
        self.code.exit_code()
    }
}

impl fmt::Display for MtcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for MtcError {}
