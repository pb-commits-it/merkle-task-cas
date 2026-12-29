use std::fmt;
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions};
use std::io::{self, ErrorKind, Read};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::{ErrorCode, MtcError};
use crate::limits::{MAX_COMPONENT_BYTES, MAX_PATH_BYTES, MAX_PATH_DEPTH, ResourceLimits};
use crate::merkle::ModeTag;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub const O_NOFOLLOW: i32 = 0o400_000;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub const O_NONBLOCK: i32 = 0o4_000;

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub const O_NOFOLLOW: i32 = 0o100_000;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub const O_NONBLOCK: i32 = 0o4_000;

#[cfg(all(
    target_os = "macos",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub const O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(
    target_os = "macos",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub const O_NONBLOCK: i32 = 0x0004;

#[cfg(not(any(
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
    all(
        target_os = "macos",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ),
)))]
compile_error!("unsupported target for O_NOFOLLOW|O_NONBLOCK");

#[cfg(target_os = "linux")]
const ELOOP_ERRNO: i32 = 40;
#[cfg(target_os = "macos")]
const ELOOP_ERRNO: i32 = 62;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);
static OPEN_FLAGS_SELF_TEST_OK: OnceLock<bool> = OnceLock::new();

pub fn next_temp_seq() -> u64 {
    TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
}

/// Guaranteed canonical printable-ASCII (`0x20..=0x7E`) relative POSIX path.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelPath(String);

impl RelPath {
    /// Validates lexical path syntax only (printable ASCII, depth, component bounds;
    /// does NOT check `.git`/`.hg` reservation or `--cas` exclusion).
    pub fn parse_lexical(s: &str) -> Result<Self, MtcError> {
        Self::parse_lexical_with_limits(s, &ResourceLimits::default())
    }

    pub fn parse_lexical_with_limits(s: &str, limits: &ResourceLimits) -> Result<Self, MtcError> {
        let raw = s.as_bytes();
        if raw.is_empty() || raw.len() > limits.max_path_bytes {
            return Err(MtcError::new(
                ErrorCode::InvalidPath,
                format!("path {s:?} must be 1..={} bytes", limits.max_path_bytes),
            ));
        }
        if raw
            .iter()
            .any(|&b| !(0x20..=0x7E).contains(&b) || b == b'\\')
        {
            return Err(MtcError::new(
                ErrorCode::InvalidPath,
                format!("path {s:?} contains forbidden non-ASCII, control, or backslash byte"),
            ));
        }
        let mut depth = 0usize;
        for comp in s.split('/') {
            depth += 1;
            if depth > limits.max_path_depth {
                return Err(MtcError::new(
                    ErrorCode::InvalidPath,
                    format!("path {s:?} exceeds max depth {}", limits.max_path_depth),
                ));
            }
            if comp.is_empty()
                || comp.len() > limits.max_component_bytes
                || comp == "."
                || comp == ".."
            {
                return Err(MtcError::new(
                    ErrorCode::InvalidPath,
                    format!("path {s:?} contains invalid component {comp:?}"),
                ));
            }
        }
        Ok(Self(s.to_owned()))
    }

    /// Validates lexical path syntax with `limits` AND refuses reserved VCS components (`.git`, `.hg`).
    pub fn parse_with_limits(s: &str, limits: &ResourceLimits) -> Result<Self, MtcError> {
        let rel = Self::parse_lexical_with_limits(s, limits)?;
        if rel.has_reserved_component() {
            return Err(MtcError::new(
                ErrorCode::ReservedPath,
                format!("path {s:?} contains reserved VCS directory component"),
            ));
        }
        Ok(rel)
    }

    /// Validates lexical path syntax AND refuses reserved VCS components (`.git`, `.hg`).
    pub fn parse(s: &str) -> Result<Self, MtcError> {
        Self::parse_with_limits(s, &ResourceLimits::default())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn components(&self) -> impl Iterator<Item = &str> {
        self.0.split('/')
    }

    pub fn folded(&self) -> String {
        self.0.to_ascii_lowercase()
    }

    pub fn has_reserved_component(&self) -> bool {
        self.components().any(is_reserved_component)
    }

    pub fn is_in_cas(&self, cas_rel: &str) -> bool {
        let folded_path = self.folded();
        let folded_cas = cas_rel.to_ascii_lowercase();
        if folded_path == folded_cas {
            return true;
        }
        folded_path
            .strip_prefix(folded_cas.as_str())
            .is_some_and(|rest| rest.starts_with('/'))
    }

    /// Returns all strict ancestor directory prefixes from shallowest to deepest.
    pub fn parent_prefixes(&self) -> Vec<&str> {
        let mut out = Vec::new();
        for (idx, b) in self.0.bytes().enumerate() {
            if b == b'/' {
                out.push(&self.0[..idx]);
            }
        }
        out
    }
}

impl fmt::Display for RelPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validates a single printable-ASCII tree entry component against `limits`.
pub fn is_valid_tree_component_lexical_with_limits(name: &str, limits: &ResourceLimits) -> bool {
    let raw = name.as_bytes();
    if raw.is_empty()
        || raw.len() > limits.max_component_bytes
        || raw.len() > limits.max_path_bytes
        || name == "."
        || name == ".."
    {
        return false;
    }
    raw.iter()
        .all(|&b| (0x20..=0x7E).contains(&b) && b != b'/' && b != b'\\')
}

/// Validates a single printable-ASCII tree entry component (no `/`, `\`, `.`, `..`, control, non-ASCII).
pub fn is_valid_tree_component_lexical(name: &str) -> bool {
    let raw = name.as_bytes();
    if raw.is_empty()
        || raw.len() > MAX_COMPONENT_BYTES
        || raw.len() > MAX_PATH_BYTES
        || name == "."
        || name == ".."
    {
        return false;
    }
    raw.iter()
        .all(|&b| (0x20..=0x7E).contains(&b) && b != b'/' && b != b'\\')
}

/// Reserves `.git` and `.hg` components under ASCII case-folding (Rule 4 + F2).
pub fn is_reserved_component(comp: &str) -> bool {
    comp.eq_ignore_ascii_case(".git") || comp.eq_ignore_ascii_case(".hg")
}

/// Validates path depth bound constant consistency.
pub const fn max_path_depth_default() -> usize {
    MAX_PATH_DEPTH
}

/// RAII private `0o700` directory created via plain `create_dir` (never `create_dir_all`).
#[derive(Debug)]
pub struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    pub fn create_in(parent: &Path, prefix: &str) -> Result<Self, MtcError> {
        let pid = std::process::id();
        for _ in 0..64 {
            let seq = next_temp_seq();
            let candidate = parent.join(format!("{prefix}-{pid}-{seq}"));
            match DirBuilder::new().mode(0o700).create(&candidate) {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(MtcError::new(
                        ErrorCode::Io,
                        format!(
                            "failed to create private temp directory {}: {e}",
                            candidate.display()
                        ),
                    ));
                }
            }
        }
        Err(MtcError::new(
            ErrorCode::Io,
            format!(
                "exhausted 64 attempts creating private temp directory in {}",
                parent.display()
            ),
        ))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// RAII guard that unlinks a staged temporary file unless explicitly disarmed.
#[derive(Debug)]
pub struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    pub fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub fn remove_now(mut self) {
        if let Some(p) = self.path.take() {
            let _ = fs::remove_file(p);
        }
    }

    pub fn disarm(mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = fs::remove_file(p);
        }
    }
}

/// Verifies once per process that the compiled `O_NOFOLLOW | O_NONBLOCK` constants cause the
/// kernel to reject opening a symlink.
pub fn verify_open_flags_self_test() -> Result<(), MtcError> {
    if let Some(&ok) = OPEN_FLAGS_SELF_TEST_OK.get() {
        return if ok {
            Ok(())
        } else {
            Err(MtcError::new(
                ErrorCode::Io,
                "O_NOFOLLOW|O_NONBLOCK startup self-test failed",
            ))
        };
    }
    let res = run_open_flags_self_test_fresh();
    let _ = OPEN_FLAGS_SELF_TEST_OK.set(res.is_ok());
    res
}

/// Executes a fresh `O_NOFOLLOW | O_NONBLOCK` symlink refusal check against the host kernel.
pub fn run_open_flags_self_test_fresh() -> Result<(), MtcError> {
    let dir = TempDirGuard::create_in(&std::env::temp_dir(), "mtc-selftest")?;
    let target = dir.path().join("target.txt");
    let link = dir.path().join("link.txt");
    fs::write(&target, b"ok").map_err(|e| {
        MtcError::new(
            ErrorCode::Io,
            format!("self-test failed creating target file: {e}"),
        )
    })?;
    symlink(&target, &link).map_err(|e| {
        MtcError::new(
            ErrorCode::Io,
            format!("self-test failed creating symlink: {e}"),
        )
    })?;
    let opened = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(&link);
    match opened {
        Err(e) if e.raw_os_error() == Some(ELOOP_ERRNO) => Ok(()),
        Err(e) => Err(MtcError::new(
            ErrorCode::Io,
            format!(
                "O_NOFOLLOW|O_NONBLOCK startup self-test expected ELOOP ({ELOOP_ERRNO}), got: {e}"
            ),
        )),
        Ok(_) => Err(MtcError::new(
            ErrorCode::Io,
            "O_NOFOLLOW|O_NONBLOCK startup self-test failed: kernel opened symlink",
        )),
    }
}

/// Canonicalizes an existing directory root, failing closed with `ERR_IO`.
pub fn canonicalize_dir(path: &Path) -> Result<PathBuf, MtcError> {
    let canon = fs::canonicalize(path).map_err(|e| {
        MtcError::new(
            ErrorCode::Io,
            format!("failed to canonicalize directory {}: {e}", path.display()),
        )
    })?;
    let meta = fs::metadata(&canon).map_err(|e| {
        MtcError::new(
            ErrorCode::Io,
            format!("failed to stat directory {}: {e}", canon.display()),
        )
    })?;
    if !meta.is_dir() {
        return Err(MtcError::new(
            ErrorCode::Io,
            format!("path {} is not a directory", canon.display()),
        ));
    }
    Ok(canon)
}

/// Resolves a possibly non-existent path by canonicalizing its deepest existing ancestor and
/// lexically normalizing the remaining tail components.
pub fn resolve_path_best_effort(path: &Path) -> Result<PathBuf, MtcError> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| MtcError::new(ErrorCode::Io, format!("current_dir failed: {e}")))?
            .join(path)
    };
    let mut normalized = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(p) => normalized.push(p.as_os_str()),
            Component::RootDir => normalized.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Normal(seg) => normalized.push(seg),
        }
    }

    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut probe = normalized.as_path();
    loop {
        if probe.exists() {
            let mut base = fs::canonicalize(probe).map_err(|e| {
                MtcError::new(
                    ErrorCode::Io,
                    format!("failed to canonicalize {}: {e}", probe.display()),
                )
            })?;
            for seg in tail.into_iter().rev() {
                base.push(seg);
            }
            return Ok(base);
        }
        match (probe.file_name(), probe.parent()) {
            (Some(name), Some(parent)) => {
                tail.push(name.to_os_string());
                probe = parent;
            }
            _ => return Ok(normalized),
        }
    }
}

/// Computes the relative POSIX path of `cas_path` inside `ws_canon`, if it resides inside it.
pub fn resolve_cas_rel_within_workspace(
    ws_canon: &Path,
    cas_path: &Path,
) -> Result<Option<String>, MtcError> {
    let cas_abs = resolve_path_best_effort(cas_path)?;
    if cas_abs == ws_canon {
        return Err(MtcError::new(
            ErrorCode::PathInCas,
            "CAS directory cannot be identical to workspace root",
        ));
    }
    if let Ok(rel) = cas_abs.strip_prefix(ws_canon) {
        let mut parts = Vec::new();
        for comp in rel.components() {
            match comp {
                Component::Normal(seg) => {
                    let s = seg.to_str().ok_or_else(|| {
                        MtcError::new(
                            ErrorCode::InvalidPath,
                            "CAS path inside workspace contains non-UTF-8 segment",
                        )
                    })?;
                    parts.push(s);
                }
                _ => {
                    return Err(MtcError::new(
                        ErrorCode::InvalidPath,
                        "unexpected path component in CAS relative path",
                    ));
                }
            }
        }
        if !parts.is_empty() {
            return Ok(Some(parts.join("/")));
        }
    }
    Ok(None)
}

/// Safely opens a regular file strictly jailed under `root_canon` using component-by-component
/// `symlink_metadata`, `O_NOFOLLOW | O_NONBLOCK`, and post-open `fstat` `(dev, ino)` verification.
pub fn open_regular_jailed(
    root_canon: &Path,
    rel: &RelPath,
) -> Result<(File, Metadata, ModeTag), MtcError> {
    let comps: Vec<&str> = rel.components().collect();
    let (file, fmeta) =
        open_regular_components_checked(root_canon, &comps, ErrorCode::InputNotFound)?;
    let mode_tag = if (fmeta.mode() & 0o111) != 0 {
        ModeTag::ExecutableFile
    } else {
        ModeTag::RegularFile
    };
    Ok((file, fmeta, mode_tag))
}

/// Component-by-component safe open under `root_canon`, returning `missing_code` if any component
/// is absent.
pub fn open_regular_components_checked(
    root_canon: &Path,
    components: &[&str],
    missing_code: ErrorCode,
) -> Result<(File, Metadata), MtcError> {
    if components.is_empty() {
        return Err(MtcError::new(
            ErrorCode::InvalidPath,
            "empty component list in jailed open",
        ));
    }
    let mut cur = root_canon.to_path_buf();
    let mut last_meta: Option<Metadata> = None;
    for (idx, &comp) in components.iter().enumerate() {
        cur.push(comp);
        let meta = match fs::symlink_metadata(&cur) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err(MtcError::new(
                    missing_code,
                    format!("path not found: {}", components.join("/")),
                ));
            }
            Err(e) => {
                return Err(MtcError::new(
                    ErrorCode::Io,
                    format!("lstat failed for {}: {e}", cur.display()),
                ));
            }
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(MtcError::new(
                ErrorCode::SymlinkForbidden,
                format!("symlink forbidden at {}", components.join("/")),
            ));
        }
        let is_last = idx + 1 == components.len();
        if is_last {
            if ft.is_dir() {
                let code = if missing_code == ErrorCode::InputNotFound {
                    ErrorCode::InputIsDirectory
                } else {
                    ErrorCode::SpecialFileForbidden
                };
                return Err(MtcError::new(
                    code,
                    format!("directory forbidden as file at {}", components.join("/")),
                ));
            }
            if !ft.is_file() {
                return Err(MtcError::new(
                    ErrorCode::SpecialFileForbidden,
                    format!("special file forbidden at {}", components.join("/")),
                ));
            }
            last_meta = Some(meta);
        } else if !ft.is_dir() {
            return Err(MtcError::new(
                ErrorCode::SpecialFileForbidden,
                format!("non-directory parent at {}", components[..=idx].join("/")),
            ));
        }
    }

    let lmeta = last_meta.ok_or_else(|| MtcError::new(ErrorCode::Io, "missing lstat metadata"))?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(&cur)
        .map_err(|e| map_open_error(&e, components, missing_code))?;

    let fmeta = file
        .metadata()
        .map_err(|e| MtcError::new(ErrorCode::Io, format!("fstat failed: {e}")))?;

    if !fmeta.file_type().is_file() || fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() {
        return Err(MtcError::new(
            ErrorCode::SpecialFileForbidden,
            format!(
                "file identity or type changed during open for {}",
                components.join("/")
            ),
        ));
    }

    Ok((file, fmeta))
}

fn map_open_error(err: &io::Error, components: &[&str], missing_code: ErrorCode) -> MtcError {
    if err.raw_os_error() == Some(ELOOP_ERRNO) {
        return MtcError::new(
            ErrorCode::SymlinkForbidden,
            format!("kernel refused symlink at {}", components.join("/")),
        );
    }
    if err.kind() == ErrorKind::NotFound {
        return MtcError::new(
            missing_code,
            format!("path not found: {}", components.join("/")),
        );
    }
    MtcError::new(
        ErrorCode::Io,
        format!("open failed for {}: {err}", components.join("/")),
    )
}

/// Walks and creates missing parent directory components under `root_canon` without following
/// symlinks.
pub fn ensure_parent_dirs_no_symlink(
    root_canon: &Path,
    parent_components: &[&str],
    mode: u32,
) -> Result<PathBuf, MtcError> {
    let mut cur = root_canon.to_path_buf();
    for &comp in parent_components {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(MtcError::new(
                        ErrorCode::SymlinkForbidden,
                        format!("symlink forbidden in parent directory {}", cur.display()),
                    ));
                }
                if !meta.file_type().is_dir() {
                    return Err(MtcError::new(
                        ErrorCode::SpecialFileForbidden,
                        format!("non-directory in parent path {}", cur.display()),
                    ));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                match DirBuilder::new().mode(mode).create(&cur) {
                    Ok(()) => {}
                    Err(e2) if e2.kind() == ErrorKind::AlreadyExists => {
                        let meta = fs::symlink_metadata(&cur).map_err(|e3| {
                            MtcError::new(ErrorCode::Io, format!("lstat failed: {e3}"))
                        })?;
                        if meta.file_type().is_symlink() {
                            return Err(MtcError::new(
                                ErrorCode::SymlinkForbidden,
                                format!("symlink forbidden in parent directory {}", cur.display()),
                            ));
                        }
                        if !meta.file_type().is_dir() {
                            return Err(MtcError::new(
                                ErrorCode::SpecialFileForbidden,
                                format!("non-directory in parent path {}", cur.display()),
                            ));
                        }
                    }
                    Err(e2) => {
                        return Err(MtcError::new(
                            ErrorCode::Io,
                            format!("mkdir failed for {}: {e2}", cur.display()),
                        ));
                    }
                }
            }
            Err(e) => {
                return Err(MtcError::new(
                    ErrorCode::Io,
                    format!("lstat failed for {}: {e}", cur.display()),
                ));
            }
        }
    }
    Ok(cur)
}

/// Checks an already-existing target path (if present) via `symlink_metadata`, refusing symlinks,
/// directories, and special files.
pub fn check_regular_target_if_exists(target: &Path) -> Result<(), MtcError> {
    match fs::symlink_metadata(target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(MtcError::new(
                    ErrorCode::SymlinkForbidden,
                    format!("symlink forbidden at target {}", target.display()),
                ));
            }
            if !meta.file_type().is_file() {
                return Err(MtcError::new(
                    ErrorCode::SpecialFileForbidden,
                    format!(
                        "directory or special file forbidden at target {}",
                        target.display()
                    ),
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(MtcError::new(
            ErrorCode::Io,
            format!("lstat failed for {}: {e}", target.display()),
        )),
    }
}

/// Reads an open file with hard upfront and streaming byte caps (64 KiB buffer).
pub fn read_file_bounded(
    file: &mut File,
    expected_len: u64,
    max_bytes: u64,
    limit_err: ErrorCode,
    mismatch_err: ErrorCode,
) -> Result<Vec<u8>, MtcError> {
    if expected_len > max_bytes {
        return Err(MtcError::new(
            limit_err,
            format!("file size {expected_len} exceeds limit {max_bytes} bytes"),
        ));
    }
    let cap = usize::try_from(expected_len).unwrap_or(0);
    let mut out = Vec::with_capacity(cap.min(64 * 1024));
    let mut limited = file.take(max_bytes.saturating_add(1));
    let mut chunk = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = limited
            .read(&mut chunk)
            .map_err(|e| MtcError::new(ErrorCode::Io, format!("read failed: {e}")))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(MtcError::new(
                limit_err,
                format!("file stream exceeded limit {max_bytes} bytes"),
            ));
        }
        out.extend_from_slice(&chunk[..n]);
    }
    if total != expected_len {
        return Err(MtcError::new(
            mismatch_err,
            format!("file length changed during read: expected {expected_len}, read {total}"),
        ));
    }
    Ok(out)
}

/// Best-effort `fsync` on a directory descriptor (Unix).
pub fn fsync_dir_best_effort(dir: &Path) {
    if let Ok(f) = File::open(dir) {
        let _ = f.sync_all();
    }
}
