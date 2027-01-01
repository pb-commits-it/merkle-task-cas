use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::error::{ErrorCode, MtcError};
use crate::gc::{
    self, CasWriterLease, LockFileState, LockLiveness, decode_gc_journal_strict, decode_pin_strict,
    is_valid_pin_name,
};
use crate::limits::{MAX_VERSION_FILE_BYTES, ResourceLimits};
use crate::merkle::{
    self, ModeTag, Receipt, TreeEntry, decode_action_strict, decode_receipt_strict,
    decode_tree_strict, encode_receipt_json, hash_blob_streaming,
};
use crate::path::{
    RelPath, TempFileGuard, ensure_parent_dirs_no_symlink, fsync_dir_best_effort, next_temp_seq,
    open_regular_components_checked, read_file_bounded,
};
use crate::sarif::percent_encode_uri_bytes;
use crate::sha256::{Digest, Sha256};

pub const MTC1_VERSION_BYTES: &[u8] = b"MTC1\n";

/// Verified flat file listing produced by walking a `MTC1:tree` hierarchy.
pub type TreeLeafMap = BTreeMap<RelPath, (ModeTag, Digest)>;

/// Result of checking a CAS directory's version/initialization state without mutating disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CasState {
    Uninitialized,
    Initialized(PathBuf),
}

/// Outcome of putting an immutable object into CAS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PutStatus {
    Inserted,
    Existed,
}

/// Structured corruption entry reported by `verify_cas`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CorruptEntry {
    pub object: String,
    pub reason: String,
    pub(crate) raw_uri_bytes: Option<Vec<u8>>,
}

impl CorruptEntry {
    /// Creates a `CorruptEntry` for a UTF-8 object identifier or relative path.
    pub fn new(object: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            object: object.into(),
            reason: reason.into(),
            raw_uri_bytes: None,
        }
    }

    /// Creates a `CorruptEntry` carrying original raw OS filename bytes so URI formatters
    /// percent-encode them deterministically in a single pass without double encoding.
    pub fn with_raw_uri_bytes(
        object: impl Into<String>,
        reason: impl Into<String>,
        raw_uri_bytes: Vec<u8>,
    ) -> Self {
        Self {
            object: object.into(),
            reason: reason.into(),
            raw_uri_bytes: Some(raw_uri_bytes),
        }
    }

    pub(crate) fn uri_source_bytes(&self) -> &[u8] {
        self.raw_uri_bytes
            .as_deref()
            .unwrap_or(self.object.as_bytes())
    }
}

/// Full report returned by `verify_cas`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasVerifyReport {
    pub blobs: usize,
    pub trees: usize,
    pub actions: usize,
    pub receipts: usize,
    pub total_bytes: u64,
    pub tmp_leftovers: usize,
    pub pending_gc_journal: bool,
    pub stale_gc_lock: bool,
    pub corrupt: Vec<CorruptEntry>,
}

/// Crate-private lease-bound handle guaranteeing internal CAS mutators hold a live
/// `CasWriterLease`.
pub(crate) struct CasWriterHandle<'a> {
    store: &'a CasStore,
    canon: &'a Path,
}

impl CasWriterHandle<'_> {
    pub(crate) fn put_blob_from_file(
        &self,
        digest: Digest,
        src_path: &Path,
        expected_len: u64,
        limits: &ResourceLimits,
    ) -> Result<PutStatus, MtcError> {
        self.store
            .put_blob_from_file(self.canon, digest, src_path, expected_len, limits)
    }

    pub(crate) fn put_blob_from_reader<R: std::io::Read>(
        &self,
        digest: Digest,
        reader: &mut R,
        expected_len: u64,
        limits: &ResourceLimits,
    ) -> Result<PutStatus, MtcError> {
        self.store
            .put_blob_from_reader(self.canon, digest, reader, expected_len, limits)
    }

    pub(crate) fn put_tree(
        &self,
        digest: Digest,
        bytes: &[u8],
        limits: &ResourceLimits,
    ) -> Result<PutStatus, MtcError> {
        self.store.put_tree(self.canon, digest, bytes, limits)
    }

    pub(crate) fn put_action(
        &self,
        digest: Digest,
        bytes: &[u8],
        limits: &ResourceLimits,
    ) -> Result<PutStatus, MtcError> {
        self.store.put_action(self.canon, digest, bytes, limits)
    }

    pub(crate) fn put_receipt(
        &self,
        receipt: &Receipt,
        limits: &ResourceLimits,
    ) -> Result<PutStatus, MtcError> {
        self.store.put_receipt(self.canon, receipt, limits)
    }
}

impl CasVerifyReport {
    pub fn is_ok(&self) -> bool {
        self.corrupt.is_empty()
    }
}

#[derive(Debug, Default)]
struct CasBudgetState {
    loaded: bool,
    generation: u64,
    object_count: usize,
    total_bytes: u64,
}

/// RAII budget reservation for an in-flight CAS write (`+1` object, `+bytes`).
///
/// Released automatically on `Drop` unless `commit()` is called after `hard_link` succeeds, so
/// concurrent worker threads sharing a `CasStore` can never push the store past `MAX_CAS_OBJECTS`
/// or `MAX_CAS_TOTAL_BYTES`.
struct BudgetReservation<'a> {
    store: &'a CasStore,
    generation: u64,
    bytes: u64,
    committed: bool,
}

impl BudgetReservation<'_> {
    fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for BudgetReservation<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let mut st = match self.store.budget.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            if st.generation == self.generation {
                st.object_count = st.object_count.saturating_sub(1);
                st.total_bytes = st.total_bytes.saturating_sub(self.bytes);
            }
        }
    }
}

/// Local content-addressed storage (`MTC1`) with O(1) running budget counters, atomic pre-stage
/// budget reservation, crash-safe `VERSION` initialization, dedicated `sandboxes/` directory, and
/// mandatory verify-on-read.
#[derive(Debug)]
pub struct CasStore {
    root: PathBuf,
    budget: Mutex<CasBudgetState>,
}

impl CasStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            budget: Mutex::new(CasBudgetState::default()),
        }
    }

    pub fn open(root: impl AsRef<Path>) -> Self {
        Self::new(root.as_ref().to_path_buf())
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Invalidates cached O(1) object-count and total-byte counters so the next write rescans disk
    /// (invoked after GC reclamation).
    pub fn invalidate_counters(&self) {
        let mut st = match self.budget.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        st.loaded = false;
        st.generation = st.generation.wrapping_add(1);
        st.object_count = 0;
        st.total_bytes = 0;
    }

    pub(crate) fn writer<'a>(&'a self, lease: &'a CasWriterLease) -> CasWriterHandle<'a> {
        CasWriterHandle {
            store: self,
            canon: lease.canon_root(),
        }
    }

    /// Inspects CAS `VERSION` and initialization state without writing to disk.
    ///
    /// A missing directory, an empty directory, or a directory containing ONLY empty
    /// `tmp/` and/or empty `sandboxes/` (plus optional interrupted `tmp/version-*.tmp` staging
    /// files) without `VERSION`, `objects/`, or `actions/` is treated as `CasState::Uninitialized`.
    pub fn check_version_readonly(&self) -> Result<CasState, MtcError> {
        let meta = match fs::symlink_metadata(&self.root) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(CasState::Uninitialized),
            Err(e) => {
                return Err(MtcError::new(
                    ErrorCode::Io,
                    format!("failed to stat CAS root {}: {e}", self.root.display()),
                ));
            }
        };
        if meta.file_type().is_symlink() {
            return Err(MtcError::new(
                ErrorCode::SymlinkForbidden,
                format!("CAS root {} must not be a symlink", self.root.display()),
            ));
        }
        if !meta.file_type().is_dir() {
            return Err(MtcError::new(
                ErrorCode::SpecialFileForbidden,
                format!("CAS root {} is not a directory", self.root.display()),
            ));
        }

        let canon = fs::canonicalize(&self.root).map_err(|e| {
            MtcError::new(
                ErrorCode::Io,
                format!(
                    "failed to canonicalize CAS root {}: {e}",
                    self.root.display()
                ),
            )
        })?;

        if let Some(c) = read_and_verify_version(&canon)? {
            return Ok(CasState::Initialized(c));
        }
        if is_uninitialized_dir_without_version(&canon)? {
            return Ok(CasState::Uninitialized);
        }
        // Re-check VERSION once to close the check-then-scan race when a concurrent
        // process links VERSION and creates objects/actions between our first stat and scan.
        if let Some(c) = read_and_verify_version(&canon)? {
            return Ok(CasState::Initialized(c));
        }
        Err(MtcError::cas_corrupt(
            "VERSION",
            "non-empty CAS directory is missing VERSION file",
        ))
    }

    /// Ensures the CAS directory is crash-safely initialized and `VERSION == b"MTC1\n"`,
    /// returning the canonicalized CAS root path and priming the O(1) running budget counters.
    pub fn ensure_initialized(&self, limits: &ResourceLimits) -> Result<PathBuf, MtcError> {
        let canon = self.ensure_initialized_layout_only()?;
        self.load_counters_if_needed(&canon, limits)?;
        Ok(canon)
    }

    /// Ensures the CAS directory is crash-safely initialized and `VERSION == b"MTC1\n"` without
    /// enforcing write-path object or byte caps (used by GC and pin removal so an over-cap store
    /// can always be locked, inspected, and reclaimed back under budget).
    pub(crate) fn ensure_initialized_layout_only(&self) -> Result<PathBuf, MtcError> {
        match self.check_version_readonly()? {
            CasState::Initialized(c) => {
                self.ensure_layout_dirs(&c)?;
                Ok(c)
            }
            CasState::Uninitialized => self.initialize_crash_safe(),
        }
    }

    /// Returns `<cas_canon>/sandboxes` (dedicated sandbox directory separate from `tmp/`).
    pub fn sandbox_dir(&self, limits: &ResourceLimits) -> Result<PathBuf, MtcError> {
        let canon = self.ensure_initialized(limits)?;
        ensure_parent_dirs_no_symlink(&canon, &["sandboxes"], 0o700)
    }

    /// Returns `Some(<cas_canon>/sandboxes)` if the CAS is already initialized, without mutating
    /// an uninitialized CAS.
    pub fn existing_sandbox_dir(&self) -> Result<Option<PathBuf>, MtcError> {
        match self.check_version_readonly()? {
            CasState::Uninitialized => Ok(None),
            CasState::Initialized(canon) => {
                let sb = ensure_parent_dirs_no_symlink(&canon, &["sandboxes"], 0o700)?;
                Ok(Some(sb))
            }
        }
    }

    fn initialize_crash_safe(&self) -> Result<PathBuf, MtcError> {
        match fs::symlink_metadata(&self.root) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(MtcError::new(
                        ErrorCode::SymlinkForbidden,
                        format!("CAS root {} must not be a symlink", self.root.display()),
                    ));
                }
                if !meta.file_type().is_dir() {
                    return Err(MtcError::new(
                        ErrorCode::SpecialFileForbidden,
                        format!("CAS root {} is not a directory", self.root.display()),
                    ));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                if let Some(parent) = self.root.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent).map_err(|e2| {
                            MtcError::new(
                                ErrorCode::CasWriteFailed,
                                format!(
                                    "failed creating parent directory for CAS {}: {e2}",
                                    self.root.display()
                                ),
                            )
                        })?;
                    }
                }
                match DirBuilder::new().mode(0o755).create(&self.root) {
                    Ok(()) => {}
                    Err(e2) if e2.kind() == ErrorKind::AlreadyExists => {
                        let meta = fs::symlink_metadata(&self.root).map_err(|e3| {
                            MtcError::new(
                                ErrorCode::Io,
                                format!("failed to stat CAS root {}: {e3}", self.root.display()),
                            )
                        })?;
                        if meta.file_type().is_symlink() {
                            return Err(MtcError::new(
                                ErrorCode::SymlinkForbidden,
                                format!("CAS root {} must not be a symlink", self.root.display()),
                            ));
                        }
                        if !meta.file_type().is_dir() {
                            return Err(MtcError::new(
                                ErrorCode::SpecialFileForbidden,
                                format!("CAS root {} is not a directory", self.root.display()),
                            ));
                        }
                    }
                    Err(e2) => {
                        return Err(MtcError::new(
                            ErrorCode::CasWriteFailed,
                            format!("failed creating CAS root {}: {e2}", self.root.display()),
                        ));
                    }
                }
            }
            Err(e) => {
                return Err(MtcError::new(
                    ErrorCode::Io,
                    format!("failed to stat CAS root {}: {e}", self.root.display()),
                ));
            }
        }

        let canon = fs::canonicalize(&self.root).map_err(|e| {
            MtcError::new(
                ErrorCode::Io,
                format!("failed to canonicalize CAS root: {e}"),
            )
        })?;

        // Step A: create tmp/ first (a crash here leaves only empty tmp/, treated as uninitialized).
        // Never delete other processes' live tmp/version-*.tmp files; each process manages
        // only its own uniquely-named staging file.
        let tmp_dir = ensure_parent_dirs_no_symlink(&canon, &["tmp"], 0o700)?;

        // Step B: stage VERSION via O_EXCL + sync_all + non-clobbering hard_link BEFORE objects/actions.
        let pid = std::process::id();
        let seq = next_temp_seq();
        let stage_path = tmp_dir.join(format!("version-{pid}-{seq}.tmp"));
        let guard = TempFileGuard::new(stage_path.clone());
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&stage_path)
            .map_err(|e| {
                MtcError::new(
                    ErrorCode::CasWriteFailed,
                    format!("failed staging CAS VERSION: {e}"),
                )
            })?;
        f.write_all(MTC1_VERSION_BYTES).map_err(|e| {
            MtcError::new(
                ErrorCode::CasWriteFailed,
                format!("failed writing CAS VERSION: {e}"),
            )
        })?;
        f.sync_all().map_err(|e| {
            MtcError::new(
                ErrorCode::CasWriteFailed,
                format!("failed syncing CAS VERSION: {e}"),
            )
        })?;
        drop(f);

        let version_target = canon.join("VERSION");
        match fs::hard_link(&stage_path, &version_target) {
            Ok(()) => {
                guard.remove_now();
                fsync_dir_best_effort(&canon);
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                guard.remove_now();
                // Another process initialized VERSION concurrently; verify it matches MTC1\n.
                if read_and_verify_version(&canon)?.is_none() {
                    return Err(MtcError::cas_corrupt(
                        "VERSION",
                        "CAS VERSION missing after concurrent initialization",
                    ));
                }
            }
            Err(e) => {
                guard.remove_now();
                return Err(MtcError::new(
                    ErrorCode::CasWriteFailed,
                    format!("hard_link failed committing CAS VERSION: {e}"),
                ));
            }
        }

        // Step C: create remaining layout directories after VERSION is durable.
        self.ensure_layout_dirs(&canon)?;
        Ok(canon)
    }

    fn ensure_layout_dirs(&self, canon: &Path) -> Result<(), MtcError> {
        let _ = ensure_parent_dirs_no_symlink(canon, &["tmp"], 0o700)?;
        let _ = ensure_parent_dirs_no_symlink(canon, &["sandboxes"], 0o700)?;
        let _ = ensure_parent_dirs_no_symlink(canon, &["objects", "sha256"], 0o755)?;
        let _ = ensure_parent_dirs_no_symlink(canon, &["actions", "sha256"], 0o755)?;
        Ok(())
    }

    fn load_counters_if_needed(
        &self,
        canon: &Path,
        limits: &ResourceLimits,
    ) -> Result<(), MtcError> {
        let mut st = match self.budget.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        load_counters_locked(&mut st, canon, limits)
    }

    /// Checks whether a `.receipt` file exists for `action_digest` (without reading/trusting it).
    pub fn has_receipt(&self, canon: &Path, action_digest: Digest) -> Result<bool, MtcError> {
        let hex = action_digest.to_hex();
        let path = canon
            .join("actions")
            .join("sha256")
            .join(&hex[0..2])
            .join(&hex[2..4])
            .join(format!("{hex}.receipt"));
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(MtcError::new(
                        ErrorCode::SymlinkForbidden,
                        format!("CAS receipt {} is a symlink", path.display()),
                    ));
                }
                if !meta.file_type().is_file() {
                    return Err(MtcError::new(
                        ErrorCode::SpecialFileForbidden,
                        format!("CAS receipt {} is not a regular file", path.display()),
                    ));
                }
                Ok(true)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(MtcError::new(
                ErrorCode::Io,
                format!("failed to stat CAS receipt {}: {e}", path.display()),
            )),
        }
    }

    /// Reads and strictly verifies a `.receipt` on the read path.
    pub fn get_receipt_verified(
        &self,
        canon: &Path,
        action_digest: Digest,
        limits: &ResourceLimits,
    ) -> Result<Receipt, MtcError> {
        let hex = action_digest.to_hex();
        let s1 = &hex[0..2];
        let s2 = &hex[2..4];
        let fname = format!("{hex}.receipt");
        let (mut file, fmeta) = open_regular_components_checked(
            canon,
            &["actions", "sha256", s1, s2, &fname],
            ErrorCode::CasCorrupt,
        )?;
        let bytes = read_file_bounded(
            &mut file,
            fmeta.len(),
            limits.max_receipt_bytes as u64,
            ErrorCode::CasCorrupt,
            ErrorCode::CasCorrupt,
        )?;
        decode_receipt_strict(action_digest, &bytes, limits)
    }

    /// Reads and strictly verifies an `.action` object on the read path (enforcing `MAX_ACTION_BYTES`).
    pub fn get_action_verified(
        &self,
        canon: &Path,
        action_digest: Digest,
        limits: &ResourceLimits,
    ) -> Result<merkle::DecodedAction, MtcError> {
        let hex = action_digest.to_hex();
        let s1 = &hex[0..2];
        let s2 = &hex[2..4];
        let fname = format!("{hex}.action");
        let (mut file, fmeta) = open_regular_components_checked(
            canon,
            &["objects", "sha256", s1, s2, &fname],
            ErrorCode::CasCorrupt,
        )?;
        let bytes = read_file_bounded(
            &mut file,
            fmeta.len(),
            limits.max_action_bytes as u64,
            ErrorCode::CasCorrupt,
            ErrorCode::CasCorrupt,
        )?;
        let observed = Sha256::digest(&bytes);
        if observed != action_digest {
            return Err(MtcError::cas_corrupt(
                format!("action:{hex}"),
                format!(
                    "digest mismatch: expected {hex}, observed {}",
                    observed.to_hex()
                ),
            ));
        }
        decode_action_strict(&bytes, limits)
    }

    /// Reads and strictly verifies a `.tree` object on the read path.
    pub fn get_tree_verified(
        &self,
        canon: &Path,
        tree_digest: Digest,
        limits: &ResourceLimits,
    ) -> Result<Vec<TreeEntry>, MtcError> {
        let hex = tree_digest.to_hex();
        let s1 = &hex[0..2];
        let s2 = &hex[2..4];
        let fname = format!("{hex}.tree");
        let (mut file, fmeta) = open_regular_components_checked(
            canon,
            &["objects", "sha256", s1, s2, &fname],
            ErrorCode::CasCorrupt,
        )?;
        let bytes = read_file_bounded(
            &mut file,
            fmeta.len(),
            limits.max_tree_bytes as u64,
            ErrorCode::CasCorrupt,
            ErrorCode::CasCorrupt,
        )?;
        let observed = Sha256::digest(&bytes);
        if observed != tree_digest {
            return Err(MtcError::cas_corrupt(
                format!("tree:{hex}"),
                format!(
                    "digest mismatch: expected {hex}, observed {}",
                    observed.to_hex()
                ),
            ));
        }
        decode_tree_strict(&bytes, limits)
    }

    /// Streams a `.blob` through SHA-256 (`MTC1:blob\0`) to verify integrity without buffering
    /// the whole payload in RAM; optionally copies the verified bytes to `sink`.
    pub fn stream_blob_verified<W: Write>(
        &self,
        canon: &Path,
        blob_digest: Digest,
        limits: &ResourceLimits,
        sink: Option<&mut W>,
    ) -> Result<u64, MtcError> {
        let hex = blob_digest.to_hex();
        let s1 = &hex[0..2];
        let s2 = &hex[2..4];
        let fname = format!("{hex}.blob");
        let (mut file, fmeta) = open_regular_components_checked(
            canon,
            &["objects", "sha256", s1, s2, &fname],
            ErrorCode::CasCorrupt,
        )?;
        let (observed, len) = hash_blob_streaming(
            &mut file,
            fmeta.len(),
            limits.max_file_bytes,
            ErrorCode::CasCorrupt,
            ErrorCode::CasCorrupt,
            sink,
        )?;
        if observed != blob_digest {
            return Err(MtcError::cas_corrupt(
                format!("blob:{hex}"),
                format!(
                    "digest mismatch: expected {hex}, observed {}",
                    observed.to_hex()
                ),
            ));
        }
        Ok(len)
    }

    /// Fault-injection variant (`mutants` feature): streams a `.blob` WITHOUT verifying its SHA-256 digest.
    #[cfg(feature = "mutants")]
    #[doc(hidden)]
    pub fn stream_blob_unverified_mutant<W: Write>(
        &self,
        canon: &Path,
        blob_digest: Digest,
        limits: &ResourceLimits,
        sink: &mut W,
    ) -> Result<u64, MtcError> {
        let hex = blob_digest.to_hex();
        let s1 = &hex[0..2];
        let s2 = &hex[2..4];
        let fname = format!("{hex}.blob");
        let (mut file, fmeta) = open_regular_components_checked(
            canon,
            &["objects", "sha256", s1, s2, &fname],
            ErrorCode::CasCorrupt,
        )?;
        let bytes = read_file_bounded(
            &mut file,
            fmeta.len(),
            limits.max_file_bytes,
            ErrorCode::CasCorrupt,
            ErrorCode::CasCorrupt,
        )?;
        sink.write_all(&bytes)
            .map_err(|e| MtcError::new(ErrorCode::Io, format!("write failed: {e}")))?;
        Ok(bytes.len() as u64)
    }

    /// Mandatory Verify-on-Read for cache hits (`plan`, `run`, `audit-hermetic`): verifies
    /// `.receipt`, `.action`, the entire `.tree` hierarchy, every referenced `.blob`, and asserts
    /// exact declared-output path-set binding and file/byte counts.
    pub fn verify_cache_hit(
        &self,
        canon: &Path,
        action_digest: Digest,
        declared_outputs: &[RelPath],
        limits: &ResourceLimits,
    ) -> Result<(Receipt, TreeLeafMap), MtcError> {
        let receipt = self.get_receipt_verified(canon, action_digest, limits)?;
        let _action = self.get_action_verified(canon, action_digest, limits)?;
        let (leaves, total_bytes) = self.walk_and_verify_tree_bounded(
            canon,
            receipt.output_tree_digest,
            limits,
            true,
            declared_outputs.len(),
        )?;

        let expected: BTreeSet<&RelPath> = declared_outputs.iter().collect();
        let observed: BTreeSet<&RelPath> = leaves.keys().collect();
        if expected != observed {
            return Err(MtcError::cas_corrupt(
                format!("tree:{}", receipt.output_tree_digest.to_hex()),
                "cached output tree leaf path set does not match task.outputs exactly",
            ));
        }
        if leaves.len() as u64 != receipt.output_file_count
            || total_bytes != receipt.output_total_bytes
        {
            return Err(MtcError::cas_corrupt(
                format!("receipt:{}", action_digest.to_hex()),
                "receipt file count or total bytes does not match verified output tree",
            ));
        }

        Ok((receipt, leaves))
    }

    /// Fault-injection variant (`mutants` feature): decodes receipt & tree structure WITHOUT
    /// verifying referenced `.blob` SHA-256 digests!
    #[cfg(feature = "mutants")]
    #[doc(hidden)]
    pub fn load_cache_hit_mutant_no_blob_verify(
        &self,
        canon: &Path,
        action_digest: Digest,
        declared_outputs: &[RelPath],
        limits: &ResourceLimits,
    ) -> Result<(Receipt, TreeLeafMap), MtcError> {
        let receipt = self.get_receipt_verified(canon, action_digest, limits)?;
        let _action = self.get_action_verified(canon, action_digest, limits)?;
        let (leaves, _) = self.walk_and_verify_tree_bounded(
            canon,
            receipt.output_tree_digest,
            limits,
            false,
            declared_outputs.len(),
        )?;
        let expected: BTreeSet<&RelPath> = declared_outputs.iter().collect();
        let observed: BTreeSet<&RelPath> = leaves.keys().collect();
        if expected != observed {
            return Err(MtcError::cas_corrupt(
                format!("tree:{}", receipt.output_tree_digest.to_hex()),
                "cached output tree leaf path set does not match task.outputs",
            ));
        }
        Ok((receipt, leaves))
    }

    /// Iteratively walks a `.tree` hierarchy (bounded by `max_path_depth` and `max_total_io_files`),
    /// verifying every tree node, child kind, and (when `verify_blobs` is true) every referenced `.blob`.
    pub fn walk_and_verify_tree(
        &self,
        canon: &Path,
        root_tree_digest: Digest,
        limits: &ResourceLimits,
        verify_blobs: bool,
    ) -> Result<(TreeLeafMap, u64), MtcError> {
        self.walk_and_verify_tree_bounded(
            canon,
            root_tree_digest,
            limits,
            verify_blobs,
            limits.max_total_io_files,
        )
    }

    /// Bounded iterative `.tree` walk stopping fail-closed as soon as accumulated leaves exceed
    /// `max_leaves` (bounded by declared outputs) and parsing leaf paths under caller `limits`.
    pub fn walk_and_verify_tree_bounded(
        &self,
        canon: &Path,
        root_tree_digest: Digest,
        limits: &ResourceLimits,
        verify_blobs: bool,
        max_leaves: usize,
    ) -> Result<(TreeLeafMap, u64), MtcError> {
        let mut leaves: BTreeMap<RelPath, (ModeTag, Digest)> = BTreeMap::new();
        let mut total_bytes: u64 = 0;
        let mut visited_trees: usize = 0;
        let max_tree_nodes =
            1usize.saturating_add(max_leaves.saturating_mul(limits.max_path_depth));
        let mut stack: Vec<(Digest, String, usize)> = vec![(root_tree_digest, String::new(), 0)];

        while let Some((tree_digest, prefix, depth)) = stack.pop() {
            if depth > limits.max_path_depth {
                return Err(MtcError::cas_corrupt(
                    format!("tree:{}", tree_digest.to_hex()),
                    format!(
                        "tree depth exceeds MAX_PATH_DEPTH ({})",
                        limits.max_path_depth
                    ),
                ));
            }
            visited_trees = visited_trees.saturating_add(1);
            if visited_trees > max_tree_nodes {
                return Err(MtcError::cas_corrupt(
                    format!("tree:{}", root_tree_digest.to_hex()),
                    format!(
                        "tree fanout exceeds node bound ({max_tree_nodes}) for {max_leaves} declared outputs"
                    ),
                ));
            }
            let entries = self.get_tree_verified(canon, tree_digest, limits)?;
            if depth > 0 && entries.is_empty() {
                return Err(MtcError::cas_corrupt(
                    format!("tree:{}", tree_digest.to_hex()),
                    "non-root tree object must not be empty",
                ));
            }
            for entry in entries {
                let full_str = if prefix.is_empty() {
                    entry.name.clone()
                } else {
                    format!("{prefix}/{}", entry.name)
                };
                match entry.mode_tag {
                    ModeTag::Directory => {
                        if depth.saturating_add(1) >= limits.max_path_depth {
                            return Err(MtcError::cas_corrupt(
                                format!("tree:{}", tree_digest.to_hex()),
                                format!(
                                    "directory nesting exceeds MAX_PATH_DEPTH ({})",
                                    limits.max_path_depth
                                ),
                            ));
                        }
                        stack.push((entry.child_digest, full_str, depth + 1));
                    }
                    ModeTag::RegularFile | ModeTag::ExecutableFile => {
                        if leaves.len() >= max_leaves {
                            return Err(MtcError::cas_corrupt(
                                format!("tree:{}", root_tree_digest.to_hex()),
                                format!(
                                    "cached output tree leaf count exceeds declared outputs ({max_leaves})"
                                ),
                            ));
                        }
                        let rel = RelPath::parse_with_limits(&full_str, limits).map_err(|_| {
                            MtcError::cas_corrupt(
                                format!("tree:{}", tree_digest.to_hex()),
                                format!("invalid leaf path {full_str:?}"),
                            )
                        })?;
                        // Verify child is NOT a tree object.
                        let child_hex = entry.child_digest.to_hex();
                        let tree_collision = canon
                            .join("objects")
                            .join("sha256")
                            .join(&child_hex[0..2])
                            .join(&child_hex[2..4])
                            .join(format!("{child_hex}.tree"));
                        if tree_collision.exists() {
                            return Err(MtcError::cas_corrupt(
                                format!("tree:{}", tree_digest.to_hex()),
                                format!("file entry {full_str:?} references a .tree object"),
                            ));
                        }
                        if verify_blobs {
                            let len = self.stream_blob_verified::<std::io::Sink>(
                                canon,
                                entry.child_digest,
                                limits,
                                None,
                            )?;
                            total_bytes = total_bytes.saturating_add(len);
                        }
                        leaves.insert(rel, (entry.mode_tag, entry.child_digest));
                    }
                }
            }
        }
        Ok((leaves, total_bytes))
    }

    /// Atomically commits a verified `.blob` file into CAS from a source path (streaming 64 KiB
    /// buffer, O_EXCL staging, sync_all, non-clobbering hard_link).
    ///
    /// Library callers writing directly to a shared CAS store must hold a live [`CasWriterLease`]
    /// to prevent overlapping with concurrent garbage collection.
    pub fn put_blob_from_file(
        &self,
        canon: &Path,
        digest: Digest,
        src_path: &Path,
        expected_len: u64,
        limits: &ResourceLimits,
    ) -> Result<PutStatus, MtcError> {
        let hex = digest.to_hex();
        let shard_dir = self.ensure_shard_dir(canon, "objects", &hex)?;
        let target = shard_dir.join(format!("{hex}.blob"));

        if target_exists_checked(&target)? {
            let _ = self.stream_blob_verified::<std::io::Sink>(canon, digest, limits, None)?;
            return Ok(PutStatus::Existed);
        }

        let reservation = self.reserve_budget_for_put(canon, expected_len, limits)?;

        let tmp_path = self.stage_path(canon, &hex);
        let guard = TempFileGuard::new(tmp_path.clone());
        let mut dst = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| {
                MtcError::new(
                    ErrorCode::CasWriteFailed,
                    format!("failed staging blob {}: {e}", tmp_path.display()),
                )
            })?;

        let mut src = File::open(src_path).map_err(|e| {
            MtcError::new(
                ErrorCode::Io,
                format!("failed opening sandbox output {}: {e}", src_path.display()),
            )
        })?;
        let (computed, actual_len) = hash_blob_streaming(
            &mut src,
            expected_len,
            limits.max_file_bytes,
            ErrorCode::ResourceLimit,
            ErrorCode::Io,
            Some(&mut dst),
        )?;
        if computed != digest || actual_len != expected_len {
            return Err(MtcError::new(
                ErrorCode::Io,
                "output blob bytes changed while committing to CAS",
            ));
        }
        dst.sync_all().map_err(|e| {
            MtcError::new(
                ErrorCode::CasWriteFailed,
                format!("sync_all failed staging blob: {e}"),
            )
        })?;
        drop(dst);

        match fs::hard_link(&tmp_path, &target) {
            Ok(()) => {
                guard.remove_now();
                fsync_dir_best_effort(&shard_dir);
                reservation.commit();
                Ok(PutStatus::Inserted)
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                guard.remove_now();
                drop(reservation);
                let _ = self.stream_blob_verified::<std::io::Sink>(canon, digest, limits, None)?;
                Ok(PutStatus::Existed)
            }
            Err(e) => {
                guard.remove_now();
                Err(MtcError::new(
                    ErrorCode::CasWriteFailed,
                    format!("hard_link failed committing blob {hex}: {e}"),
                ))
            }
        }
    }

    pub(crate) fn put_blob_from_reader<R: std::io::Read>(
        &self,
        canon: &Path,
        digest: Digest,
        reader: &mut R,
        expected_len: u64,
        limits: &ResourceLimits,
    ) -> Result<PutStatus, MtcError> {
        let hex = digest.to_hex();
        let shard_dir = self.ensure_shard_dir(canon, "objects", &hex)?;
        let target = shard_dir.join(format!("{hex}.blob"));

        if target_exists_checked(&target)? {
            // Still drain and verify the incoming stream so streaming unpackers stay aligned!
            let (computed, actual_len) = hash_blob_streaming::<R, std::io::Sink>(
                reader,
                expected_len,
                limits.max_file_bytes,
                ErrorCode::ResourceLimit,
                ErrorCode::PackCorrupt,
                None,
            )?;
            if computed != digest || actual_len != expected_len {
                return Err(MtcError::new(
                    ErrorCode::PackCorrupt,
                    format!("blob {hex} stream digest mismatch"),
                ));
            }
            let _ = self.stream_blob_verified::<std::io::Sink>(canon, digest, limits, None)?;
            return Ok(PutStatus::Existed);
        }

        let reservation = self.reserve_budget_for_put(canon, expected_len, limits)?;
        let tmp_path = self.stage_path(canon, &hex);
        let guard = TempFileGuard::new(tmp_path.clone());
        let mut dst = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| {
                MtcError::new(
                    ErrorCode::CasWriteFailed,
                    format!("failed staging blob {}: {e}", tmp_path.display()),
                )
            })?;
        let (computed, actual_len) = hash_blob_streaming(
            reader,
            expected_len,
            limits.max_file_bytes,
            ErrorCode::ResourceLimit,
            ErrorCode::PackCorrupt,
            Some(&mut dst),
        )?;
        if computed != digest || actual_len != expected_len {
            return Err(MtcError::new(
                ErrorCode::PackCorrupt,
                format!("blob {hex} stream digest mismatch during commit"),
            ));
        }
        dst.sync_all().map_err(|e| {
            MtcError::new(
                ErrorCode::CasWriteFailed,
                format!("sync_all failed staging blob: {e}"),
            )
        })?;
        drop(dst);

        match fs::hard_link(&tmp_path, &target) {
            Ok(()) => {
                guard.remove_now();
                fsync_dir_best_effort(&shard_dir);
                reservation.commit();
                Ok(PutStatus::Inserted)
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                guard.remove_now();
                drop(reservation);
                let _ = self.stream_blob_verified::<std::io::Sink>(canon, digest, limits, None)?;
                Ok(PutStatus::Existed)
            }
            Err(e) => {
                guard.remove_now();
                Err(MtcError::new(
                    ErrorCode::CasWriteFailed,
                    format!("hard_link failed committing blob {hex}: {e}"),
                ))
            }
        }
    }

    /// Atomically commits a canonical `.tree` object.
    ///
    /// Library callers writing directly to a shared CAS store must hold a live [`CasWriterLease`].
    pub fn put_tree(
        &self,
        canon: &Path,
        digest: Digest,
        bytes: &[u8],
        limits: &ResourceLimits,
    ) -> Result<PutStatus, MtcError> {
        if bytes.len() > limits.max_tree_bytes {
            return Err(MtcError::new(
                ErrorCode::ResourceLimit,
                format!("tree size {} exceeds MAX_TREE_BYTES", bytes.len()),
            ));
        }
        let hex = digest.to_hex();
        let shard_dir = self.ensure_shard_dir(canon, "objects", &hex)?;
        let target = shard_dir.join(format!("{hex}.tree"));

        if target_exists_checked(&target)? {
            let _ = self.get_tree_verified(canon, digest, limits)?;
            return Ok(PutStatus::Existed);
        }

        self.put_bytes_atomic(canon, &shard_dir, &target, &hex, bytes, limits, || {
            let _ = self.get_tree_verified(canon, digest, limits)?;
            Ok(())
        })
    }

    /// Atomically commits a canonical `.action` object (enforcing `MAX_ACTION_BYTES` on write).
    ///
    /// Library callers writing directly to a shared CAS store must hold a live [`CasWriterLease`].
    pub fn put_action(
        &self,
        canon: &Path,
        digest: Digest,
        bytes: &[u8],
        limits: &ResourceLimits,
    ) -> Result<PutStatus, MtcError> {
        if bytes.len() > limits.max_action_bytes {
            return Err(MtcError::new(
                ErrorCode::ResourceLimit,
                format!(
                    "action size {} exceeds MAX_ACTION_BYTES ({})",
                    bytes.len(),
                    limits.max_action_bytes
                ),
            ));
        }
        let hex = digest.to_hex();
        let shard_dir = self.ensure_shard_dir(canon, "objects", &hex)?;
        let target = shard_dir.join(format!("{hex}.action"));

        if target_exists_checked(&target)? {
            let _ = self.get_action_verified(canon, digest, limits)?;
            return Ok(PutStatus::Existed);
        }

        self.put_bytes_atomic(canon, &shard_dir, &target, &hex, bytes, limits, || {
            let _ = self.get_action_verified(canon, digest, limits)?;
            Ok(())
        })
    }

    /// Atomically commits a canonical `.receipt` JSON object (strictly LAST in commit order).
    /// Fails closed with `ERR_NONDETERMINISTIC_ACTION` if an existing valid receipt maps the
    /// same `action_digest` to a differing `output_tree_digest`.
    ///
    /// Library callers writing directly to a shared CAS store must hold a live [`CasWriterLease`].
    pub fn put_receipt(
        &self,
        canon: &Path,
        receipt: &Receipt,
        limits: &ResourceLimits,
    ) -> Result<PutStatus, MtcError> {
        let bytes = encode_receipt_json(receipt);
        if bytes.len() > limits.max_receipt_bytes {
            return Err(MtcError::new(
                ErrorCode::ResourceLimit,
                format!("receipt size {} exceeds MAX_RECEIPT_BYTES", bytes.len()),
            ));
        }
        let hex = receipt.action_digest.to_hex();
        let shard_dir = self.ensure_shard_dir(canon, "actions", &hex)?;
        let target = shard_dir.join(format!("{hex}.receipt"));

        if target_exists_checked(&target)? {
            let existing = self.get_receipt_verified(canon, receipt.action_digest, limits)?;
            if existing.output_tree_digest != receipt.output_tree_digest {
                return Err(MtcError::new(
                    ErrorCode::NonDeterministicAction,
                    format!(
                        "existing receipt for action {hex} has output_tree_digest {}, new execution produced {}",
                        existing.output_tree_digest.to_hex(),
                        receipt.output_tree_digest.to_hex()
                    ),
                ));
            }
            return Ok(PutStatus::Existed);
        }

        self.put_bytes_atomic(canon, &shard_dir, &target, &hex, &bytes, limits, || {
            let existing = self.get_receipt_verified(canon, receipt.action_digest, limits)?;
            if existing.output_tree_digest != receipt.output_tree_digest {
                return Err(MtcError::new(
                    ErrorCode::NonDeterministicAction,
                    format!("concurrent receipt for action {hex} has differing output_tree_digest"),
                ));
            }
            Ok(())
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn put_bytes_atomic<F>(
        &self,
        canon: &Path,
        shard_dir: &Path,
        target: &Path,
        hex: &str,
        bytes: &[u8],
        limits: &ResourceLimits,
        verify_existing: F,
    ) -> Result<PutStatus, MtcError>
    where
        F: FnOnce() -> Result<(), MtcError>,
    {
        let reservation = self.reserve_budget_for_put(canon, bytes.len() as u64, limits)?;
        let tmp_path = self.stage_path(canon, hex);
        let guard = TempFileGuard::new(tmp_path.clone());

        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| {
                MtcError::new(
                    ErrorCode::CasWriteFailed,
                    format!("failed staging CAS object {}: {e}", tmp_path.display()),
                )
            })?;
        f.write_all(bytes).map_err(|e| {
            MtcError::new(
                ErrorCode::CasWriteFailed,
                format!("failed writing staged CAS object: {e}"),
            )
        })?;
        f.sync_all().map_err(|e| {
            MtcError::new(
                ErrorCode::CasWriteFailed,
                format!("sync_all failed on staged CAS object: {e}"),
            )
        })?;
        drop(f);

        match fs::hard_link(&tmp_path, target) {
            Ok(()) => {
                guard.remove_now();
                fsync_dir_best_effort(shard_dir);
                reservation.commit();
                Ok(PutStatus::Inserted)
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                guard.remove_now();
                drop(reservation);
                verify_existing()?;
                Ok(PutStatus::Existed)
            }
            Err(e) => {
                guard.remove_now();
                Err(MtcError::new(
                    ErrorCode::CasWriteFailed,
                    format!("hard_link failed committing CAS object {hex}: {e}"),
                ))
            }
        }
    }

    fn stage_path(&self, canon: &Path, hex: &str) -> PathBuf {
        let pid = std::process::id();
        let seq = next_temp_seq();
        canon.join("tmp").join(format!("{hex}-{pid}-{seq}.tmp"))
    }

    fn ensure_shard_dir(&self, canon: &Path, area: &str, hex: &str) -> Result<PathBuf, MtcError> {
        let s1 = &hex[0..2];
        let s2 = &hex[2..4];
        let base = ensure_parent_dirs_no_symlink(canon, &[area, "sha256"], 0o755)?;

        let d1 = base.join(s1);
        let created_d1 = ensure_single_dir_no_symlink(&d1, 0o755)?;
        if created_d1 {
            fsync_dir_best_effort(&base);
        }

        let d2 = d1.join(s2);
        let created_d2 = ensure_single_dir_no_symlink(&d2, 0o755)?;
        if created_d2 {
            fsync_dir_best_effort(&d1);
        }

        Ok(d2)
    }

    fn reserve_budget_for_put(
        &self,
        canon: &Path,
        new_bytes: u64,
        limits: &ResourceLimits,
    ) -> Result<BudgetReservation<'_>, MtcError> {
        let mut st = match self.budget.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if !st.loaded {
            load_counters_locked(&mut st, canon, limits)?;
        }
        let next_objs = st.object_count.checked_add(1).ok_or_else(|| {
            MtcError::new(
                ErrorCode::ResourceLimit,
                format!(
                    "CAS object count would exceed MAX_CAS_OBJECTS ({})",
                    limits.max_cas_objects
                ),
            )
        })?;
        if next_objs > limits.max_cas_objects {
            return Err(MtcError::new(
                ErrorCode::ResourceLimit,
                format!(
                    "CAS object count would exceed MAX_CAS_OBJECTS ({})",
                    limits.max_cas_objects
                ),
            ));
        }
        let next_bytes = st.total_bytes.checked_add(new_bytes).ok_or_else(|| {
            MtcError::new(
                ErrorCode::ResourceLimit,
                format!(
                    "CAS total bytes would exceed MAX_CAS_TOTAL_BYTES ({})",
                    limits.max_cas_total_bytes
                ),
            )
        })?;
        if next_bytes > limits.max_cas_total_bytes {
            return Err(MtcError::new(
                ErrorCode::ResourceLimit,
                format!(
                    "CAS total bytes would exceed MAX_CAS_TOTAL_BYTES ({})",
                    limits.max_cas_total_bytes
                ),
            ));
        }
        st.object_count = next_objs;
        st.total_bytes = next_bytes;
        Ok(BudgetReservation {
            store: self,
            generation: st.generation,
            bytes: new_bytes,
            committed: false,
        })
    }
}

fn load_counters_locked(
    st: &mut CasBudgetState,
    canon: &Path,
    limits: &ResourceLimits,
) -> Result<(), MtcError> {
    if !st.loaded {
        let mut count = 0usize;
        let mut bytes = 0u64;
        for base in [&["objects", "sha256"][..], &["actions", "sha256"][..]] {
            let dir = canon.join(base[0]).join(base[1]);
            if dir.exists() {
                scan_cas_totals(&dir, &mut count, &mut bytes)?;
            }
        }
        if count > limits.max_cas_objects || bytes > limits.max_cas_total_bytes {
            return Err(MtcError::new(
                ErrorCode::ResourceLimit,
                format!(
                    "existing CAS size ({count} objects, {bytes} bytes) exceeds limits ({} objects, {} bytes); run gc to reclaim space",
                    limits.max_cas_objects, limits.max_cas_total_bytes
                ),
            ));
        }
        st.object_count = count;
        st.total_bytes = bytes;
        st.loaded = true;
    } else if st.object_count > limits.max_cas_objects
        || st.total_bytes > limits.max_cas_total_bytes
    {
        return Err(MtcError::new(
            ErrorCode::ResourceLimit,
            format!(
                "existing CAS size ({} objects, {} bytes) exceeds limits ({} objects, {} bytes); run gc to reclaim space",
                st.object_count, st.total_bytes, limits.max_cas_objects, limits.max_cas_total_bytes
            ),
        ));
    }
    Ok(())
}

/// Full end-to-end CAS verifier: enforces `VERSION == b"MTC1\n"`, walks `objects/sha256/` and
/// `actions/sha256/` in sorted order, re-hashes and canonically decodes every object, detects
/// dangling action/tree/blob references, and cleanly counts stale `tmp/` entries.
pub fn verify_cas(cas: &CasStore, limits: &ResourceLimits) -> Result<CasVerifyReport, MtcError> {
    let canon = match cas.check_version_readonly()? {
        CasState::Initialized(c) => c,
        CasState::Uninitialized => {
            return Err(MtcError::cas_corrupt(
                "VERSION",
                "CAS directory is uninitialized or missing VERSION file",
            ));
        }
    };

    verify_cas_inner(cas, &canon, limits, VerifyMode::Strict)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VerifyMode {
    Strict,
    #[cfg(feature = "mutants")]
    LenientReceipt,
    #[cfg(feature = "mutants")]
    SkipReceiptBinding,
}

/// Fault-injection variant (`mutants` feature): checks only file presence and byte length against recorded sizes,
/// skipping content re-hashing and dangling-reference walks.
#[cfg(feature = "mutants")]
#[doc(hidden)]
pub fn verify_cas_mutant_size_only(
    cas: &CasStore,
    expected_sizes: &BTreeMap<String, u64>,
    limits: &ResourceLimits,
) -> Result<CasVerifyReport, MtcError> {
    let canon = match cas.check_version_readonly()? {
        CasState::Initialized(c) => c,
        CasState::Uninitialized => {
            return Err(MtcError::cas_corrupt("VERSION", "CAS uninitialized"));
        }
    };

    let mut report = CasVerifyReport {
        blobs: 0,
        trees: 0,
        actions: 0,
        receipts: 0,
        total_bytes: 0,
        tmp_leftovers: count_tmp_leftovers(&canon)?,
        pending_gc_journal: false,
        stale_gc_lock: false,
        corrupt: Vec::new(),
    };

    for (area, exts) in [
        ("objects", &["blob", "tree", "action"][..]),
        ("actions", &["receipt"][..]),
    ] {
        let root = canon.join(area).join("sha256");
        if !root.exists() {
            continue;
        }
        let files = collect_sorted_files_checked(&root)?;
        for path in files {
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| MtcError::new(ErrorCode::Io, format!("lstat failed: {e}")))?;
            let len = meta.len();
            report.total_bytes = report.total_bytes.saturating_add(len);
            let rel = path
                .strip_prefix(&canon)
                .unwrap_or(&path)
                .to_string_lossy()
                .into_owned();
            if let Some(&want) = expected_sizes.get(&rel) {
                if want != len {
                    report.corrupt.push(CorruptEntry::new(
                        rel,
                        format!("size mismatch: expected {want}, observed {len}"),
                    ));
                }
            }
            if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
                if exts.contains(&ext) {
                    match ext {
                        "blob" => report.blobs += 1,
                        "tree" => report.trees += 1,
                        "action" => report.actions += 1,
                        "receipt" => report.receipts += 1,
                        _ => {}
                    }
                }
            }
        }
    }
    let _ = limits;
    Ok(report)
}

/// Fault-injection variant (`mutants` feature): uses a lenient uppercase-accepting receipt decoder instead of
/// byte-exact canonical verification.
#[cfg(feature = "mutants")]
#[doc(hidden)]
pub fn verify_cas_mutant_lenient_receipt(
    cas: &CasStore,
    limits: &ResourceLimits,
) -> Result<CasVerifyReport, MtcError> {
    let canon = match cas.check_version_readonly()? {
        CasState::Initialized(c) => c,
        CasState::Uninitialized => {
            return Err(MtcError::cas_corrupt("VERSION", "CAS uninitialized"));
        }
    };
    verify_cas_inner(cas, &canon, limits, VerifyMode::LenientReceipt)
}

/// Fault-injection variant (`mutants` feature): skips receipt file-count, byte-sum, and
/// declared-output path-set binding verification so poisoning tests prove discrimination.
#[cfg(feature = "mutants")]
#[doc(hidden)]
pub fn verify_cas_mutant_skip_receipt_binding(
    cas: &CasStore,
    limits: &ResourceLimits,
) -> Result<CasVerifyReport, MtcError> {
    let canon = match cas.check_version_readonly()? {
        CasState::Initialized(c) => c,
        CasState::Uninitialized => {
            return Err(MtcError::cas_corrupt("VERSION", "CAS uninitialized"));
        }
    };
    verify_cas_inner(cas, &canon, limits, VerifyMode::SkipReceiptBinding)
}

fn verify_cas_inner(
    cas: &CasStore,
    canon: &Path,
    limits: &ResourceLimits,
    mode: VerifyMode,
) -> Result<CasVerifyReport, MtcError> {
    let mut blobs = 0usize;
    let mut trees = 0usize;
    let mut actions = 0usize;
    let mut receipts = 0usize;
    let mut total_objects = 0usize;
    let mut total_bytes = 0u64;
    let mut corrupt: BTreeSet<CorruptEntry> = BTreeSet::new();

    let mut blob_lengths: BTreeMap<Digest, u64> = BTreeMap::new();
    let mut corrupt_blobs: BTreeSet<Digest> = BTreeSet::new();
    let mut valid_trees: BTreeMap<Digest, Vec<TreeEntry>> = BTreeMap::new();
    let mut corrupt_trees: BTreeSet<Digest> = BTreeSet::new();
    let mut valid_actions: BTreeMap<Digest, merkle::DecodedAction> = BTreeMap::new();
    let mut corrupt_actions: BTreeSet<Digest> = BTreeSet::new();
    let mut valid_receipts: Vec<Receipt> = Vec::new();
    let mut pending_gc_journal = false;
    let mut stale_gc_lock = false;

    // 0. Check CAS root top-level positive allowlist hygiene (symlinks/special files exit 2;
    // unexpected top-level entries flagged deterministically as MTC-CAS-006).
    check_cas_root_hygiene(canon, &mut corrupt)?;

    // Snapshot GC epoch and inspect journal/ BEFORE walking CAS objects so active GC fails closed
    // with ERR_CAS_LOCKED (exit 3) while dead post-crash locks and valid pending journals are
    // reported non-destructively so integrity verification still runs across every crash point.
    let epoch_before = gc::read_gc_epoch(canon)?;
    inspect_journal_for_verify(
        canon,
        limits,
        &mut pending_gc_journal,
        &mut stale_gc_lock,
        &mut corrupt,
    )?;

    // Check dedicated sandboxes/ dir for symlinks/special files without marking intact CAS corrupt.
    check_sandboxes_dir_hygiene(canon)?;
    let tmp_leftovers = count_tmp_leftovers(canon)?;

    // Concurrent-safe walk order: walk actions/sha256/ BEFORE objects/sha256/.
    // Because `run` commits children before parents (blob -> tree -> action -> receipt), listing
    // receipts first guarantees every child object of every listed receipt already exists on disk
    // before we walk objects/sha256/.
    let actions_root = canon.join("actions").join("sha256");
    if let Some(files) = walk_cas_area_if_present_epoch(canon, &actions_root, epoch_before, limits)?
    {
        for path in files {
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    check_gc_interference(canon, epoch_before, limits)?;
                    return Err(MtcError::new(ErrorCode::Io, format!("lstat failed: {e}")));
                }
                Err(e) => {
                    return Err(MtcError::new(ErrorCode::Io, format!("lstat failed: {e}")));
                }
            };
            total_objects = total_objects.saturating_add(1);
            total_bytes = total_bytes.saturating_add(meta.len());
            if total_objects > gc::gc_scan_max_objects(limits)
                || total_bytes > gc::gc_scan_max_bytes(limits)
            {
                return Err(MtcError::new(
                    ErrorCode::ResourceLimit,
                    "CAS exceeds hard verification scan ceiling (4x MAX_CAS_OBJECTS / MAX_CAS_TOTAL_BYTES)",
                ));
            }
            let rel_str = path
                .strip_prefix(canon)
                .unwrap_or(&path)
                .to_string_lossy()
                .into_owned();
            let Some((digest, ext)) = parse_sharded_object_path(&actions_root, &path) else {
                corrupt.insert(CorruptEntry::new(
                    rel_str,
                    "unexpected or malformed receipt path under actions/sha256",
                ));
                continue;
            };
            if ext != "receipt" {
                corrupt.insert(CorruptEntry::new(
                    rel_str,
                    format!("unexpected extension .{ext} under actions/sha256"),
                ));
                continue;
            }
            receipts += 1;
            let res = match mode {
                VerifyMode::Strict => cas.get_receipt_verified(canon, digest, limits),
                #[cfg(feature = "mutants")]
                VerifyMode::SkipReceiptBinding => cas.get_receipt_verified(canon, digest, limits),
                #[cfg(feature = "mutants")]
                VerifyMode::LenientReceipt => {
                    let hex = digest.to_hex();
                    let fname = format!("{hex}.receipt");
                    let (mut file, fmeta) = open_regular_components_checked(
                        canon,
                        &["actions", "sha256", &hex[0..2], &hex[2..4], &fname],
                        ErrorCode::CasCorrupt,
                    )?;
                    let bytes = read_file_bounded(
                        &mut file,
                        fmeta.len(),
                        limits.max_receipt_bytes as u64,
                        ErrorCode::CasCorrupt,
                        ErrorCode::CasCorrupt,
                    )?;
                    merkle::decode_receipt_mutant_lenient(digest, &bytes, limits)
                }
            };
            match res {
                Ok(r) => valid_receipts.push(r),
                Err(e) if e.code == ErrorCode::CasCorrupt => {
                    corrupt.insert(CorruptEntry::new(rel_str, e.detail));
                }
                Err(e) => return Err(e),
            }
        }
    }

    // Walk objects/sha256/ AFTER actions/sha256/.
    let objects_root = canon.join("objects").join("sha256");
    if let Some(files) = walk_cas_area_if_present_epoch(canon, &objects_root, epoch_before, limits)?
    {
        for path in files {
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    check_gc_interference(canon, epoch_before, limits)?;
                    return Err(MtcError::new(ErrorCode::Io, format!("lstat failed: {e}")));
                }
                Err(e) => {
                    return Err(MtcError::new(ErrorCode::Io, format!("lstat failed: {e}")));
                }
            };
            total_objects = total_objects.saturating_add(1);
            total_bytes = total_bytes.saturating_add(meta.len());
            if total_objects > gc::gc_scan_max_objects(limits)
                || total_bytes > gc::gc_scan_max_bytes(limits)
            {
                return Err(MtcError::new(
                    ErrorCode::ResourceLimit,
                    "CAS exceeds hard verification scan ceiling (4x MAX_CAS_OBJECTS / MAX_CAS_TOTAL_BYTES)",
                ));
            }
            let rel_str = path
                .strip_prefix(canon)
                .unwrap_or(&path)
                .to_string_lossy()
                .into_owned();
            let Some((digest, ext)) = parse_sharded_object_path(&objects_root, &path) else {
                corrupt.insert(CorruptEntry::new(
                    rel_str,
                    "unexpected or malformed object path under objects/sha256",
                ));
                continue;
            };
            match ext.as_str() {
                "blob" => {
                    blobs += 1;
                    match cas.stream_blob_verified::<std::io::Sink>(canon, digest, limits, None) {
                        Ok(blen) => {
                            blob_lengths.insert(digest, blen);
                        }
                        Err(e) if e.code == ErrorCode::CasCorrupt => {
                            corrupt_blobs.insert(digest);
                            corrupt.insert(CorruptEntry::new(rel_str, e.detail));
                        }
                        Err(e) => return Err(e),
                    }
                }
                "tree" => {
                    trees += 1;
                    match cas.get_tree_verified(canon, digest, limits) {
                        Ok(entries) => {
                            valid_trees.insert(digest, entries);
                        }
                        Err(e) if e.code == ErrorCode::CasCorrupt => {
                            corrupt_trees.insert(digest);
                            corrupt.insert(CorruptEntry::new(rel_str, e.detail));
                        }
                        Err(e) => return Err(e),
                    }
                }
                "action" => {
                    actions += 1;
                    match cas.get_action_verified(canon, digest, limits) {
                        Ok(decoded) => {
                            valid_actions.insert(digest, decoded);
                        }
                        Err(e) if e.code == ErrorCode::CasCorrupt => {
                            corrupt_actions.insert(digest);
                            corrupt.insert(CorruptEntry::new(rel_str, e.detail));
                        }
                        Err(e) => return Err(e),
                    }
                }
                _ => {
                    corrupt.insert(CorruptEntry::new(
                        rel_str,
                        format!("unknown object extension .{ext}"),
                    ));
                }
            }
        }
    }

    // Cross-reference integrity + Receipt-to-Action & Receipt-to-Tree binding:
    // Every valid receipt must resolve its .action, .tree, and .blob refs AND match exact output
    // file count, total byte sum, and declared output path set.
    let check_receipt_binding = {
        #[cfg(feature = "mutants")]
        {
            mode != VerifyMode::SkipReceiptBinding
        }
        #[cfg(not(feature = "mutants"))]
        {
            true
        }
    };

    let mut checked_trees_global: BTreeSet<Digest> = BTreeSet::new();
    for receipt in &valid_receipts {
        if let std::collections::btree_map::Entry::Vacant(slot) =
            valid_actions.entry(receipt.action_digest)
        {
            let mut resolved = false;
            if !corrupt_actions.contains(&receipt.action_digest) {
                match cas.get_action_verified(canon, receipt.action_digest, limits) {
                    Ok(decoded) => {
                        slot.insert(decoded);
                        actions += 1;
                        resolved = true;
                    }
                    Err(e) if e.code == ErrorCode::CasCorrupt => {
                        corrupt_actions.insert(receipt.action_digest);
                    }
                    Err(e) => return Err(e),
                }
            }
            if !resolved {
                corrupt.insert(CorruptEntry::new(
                    format!("missing-action:{}", receipt.action_digest.to_hex()),
                    "receipt references missing or corrupt .action object",
                ));
            }
        }

        // Walk receipt.output_tree_digest with iterative 3-color cycle detection and collect exact
        // leaf path set & byte sum for binding verification.
        let mut leaf_paths: BTreeSet<String> = BTreeSet::new();
        let mut tree_total_bytes: u64 = 0;
        let mut tree_walk_clean = true;
        let mut path_stack: Vec<(Digest, String, usize, usize)> =
            vec![(receipt.output_tree_digest, String::new(), 0, 0)];
        let mut active_ancestors: BTreeSet<Digest> = BTreeSet::new();
        active_ancestors.insert(receipt.output_tree_digest);

        while let Some((td, prefix, depth, idx)) = path_stack.last_mut() {
            let cur_td = *td;
            let cur_depth = *depth;
            if cur_depth > limits.max_path_depth {
                corrupt.insert(CorruptEntry::new(
                    format!("tree:{}", cur_td.to_hex()),
                    format!(
                        "tree depth exceeds MAX_PATH_DEPTH ({})",
                        limits.max_path_depth
                    ),
                ));
                tree_walk_clean = false;
                active_ancestors.remove(&cur_td);
                path_stack.pop();
                continue;
            }
            if *idx == 0 {
                if corrupt_trees.contains(&cur_td) {
                    tree_walk_clean = false;
                    active_ancestors.remove(&cur_td);
                    path_stack.pop();
                    continue;
                }
                if let std::collections::btree_map::Entry::Vacant(slot) = valid_trees.entry(cur_td)
                {
                    match cas.get_tree_verified(canon, cur_td, limits) {
                        Ok(loaded) => {
                            slot.insert(loaded);
                            trees += 1;
                        }
                        Err(e) if e.code == ErrorCode::CasCorrupt => {
                            corrupt_trees.insert(cur_td);
                            corrupt.insert(CorruptEntry::new(
                                format!("missing-tree:{}", cur_td.to_hex()),
                                "referenced .tree object is missing from CAS",
                            ));
                            tree_walk_clean = false;
                            active_ancestors.remove(&cur_td);
                            path_stack.pop();
                            continue;
                        }
                        Err(e) => return Err(e),
                    }
                }
                if let Some(entries) = valid_trees.get(&cur_td) {
                    if cur_depth > 0 && entries.is_empty() {
                        corrupt.insert(CorruptEntry::new(
                            format!("tree:{}", cur_td.to_hex()),
                            "non-root tree object must not be empty",
                        ));
                        tree_walk_clean = false;
                    }
                }
                checked_trees_global.insert(cur_td);
            }

            let entry_opt = valid_trees.get(&cur_td).and_then(|v| v.get(*idx)).cloned();
            let Some(entry) = entry_opt else {
                active_ancestors.remove(&cur_td);
                path_stack.pop();
                continue;
            };
            *idx += 1;

            let full_path = if prefix.is_empty() {
                entry.name.clone()
            } else {
                format!("{prefix}/{}", entry.name)
            };

            match entry.mode_tag {
                ModeTag::Directory => {
                    let child_hex = entry.child_digest.to_hex();
                    let blob_collision = blob_lengths.contains_key(&entry.child_digest)
                        || canon
                            .join("objects")
                            .join("sha256")
                            .join(&child_hex[0..2])
                            .join(&child_hex[2..4])
                            .join(format!("{child_hex}.blob"))
                            .exists();
                    if blob_collision {
                        corrupt.insert(CorruptEntry::new(
                            format!("tree:{}", cur_td.to_hex()),
                            format!(
                                "directory entry {:?} references a .blob object {}",
                                entry.name, child_hex
                            ),
                        ));
                        tree_walk_clean = false;
                    } else if active_ancestors.contains(&entry.child_digest) {
                        corrupt.insert(CorruptEntry::new(
                            format!("tree:{}", cur_td.to_hex()),
                            format!("cyclic .tree reference to {child_hex}"),
                        ));
                        tree_walk_clean = false;
                    } else if cur_depth.saturating_add(1) >= limits.max_path_depth {
                        corrupt.insert(CorruptEntry::new(
                            format!("tree:{}", cur_td.to_hex()),
                            format!(
                                "directory nesting exceeds MAX_PATH_DEPTH ({})",
                                limits.max_path_depth
                            ),
                        ));
                        tree_walk_clean = false;
                    } else {
                        active_ancestors.insert(entry.child_digest);
                        path_stack.push((entry.child_digest, full_path, cur_depth + 1, 0));
                    }
                }
                ModeTag::RegularFile | ModeTag::ExecutableFile => {
                    let child_hex = entry.child_digest.to_hex();
                    let tree_collision = valid_trees.contains_key(&entry.child_digest)
                        || canon
                            .join("objects")
                            .join("sha256")
                            .join(&child_hex[0..2])
                            .join(&child_hex[2..4])
                            .join(format!("{child_hex}.tree"))
                            .exists();
                    if tree_collision {
                        corrupt.insert(CorruptEntry::new(
                            format!("tree:{}", cur_td.to_hex()),
                            format!(
                                "file entry {:?} references a .tree object {}",
                                entry.name, child_hex
                            ),
                        ));
                        tree_walk_clean = false;
                    } else {
                        let resolved_len =
                            if let Some(&blen) = blob_lengths.get(&entry.child_digest) {
                                Some(blen)
                            } else if !corrupt_blobs.contains(&entry.child_digest) {
                                match cas.stream_blob_verified::<std::io::Sink>(
                                    canon,
                                    entry.child_digest,
                                    limits,
                                    None,
                                ) {
                                    Ok(blen) => {
                                        blob_lengths.insert(entry.child_digest, blen);
                                        blobs += 1;
                                        Some(blen)
                                    }
                                    Err(e) if e.code == ErrorCode::CasCorrupt => {
                                        corrupt_blobs.insert(entry.child_digest);
                                        None
                                    }
                                    Err(e) => return Err(e),
                                }
                            } else {
                                None
                            };
                        match resolved_len {
                            Some(blen) => {
                                if leaf_paths.len() >= limits.max_total_io_files {
                                    corrupt.insert(CorruptEntry::new(
                                        format!("tree:{}", receipt.output_tree_digest.to_hex()),
                                        format!(
                                            "output tree leaf count exceeds MAX_TOTAL_IO_FILES ({})",
                                            limits.max_total_io_files
                                        ),
                                    ));
                                    tree_walk_clean = false;
                                } else {
                                    leaf_paths.insert(full_path);
                                    tree_total_bytes = tree_total_bytes.saturating_add(blen);
                                }
                            }
                            None => {
                                corrupt.insert(CorruptEntry::new(
                                    format!("missing-blob:{child_hex}"),
                                    format!(
                                        "tree {} references missing or corrupt .blob {}",
                                        cur_td.to_hex(),
                                        child_hex
                                    ),
                                ));
                                tree_walk_clean = false;
                            }
                        }
                    }
                }
            }
        }

        if check_receipt_binding && tree_walk_clean {
            if leaf_paths.len() as u64 != receipt.output_file_count
                || tree_total_bytes != receipt.output_total_bytes
            {
                corrupt.insert(CorruptEntry::new(
                    format!("receipt:{}", receipt.action_digest.to_hex()),
                    format!(
                        "receipt binding mismatch: receipt claims ({} files, {} bytes), output tree has ({} files, {} bytes)",
                        receipt.output_file_count,
                        receipt.output_total_bytes,
                        leaf_paths.len(),
                        tree_total_bytes
                    ),
                ));
            }
            if let Some(decoded_action) = valid_actions.get(&receipt.action_digest) {
                let declared_set: BTreeSet<String> = decoded_action
                    .declared_output_paths
                    .iter()
                    .cloned()
                    .collect();
                if leaf_paths != declared_set {
                    corrupt.insert(CorruptEntry::new(
                        format!("receipt:{}", receipt.action_digest.to_hex()),
                        "receipt output tree leaf path set does not match action declared_output_paths",
                    ));
                }
            }
        }
    }

    // Full .tree graph integrity (including orphan trees) via iterative 3-color DFS with
    // concurrent-safe direct disk fallback!
    let all_known_trees: Vec<Digest> = valid_trees.keys().copied().collect();
    let mut dfs_color: BTreeMap<Digest, u8> = BTreeMap::new(); // 0=White, 1=Gray, 2=Black
    for root_td in all_known_trees {
        if checked_trees_global.contains(&root_td) || dfs_color.get(&root_td).copied() == Some(2) {
            continue;
        }
        let mut stack: Vec<(Digest, usize, usize)> = vec![(root_td, 0, 0)];
        dfs_color.insert(root_td, 1);

        while let Some((td, depth, idx)) = stack.last_mut() {
            let cur_td = *td;
            let cur_depth = *depth;
            if cur_depth > limits.max_path_depth {
                corrupt.insert(CorruptEntry::new(
                    format!("tree:{}", cur_td.to_hex()),
                    format!(
                        "orphan tree depth exceeds MAX_PATH_DEPTH ({})",
                        limits.max_path_depth
                    ),
                ));
                dfs_color.insert(cur_td, 2);
                stack.pop();
                continue;
            }
            let entry_opt = valid_trees.get(&cur_td).and_then(|v| v.get(*idx)).cloned();
            let Some(entry) = entry_opt else {
                dfs_color.insert(cur_td, 2);
                checked_trees_global.insert(cur_td);
                stack.pop();
                continue;
            };
            *idx += 1;

            let child_d = entry.child_digest;
            let child_hex = child_d.to_hex();
            match entry.mode_tag {
                ModeTag::Directory => {
                    let blob_collision = blob_lengths.contains_key(&child_d)
                        || canon
                            .join("objects")
                            .join("sha256")
                            .join(&child_hex[0..2])
                            .join(&child_hex[2..4])
                            .join(format!("{child_hex}.blob"))
                            .exists();
                    if blob_collision {
                        corrupt.insert(CorruptEntry::new(
                            format!("tree:{}", cur_td.to_hex()),
                            format!(
                                "directory entry {:?} references a .blob object {}",
                                entry.name, child_hex
                            ),
                        ));
                        continue;
                    }
                    if dfs_color.get(&child_d).copied() == Some(1) {
                        corrupt.insert(CorruptEntry::new(
                            format!("tree:{}", cur_td.to_hex()),
                            format!("cyclic .tree reference to {child_hex}"),
                        ));
                        continue;
                    }
                    if dfs_color.get(&child_d).copied() == Some(2)
                        || checked_trees_global.contains(&child_d)
                    {
                        continue;
                    }
                    if let std::collections::btree_map::Entry::Vacant(slot) =
                        valid_trees.entry(child_d)
                    {
                        if corrupt_trees.contains(&child_d) {
                            corrupt.insert(CorruptEntry::new(
                                format!("missing-tree:{child_hex}"),
                                format!(
                                    "tree {} references corrupt child .tree {}",
                                    cur_td.to_hex(),
                                    child_hex
                                ),
                            ));
                            continue;
                        }
                        match cas.get_tree_verified(canon, child_d, limits) {
                            Ok(loaded) => {
                                slot.insert(loaded);
                                trees += 1;
                            }
                            Err(e) if e.code == ErrorCode::CasCorrupt => {
                                corrupt_trees.insert(child_d);
                                corrupt.insert(CorruptEntry::new(
                                    format!("missing-tree:{child_hex}"),
                                    format!(
                                        "tree {} references missing child .tree {}",
                                        cur_td.to_hex(),
                                        child_hex
                                    ),
                                ));
                                continue;
                            }
                            Err(e) => return Err(e),
                        }
                    }
                    dfs_color.insert(child_d, 1);
                    stack.push((child_d, cur_depth + 1, 0));
                }
                ModeTag::RegularFile | ModeTag::ExecutableFile => {
                    let tree_collision = valid_trees.contains_key(&child_d)
                        || canon
                            .join("objects")
                            .join("sha256")
                            .join(&child_hex[0..2])
                            .join(&child_hex[2..4])
                            .join(format!("{child_hex}.tree"))
                            .exists();
                    if tree_collision {
                        corrupt.insert(CorruptEntry::new(
                            format!("tree:{}", cur_td.to_hex()),
                            format!(
                                "file entry {:?} references a .tree object {}",
                                entry.name, child_hex
                            ),
                        ));
                    } else if let std::collections::btree_map::Entry::Vacant(slot) =
                        blob_lengths.entry(child_d)
                    {
                        let mut resolved = false;
                        if !corrupt_blobs.contains(&child_d) {
                            match cas
                                .stream_blob_verified::<std::io::Sink>(canon, child_d, limits, None)
                            {
                                Ok(blen) => {
                                    slot.insert(blen);
                                    blobs += 1;
                                    resolved = true;
                                }
                                Err(e) if e.code == ErrorCode::CasCorrupt => {
                                    corrupt_blobs.insert(child_d);
                                }
                                Err(e) => return Err(e),
                            }
                        }
                        if !resolved {
                            corrupt.insert(CorruptEntry::new(
                                format!("missing-blob:{child_hex}"),
                                format!(
                                    "tree {} references missing or corrupt .blob {}",
                                    cur_td.to_hex(),
                                    child_hex
                                ),
                            ));
                        }
                    }
                }
            }
        }
    }

    // Verify <cas>/pins/ reachability pin-sets (strict decode, case-fold uniqueness, and root presence).
    let valid_receipt_actions: BTreeSet<Digest> =
        valid_receipts.iter().map(|r| r.action_digest).collect();
    let valid_action_digests: BTreeSet<Digest> = valid_actions.keys().copied().collect();
    verify_pins_dir(
        cas,
        canon,
        limits,
        &valid_receipt_actions,
        &valid_action_digests,
        &mut corrupt,
    )?;

    // Report stores above the write caps (up to the 4x scan ceiling) as a finding rather than
    // refusing verification, so operators can inspect integrity and reclaim space with gc.
    if total_objects > limits.max_cas_objects || total_bytes > limits.max_cas_total_bytes {
        corrupt.insert(CorruptEntry::new(
            "cas",
            format!(
                "CAS exceeds write caps ({total_objects} objects, {total_bytes} bytes; caps {} objects, {} bytes); run gc to reclaim space",
                limits.max_cas_objects, limits.max_cas_total_bytes
            ),
        ));
    }

    // Post-walk GC concurrency guard: fail closed with ERR_CAS_LOCKED if GC ran or became active.
    check_gc_interference(canon, epoch_before, limits)?;

    Ok(CasVerifyReport {
        blobs,
        trees,
        actions,
        receipts,
        total_bytes,
        tmp_leftovers,
        pending_gc_journal,
        stale_gc_lock,
        corrupt: corrupt.into_iter().collect(),
    })
}

/// Checks `<cas>/` top-level entries against the positive allowlist
/// `{"VERSION", "tmp", "sandboxes", "objects", "actions", "pins", "journal"}`.
///
/// Symlinks fail closed with `ERR_SYMLINK_FORBIDDEN` (exit 2), special files fail closed with
/// `ERR_SPECIAL_FILE_FORBIDDEN` (exit 2), and any unexpected regular file or directory is recorded
/// deterministically as a `CorruptEntry` (single-pass percent-encoded for non-UTF-8 OS filenames).
fn check_cas_root_hygiene(
    canon: &Path,
    corrupt: &mut BTreeSet<CorruptEntry>,
) -> Result<(), MtcError> {
    const ALLOWED_ROOTS: &[&str] = &[
        "VERSION",
        "actions",
        "journal",
        "objects",
        "pins",
        "sandboxes",
        "tmp",
    ];

    let mut entries: Vec<(Vec<u8>, PathBuf)> = Vec::new();
    for entry in fs::read_dir(canon)
        .map_err(|e| MtcError::new(ErrorCode::Io, format!("read_dir CAS root failed: {e}")))?
    {
        let entry =
            entry.map_err(|e| MtcError::new(ErrorCode::Io, format!("read_dir CAS root: {e}")))?;
        entries.push((entry.file_name().as_bytes().to_vec(), entry.path()));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (raw_name, path) in entries {
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(MtcError::new(
                    ErrorCode::Io,
                    format!("lstat CAS root entry failed: {e}"),
                ));
            }
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(MtcError::new(
                ErrorCode::SymlinkForbidden,
                format!("symlink forbidden in CAS root: {}", path.display()),
            ));
        }
        if !ft.is_file() && !ft.is_dir() {
            return Err(MtcError::new(
                ErrorCode::SpecialFileForbidden,
                format!("special file forbidden in CAS root: {}", path.display()),
            ));
        }

        match std::str::from_utf8(&raw_name) {
            Ok(name_str) => {
                if !ALLOWED_ROOTS.contains(&name_str) {
                    corrupt.insert(CorruptEntry::new(
                        name_str.to_owned(),
                        "unexpected top-level entry in CAS root",
                    ));
                }
            }
            Err(_) => {
                let encoded = percent_encode_uri_bytes(&raw_name);
                corrupt.insert(CorruptEntry::with_raw_uri_bytes(
                    encoded,
                    "unexpected non-UTF-8 top-level entry in CAS root",
                    raw_name,
                ));
            }
        }
    }
    Ok(())
}

fn check_gc_interference(
    canon: &Path,
    epoch_before: u64,
    limits: &ResourceLimits,
) -> Result<(), MtcError> {
    if let LockFileState::Valid {
        record,
        liveness: LockLiveness::Live | LockLiveness::Unknown,
        ..
    } = gc::inspect_lock_file(canon, &["journal", "gc.lock"], limits)?
    {
        return Err(MtcError::new(
            ErrorCode::CasLocked,
            format!(
                "CAS GC lock active or unknown liveness for pid {} during verify-cas",
                record.pid
            ),
        ));
    }
    if let LockFileState::Valid {
        record,
        liveness: LockLiveness::Live | LockLiveness::Unknown,
        ..
    } = gc::inspect_lock_file(canon, &["journal", "gc.lock.reclaim"], limits)?
    {
        return Err(MtcError::new(
            ErrorCode::CasLocked,
            format!(
                "CAS GC reclaim breaker active or unknown liveness for pid {} during verify-cas",
                record.pid
            ),
        ));
    }
    let epoch_after = gc::read_gc_epoch(canon)?;
    if epoch_after != epoch_before {
        return Err(MtcError::new(
            ErrorCode::CasLocked,
            format!(
                "CAS gc.epoch changed during verify-cas ({epoch_before} -> {epoch_after}); concurrent GC detected"
            ),
        ));
    }
    Ok(())
}

fn inspect_journal_for_verify(
    canon: &Path,
    limits: &ResourceLimits,
    pending_gc_journal: &mut bool,
    stale_gc_lock: &mut bool,
    corrupt: &mut BTreeSet<CorruptEntry>,
) -> Result<(), MtcError> {
    let journal_dir = canon.join("journal");
    match fs::symlink_metadata(&journal_dir) {
        Ok(m) => {
            if m.file_type().is_symlink() {
                return Err(MtcError::new(
                    ErrorCode::SymlinkForbidden,
                    "CAS journal/ must not be a symlink",
                ));
            }
            if !m.file_type().is_dir() {
                return Err(MtcError::new(
                    ErrorCode::SpecialFileForbidden,
                    "CAS journal is not a directory",
                ));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(MtcError::new(
                ErrorCode::Io,
                format!("lstat failed on CAS journal/: {e}"),
            ));
        }
    }

    // 1. Inspect gc.lock and gc.lock.reclaim
    for (lock_name, rel_str) in [
        ("gc.lock", "journal/gc.lock"),
        ("gc.lock.reclaim", "journal/gc.lock.reclaim"),
    ] {
        match gc::inspect_lock_file(canon, &["journal", lock_name], limits)? {
            LockFileState::Absent => {}
            LockFileState::Valid {
                liveness: LockLiveness::Dead,
                ..
            } => {
                *stale_gc_lock = true;
            }
            LockFileState::Valid {
                record,
                liveness: LockLiveness::Live,
                ..
            } => {
                return Err(MtcError::new(
                    ErrorCode::CasLocked,
                    format!("CAS is locked by active GC process pid {}", record.pid),
                ));
            }
            LockFileState::Valid {
                record,
                liveness: LockLiveness::Unknown,
                ..
            } => {
                return Err(MtcError::new(
                    ErrorCode::CasLocked,
                    format!(
                        "CAS GC lock for pid {} has unknown liveness (foreign host/namespace or platform)",
                        record.pid
                    ),
                ));
            }
            LockFileState::Corrupt { detail, .. } => {
                corrupt.insert(CorruptEntry::new(
                    rel_str,
                    format!("corrupt lock file: {detail}"),
                ));
            }
        }
    }

    // 2. Inspect gc.journal
    match open_regular_components_checked(
        canon,
        &["journal", "gc.journal"],
        ErrorCode::InputNotFound,
    ) {
        Ok((mut f, fmeta)) => {
            match read_file_bounded(
                &mut f,
                fmeta.len(),
                gc::gc_journal_max_bytes(limits) as u64,
                ErrorCode::JournalCorrupt,
                ErrorCode::JournalCorrupt,
            ) {
                Ok(bytes) => match decode_gc_journal_strict(&bytes, limits) {
                    Ok(_) => *pending_gc_journal = true,
                    Err(e) => {
                        corrupt.insert(CorruptEntry::new("journal/gc.journal", e.detail));
                    }
                },
                Err(e) => {
                    corrupt.insert(CorruptEntry::new("journal/gc.journal", e.detail));
                }
            }
        }
        Err(e) if e.code == ErrorCode::InputNotFound => {}
        Err(e) => return Err(e),
    }

    // 3. Inspect journal/leases/ (skip transient NotFound for concurrent writers)
    let leases_dir = journal_dir.join("leases");
    match fs::symlink_metadata(&leases_dir) {
        Ok(m) => {
            if m.file_type().is_symlink() {
                return Err(MtcError::new(
                    ErrorCode::SymlinkForbidden,
                    "CAS journal/leases/ must not be a symlink",
                ));
            }
            if !m.file_type().is_dir() {
                return Err(MtcError::new(
                    ErrorCode::SpecialFileForbidden,
                    "CAS journal/leases is not a directory",
                ));
            }
            let rd = match fs::read_dir(&leases_dir) {
                Ok(rd) => rd,
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
                Err(e) => {
                    return Err(MtcError::new(
                        ErrorCode::Io,
                        format!("read_dir journal/leases failed: {e}"),
                    ));
                }
            };
            let mut lease_paths = Vec::new();
            for entry in rd {
                let entry = entry.map_err(|e| {
                    MtcError::new(ErrorCode::Io, format!("read_dir journal/leases: {e}"))
                })?;
                lease_paths.push(entry.path());
            }
            lease_paths.sort();
            for p in lease_paths {
                let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
                    corrupt.insert(CorruptEntry::new(
                        "journal/leases",
                        "non-UTF-8 filename in journal/leases",
                    ));
                    continue;
                };
                match gc::inspect_lock_file(canon, &["journal", "leases", fname], limits)? {
                    LockFileState::Absent | LockFileState::Valid { .. } => {}
                    LockFileState::Corrupt { detail, .. } => {
                        corrupt.insert(CorruptEntry::new(
                            format!("journal/leases/{fname}"),
                            format!("corrupt writer lease: {detail}"),
                        ));
                    }
                }
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(MtcError::new(
                ErrorCode::Io,
                format!("lstat failed on CAS journal/leases/: {e}"),
            ));
        }
    }

    Ok(())
}

fn verify_pins_dir(
    cas: &CasStore,
    canon: &Path,
    limits: &ResourceLimits,
    valid_receipt_actions: &BTreeSet<Digest>,
    valid_actions: &BTreeSet<Digest>,
    corrupt: &mut BTreeSet<CorruptEntry>,
) -> Result<(), MtcError> {
    let pins_dir = canon.join("pins");
    match fs::symlink_metadata(&pins_dir) {
        Ok(m) => {
            if m.file_type().is_symlink() {
                return Err(MtcError::new(
                    ErrorCode::SymlinkForbidden,
                    "CAS pins/ must not be a symlink",
                ));
            }
            if !m.file_type().is_dir() {
                return Err(MtcError::new(
                    ErrorCode::SpecialFileForbidden,
                    "CAS pins is not a directory",
                ));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(MtcError::new(
                ErrorCode::Io,
                format!("lstat failed on CAS pins/: {e}"),
            ));
        }
    }

    let mut entries = Vec::new();
    for entry in fs::read_dir(&pins_dir)
        .map_err(|e| MtcError::new(ErrorCode::Io, format!("read_dir pins/ failed: {e}")))?
    {
        let entry =
            entry.map_err(|e| MtcError::new(ErrorCode::Io, format!("read_dir pins/: {e}")))?;
        entries.push(entry.path());
    }
    entries.sort();

    if entries.len() > limits.max_pins {
        return Err(MtcError::new(
            ErrorCode::ResourceLimit,
            format!("CAS pin count exceeds MAX_PINS ({})", limits.max_pins),
        ));
    }

    let mut folded_seen: BTreeSet<String> = BTreeSet::new();
    for p in entries {
        let meta = fs::symlink_metadata(&p)
            .map_err(|e| MtcError::new(ErrorCode::Io, format!("lstat pin failed: {e}")))?;
        if meta.file_type().is_symlink() {
            return Err(MtcError::new(
                ErrorCode::SymlinkForbidden,
                format!("symlink forbidden in CAS pins/: {}", p.display()),
            ));
        }
        if !meta.file_type().is_file() {
            return Err(MtcError::new(
                ErrorCode::SpecialFileForbidden,
                format!("non-regular file forbidden in CAS pins/: {}", p.display()),
            ));
        }
        let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
            corrupt.insert(CorruptEntry::new("pins", "non-UTF-8 entry in CAS pins/"));
            continue;
        };
        let rel = format!("pins/{fname}");
        let Some(stem) = fname.strip_suffix(".pin") else {
            corrupt.insert(CorruptEntry::new(rel, "unexpected non-.pin file in pins/"));
            continue;
        };
        if !is_valid_pin_name(stem) {
            corrupt.insert(CorruptEntry::new(rel, format!("invalid pin name {stem:?}")));
            continue;
        }
        if !folded_seen.insert(stem.to_ascii_lowercase()) {
            corrupt.insert(CorruptEntry::new(rel, "ASCII case-fold collision in pins/"));
            continue;
        }
        let (mut f, fmeta) =
            open_regular_components_checked(canon, &["pins", fname], ErrorCode::CasCorrupt)?;
        let bytes = match read_file_bounded(
            &mut f,
            fmeta.len(),
            limits.max_pin_bytes as u64,
            ErrorCode::CasCorrupt,
            ErrorCode::CasCorrupt,
        ) {
            Ok(b) => b,
            Err(e) => {
                corrupt.insert(CorruptEntry::new(rel, e.detail));
                continue;
            }
        };
        let pin = match decode_pin_strict(stem, &bytes, limits) {
            Ok(rec) => rec,
            Err(e) => {
                corrupt.insert(CorruptEntry::new(rel, e.detail));
                continue;
            }
        };
        for act in &pin.action_digests {
            let has_receipt = valid_receipt_actions.contains(act)
                || cas.get_receipt_verified(canon, *act, limits).is_ok();
            let has_action =
                valid_actions.contains(act) || cas.get_action_verified(canon, *act, limits).is_ok();
            if !has_receipt || !has_action {
                corrupt.insert(CorruptEntry::new(
                    rel.clone(),
                    format!(
                        "pin {stem:?} references missing or corrupt action/receipt {}",
                        act.to_hex()
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn walk_cas_area_if_present_epoch(
    canon: &Path,
    root: &Path,
    epoch_before: u64,
    limits: &ResourceLimits,
) -> Result<Option<Vec<PathBuf>>, MtcError> {
    match fs::symlink_metadata(root) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(MtcError::new(
                    ErrorCode::SymlinkForbidden,
                    format!("CAS directory {} must not be a symlink", root.display()),
                ));
            }
            if !meta.file_type().is_dir() {
                return Err(MtcError::new(
                    ErrorCode::SpecialFileForbidden,
                    format!("CAS path {} is not a directory", root.display()),
                ));
            }
            match collect_sorted_files_checked(root) {
                Ok(v) => Ok(Some(v)),
                Err(e) if e.code == ErrorCode::Io => {
                    check_gc_interference(canon, epoch_before, limits)?;
                    Err(e)
                }
                Err(e) => Err(e),
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(MtcError::new(
            ErrorCode::Io,
            format!("lstat failed on {}: {e}", root.display()),
        )),
    }
}

fn read_and_verify_version(canon: &Path) -> Result<Option<PathBuf>, MtcError> {
    let version_path = canon.join("VERSION");
    match fs::symlink_metadata(&version_path) {
        Ok(vmeta) => {
            if vmeta.file_type().is_symlink() {
                return Err(MtcError::new(
                    ErrorCode::SymlinkForbidden,
                    "CAS VERSION file must not be a symlink",
                ));
            }
            if !vmeta.file_type().is_file() {
                return Err(MtcError::new(
                    ErrorCode::SpecialFileForbidden,
                    "CAS VERSION entry is not a regular file",
                ));
            }
            let (mut file, fmeta) =
                open_regular_components_checked(canon, &["VERSION"], ErrorCode::CasCorrupt)?;
            let bytes = read_file_bounded(
                &mut file,
                fmeta.len(),
                MAX_VERSION_FILE_BYTES as u64,
                ErrorCode::CasVersionMismatch,
                ErrorCode::CasCorrupt,
            )?;
            if bytes.as_slice() != MTC1_VERSION_BYTES {
                return Err(MtcError::new(
                    ErrorCode::CasVersionMismatch,
                    format!(
                        "incompatible CAS VERSION bytes (expected {:?}, found {:?})",
                        String::from_utf8_lossy(MTC1_VERSION_BYTES),
                        String::from_utf8_lossy(&bytes)
                    ),
                ));
            }
            Ok(Some(canon.to_path_buf()))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(MtcError::new(
            ErrorCode::Io,
            format!("failed to stat CAS VERSION: {e}"),
        )),
    }
}

fn is_uninitialized_dir_without_version(canon: &Path) -> Result<bool, MtcError> {
    let entries = fs::read_dir(canon).map_err(|e| {
        MtcError::new(
            ErrorCode::Io,
            format!("failed reading CAS root {}: {e}", canon.display()),
        )
    })?;
    for entry in entries {
        let entry = entry
            .map_err(|e| MtcError::new(ErrorCode::Io, format!("read_dir entry failed: {e}")))?;
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(MtcError::new(ErrorCode::Io, format!("lstat failed: {e}")));
            }
        };
        if meta.file_type().is_symlink() {
            return Err(MtcError::new(
                ErrorCode::SymlinkForbidden,
                format!("symlink forbidden inside CAS root: {}", path.display()),
            ));
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if meta.file_type().is_dir() && (name_str == "tmp" || name_str == "sandboxes") {
            // Empty tmp/ or sandboxes/ (or tmp/ holding only interrupted/live version-*.tmp)
            // without VERSION is uninitialized, NOT false corruption.
            let sub = match fs::read_dir(&path) {
                Ok(rd) => rd,
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(MtcError::new(
                        ErrorCode::Io,
                        format!("read_dir failed: {e}"),
                    ));
                }
            };
            for sub_entry in sub {
                let sub_entry = sub_entry.map_err(|e| {
                    MtcError::new(ErrorCode::Io, format!("read_dir entry failed: {e}"))
                })?;
                let sub_path = sub_entry.path();
                let sub_meta = match fs::symlink_metadata(&sub_path) {
                    Ok(m) => m,
                    Err(e) if e.kind() == ErrorKind::NotFound => continue,
                    Err(e) => {
                        return Err(MtcError::new(ErrorCode::Io, format!("lstat failed: {e}")));
                    }
                };
                if sub_meta.file_type().is_symlink() {
                    return Err(MtcError::new(
                        ErrorCode::SymlinkForbidden,
                        format!(
                            "symlink forbidden inside CAS {}: {}",
                            name_str,
                            sub_path.display()
                        ),
                    ));
                }
                if !sub_meta.file_type().is_file() {
                    return Ok(false);
                }
                let sub_name = sub_entry.file_name();
                let sub_name_str = sub_name.to_string_lossy();
                let is_interrupted_version = name_str == "tmp"
                    && sub_name_str.starts_with("version-")
                    && sub_name_str.ends_with(".tmp");
                if !is_interrupted_version {
                    return Ok(false);
                }
            }
        } else {
            return Ok(false);
        }
    }
    Ok(true)
}

fn count_tmp_leftovers(canon: &Path) -> Result<usize, MtcError> {
    let tmp_dir = canon.join("tmp");
    let meta = match fs::symlink_metadata(&tmp_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(0),
        Err(e) => {
            return Err(MtcError::new(
                ErrorCode::Io,
                format!("lstat failed on CAS tmp/: {e}"),
            ));
        }
    };
    if meta.file_type().is_symlink() {
        return Err(MtcError::new(
            ErrorCode::SymlinkForbidden,
            "CAS tmp/ must not be a symlink",
        ));
    }
    if !meta.file_type().is_dir() {
        return Err(MtcError::new(
            ErrorCode::SpecialFileForbidden,
            "CAS tmp is not a directory",
        ));
    }

    let mut count = 0usize;
    let mut stack = vec![tmp_dir];
    while let Some(dir) = stack.pop() {
        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(MtcError::new(
                    ErrorCode::Io,
                    format!("read_dir tmp failed: {e}"),
                ));
            }
        };
        let mut children: Vec<PathBuf> = Vec::new();
        for entry in rd {
            let entry =
                entry.map_err(|e| MtcError::new(ErrorCode::Io, format!("read_dir: {e}")))?;
            children.push(entry.path());
        }
        children.sort();
        for p in children {
            let m = match fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(MtcError::new(
                        ErrorCode::Io,
                        format!("lstat tmp entry: {e}"),
                    ));
                }
            };
            if m.file_type().is_symlink() {
                return Err(MtcError::new(
                    ErrorCode::SymlinkForbidden,
                    format!("symlink forbidden in CAS tmp/: {}", p.display()),
                ));
            }
            if m.file_type().is_dir() {
                count = count.saturating_add(1);
                stack.push(p);
            } else if m.file_type().is_file() {
                count = count.saturating_add(1);
            } else {
                return Err(MtcError::new(
                    ErrorCode::SpecialFileForbidden,
                    format!("special file forbidden in CAS tmp/: {}", p.display()),
                ));
            }
        }
    }
    Ok(count)
}

fn check_sandboxes_dir_hygiene(canon: &Path) -> Result<(), MtcError> {
    let sb = canon.join("sandboxes");
    match fs::symlink_metadata(&sb) {
        Ok(m) => {
            if m.file_type().is_symlink() {
                return Err(MtcError::new(
                    ErrorCode::SymlinkForbidden,
                    "CAS sandboxes/ must not be a symlink",
                ));
            }
            if !m.file_type().is_dir() {
                return Err(MtcError::new(
                    ErrorCode::SpecialFileForbidden,
                    "CAS sandboxes is not a directory",
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(MtcError::new(
            ErrorCode::Io,
            format!("lstat failed on CAS sandboxes/: {e}"),
        )),
    }
}

fn collect_sorted_files_checked(root: &Path) -> Result<Vec<PathBuf>, MtcError> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let mut entries: Vec<PathBuf> = Vec::new();
        for entry in fs::read_dir(&dir)
            .map_err(|e| MtcError::new(ErrorCode::Io, format!("read_dir {}: {e}", dir.display())))?
        {
            let entry =
                entry.map_err(|e| MtcError::new(ErrorCode::Io, format!("read_dir: {e}")))?;
            entries.push(entry.path());
        }
        entries.sort();
        for p in entries.into_iter().rev() {
            let meta = fs::symlink_metadata(&p)
                .map_err(|e| MtcError::new(ErrorCode::Io, format!("lstat {}: {e}", p.display())))?;
            if meta.file_type().is_symlink() {
                return Err(MtcError::new(
                    ErrorCode::SymlinkForbidden,
                    format!("symlink forbidden inside CAS: {}", p.display()),
                ));
            }
            if meta.file_type().is_dir() {
                stack.push(p);
            } else if meta.file_type().is_file() {
                out.push(p);
            } else {
                return Err(MtcError::new(
                    ErrorCode::SpecialFileForbidden,
                    format!("special file forbidden inside CAS: {}", p.display()),
                ));
            }
        }
    }
    out.sort();
    Ok(out)
}

fn scan_cas_totals(root: &Path, count: &mut usize, bytes: &mut u64) -> Result<(), MtcError> {
    for p in collect_sorted_files_checked(root)? {
        let meta = fs::symlink_metadata(&p)
            .map_err(|e| MtcError::new(ErrorCode::Io, format!("lstat {}: {e}", p.display())))?;
        *count = count.saturating_add(1);
        *bytes = bytes.saturating_add(meta.len());
    }
    Ok(())
}

fn parse_sharded_object_path(base: &Path, path: &Path) -> Option<(Digest, String)> {
    let rel = path.strip_prefix(base).ok()?;
    let comps: Vec<&str> = rel
        .components()
        .map(|c| c.as_os_str().to_str())
        .collect::<Option<Vec<_>>>()?;
    if comps.len() != 3 {
        return None;
    }
    let (s1, s2, fname) = (comps[0], comps[1], comps[2]);
    let (stem, ext) = fname.rsplit_once('.')?;
    let digest = Digest::from_hex_lower(stem)?;
    if s1 != &stem[0..2] || s2 != &stem[2..4] {
        return None;
    }
    Some((digest, ext.to_owned()))
}

fn target_exists_checked(target: &Path) -> Result<bool, MtcError> {
    match fs::symlink_metadata(target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(MtcError::new(
                    ErrorCode::SymlinkForbidden,
                    format!("symlink forbidden at CAS target {}", target.display()),
                ));
            }
            if !meta.file_type().is_file() {
                return Err(MtcError::new(
                    ErrorCode::SpecialFileForbidden,
                    format!("non-regular file at CAS target {}", target.display()),
                ));
            }
            Ok(true)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(MtcError::new(
            ErrorCode::Io,
            format!("lstat failed for {}: {e}", target.display()),
        )),
    }
}

fn ensure_single_dir_no_symlink(dir: &Path, mode: u32) -> Result<bool, MtcError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(MtcError::new(
                    ErrorCode::SymlinkForbidden,
                    format!("symlink forbidden in CAS directory {}", dir.display()),
                ));
            }
            if !meta.file_type().is_dir() {
                return Err(MtcError::new(
                    ErrorCode::SpecialFileForbidden,
                    format!("non-directory in CAS shard path {}", dir.display()),
                ));
            }
            Ok(false)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => match DirBuilder::new().mode(mode).create(dir)
        {
            Ok(()) => Ok(true),
            Err(e2) if e2.kind() == ErrorKind::AlreadyExists => {
                let meta = fs::symlink_metadata(dir)
                    .map_err(|e3| MtcError::new(ErrorCode::Io, format!("lstat failed: {e3}")))?;
                if meta.file_type().is_symlink() {
                    return Err(MtcError::new(
                        ErrorCode::SymlinkForbidden,
                        format!("symlink forbidden in CAS directory {}", dir.display()),
                    ));
                }
                if !meta.file_type().is_dir() {
                    return Err(MtcError::new(
                        ErrorCode::SpecialFileForbidden,
                        format!("non-directory in CAS shard path {}", dir.display()),
                    ));
                }
                Ok(false)
            }
            Err(e2) => Err(MtcError::new(
                ErrorCode::CasWriteFailed,
                format!("mkdir failed for CAS shard {}: {e2}", dir.display()),
            )),
        },
        Err(e) => Err(MtcError::new(
            ErrorCode::Io,
            format!("lstat failed for {}: {e}", dir.display()),
        )),
    }
}
