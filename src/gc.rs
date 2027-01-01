use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::cas::{CasState, CasStore};
use crate::engine::{PlanStatus, plan_dag};
use crate::error::{ErrorCode, MtcError};
use crate::json::{self, JsonNumber, JsonValue};
use crate::limits::ResourceLimits;
use crate::manifest::Manifest;
use crate::merkle::ModeTag;
use crate::path::{
    TempFileGuard, ensure_parent_dirs_no_symlink, fsync_dir_best_effort, is_reserved_component,
    next_temp_seq, open_regular_components_checked, read_file_bounded,
};
use crate::sha256::{Digest, Sha256};

pub const TAG_PIN: &[u8] = b"MTC1:pin\0";
pub const TAG_GC_JOURNAL: &[u8] = b"MTC1:gc-journal\0";

/// Multiplier applied to write caps during GC and verification scans so an over-cap store can
/// always be inspected and reclaimed back under budget while maintaining a hard scan ceiling.
const GC_OVERCAP_SCAN_MULTIPLIER: usize = 4;

pub(crate) fn gc_scan_max_objects(limits: &ResourceLimits) -> usize {
    limits
        .max_cas_objects
        .saturating_mul(GC_OVERCAP_SCAN_MULTIPLIER)
}

pub(crate) fn gc_scan_max_bytes(limits: &ResourceLimits) -> u64 {
    limits
        .max_cas_total_bytes
        .saturating_mul(GC_OVERCAP_SCAN_MULTIPLIER as u64)
}

pub(crate) fn gc_journal_max_bytes(limits: &ResourceLimits) -> usize {
    limits
        .max_gc_journal_bytes
        .saturating_mul(GC_OVERCAP_SCAN_MULTIPLIER)
}

/// Lock holder role recorded in `mtc.lock.v1` files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockHolder {
    Gc,
    Writer,
    Reclaim,
}

impl LockHolder {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gc => "gc",
            Self::Writer => "writer",
            Self::Reclaim => "reclaim",
        }
    }

    pub fn from_str_role(s: &str) -> Option<Self> {
        match s {
            "gc" => Some(Self::Gc),
            "writer" => Some(Self::Writer),
            "reclaim" => Some(Self::Reclaim),
            _ => None,
        }
    }
}

/// Canonical `mtc.lock.v1` lock/lease metadata published atomically via `hard_link`.
///
/// Records host machine identity, boot identity, PID-namespace inode, and process start ticks so
/// liveness checks only classify a lock as `Dead` when proven dead on the exact same host, boot,
/// and PID namespace; foreign hosts or PID namespaces always classify as `Unknown`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockRecord {
    pub holder: LockHolder,
    pub pid: u32,
    pub machine_id: Option<String>,
    pub boot_id: Option<String>,
    pub pid_ns_ino: Option<u64>,
    pub proc_start_ticks: Option<u64>,
    pub created_unix_s: u64,
    pub token: String,
}

/// Process liveness classification for an on-disk `mtc.lock.v1` record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockLiveness {
    Live,
    Dead,
    Unknown,
}

/// Verified canonical `mtc.pin.v1` reachability pin record stored in `<cas>/pins/<name>.pin`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinRecord {
    pub name: String,
    pub action_digests: Vec<Digest>,
    pub pin_sha256: Digest,
}

/// Verified canonical `mtc.gc-journal.v1` write-ahead sweep journal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GcJournal {
    pub sweep_entries: Vec<String>,
    pub journal_sha256: Digest,
}

/// Options controlling `gc_cas` and `gc_cas_with_observer`.
///
/// - When `dry_run` is `true`, zero bytes are mutated in `<cas>`.
/// - When `recover_journal` is `true` and `<cas>/journal/gc.journal` exists, GC re-marks against
///   current pins, `extra_keep_actions`, and any valid receipts absent from the journal before
///   sweeping only entries that remain unreachable. When `recover_journal` is `true` and no
///   `gc.journal` exists, GC reclaims any dead `gc.lock` (and dead leases) and returns without
///   sweeping unpinned objects.
/// - `break_stale_lock` allows reclaiming `Unknown` (cross-namespace, cross-host, post-reboot, or
///   macOS) or corrupt locks/leases ONLY when the operator has confirmed no other process is using
///   the CAS store; it NEVER breaks a lock classified as `Live`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct GcOptions {
    pub dry_run: bool,
    pub recover_journal: bool,
    pub break_stale_lock: bool,
    pub extra_keep_actions: Vec<Digest>,
    pub limits: ResourceLimits,
}

/// Summary report returned by `gc_cas`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GcReport {
    pub dry_run: bool,
    pub recovered_journal: bool,
    pub recovered_torn_journal: bool,
    pub reclaimed_stale_lock: bool,
    pub pinned_roots: usize,
    pub reachable_objects: usize,
    pub reclaimed_receipts: usize,
    pub reclaimed_actions: usize,
    pub reclaimed_trees: usize,
    pub reclaimed_blobs: usize,
    pub reclaimed_bytes: u64,
    pub remaining_objects: usize,
    pub remaining_bytes: u64,
}

/// Structured lifecycle events delivered to `gc_cas_with_observer`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GcEvent {
    LockAcquired,
    MarkComplete {
        pinned_roots: usize,
        sweep_len: usize,
    },
    JournalCommitted,
    AfterUnlink {
        step: usize,
        rel_path: String,
    },
    Completed,
}

/// Shared writer lease published under `<cas>/journal/leases/` using a Dekker publish-then-check
/// protocol against `<cas>/journal/gc.lock` and `<cas>/journal/gc.journal`.
///
/// Multiple concurrent writers proceed without contending with one another, while exclusive GC
/// and writers can never overlap on a single-host local filesystem.
#[derive(Debug)]
pub struct CasWriterLease {
    canon: PathBuf,
    lease_filename: String,
    token: String,
    dev: u64,
    ino: u64,
    max_lock_bytes: usize,
}

impl CasWriterLease {
    /// Acquires a shared writer lease on `cas`, initializing the CAS store first if needed.
    pub fn acquire(cas: &CasStore, limits: &ResourceLimits) -> Result<Self, MtcError> {
        Self::acquire_inner(cas, limits, false, false)
    }

    fn acquire_inner(
        cas: &CasStore,
        limits: &ResourceLimits,
        allow_overcap: bool,
        allow_pending_journal: bool,
    ) -> Result<Self, MtcError> {
        let canon = if allow_overcap {
            cas.ensure_initialized_layout_only()?
        } else {
            cas.ensure_initialized(limits)?
        };
        check_no_blocking_gc_for_writer(&canon, limits, allow_pending_journal)?;

        let leases_dir = ensure_parent_dirs_no_symlink(&canon, &["journal", "leases"], 0o755)?;
        let pid = std::process::id();
        let seq = next_temp_seq();
        let lease_filename = format!("w-{pid}-{seq}.lease");
        let lease_path = leases_dir.join(&lease_filename);
        let rec = current_host_lock_record(LockHolder::Writer);

        let (dev, ino) = match publish_lock_atomic_hard_link(&canon, &lease_path, &rec)? {
            PublishLockResult::Published(d, i) => (d, i),
            PublishLockResult::AlreadyExists => {
                return Err(MtcError::new(
                    ErrorCode::CasWriteFailed,
                    format!("unexpected lease filename collision at {lease_filename}"),
                ));
            }
        };

        let lease = Self {
            canon: canon.clone(),
            lease_filename,
            token: rec.token,
            dev,
            ino,
            max_lock_bytes: limits.max_lock_file_bytes,
        };

        // Dekker post-publish check: verify no GC lock, reclaim breaker, or (when disallowed)
        // pending journal appeared concurrently while we published our lease.
        if let Err(e) = check_no_blocking_gc_for_writer(&canon, limits, allow_pending_journal) {
            drop(lease);
            return Err(e);
        }

        Ok(lease)
    }

    /// Returns the canonicalized CAS root path guarded by this lease.
    pub fn canon_root(&self) -> &Path {
        &self.canon
    }
}

impl Drop for CasWriterLease {
    fn drop(&mut self) {
        verify_and_unlink_owned_lock(
            &self.canon,
            &["journal", "leases", &self.lease_filename],
            &self.token,
            self.dev,
            self.ino,
            self.max_lock_bytes,
        );
    }
}

/// Exclusive GC lock at `<cas>/journal/gc.lock`.
///
/// Releasing the lock verifies both `(dev, ino)` and `token` before unlinking so a guard can
/// never unlink another process's lock.
#[derive(Debug)]
pub struct CasGcLock {
    canon: PathBuf,
    token: String,
    dev: u64,
    ino: u64,
    max_lock_bytes: usize,
}

struct ReclaimBreakerGuard {
    canon: PathBuf,
    token: String,
    dev: u64,
    ino: u64,
    max_lock_bytes: usize,
}

impl Drop for ReclaimBreakerGuard {
    fn drop(&mut self) {
        verify_and_unlink_owned_lock(
            &self.canon,
            &["journal", "gc.lock.reclaim"],
            &self.token,
            self.dev,
            self.ino,
            self.max_lock_bytes,
        );
    }
}

impl CasGcLock {
    /// Acquires the exclusive GC lock on `cas`, serializing any stale-lock reclaim through an
    /// `O_EXCL` breaker file (`<cas>/journal/gc.lock.reclaim`) and verifying all writer leases
    /// post-lock (Dekker protocol).
    ///
    /// Returns `(lock_guard, reclaimed_stale_lock)`.
    pub fn acquire(
        cas: &CasStore,
        allow_reclaim_dead: bool,
        break_stale_lock: bool,
        limits: &ResourceLimits,
    ) -> Result<(Self, bool), MtcError> {
        let canon = cas.ensure_initialized_layout_only()?;
        let journal_dir = ensure_parent_dirs_no_symlink(&canon, &["journal"], 0o755)?;
        let gc_lock_path = journal_dir.join("gc.lock");
        let our_rec = current_host_lock_record(LockHolder::Gc);

        let mut reclaimed_stale_lock = false;
        let (our_dev, our_ino) =
            match publish_lock_atomic_hard_link(&canon, &gc_lock_path, &our_rec)? {
                PublishLockResult::Published(dev, ino) => (dev, ino),
                PublishLockResult::AlreadyExists => {
                    // Inspect existing gc.lock before attempting serialized reclaim.
                    let existing_state =
                        inspect_lock_file(&canon, &["journal", "gc.lock"], limits)?;
                    ensure_reclaim_permitted(
                        &existing_state,
                        allow_reclaim_dead,
                        break_stale_lock,
                    )?;

                    // Serialize concurrent reclaimers via an O_EXCL breaker file so only its
                    // creator may replace gc.lock; never unlink a racing winner's live lock.
                    let breaker_path = journal_dir.join("gc.lock.reclaim");
                    let breaker_rec = current_host_lock_record(LockHolder::Reclaim);
                    let (b_dev, b_ino) =
                        match publish_lock_atomic_hard_link(&canon, &breaker_path, &breaker_rec)? {
                            PublishLockResult::Published(d, i) => (d, i),
                            PublishLockResult::AlreadyExists => {
                                let bstate = inspect_lock_file(
                                    &canon,
                                    &["journal", "gc.lock.reclaim"],
                                    limits,
                                )?;
                                return Err(format_reclaim_breaker_busy_error(&bstate));
                            }
                        };
                    let _breaker = ReclaimBreakerGuard {
                        canon: canon.clone(),
                        token: breaker_rec.token,
                        dev: b_dev,
                        ino: b_ino,
                        max_lock_bytes: limits.max_lock_file_bytes,
                    };

                    // Re-stat and re-verify gc.lock while holding the exclusive reclaim breaker.
                    let current_state = inspect_lock_file(&canon, &["journal", "gc.lock"], limits)?;
                    match current_state {
                        LockFileState::Absent => {
                            // Previous lock vanished before we took the breaker; use non-clobbering
                            // hard_link so we never overwrite a normal GC that just started.
                            match publish_lock_atomic_hard_link(&canon, &gc_lock_path, &our_rec)? {
                                PublishLockResult::Published(d, i) => (d, i),
                                PublishLockResult::AlreadyExists => {
                                    return Err(MtcError::new(
                                        ErrorCode::CasLocked,
                                        "CAS GC lock was acquired concurrently by another process",
                                    ));
                                }
                            }
                        }
                        other => {
                            ensure_reclaim_permitted(&other, allow_reclaim_dead, break_stale_lock)?;
                            let old_identity = other.dev_ino();
                            let (staged_dev, staged_ino) = replace_lock_atomic_verified(
                                &canon,
                                &journal_dir,
                                &gc_lock_path,
                                &our_rec,
                                old_identity,
                                limits,
                            )?;
                            reclaimed_stale_lock = true;
                            (staged_dev, staged_ino)
                        }
                    }
                }
            };

        let lock = Self {
            canon: canon.clone(),
            token: our_rec.token,
            dev: our_dev,
            ino: our_ino,
            max_lock_bytes: limits.max_lock_file_bytes,
        };

        // Dekker post-lock scan of <cas>/journal/leases/.
        scan_and_reap_leases_under_gc_lock(&canon, break_stale_lock, limits)?;

        Ok((lock, reclaimed_stale_lock))
    }

    pub fn canon_root(&self) -> &Path {
        &self.canon
    }
}

impl Drop for CasGcLock {
    fn drop(&mut self) {
        verify_and_unlink_owned_lock(
            &self.canon,
            &["journal", "gc.lock"],
            &self.token,
            self.dev,
            self.ino,
            self.max_lock_bytes,
        );
    }
}

/// Validates a reachability pin name (`[A-Za-z0-9._-]{1,128}`, no leading `.`, no `.git`/`.hg`).
pub fn is_valid_pin_name(name: &str) -> bool {
    let b = name.as_bytes();
    if b.is_empty() || b.len() > 128 {
        return false;
    }
    if b[0] == b'.' || is_reserved_component(name) {
        return false;
    }
    b.iter()
        .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// Computes `SHA256(b"MTC1:pin\0" || u32_le(name.len()) || name || u32_le(n) || (digest32)*)`.
pub fn compute_pin_sha256(name: &str, sorted_unique_actions: &[Digest]) -> Digest {
    let mut hasher = Sha256::new();
    hasher.update(TAG_PIN);
    hasher.update(&(name.len() as u32).to_le_bytes());
    hasher.update(name.as_bytes());
    hasher.update(&(sorted_unique_actions.len() as u32).to_le_bytes());
    for d in sorted_unique_actions {
        hasher.update(d.as_bytes());
    }
    hasher.finalize()
}

/// Encodes a `PinRecord` as canonical single-line `mtc.pin.v1` JSON + `\n`.
pub fn encode_pin_json(pin: &PinRecord) -> Vec<u8> {
    let actions = pin
        .action_digests
        .iter()
        .map(|d| JsonValue::String(d.to_hex()))
        .collect();
    let mut obj = BTreeMap::new();
    obj.insert("action_digests".to_owned(), JsonValue::Array(actions));
    obj.insert("name".to_owned(), JsonValue::String(pin.name.clone()));
    obj.insert(
        "pin_sha256".to_owned(),
        JsonValue::String(pin.pin_sha256.to_hex()),
    );
    obj.insert(
        "schema".to_owned(),
        JsonValue::String("mtc.pin.v1".to_owned()),
    );
    json::to_canonical_line(&JsonValue::Object(obj)).into_bytes()
}

/// Strictly decodes and verifies a canonical `mtc.pin.v1` byte payload.
pub fn decode_pin_strict(
    expected_name: &str,
    bytes: &[u8],
    limits: &ResourceLimits,
) -> Result<PinRecord, MtcError> {
    let label = format!("pin:{expected_name}");
    if bytes.len() > limits.max_pin_bytes {
        return Err(MtcError::cas_corrupt(
            &label,
            format!(
                "pin size {} exceeds cap {}",
                bytes.len(),
                limits.max_pin_bytes
            ),
        ));
    }
    let parsed = json::parse(bytes, limits)
        .map_err(|e| MtcError::cas_corrupt(&label, format!("invalid pin JSON: {e}")))?;
    let map = parsed
        .as_object()
        .ok_or_else(|| MtcError::cas_corrupt(&label, "pin root is not a JSON object"))?;
    if map.len() != 4 {
        return Err(MtcError::cas_corrupt(
            &label,
            format!("pin must have exactly 4 keys, found {}", map.len()),
        ));
    }
    if map.get("schema").and_then(JsonValue::as_str) != Some("mtc.pin.v1") {
        return Err(MtcError::cas_corrupt(&label, "unsupported pin schema"));
    }
    let name = map
        .get("name")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| MtcError::cas_corrupt(&label, "missing pin name"))?;
    if name != expected_name || !is_valid_pin_name(name) {
        return Err(MtcError::cas_corrupt(
            &label,
            format!("pin name {name:?} does not match expected {expected_name:?}"),
        ));
    }
    let pin_hex = map
        .get("pin_sha256")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| MtcError::cas_corrupt(&label, "missing pin_sha256"))?;
    let pin_sha256 = Digest::from_hex_lower(pin_hex)
        .ok_or_else(|| MtcError::cas_corrupt(&label, "non-canonical pin_sha256 hex"))?;

    let arr = map
        .get("action_digests")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| MtcError::cas_corrupt(&label, "missing action_digests array"))?;
    if arr.len() > limits.max_pin_actions {
        return Err(MtcError::cas_corrupt(
            &label,
            format!(
                "pin action count {} exceeds cap {}",
                arr.len(),
                limits.max_pin_actions
            ),
        ));
    }
    let mut actions = Vec::with_capacity(arr.len());
    let mut prev: Option<Digest> = None;
    for item in arr {
        let hex = item
            .as_str()
            .ok_or_else(|| MtcError::cas_corrupt(&label, "non-string entry in action_digests"))?;
        let d = Digest::from_hex_lower(hex)
            .ok_or_else(|| MtcError::cas_corrupt(&label, "non-canonical action digest in pin"))?;
        if let Some(p) = prev {
            if p >= d {
                return Err(MtcError::cas_corrupt(
                    &label,
                    "pin action_digests must be strictly ascending and unique",
                ));
            }
        }
        prev = Some(d);
        actions.push(d);
    }

    let recomputed = compute_pin_sha256(name, &actions);
    if recomputed != pin_sha256 {
        return Err(MtcError::cas_corrupt(
            &label,
            format!(
                "pin_sha256 mismatch: expected {}, observed {}",
                recomputed.to_hex(),
                pin_sha256.to_hex()
            ),
        ));
    }

    let record = PinRecord {
        name: name.to_owned(),
        action_digests: actions,
        pin_sha256,
    };
    let canonical = encode_pin_json(&record);
    if canonical.as_slice() != bytes {
        return Err(MtcError::cas_corrupt(
            &label,
            "pin bytes are not byte-exact canonical JSON",
        ));
    }
    Ok(record)
}

/// Creates or atomically updates a named reachability pin-set under `<cas>/pins/<name>.pin`.
///
/// Holds `CasWriterLease`, verifies ASCII case-fold uniqueness across existing pins, and verifies
/// every pinned action resolves to an intact `.receipt`, `.action`, and output tree in CAS.
pub fn pin_set_actions(
    cas: &CasStore,
    name: &str,
    actions: &[Digest],
    limits: &ResourceLimits,
) -> Result<PinRecord, MtcError> {
    if !is_valid_pin_name(name) {
        return Err(MtcError::new(
            ErrorCode::InvalidPinName,
            format!("invalid pin name {name:?}"),
        ));
    }
    let mut unique: BTreeSet<Digest> = BTreeSet::new();
    for &d in actions {
        unique.insert(d);
    }
    if unique.len() > limits.max_pin_actions {
        return Err(MtcError::new(
            ErrorCode::ResourceLimit,
            format!(
                "pin action count {} exceeds MAX_PIN_ACTIONS ({})",
                unique.len(),
                limits.max_pin_actions
            ),
        ));
    }
    let sorted_actions: Vec<Digest> = unique.into_iter().collect();

    let lease = CasWriterLease::acquire(cas, limits)?;
    let canon = lease.canon_root();

    // Verify all pinned action roots exist and are intact before writing pin.
    for &act in &sorted_actions {
        let receipt = cas.get_receipt_verified(canon, act, limits)?;
        let _action = cas.get_action_verified(canon, act, limits)?;
        let _ = cas.walk_and_verify_tree(canon, receipt.output_tree_digest, limits, true)?;
    }

    let pins_dir = ensure_parent_dirs_no_symlink(canon, &["pins"], 0o755)?;
    let existing_pins = list_pin_filenames(&pins_dir)?;
    let target_folded = name.to_ascii_lowercase();
    let mut exists_exact = false;
    for existing in &existing_pins {
        if existing == name {
            exists_exact = true;
        } else if existing.to_ascii_lowercase() == target_folded {
            return Err(MtcError::new(
                ErrorCode::InvalidPinName,
                format!(
                    "pin name {name:?} collides case-insensitively with existing pin {existing:?}"
                ),
            ));
        }
    }
    if !exists_exact && existing_pins.len() >= limits.max_pins {
        return Err(MtcError::new(
            ErrorCode::ResourceLimit,
            format!("pin count exceeds MAX_PINS ({})", limits.max_pins),
        ));
    }

    let pin_sha256 = compute_pin_sha256(name, &sorted_actions);
    let record = PinRecord {
        name: name.to_owned(),
        action_digests: sorted_actions,
        pin_sha256,
    };
    let payload = encode_pin_json(&record);
    if payload.len() > limits.max_pin_bytes {
        return Err(MtcError::new(
            ErrorCode::ResourceLimit,
            format!(
                "pin payload {} exceeds MAX_PIN_BYTES ({})",
                payload.len(),
                limits.max_pin_bytes
            ),
        ));
    }

    write_file_atomic_rename(canon, &pins_dir, &format!("{name}.pin"), &payload)?;
    Ok(record)
}

/// Writes an already-verified canonical `PinRecord` while the caller holds an active
/// `CasWriterLease` (used by streaming `unpack_cas`).
pub(crate) fn write_pin_under_lease(
    lease: &CasWriterLease,
    record: &PinRecord,
    overwrite: bool,
    limits: &ResourceLimits,
) -> Result<crate::cas::PutStatus, MtcError> {
    let canon = lease.canon_root();
    if !is_valid_pin_name(&record.name) {
        return Err(MtcError::new(
            ErrorCode::InvalidPinName,
            format!("invalid pin name {:?}", record.name),
        ));
    }
    let pins_dir = ensure_parent_dirs_no_symlink(canon, &["pins"], 0o755)?;
    let existing = list_pin_filenames(&pins_dir)?;
    let folded = record.name.to_ascii_lowercase();
    let mut exists_exact = false;
    for ex in &existing {
        if ex == &record.name {
            exists_exact = true;
        } else if ex.to_ascii_lowercase() == folded {
            return Err(MtcError::new(
                ErrorCode::InvalidPinName,
                format!(
                    "pin name {:?} collides case-insensitively with existing pin {ex:?}",
                    record.name
                ),
            ));
        }
    }
    if exists_exact {
        let fname = format!("{}.pin", record.name);
        let (mut f, fmeta) =
            open_regular_components_checked(canon, &["pins", &fname], ErrorCode::CasCorrupt)?;
        let raw = read_file_bounded(
            &mut f,
            fmeta.len(),
            limits.max_pin_bytes as u64,
            ErrorCode::CasCorrupt,
            ErrorCode::CasCorrupt,
        )?;
        let cur = decode_pin_strict(&record.name, &raw, limits)?;
        if cur.pin_sha256 == record.pin_sha256 {
            return Ok(crate::cas::PutStatus::Existed);
        }
        if !overwrite {
            return Err(MtcError::new(
                ErrorCode::PackCorrupt,
                format!(
                    "pin conflict (pack archive is intact): destination CAS already contains pin {:?} with differing digest {} (archive has {}); pass --overwrite-pins to replace",
                    record.name,
                    cur.pin_sha256.to_hex(),
                    record.pin_sha256.to_hex()
                ),
            ));
        }
    } else if existing.len() >= limits.max_pins {
        return Err(MtcError::new(
            ErrorCode::ResourceLimit,
            format!("pin count exceeds MAX_PINS ({})", limits.max_pins),
        ));
    }
    let payload = encode_pin_json(record);
    if payload.len() > limits.max_pin_bytes {
        return Err(MtcError::new(
            ErrorCode::ResourceLimit,
            "pin payload exceeds MAX_PIN_BYTES",
        ));
    }
    write_file_atomic_rename(canon, &pins_dir, &format!("{}.pin", record.name), &payload)?;
    Ok(crate::cas::PutStatus::Inserted)
}

/// Pins every task's currently cached receipt for `manifest` + `workspace` under `name`.
///
/// Fails closed with `ERR_CAS_CORRUPT` if any task in `manifest` is not currently a verified cache
/// hit in `cas`.
pub fn pin_manifest_receipts(
    cas: &CasStore,
    workspace: &Path,
    manifest: &Manifest,
    name: &str,
    limits: &ResourceLimits,
) -> Result<PinRecord, MtcError> {
    if !is_valid_pin_name(name) {
        return Err(MtcError::new(
            ErrorCode::InvalidPinName,
            format!("invalid pin name {name:?}"),
        ));
    }
    let plan = plan_dag(workspace, cas, manifest, limits)?;
    let mut actions = Vec::with_capacity(plan.len());
    for entry in plan {
        match entry.status {
            PlanStatus::CacheHit { action_digest, .. } => actions.push(action_digest),
            PlanStatus::DirtyDirect { .. } | PlanStatus::DirtyTransitive { .. } => {
                return Err(MtcError::cas_corrupt(
                    format!("pin:{name}"),
                    format!(
                        "cannot pin manifest: task {:?} is not cached in CAS",
                        entry.task_id
                    ),
                ));
            }
        }
    }
    pin_set_actions(cas, name, &actions, limits)
}

/// Removes a named pin-set `<cas>/pins/<name>.pin` under `CasWriterLease`.
///
/// Removing a pin root cannot add objects or make a journaled object live, so removal is allowed
/// on over-cap stores and while a pending `journal/gc.journal` exists (provided no `gc.lock` or
/// `gc.lock.reclaim` is held).
pub fn pin_remove(cas: &CasStore, name: &str, limits: &ResourceLimits) -> Result<(), MtcError> {
    if !is_valid_pin_name(name) {
        return Err(MtcError::new(
            ErrorCode::InvalidPinName,
            format!("invalid pin name {name:?}"),
        ));
    }
    if matches!(cas.check_version_readonly()?, CasState::Uninitialized) {
        return Err(MtcError::new(
            ErrorCode::PinNotFound,
            format!("pin {name:?} not found"),
        ));
    }
    let lease = CasWriterLease::acquire_inner(cas, limits, true, true)?;
    let canon = lease.canon_root();
    let pins_dir = canon.join("pins");
    let fname = format!("{name}.pin");
    let target = pins_dir.join(&fname);
    match fs::symlink_metadata(&target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(MtcError::new(
                    ErrorCode::SymlinkForbidden,
                    format!("CAS pin {} must not be a symlink", target.display()),
                ));
            }
            if !meta.file_type().is_file() {
                return Err(MtcError::new(
                    ErrorCode::SpecialFileForbidden,
                    format!("CAS pin {} is not a regular file", target.display()),
                ));
            }
            fs::remove_file(&target).map_err(|e| {
                MtcError::new(
                    ErrorCode::CasWriteFailed,
                    format!("failed removing pin {name:?}: {e}"),
                )
            })?;
            fsync_dir_best_effort(&pins_dir);
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Err(MtcError::new(
            ErrorCode::PinNotFound,
            format!("pin {name:?} not found"),
        )),
        Err(e) => Err(MtcError::new(
            ErrorCode::Io,
            format!("lstat failed on pin {name:?}: {e}"),
        )),
    }
}

/// Strictly read-only listing of all verified pin-sets in `<cas>/pins/`, sorted ascending by name.
pub fn pin_list(cas: &CasStore, limits: &ResourceLimits) -> Result<Vec<PinRecord>, MtcError> {
    let canon = match cas.check_version_readonly()? {
        CasState::Uninitialized => return Ok(Vec::new()),
        CasState::Initialized(c) => c,
    };
    load_all_pins_verified(&canon, limits)
}

/// Runs crash-safe mark-and-sweep CAS garbage collection with optional `--dry-run`,
/// `--recover-journal`, `--break-stale-lock`, and extra root actions.
pub fn gc_cas(cas: &CasStore, opts: GcOptions) -> Result<GcReport, MtcError> {
    gc_cas_with_observer(cas, opts, |_| {})
}

/// Runs crash-safe mark-and-sweep CAS garbage collection while invoking `observer` at each
/// lifecycle phase (`LockAcquired`, `MarkComplete`, `JournalCommitted`, `AfterUnlink`, `Completed`).
pub fn gc_cas_with_observer<F: FnMut(GcEvent)>(
    cas: &CasStore,
    opts: GcOptions,
    mut observer: F,
) -> Result<GcReport, MtcError> {
    if opts.dry_run {
        return gc_cas_dry_run(cas, &opts);
    }

    let (gc_lock, reclaimed_stale_lock) = CasGcLock::acquire(
        cas,
        opts.recover_journal,
        opts.break_stale_lock,
        &opts.limits,
    )?;
    observer(GcEvent::LockAcquired);
    let canon = gc_lock.canon_root().to_path_buf();
    let journal_dir = canon.join("journal");
    let journal_path = journal_dir.join("gc.journal");

    let journal_exists = check_regular_exists_no_symlink(&journal_path)?;
    if journal_exists && !opts.recover_journal {
        return Err(MtcError::new(
            ErrorCode::JournalCorrupt,
            "pending GC journal exists at journal/gc.journal; rerun with --recover-journal",
        ));
    }

    // Recovery mode (--recover-journal):
    if opts.recover_journal {
        if !journal_exists {
            // Only a dead/stale lock (and/or dead leases) existed without any pending journal.
            // Release cleanly without running an unrequested full sweep.
            let inventory = scan_cas_inventory(&canon, &opts.limits)?;
            let pinned_roots = count_pinned_roots(&canon, &opts.extra_keep_actions, &opts.limits)?;
            observer(GcEvent::Completed);
            drop(gc_lock);
            return Ok(GcReport {
                dry_run: false,
                recovered_journal: false,
                recovered_torn_journal: false,
                reclaimed_stale_lock,
                pinned_roots,
                reachable_objects: inventory.objects.len(),
                reclaimed_receipts: 0,
                reclaimed_actions: 0,
                reclaimed_trees: 0,
                reclaimed_blobs: 0,
                reclaimed_bytes: 0,
                remaining_objects: inventory.objects.len(),
                remaining_bytes: inventory.total_bytes,
            });
        }

        // Read and strictly decode journal/gc.journal.
        let decoded = read_and_decode_gc_journal(&canon, &opts.limits)?;
        let Some(journal) = decoded else {
            // Torn or corrupt journal: unlink safely without touching any CAS object.
            fs::remove_file(&journal_path).map_err(|e| {
                MtcError::new(
                    ErrorCode::CasWriteFailed,
                    format!("failed removing torn gc.journal: {e}"),
                )
            })?;
            fsync_dir_best_effort(&journal_dir);
            let _ = bump_gc_epoch(&canon)?;
            cas.invalidate_counters();
            let inventory = scan_cas_inventory(&canon, &opts.limits)?;
            let pinned_roots = count_pinned_roots(&canon, &opts.extra_keep_actions, &opts.limits)?;
            observer(GcEvent::Completed);
            drop(gc_lock);
            return Ok(GcReport {
                dry_run: false,
                recovered_journal: false,
                recovered_torn_journal: true,
                reclaimed_stale_lock,
                pinned_roots,
                reachable_objects: inventory.objects.len(),
                reclaimed_receipts: 0,
                reclaimed_actions: 0,
                reclaimed_trees: 0,
                reclaimed_blobs: 0,
                reclaimed_bytes: 0,
                remaining_objects: inventory.objects.len(),
                remaining_bytes: inventory.total_bytes,
            });
        };

        // Mandatory re-mark BEFORE sweeping any entry from gc.journal!
        // Also treat any valid on-disk receipt NOT listed in gc.journal as an extra root to
        // protect receipts written between crash and recovery.
        let journal_set: BTreeSet<&str> =
            journal.sweep_entries.iter().map(String::as_str).collect();
        let inventory = scan_cas_inventory(&canon, &opts.limits)?;
        let extra_unlisted_receipts = collect_valid_unlisted_receipt_actions(
            cas,
            &canon,
            &inventory,
            &journal_set,
            &opts.limits,
        )?;
        let closure = compute_reachable_closure_internal(
            cas,
            &canon,
            None,
            &opts.extra_keep_actions,
            &extra_unlisted_receipts,
            &opts.limits,
        )?;

        // Filter journal entries to ONLY those still unreachable under the fresh mark set,
        // and re-order remaining trees by Kahn topological peel for strict per-layer durability.
        let filtered_set: BTreeSet<String> = journal
            .sweep_entries
            .into_iter()
            .filter(|rel| !closure.reachable_rel_paths.contains(rel))
            .collect();
        let sweep_plan = build_layered_sweep_plan(cas, &canon, &filtered_set, &opts.limits)?;
        observer(GcEvent::MarkComplete {
            pinned_roots: closure.root_actions.len(),
            sweep_len: sweep_plan.total_len(),
        });

        let _ = bump_gc_epoch(&canon)?;
        let stats = execute_layered_sweep(&canon, &sweep_plan, &mut observer)?;

        fs::remove_file(&journal_path).map_err(|e| {
            MtcError::new(
                ErrorCode::CasWriteFailed,
                format!("failed removing completed gc.journal: {e}"),
            )
        })?;
        fsync_dir_best_effort(&journal_dir);
        let _ = bump_gc_epoch(&canon)?;
        cas.invalidate_counters();

        let after_inv = scan_cas_inventory(&canon, &opts.limits)?;
        observer(GcEvent::Completed);
        drop(gc_lock);

        return Ok(GcReport {
            dry_run: false,
            recovered_journal: true,
            recovered_torn_journal: false,
            reclaimed_stale_lock,
            pinned_roots: closure.root_actions.len(),
            reachable_objects: closure.reachable_rel_paths.len(),
            reclaimed_receipts: stats.receipts,
            reclaimed_actions: stats.actions,
            reclaimed_trees: stats.trees,
            reclaimed_blobs: stats.blobs,
            reclaimed_bytes: stats.bytes,
            remaining_objects: after_inv.objects.len(),
            remaining_bytes: after_inv.total_bytes,
        });
    }

    // Normal non-dry-run GC:
    let inventory = scan_cas_inventory(&canon, &opts.limits)?;
    let closure = compute_reachable_closure_internal(
        cas,
        &canon,
        None,
        &opts.extra_keep_actions,
        &[],
        &opts.limits,
    )?;

    let unreachable: BTreeSet<String> = inventory
        .objects
        .keys()
        .filter(|rel| !closure.reachable_rel_paths.contains(*rel))
        .cloned()
        .collect();
    let sweep_plan = build_layered_sweep_plan(cas, &canon, &unreachable, &opts.limits)?;
    let all_entries = sweep_plan.flatten();
    observer(GcEvent::MarkComplete {
        pinned_roots: closure.root_actions.len(),
        sweep_len: all_entries.len(),
    });

    let _ = bump_gc_epoch(&canon)?;

    // Stage and commit WAL journal before unlinking any object.
    let journal = GcJournal {
        journal_sha256: compute_gc_journal_sha256(&all_entries),
        sweep_entries: all_entries,
    };
    let journal_bytes = encode_gc_journal_json(&journal);
    let max_jbytes = gc_journal_max_bytes(&opts.limits);
    if journal_bytes.len() > max_jbytes {
        return Err(MtcError::new(
            ErrorCode::ResourceLimit,
            format!(
                "GC journal size {} exceeds GC journal cap ({max_jbytes})",
                journal_bytes.len(),
            ),
        ));
    }
    write_file_atomic_rename(&canon, &journal_dir, "gc.journal", &journal_bytes)?;
    observer(GcEvent::JournalCommitted);

    let stats = execute_layered_sweep(&canon, &sweep_plan, &mut observer)?;

    fs::remove_file(&journal_path).map_err(|e| {
        MtcError::new(
            ErrorCode::CasWriteFailed,
            format!("failed removing completed gc.journal: {e}"),
        )
    })?;
    fsync_dir_best_effort(&journal_dir);
    let _ = bump_gc_epoch(&canon)?;
    cas.invalidate_counters();

    let after_inv = scan_cas_inventory(&canon, &opts.limits)?;
    observer(GcEvent::Completed);
    drop(gc_lock);

    Ok(GcReport {
        dry_run: false,
        recovered_journal: false,
        recovered_torn_journal: false,
        reclaimed_stale_lock,
        pinned_roots: closure.root_actions.len(),
        reachable_objects: closure.reachable_rel_paths.len(),
        reclaimed_receipts: stats.receipts,
        reclaimed_actions: stats.actions,
        reclaimed_trees: stats.trees,
        reclaimed_blobs: stats.blobs,
        reclaimed_bytes: stats.bytes,
        remaining_objects: after_inv.objects.len(),
        remaining_bytes: after_inv.total_bytes,
    })
}

/// Fault-injection variant (`mutants` feature): deletes an unreachable `.blob` before its
/// referencing `.receipt`/`.tree` and stops after step 1, proving crash-recovery tests catch
/// dangling references via `verify_cas`.
#[cfg(feature = "mutants")]
#[doc(hidden)]
pub fn gc_sweep_mutant_blobs_before_receipts(
    cas: &CasStore,
    opts: GcOptions,
) -> Result<GcReport, MtcError> {
    let (gc_lock, reclaimed_stale_lock) = CasGcLock::acquire(
        cas,
        opts.recover_journal,
        opts.break_stale_lock,
        &opts.limits,
    )?;
    let canon = gc_lock.canon_root().to_path_buf();
    let inventory = scan_cas_inventory(&canon, &opts.limits)?;
    let closure = compute_reachable_closure_internal(
        cas,
        &canon,
        None,
        &opts.extra_keep_actions,
        &[],
        &opts.limits,
    )?;
    let unreachable: BTreeSet<String> = inventory
        .objects
        .keys()
        .filter(|rel| !closure.reachable_rel_paths.contains(*rel))
        .cloned()
        .collect();
    let sweep_plan = build_layered_sweep_plan(cas, &canon, &unreachable, &opts.limits)?;
    let mut reclaimed_blobs = 0usize;
    let mut reclaimed_bytes = 0u64;
    if let Some(first_blob) = sweep_plan.blobs.first() {
        let full = canon.join(first_blob);
        if let Ok(m) = fs::symlink_metadata(&full) {
            reclaimed_bytes = m.len();
        }
        let _ = fs::remove_file(&full);
        reclaimed_blobs = 1;
    }
    cas.invalidate_counters();
    let after = scan_cas_inventory(&canon, &opts.limits)?;
    drop(gc_lock);
    Ok(GcReport {
        dry_run: false,
        recovered_journal: false,
        recovered_torn_journal: false,
        reclaimed_stale_lock,
        pinned_roots: closure.root_actions.len(),
        reachable_objects: closure.reachable_rel_paths.len(),
        reclaimed_receipts: 0,
        reclaimed_actions: 0,
        reclaimed_trees: 0,
        reclaimed_blobs,
        reclaimed_bytes,
        remaining_objects: after.objects.len(),
        remaining_bytes: after.total_bytes,
    })
}

fn gc_cas_dry_run(cas: &CasStore, opts: &GcOptions) -> Result<GcReport, MtcError> {
    let canon = match cas.check_version_readonly()? {
        CasState::Uninitialized => {
            return Ok(GcReport {
                dry_run: true,
                recovered_journal: false,
                recovered_torn_journal: false,
                reclaimed_stale_lock: false,
                pinned_roots: 0,
                reachable_objects: 0,
                reclaimed_receipts: 0,
                reclaimed_actions: 0,
                reclaimed_trees: 0,
                reclaimed_blobs: 0,
                reclaimed_bytes: 0,
                remaining_objects: 0,
                remaining_bytes: 0,
            });
        }
        CasState::Initialized(c) => c,
    };

    check_dry_run_lock_and_leases_readonly(&canon, opts)?;
    let epoch_before = read_gc_epoch(&canon)?;

    let journal_path = canon.join("journal").join("gc.journal");
    let journal_exists = check_regular_exists_no_symlink(&journal_path)?;
    if journal_exists && !opts.recover_journal {
        return Err(MtcError::new(
            ErrorCode::JournalCorrupt,
            "pending GC journal exists at journal/gc.journal; rerun with --recover-journal",
        ));
    }

    let inventory = scan_cas_inventory(&canon, &opts.limits)?;
    let closure = compute_reachable_closure_internal(
        cas,
        &canon,
        None,
        &opts.extra_keep_actions,
        &[],
        &opts.limits,
    )?;

    let unreachable: BTreeSet<String> = inventory
        .objects
        .keys()
        .filter(|rel| !closure.reachable_rel_paths.contains(*rel))
        .cloned()
        .collect();
    let sweep_plan = build_layered_sweep_plan(cas, &canon, &unreachable, &opts.limits)?;

    let mut reclaimed_bytes = 0u64;
    for rel in sweep_plan.flatten() {
        if let Some(&sz) = inventory.objects.get(&rel) {
            reclaimed_bytes = reclaimed_bytes.saturating_add(sz);
        }
    }
    let reclaimed_count = sweep_plan.total_len();
    let remaining_objects = inventory.objects.len().saturating_sub(reclaimed_count);
    let remaining_bytes = inventory.total_bytes.saturating_sub(reclaimed_bytes);

    // Re-verify no concurrent GC ran while we scanned read-only.
    check_dry_run_lock_and_leases_readonly(&canon, opts)?;
    if read_gc_epoch(&canon)? != epoch_before {
        return Err(MtcError::new(
            ErrorCode::CasLocked,
            "CAS gc.epoch changed during dry-run; concurrent GC detected",
        ));
    }

    Ok(GcReport {
        dry_run: true,
        recovered_journal: false,
        recovered_torn_journal: false,
        reclaimed_stale_lock: false,
        pinned_roots: closure.root_actions.len(),
        reachable_objects: closure.reachable_rel_paths.len(),
        reclaimed_receipts: sweep_plan.receipts.len(),
        reclaimed_actions: sweep_plan.actions.len(),
        reclaimed_trees: sweep_plan.tree_layers.iter().map(Vec::len).sum(),
        reclaimed_blobs: sweep_plan.blobs.len(),
        reclaimed_bytes,
        remaining_objects,
        remaining_bytes,
    })
}

fn check_dry_run_lock_and_leases_readonly(canon: &Path, opts: &GcOptions) -> Result<(), MtcError> {
    let lock_state = inspect_lock_file(canon, &["journal", "gc.lock"], &opts.limits)?;
    if !matches!(lock_state, LockFileState::Absent) {
        ensure_reclaim_permitted(&lock_state, opts.recover_journal, opts.break_stale_lock)?;
    }
    let breaker_state = inspect_lock_file(canon, &["journal", "gc.lock.reclaim"], &opts.limits)?;
    if !matches!(breaker_state, LockFileState::Absent) {
        return Err(format_reclaim_breaker_busy_error(&breaker_state));
    }
    let leases_dir = canon.join("journal").join("leases");
    match fs::symlink_metadata(&leases_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(MtcError::new(
                    ErrorCode::SymlinkForbidden,
                    "CAS journal/leases must not be a symlink",
                ));
            }
            if !meta.file_type().is_dir() {
                return Err(MtcError::new(
                    ErrorCode::SpecialFileForbidden,
                    "CAS journal/leases is not a directory",
                ));
            }
            for entry in read_sorted_dir_paths(&leases_dir)? {
                let Some(fname) = entry.file_name().and_then(|s| s.to_str()) else {
                    return Err(MtcError::new(
                        ErrorCode::CasLocked,
                        "non-UTF-8 entry in journal/leases",
                    ));
                };
                match inspect_lock_file(canon, &["journal", "leases", fname], &opts.limits)? {
                    LockFileState::Absent => continue,
                    LockFileState::Valid {
                        liveness: LockLiveness::Dead,
                        ..
                    } => continue,
                    LockFileState::Valid {
                        record,
                        liveness: LockLiveness::Live,
                        ..
                    } => {
                        return Err(MtcError::new(
                            ErrorCode::CasLocked,
                            format!("CAS writer lease held by live pid {}", record.pid),
                        ));
                    }
                    LockFileState::Valid {
                        record,
                        liveness: LockLiveness::Unknown,
                        ..
                    } => {
                        if !opts.break_stale_lock {
                            return Err(MtcError::new(
                                ErrorCode::CasLocked,
                                format!(
                                    "CAS writer lease for pid {} has unknown liveness (foreign host/namespace or unsupported platform); pass --break-stale-lock only after verifying no writer is running",
                                    record.pid
                                ),
                            ));
                        }
                    }
                    LockFileState::Corrupt { detail, .. } => {
                        if !opts.break_stale_lock {
                            return Err(MtcError::new(
                                ErrorCode::CasLocked,
                                format!("corrupt writer lease {fname}: {detail}"),
                            ));
                        }
                    }
                }
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(MtcError::new(
                ErrorCode::Io,
                format!("lstat failed on journal/leases: {e}"),
            ));
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Default)]
pub(crate) struct ReachableClosure {
    pub(crate) root_actions: BTreeSet<Digest>,
    pub(crate) pins: Vec<PinRecord>,
    pub(crate) receipts: BTreeSet<Digest>,
    pub(crate) actions: BTreeSet<Digest>,
    pub(crate) trees: BTreeSet<Digest>,
    pub(crate) blobs: BTreeSet<Digest>,
    pub(crate) reachable_rel_paths: BTreeSet<String>,
}

pub(crate) fn compute_reachable_closure_for_roots(
    cas: &CasStore,
    canon: &Path,
    pin_name: Option<&str>,
    action_roots: &[Digest],
    limits: &ResourceLimits,
) -> Result<ReachableClosure, MtcError> {
    if pin_name.is_none() && !action_roots.is_empty() {
        // Pack only the explicitly requested action roots (do not pull unrelated pins).
        return compute_reachable_closure_explicit(cas, canon, Vec::new(), action_roots, limits);
    }
    compute_reachable_closure_internal(cas, canon, pin_name, action_roots, &[], limits)
}

fn compute_reachable_closure_explicit(
    cas: &CasStore,
    canon: &Path,
    pins: Vec<PinRecord>,
    action_roots: &[Digest],
    limits: &ResourceLimits,
) -> Result<ReachableClosure, MtcError> {
    let mut closure = ReachableClosure {
        pins,
        ..ReachableClosure::default()
    };
    for pin in &closure.pins {
        for &act in &pin.action_digests {
            closure.root_actions.insert(act);
        }
    }
    for &act in action_roots {
        closure.root_actions.insert(act);
    }
    let roots: Vec<Digest> = closure.root_actions.iter().copied().collect();
    for act in roots {
        mark_action_root(cas, canon, act, limits, &mut closure)?;
    }
    Ok(closure)
}

fn mark_action_root(
    cas: &CasStore,
    canon: &Path,
    act: Digest,
    limits: &ResourceLimits,
    closure: &mut ReachableClosure,
) -> Result<(), MtcError> {
    let receipt = cas.get_receipt_verified(canon, act, limits)?;
    let decoded_action = cas.get_action_verified(canon, act, limits)?;
    closure.receipts.insert(act);
    closure.actions.insert(act);
    closure
        .reachable_rel_paths
        .insert(sharded_rel_path("actions", act, "receipt"));
    closure
        .reachable_rel_paths
        .insert(sharded_rel_path("objects", act, "action"));

    mark_tree_closure(cas, canon, receipt.output_tree_digest, limits, closure)?;

    if tree_object_exists(canon, decoded_action.input_tree_digest)? {
        mark_tree_closure(
            cas,
            canon,
            decoded_action.input_tree_digest,
            limits,
            closure,
        )?;
    }
    for &dep_tree in decoded_action.dep_output_digests.values() {
        if tree_object_exists(canon, dep_tree)? {
            mark_tree_closure(cas, canon, dep_tree, limits, closure)?;
        }
    }
    Ok(())
}

fn compute_reachable_closure_internal(
    cas: &CasStore,
    canon: &Path,
    only_pin_name: Option<&str>,
    extra_keep_actions: &[Digest],
    unlisted_receipt_actions: &[Digest],
    limits: &ResourceLimits,
) -> Result<ReachableClosure, MtcError> {
    let mut closure = ReachableClosure::default();

    let pins = if let Some(pname) = only_pin_name {
        if !is_valid_pin_name(pname) {
            return Err(MtcError::new(
                ErrorCode::InvalidPinName,
                format!("invalid pin name {pname:?}"),
            ));
        }
        let fname = format!("{pname}.pin");
        let (mut f, fmeta) =
            open_regular_components_checked(canon, &["pins", &fname], ErrorCode::PinNotFound)?;
        let bytes = read_file_bounded(
            &mut f,
            fmeta.len(),
            limits.max_pin_bytes as u64,
            ErrorCode::CasCorrupt,
            ErrorCode::CasCorrupt,
        )?;
        let rec = decode_pin_strict(pname, &bytes, limits)?;
        vec![rec]
    } else {
        load_all_pins_verified(canon, limits)?
    };

    for pin in &pins {
        for &act in &pin.action_digests {
            closure.root_actions.insert(act);
        }
    }
    for &act in extra_keep_actions {
        closure.root_actions.insert(act);
    }
    closure.pins = pins;

    // Combine mandatory roots (pinned + extra_keep) and recovery-preserved unlisted receipts.
    let mut all_roots: BTreeSet<Digest> = closure.root_actions.clone();
    for &act in unlisted_receipt_actions {
        all_roots.insert(act);
    }

    for act in all_roots {
        mark_action_root(cas, canon, act, limits, &mut closure)?;
    }

    Ok(closure)
}

fn mark_tree_closure(
    cas: &CasStore,
    canon: &Path,
    root_tree: Digest,
    limits: &ResourceLimits,
    closure: &mut ReachableClosure,
) -> Result<(), MtcError> {
    let mut stack: Vec<(Digest, usize)> = vec![(root_tree, 0)];
    while let Some((td, depth)) = stack.pop() {
        if depth > limits.max_path_depth {
            return Err(MtcError::cas_corrupt(
                format!("tree:{}", td.to_hex()),
                format!(
                    "tree depth exceeds MAX_PATH_DEPTH ({})",
                    limits.max_path_depth
                ),
            ));
        }
        if !closure.trees.insert(td) {
            continue;
        }
        closure
            .reachable_rel_paths
            .insert(sharded_rel_path("objects", td, "tree"));
        let max_scan_objs = gc_scan_max_objects(limits);
        if closure.reachable_rel_paths.len() > max_scan_objs {
            return Err(MtcError::new(
                ErrorCode::ResourceLimit,
                "reachable object count exceeds GC scan ceiling",
            ));
        }

        let entries = cas.get_tree_verified(canon, td, limits)?;
        for entry in entries {
            match entry.mode_tag {
                ModeTag::Directory => {
                    stack.push((entry.child_digest, depth + 1));
                }
                ModeTag::RegularFile | ModeTag::ExecutableFile => {
                    if closure.blobs.insert(entry.child_digest) {
                        let _ = cas.stream_blob_verified::<std::io::Sink>(
                            canon,
                            entry.child_digest,
                            limits,
                            None,
                        )?;
                        closure.reachable_rel_paths.insert(sharded_rel_path(
                            "objects",
                            entry.child_digest,
                            "blob",
                        ));
                        if closure.reachable_rel_paths.len() > max_scan_objs {
                            return Err(MtcError::new(
                                ErrorCode::ResourceLimit,
                                "reachable object count exceeds GC scan ceiling",
                            ));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn tree_object_exists(canon: &Path, digest: Digest) -> Result<bool, MtcError> {
    let path = canon.join(sharded_rel_path("objects", digest, "tree"));
    check_regular_exists_no_symlink(&path)
}

pub(crate) fn sharded_rel_path(area: &str, digest: Digest, ext: &str) -> String {
    let hex = digest.to_hex();
    format!("{area}/sha256/{}/{}/{hex}.{ext}", &hex[0..2], &hex[2..4])
}

struct LayeredSweepPlan {
    receipts: Vec<String>,
    actions: Vec<String>,
    tree_layers: Vec<Vec<String>>,
    blobs: Vec<String>,
}

impl LayeredSweepPlan {
    fn total_len(&self) -> usize {
        self.receipts.len()
            + self.actions.len()
            + self.tree_layers.iter().map(Vec::len).sum::<usize>()
            + self.blobs.len()
    }

    fn flatten(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(self.total_len());
        out.extend(self.receipts.iter().cloned());
        out.extend(self.actions.iter().cloned());
        for layer in &self.tree_layers {
            out.extend(layer.iter().cloned());
        }
        out.extend(self.blobs.iter().cloned());
        out
    }
}

/// Partitions unreachable CAS object paths into strict parents-before-children sweep phases,
/// ordering unreachable `.tree` objects by Kahn topological peel layers (longest-path order) so
/// shared subtrees are ALWAYS swept strictly AFTER every unreachable parent tree referencing them.
fn build_layered_sweep_plan(
    cas: &CasStore,
    canon: &Path,
    unreachable: &BTreeSet<String>,
    limits: &ResourceLimits,
) -> Result<LayeredSweepPlan, MtcError> {
    let mut receipts = Vec::new();
    let mut actions = Vec::new();
    let mut tree_digests: BTreeMap<Digest, String> = BTreeMap::new();
    let mut blobs = Vec::new();

    for rel in unreachable {
        let Some((area, digest, ext)) = parse_canonical_cas_rel_path(rel) else {
            return Err(MtcError::new(
                ErrorCode::JournalCorrupt,
                format!("non-canonical CAS path in sweep set: {rel:?}"),
            ));
        };
        match (area, ext) {
            ("actions", "receipt") => receipts.push(rel.clone()),
            ("objects", "action") => actions.push(rel.clone()),
            ("objects", "tree") => {
                tree_digests.insert(digest, rel.clone());
            }
            ("objects", "blob") => blobs.push(rel.clone()),
            _ => {
                return Err(MtcError::new(
                    ErrorCode::JournalCorrupt,
                    format!("unexpected CAS path in sweep set: {rel:?}"),
                ));
            }
        }
    }

    receipts.sort();
    actions.sort();
    blobs.sort();

    // Kahn topological peel over the unreachable tree subgraph (parent -> child edges).
    let mut in_degree: BTreeMap<Digest, usize> =
        tree_digests.keys().map(|&d| (d, 0usize)).collect();
    let mut children: BTreeMap<Digest, BTreeSet<Digest>> = BTreeMap::new();

    for &parent_d in tree_digests.keys() {
        // If an unreachable tree is already gone or unreadable during recovery, treat as leaf.
        if let Ok(entries) = cas.get_tree_verified(canon, parent_d, limits) {
            for e in entries {
                if e.mode_tag == ModeTag::Directory
                    && e.child_digest != parent_d
                    && tree_digests.contains_key(&e.child_digest)
                    && children.entry(parent_d).or_default().insert(e.child_digest)
                {
                    if let Some(deg) = in_degree.get_mut(&e.child_digest) {
                        *deg += 1;
                    }
                }
            }
        }
    }

    let mut tree_layers: Vec<Vec<String>> = Vec::new();
    let mut peeled: BTreeSet<Digest> = BTreeSet::new();
    let mut cur_layer: Vec<Digest> = in_degree
        .iter()
        .filter_map(|(&d, &deg)| if deg == 0 { Some(d) } else { None })
        .collect();
    cur_layer.sort();

    while !cur_layer.is_empty() {
        let mut layer_paths = Vec::with_capacity(cur_layer.len());
        let mut next_layer: Vec<Digest> = Vec::new();
        for d in &cur_layer {
            peeled.insert(*d);
            if let Some(rel) = tree_digests.get(d) {
                layer_paths.push(rel.clone());
            }
            if let Some(kids) = children.get(d) {
                for &kid in kids {
                    if let Some(deg) = in_degree.get_mut(&kid) {
                        *deg = deg.saturating_sub(1);
                        if *deg == 0 {
                            next_layer.push(kid);
                        }
                    }
                }
            }
        }
        layer_paths.sort();
        tree_layers.push(layer_paths);
        next_layer.sort();
        cur_layer = next_layer;
    }

    // Fallback for any corrupt unreachable tree cycle not peeled by Kahn.
    let mut leftover: Vec<String> = tree_digests
        .iter()
        .filter(|(d, _)| !peeled.contains(*d))
        .map(|(_, rel)| rel.clone())
        .collect();
    if !leftover.is_empty() {
        leftover.sort();
        tree_layers.push(leftover);
    }

    Ok(LayeredSweepPlan {
        receipts,
        actions,
        tree_layers,
        blobs,
    })
}

struct SweepStats {
    receipts: usize,
    actions: usize,
    trees: usize,
    blobs: usize,
    bytes: u64,
}

fn execute_layered_sweep<F: FnMut(GcEvent)>(
    canon: &Path,
    plan: &LayeredSweepPlan,
    observer: &mut F,
) -> Result<SweepStats, MtcError> {
    let mut stats = SweepStats {
        receipts: 0,
        actions: 0,
        trees: 0,
        blobs: 0,
        bytes: 0,
    };
    let mut step = 0usize;

    // Phase 1: Receipts + fsync_dir barrier
    sweep_phase_with_barrier(
        canon,
        &plan.receipts,
        &mut stats.receipts,
        &mut stats.bytes,
        &mut step,
        observer,
    )?;

    // Phase 2: Actions + fsync_dir barrier
    sweep_phase_with_barrier(
        canon,
        &plan.actions,
        &mut stats.actions,
        &mut stats.bytes,
        &mut step,
        observer,
    )?;

    // Phase 3: Trees in strict Kahn topological peel layers, fsync_dir after EACH layer!
    for layer in &plan.tree_layers {
        sweep_phase_with_barrier(
            canon,
            layer,
            &mut stats.trees,
            &mut stats.bytes,
            &mut step,
            observer,
        )?;
    }

    // Phase 4: Blobs + fsync_dir barrier
    sweep_phase_with_barrier(
        canon,
        &plan.blobs,
        &mut stats.blobs,
        &mut stats.bytes,
        &mut step,
        observer,
    )?;

    Ok(stats)
}

fn sweep_phase_with_barrier<F: FnMut(GcEvent)>(
    canon: &Path,
    rel_paths: &[String],
    kind_counter: &mut usize,
    bytes_counter: &mut u64,
    step: &mut usize,
    observer: &mut F,
) -> Result<(), MtcError> {
    let mut touched_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    for rel in rel_paths {
        let full = canon.join(rel);
        match fs::symlink_metadata(&full) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(MtcError::new(
                        ErrorCode::SymlinkForbidden,
                        format!("refusing to sweep symlink in CAS: {rel}"),
                    ));
                }
                if !meta.file_type().is_file() {
                    return Err(MtcError::new(
                        ErrorCode::SpecialFileForbidden,
                        format!("refusing to sweep non-regular file in CAS: {rel}"),
                    ));
                }
                let sz = meta.len();
                match fs::remove_file(&full) {
                    Ok(()) => {
                        *kind_counter = kind_counter.saturating_add(1);
                        *bytes_counter = bytes_counter.saturating_add(sz);
                        if let Some(parent) = full.parent() {
                            touched_dirs.insert(parent.to_path_buf());
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(MtcError::new(
                            ErrorCode::CasWriteFailed,
                            format!("failed unlinking CAS object {rel}: {e}"),
                        ));
                    }
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                return Err(MtcError::new(
                    ErrorCode::Io,
                    format!("lstat failed during GC sweep for {rel}: {e}"),
                ));
            }
        }
        *step = step.saturating_add(1);
        observer(GcEvent::AfterUnlink {
            step: *step,
            rel_path: rel.clone(),
        });
    }
    for dir in touched_dirs {
        fsync_dir_best_effort(&dir);
    }
    Ok(())
}

struct CasInventory {
    objects: BTreeMap<String, u64>,
    total_bytes: u64,
}

fn scan_cas_inventory(canon: &Path, limits: &ResourceLimits) -> Result<CasInventory, MtcError> {
    let mut objects = BTreeMap::new();
    let mut total_bytes = 0u64;

    for area in ["actions", "objects"] {
        let base = canon.join(area).join("sha256");
        match fs::symlink_metadata(&base) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(MtcError::new(
                        ErrorCode::SymlinkForbidden,
                        format!("CAS {area}/sha256 must not be a symlink"),
                    ));
                }
                if !meta.file_type().is_dir() {
                    return Err(MtcError::new(
                        ErrorCode::SpecialFileForbidden,
                        format!("CAS {area}/sha256 is not a directory"),
                    ));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(MtcError::new(
                    ErrorCode::Io,
                    format!("lstat failed on {area}/sha256: {e}"),
                ));
            }
        }

        let mut stack = vec![base];
        while let Some(dir) = stack.pop() {
            for p in read_sorted_dir_paths(&dir)? {
                let meta = fs::symlink_metadata(&p).map_err(|e| {
                    MtcError::new(
                        ErrorCode::Io,
                        format!("lstat failed on {}: {e}", p.display()),
                    )
                })?;
                if meta.file_type().is_symlink() {
                    return Err(MtcError::new(
                        ErrorCode::SymlinkForbidden,
                        format!("symlink forbidden in CAS: {}", p.display()),
                    ));
                }
                if meta.file_type().is_dir() {
                    stack.push(p);
                } else if meta.file_type().is_file() {
                    let rel = p
                        .strip_prefix(canon)
                        .unwrap_or(&p)
                        .to_str()
                        .ok_or_else(|| {
                            MtcError::cas_corrupt("cas", "non-UTF-8 object path inside CAS")
                        })?
                        .to_owned();
                    let sz = meta.len();
                    objects.insert(rel, sz);
                    total_bytes = total_bytes.saturating_add(sz);
                    if objects.len() > gc_scan_max_objects(limits)
                        || total_bytes > gc_scan_max_bytes(limits)
                    {
                        return Err(MtcError::new(
                            ErrorCode::ResourceLimit,
                            "CAS exceeds hard GC scan ceiling (4x MAX_CAS_OBJECTS / MAX_CAS_TOTAL_BYTES)",
                        ));
                    }
                } else {
                    return Err(MtcError::new(
                        ErrorCode::SpecialFileForbidden,
                        format!("special file forbidden in CAS: {}", p.display()),
                    ));
                }
            }
        }
    }

    Ok(CasInventory {
        objects,
        total_bytes,
    })
}

fn collect_valid_unlisted_receipt_actions(
    cas: &CasStore,
    canon: &Path,
    inventory: &CasInventory,
    journal_set: &BTreeSet<&str>,
    limits: &ResourceLimits,
) -> Result<Vec<Digest>, MtcError> {
    let mut out = Vec::new();
    for rel in inventory.objects.keys() {
        if journal_set.contains(rel.as_str()) {
            continue;
        }
        if let Some(("actions", digest, "receipt")) = parse_canonical_cas_rel_path(rel) {
            // Only preserve receipts that are intact (valid receipt + action + output tree).
            if let Ok(r) = cas.get_receipt_verified(canon, digest, limits) {
                if cas.get_action_verified(canon, digest, limits).is_ok()
                    && cas
                        .walk_and_verify_tree(canon, r.output_tree_digest, limits, true)
                        .is_ok()
                {
                    out.push(digest);
                }
            }
        }
    }
    Ok(out)
}

fn count_pinned_roots(
    canon: &Path,
    extra_keep: &[Digest],
    limits: &ResourceLimits,
) -> Result<usize, MtcError> {
    let pins = load_all_pins_verified(canon, limits)?;
    let mut roots: BTreeSet<Digest> = BTreeSet::new();
    for p in pins {
        for d in p.action_digests {
            roots.insert(d);
        }
    }
    for &d in extra_keep {
        roots.insert(d);
    }
    Ok(roots.len())
}

pub(crate) fn load_all_pins_verified(
    canon: &Path,
    limits: &ResourceLimits,
) -> Result<Vec<PinRecord>, MtcError> {
    let pins_dir = canon.join("pins");
    match fs::symlink_metadata(&pins_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(MtcError::new(
                    ErrorCode::SymlinkForbidden,
                    "CAS pins/ must not be a symlink",
                ));
            }
            if !meta.file_type().is_dir() {
                return Err(MtcError::new(
                    ErrorCode::SpecialFileForbidden,
                    "CAS pins is not a directory",
                ));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(MtcError::new(
                ErrorCode::Io,
                format!("lstat failed on pins/: {e}"),
            ));
        }
    }

    let entries = read_sorted_dir_paths(&pins_dir)?;
    if entries.len() > limits.max_pins {
        return Err(MtcError::new(
            ErrorCode::ResourceLimit,
            format!("CAS pins count exceeds MAX_PINS ({})", limits.max_pins),
        ));
    }

    let mut folded_seen: BTreeSet<String> = BTreeSet::new();
    let mut out = Vec::with_capacity(entries.len());
    for p in entries {
        let meta = fs::symlink_metadata(&p)
            .map_err(|e| MtcError::new(ErrorCode::Io, format!("lstat pin failed: {e}")))?;
        if meta.file_type().is_symlink() {
            return Err(MtcError::new(
                ErrorCode::SymlinkForbidden,
                format!("symlink forbidden in pins/: {}", p.display()),
            ));
        }
        if !meta.file_type().is_file() {
            return Err(MtcError::new(
                ErrorCode::SpecialFileForbidden,
                format!("non-regular file forbidden in pins/: {}", p.display()),
            ));
        }
        let fname = p
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| MtcError::cas_corrupt("pins", "non-UTF-8 filename in pins/"))?;
        let Some(stem) = fname.strip_suffix(".pin") else {
            return Err(MtcError::cas_corrupt(
                format!("pins/{fname}"),
                "unexpected non-.pin file in pins/",
            ));
        };
        if !is_valid_pin_name(stem) {
            return Err(MtcError::cas_corrupt(
                format!("pins/{fname}"),
                format!("invalid pin filename {fname:?}"),
            ));
        }
        if !folded_seen.insert(stem.to_ascii_lowercase()) {
            return Err(MtcError::cas_corrupt(
                format!("pins/{fname}"),
                "case-fold pin name collision in pins/",
            ));
        }
        let (mut f, fmeta) =
            open_regular_components_checked(canon, &["pins", fname], ErrorCode::CasCorrupt)?;
        let bytes = read_file_bounded(
            &mut f,
            fmeta.len(),
            limits.max_pin_bytes as u64,
            ErrorCode::CasCorrupt,
            ErrorCode::CasCorrupt,
        )?;
        let rec = decode_pin_strict(stem, &bytes, limits)?;
        out.push(rec);
    }
    out.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
    Ok(out)
}

fn list_pin_filenames(pins_dir: &Path) -> Result<Vec<String>, MtcError> {
    let mut names = Vec::new();
    for p in read_sorted_dir_paths(pins_dir)? {
        let meta = fs::symlink_metadata(&p)
            .map_err(|e| MtcError::new(ErrorCode::Io, format!("lstat pin failed: {e}")))?;
        if meta.file_type().is_symlink() {
            return Err(MtcError::new(
                ErrorCode::SymlinkForbidden,
                format!("symlink forbidden in pins/: {}", p.display()),
            ));
        }
        if !meta.file_type().is_file() {
            return Err(MtcError::new(
                ErrorCode::SpecialFileForbidden,
                format!("non-regular file in pins/: {}", p.display()),
            ));
        }
        if let Some(fname) = p.file_name().and_then(|s| s.to_str()) {
            if let Some(stem) = fname.strip_suffix(".pin") {
                names.push(stem.to_owned());
            }
        }
    }
    Ok(names)
}

pub(crate) fn parse_canonical_cas_rel_path(rel: &str) -> Option<(&str, Digest, &str)> {
    let mut parts = rel.split('/');
    let area = parts.next()?;
    let sha_seg = parts.next()?;
    let s1 = parts.next()?;
    let s2 = parts.next()?;
    let fname = parts.next()?;
    if parts.next().is_some() || sha_seg != "sha256" {
        return None;
    }
    if area != "actions" && area != "objects" {
        return None;
    }
    let (stem, ext) = fname.rsplit_once('.')?;
    let digest = Digest::from_hex_lower(stem)?;
    if s1 != &stem[0..2] || s2 != &stem[2..4] {
        return None;
    }
    let valid_ext = match area {
        "actions" => ext == "receipt",
        "objects" => matches!(ext, "blob" | "tree" | "action"),
        _ => false,
    };
    if !valid_ext {
        return None;
    }
    Some((area, digest, ext))
}

pub(crate) fn compute_gc_journal_sha256(entries: &[String]) -> Digest {
    let mut hasher = Sha256::new();
    hasher.update(TAG_GC_JOURNAL);
    hasher.update(&(entries.len() as u32).to_le_bytes());
    for e in entries {
        hasher.update(&(e.len() as u32).to_le_bytes());
        hasher.update(e.as_bytes());
    }
    hasher.finalize()
}

pub(crate) fn encode_gc_journal_json(journal: &GcJournal) -> Vec<u8> {
    let arr = journal
        .sweep_entries
        .iter()
        .cloned()
        .map(JsonValue::String)
        .collect();
    let mut obj = BTreeMap::new();
    obj.insert(
        "journal_sha256".to_owned(),
        JsonValue::String(journal.journal_sha256.to_hex()),
    );
    obj.insert(
        "schema".to_owned(),
        JsonValue::String("mtc.gc-journal.v1".to_owned()),
    );
    obj.insert("sweep_entries".to_owned(), JsonValue::Array(arr));
    json::to_canonical_line(&JsonValue::Object(obj)).into_bytes()
}

pub(crate) fn decode_gc_journal_strict(
    bytes: &[u8],
    limits: &ResourceLimits,
) -> Result<GcJournal, MtcError> {
    let max_jbytes = gc_journal_max_bytes(limits);
    if bytes.len() > max_jbytes {
        return Err(MtcError::new(
            ErrorCode::JournalCorrupt,
            format!("gc.journal size {} exceeds cap {max_jbytes}", bytes.len()),
        ));
    }
    let max_entries = gc_scan_max_objects(limits);
    let journal_json_limits = ResourceLimits {
        max_json_nodes: limits.max_json_nodes.max(max_entries.saturating_add(16)),
        ..limits.clone()
    };
    let parsed = json::parse(bytes, &journal_json_limits).map_err(|e| {
        MtcError::new(
            ErrorCode::JournalCorrupt,
            format!("invalid journal JSON: {e}"),
        )
    })?;
    let map = parsed
        .as_object()
        .ok_or_else(|| MtcError::new(ErrorCode::JournalCorrupt, "journal root is not an object"))?;
    if map.len() != 3 {
        return Err(MtcError::new(
            ErrorCode::JournalCorrupt,
            format!("journal must have 3 keys, found {}", map.len()),
        ));
    }
    if map.get("schema").and_then(JsonValue::as_str) != Some("mtc.gc-journal.v1") {
        return Err(MtcError::new(
            ErrorCode::JournalCorrupt,
            "unsupported gc.journal schema",
        ));
    }
    let jhex = map
        .get("journal_sha256")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| MtcError::new(ErrorCode::JournalCorrupt, "missing journal_sha256"))?;
    let journal_sha256 = Digest::from_hex_lower(jhex)
        .ok_or_else(|| MtcError::new(ErrorCode::JournalCorrupt, "invalid journal_sha256 hex"))?;
    let arr = map
        .get("sweep_entries")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| MtcError::new(ErrorCode::JournalCorrupt, "missing sweep_entries"))?;
    if arr.len() > max_entries {
        return Err(MtcError::new(
            ErrorCode::JournalCorrupt,
            "journal sweep_entries exceeds GC scan ceiling",
        ));
    }
    let mut entries = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| MtcError::new(ErrorCode::JournalCorrupt, "non-string sweep entry"))?;
        if parse_canonical_cas_rel_path(s).is_none() {
            return Err(MtcError::new(
                ErrorCode::JournalCorrupt,
                format!("non-canonical path in gc.journal: {s:?}"),
            ));
        }
        entries.push(s.to_owned());
    }
    let recomputed = compute_gc_journal_sha256(&entries);
    if recomputed != journal_sha256 {
        return Err(MtcError::new(
            ErrorCode::JournalCorrupt,
            "gc.journal journal_sha256 mismatch",
        ));
    }
    let journal = GcJournal {
        sweep_entries: entries,
        journal_sha256,
    };
    if encode_gc_journal_json(&journal).as_slice() != bytes {
        return Err(MtcError::new(
            ErrorCode::JournalCorrupt,
            "gc.journal bytes are not canonical JSON",
        ));
    }
    Ok(journal)
}

/// Reads and decodes `<cas>/journal/gc.journal`. Returns `Ok(None)` if the journal bytes are
/// torn/corrupt/unparseable (while propagating symlink/special-file/IO errors fail-closed).
fn read_and_decode_gc_journal(
    canon: &Path,
    limits: &ResourceLimits,
) -> Result<Option<GcJournal>, MtcError> {
    let (mut f, fmeta) = open_regular_components_checked(
        canon,
        &["journal", "gc.journal"],
        ErrorCode::JournalCorrupt,
    )?;
    let bytes = match read_file_bounded(
        &mut f,
        fmeta.len(),
        gc_journal_max_bytes(limits) as u64,
        ErrorCode::JournalCorrupt,
        ErrorCode::JournalCorrupt,
    ) {
        Ok(b) => b,
        Err(e) if e.code == ErrorCode::JournalCorrupt => return Ok(None),
        Err(e) => return Err(e),
    };
    match decode_gc_journal_strict(&bytes, limits) {
        Ok(j) => Ok(Some(j)),
        Err(e) if e.code == ErrorCode::JournalCorrupt => Ok(None),
        Err(e) => Err(e),
    }
}

/// Reads `<cas>/journal/gc.epoch` without mutating disk (returns `0` when absent).
pub(crate) fn read_gc_epoch(canon: &Path) -> Result<u64, MtcError> {
    let (mut f, fmeta) = match open_regular_components_checked(
        canon,
        &["journal", "gc.epoch"],
        ErrorCode::InputNotFound,
    ) {
        Ok(v) => v,
        Err(e) if e.code == ErrorCode::InputNotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    let bytes = read_file_bounded(
        &mut f,
        fmeta.len(),
        32,
        ErrorCode::CasCorrupt,
        ErrorCode::CasCorrupt,
    )?;
    let s = std::str::from_utf8(&bytes)
        .map_err(|_| MtcError::cas_corrupt("journal/gc.epoch", "invalid UTF-8 in gc.epoch"))?;
    let trimmed = s.strip_suffix('\n').unwrap_or(s);
    trimmed
        .parse::<u64>()
        .map_err(|_| MtcError::cas_corrupt("journal/gc.epoch", "invalid integer in gc.epoch"))
}

fn bump_gc_epoch(canon: &Path) -> Result<u64, MtcError> {
    let journal_dir = ensure_parent_dirs_no_symlink(canon, &["journal"], 0o755)?;
    let cur = read_gc_epoch(canon)?;
    let next = cur.saturating_add(1);
    let payload = format!("{next}\n");
    write_file_atomic_rename(canon, &journal_dir, "gc.epoch", payload.as_bytes())?;
    Ok(next)
}

/// Builds a `LockRecord` populated with this process's host machine ID, boot ID, PID-namespace
/// inode, start ticks, timestamp, and unique token.
pub fn current_host_lock_record(holder: LockHolder) -> LockRecord {
    let pid = std::process::id();
    let seq = next_temp_seq();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let created_unix_s = now.as_secs();
    let mut tok_hasher = Sha256::new();
    tok_hasher.update(b"MTC1:lock-token\0");
    tok_hasher.update(&pid.to_le_bytes());
    tok_hasher.update(&seq.to_le_bytes());
    tok_hasher.update(&created_unix_s.to_le_bytes());
    tok_hasher.update(&now.subsec_nanos().to_le_bytes());
    let token = tok_hasher.finalize().to_hex()[..32].to_owned();

    LockRecord {
        holder,
        pid,
        machine_id: local_machine_id(),
        boot_id: local_boot_id(),
        pid_ns_ino: local_pid_ns_ino(),
        proc_start_ticks: local_proc_start_ticks(pid),
        created_unix_s,
        token,
    }
}

/// Encodes a `LockRecord` as canonical single-line `mtc.lock.v1` JSON + `\n`.
pub fn encode_lock_record(rec: &LockRecord) -> Vec<u8> {
    let mut obj = BTreeMap::new();
    obj.insert(
        "boot_id".to_owned(),
        match &rec.boot_id {
            Some(s) => JsonValue::String(s.clone()),
            None => JsonValue::Null,
        },
    );
    obj.insert(
        "created_unix_s".to_owned(),
        JsonValue::Number(JsonNumber::U64(rec.created_unix_s)),
    );
    obj.insert(
        "holder".to_owned(),
        JsonValue::String(rec.holder.as_str().to_owned()),
    );
    obj.insert(
        "machine_id".to_owned(),
        match &rec.machine_id {
            Some(s) => JsonValue::String(s.clone()),
            None => JsonValue::Null,
        },
    );
    obj.insert(
        "pid".to_owned(),
        JsonValue::Number(JsonNumber::U64(rec.pid as u64)),
    );
    obj.insert(
        "pid_ns_ino".to_owned(),
        match rec.pid_ns_ino {
            Some(n) => JsonValue::Number(JsonNumber::U64(n)),
            None => JsonValue::Null,
        },
    );
    obj.insert(
        "proc_start_ticks".to_owned(),
        match rec.proc_start_ticks {
            Some(n) => JsonValue::Number(JsonNumber::U64(n)),
            None => JsonValue::Null,
        },
    );
    obj.insert(
        "schema".to_owned(),
        JsonValue::String("mtc.lock.v1".to_owned()),
    );
    obj.insert("token".to_owned(), JsonValue::String(rec.token.clone()));
    json::to_canonical_line(&JsonValue::Object(obj)).into_bytes()
}

/// Strictly decodes canonical `mtc.lock.v1` JSON bytes.
pub fn decode_lock_record_strict(
    bytes: &[u8],
    limits: &ResourceLimits,
) -> Result<LockRecord, MtcError> {
    if bytes.len() > limits.max_lock_file_bytes {
        return Err(MtcError::cas_corrupt(
            "lock",
            format!(
                "lock file size {} exceeds cap {}",
                bytes.len(),
                limits.max_lock_file_bytes
            ),
        ));
    }
    let parsed = json::parse(bytes, limits)
        .map_err(|e| MtcError::cas_corrupt("lock", format!("invalid lock JSON: {e}")))?;
    let map = parsed
        .as_object()
        .ok_or_else(|| MtcError::cas_corrupt("lock", "lock root is not a JSON object"))?;
    if map.len() != 9 {
        return Err(MtcError::cas_corrupt(
            "lock",
            format!("lock record must have 9 keys, found {}", map.len()),
        ));
    }
    if map.get("schema").and_then(JsonValue::as_str) != Some("mtc.lock.v1") {
        return Err(MtcError::cas_corrupt("lock", "unsupported lock schema"));
    }
    let holder_str = map
        .get("holder")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| MtcError::cas_corrupt("lock", "missing holder"))?;
    let holder = LockHolder::from_str_role(holder_str)
        .ok_or_else(|| MtcError::cas_corrupt("lock", format!("invalid holder {holder_str:?}")))?;
    let pid_u64 = map
        .get("pid")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| MtcError::cas_corrupt("lock", "missing pid"))?;
    let pid =
        u32::try_from(pid_u64).map_err(|_| MtcError::cas_corrupt("lock", "pid exceeds u32"))?;
    let machine_id = parse_opt_string(map.get("machine_id"), "machine_id")?;
    let boot_id = parse_opt_string(map.get("boot_id"), "boot_id")?;
    let pid_ns_ino = parse_opt_u64(map.get("pid_ns_ino"), "pid_ns_ino")?;
    let proc_start_ticks = parse_opt_u64(map.get("proc_start_ticks"), "proc_start_ticks")?;
    let created_unix_s = map
        .get("created_unix_s")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| MtcError::cas_corrupt("lock", "missing created_unix_s"))?;
    let token = map
        .get("token")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| MtcError::cas_corrupt("lock", "missing or empty token"))?
        .to_owned();

    let rec = LockRecord {
        holder,
        pid,
        machine_id,
        boot_id,
        pid_ns_ino,
        proc_start_ticks,
        created_unix_s,
        token,
    };
    if encode_lock_record(&rec).as_slice() != bytes {
        return Err(MtcError::cas_corrupt(
            "lock",
            "lock bytes are not byte-exact canonical JSON",
        ));
    }
    Ok(rec)
}

fn parse_opt_string(v: Option<&JsonValue>, field: &str) -> Result<Option<String>, MtcError> {
    match v {
        Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::String(s)) if !s.is_empty() => Ok(Some(s.clone())),
        _ => Err(MtcError::cas_corrupt(
            "lock",
            format!("invalid optional string field {field}"),
        )),
    }
}

fn parse_opt_u64(v: Option<&JsonValue>, field: &str) -> Result<Option<u64>, MtcError> {
    match v {
        Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Number(JsonNumber::U64(n))) => Ok(Some(*n)),
        _ => Err(MtcError::cas_corrupt(
            "lock",
            format!("invalid optional u64 field {field}"),
        )),
    }
}

/// Classifies liveness of `lock` purely via stdlib (zero `unsafe`).
///
/// On Linux, a lock is classified as `Dead` ONLY when `machine_id`, `boot_id`, AND `pid_ns_ino`
/// ALL match the local host/boot/PID-namespace AND `/proc/<pid>/stat` proves the process is gone,
/// zombie/dead, or reused with a different `starttime`. Any host, boot, or PID-namespace mismatch
/// (or missing identity) classifies fail-closed as `LockLiveness::Unknown`.
pub fn classify_lock_liveness(lock: &LockRecord) -> LockLiveness {
    #[cfg(target_os = "linux")]
    {
        let (Some(rec_mid), Some(loc_mid)) = (lock.machine_id.as_deref(), local_machine_id())
        else {
            return LockLiveness::Unknown;
        };
        if rec_mid != loc_mid {
            return LockLiveness::Unknown;
        }
        let (Some(rec_bid), Some(loc_bid)) = (lock.boot_id.as_deref(), local_boot_id()) else {
            return LockLiveness::Unknown;
        };
        if rec_bid != loc_bid {
            return LockLiveness::Unknown;
        }
        let (Some(rec_ns), Some(loc_ns)) = (lock.pid_ns_ino, local_pid_ns_ino()) else {
            return LockLiveness::Unknown;
        };
        if rec_ns != loc_ns {
            return LockLiveness::Unknown;
        }

        let stat_path = format!("/proc/{}/stat", lock.pid);
        let raw = match fs::read_to_string(&stat_path) {
            Ok(s) => s,
            Err(e) if e.kind() == ErrorKind::NotFound => return LockLiveness::Dead,
            Err(_) => return LockLiveness::Unknown,
        };
        let Some((state, starttime)) = parse_linux_proc_stat(&raw) else {
            return LockLiveness::Unknown;
        };
        if matches!(state, 'Z' | 'X') {
            return LockLiveness::Dead;
        }
        match lock.proc_start_ticks {
            Some(recorded) if recorded != starttime => LockLiveness::Dead,
            Some(_) => LockLiveness::Live,
            None => LockLiveness::Unknown,
        }
    }

    #[cfg(target_os = "macos")]
    {
        if lock.pid == std::process::id()
            && lock.machine_id == local_machine_id()
            && lock.boot_id == local_boot_id()
        {
            LockLiveness::Live
        } else {
            LockLiveness::Unknown
        }
    }
}

#[cfg(target_os = "linux")]
fn parse_linux_proc_stat(raw: &str) -> Option<(char, u64)> {
    let rparen = raw.rfind(')')?;
    let after = raw.get(rparen + 1..)?.trim_start();
    let mut fields = after.split_ascii_whitespace();
    let state_str = fields.next()?;
    let state = state_str.chars().next()?;
    // After `(comm)`, field 0 is state (stat field 3), so stat field 22 (starttime) is index 19
    // (18 elements after state).
    let start_str = fields.nth(18)?;
    let starttime = start_str.parse::<u64>().ok()?;
    Some((state, starttime))
}

fn local_machine_id() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        for p in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
            if let Ok(raw) = fs::read_to_string(p) {
                let trimmed = raw.trim();
                if !trimmed.is_empty() && trimmed.is_ascii() {
                    return Some(trimmed.to_owned());
                }
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn local_boot_id() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let raw = fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
        let trimmed = raw.trim();
        if trimmed.is_empty() || !trimmed.is_ascii() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn local_pid_ns_ino() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        fs::metadata("/proc/self/ns/pid").ok().map(|m| m.ino())
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn local_proc_start_ticks(pid: u32) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let raw = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        parse_linux_proc_stat(&raw).map(|(_, ticks)| ticks)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        None
    }
}

#[derive(Debug)]
pub(crate) enum LockFileState {
    Absent,
    Valid {
        record: LockRecord,
        liveness: LockLiveness,
        dev: u64,
        ino: u64,
    },
    Corrupt {
        detail: String,
        dev: u64,
        ino: u64,
    },
}

impl LockFileState {
    fn dev_ino(&self) -> Option<(u64, u64)> {
        match self {
            Self::Absent => None,
            Self::Valid { dev, ino, .. } | Self::Corrupt { dev, ino, .. } => Some((*dev, *ino)),
        }
    }
}

pub(crate) fn inspect_lock_file(
    canon: &Path,
    rel_comps: &[&str],
    limits: &ResourceLimits,
) -> Result<LockFileState, MtcError> {
    let (mut f, fmeta) =
        match open_regular_components_checked(canon, rel_comps, ErrorCode::InputNotFound) {
            Ok(v) => v,
            Err(e) if e.code == ErrorCode::InputNotFound => return Ok(LockFileState::Absent),
            Err(e) => return Err(e),
        };
    let dev = fmeta.dev();
    let ino = fmeta.ino();
    let bytes = match read_file_bounded(
        &mut f,
        fmeta.len(),
        limits.max_lock_file_bytes as u64,
        ErrorCode::CasCorrupt,
        ErrorCode::CasCorrupt,
    ) {
        Ok(b) => b,
        Err(e) if e.code == ErrorCode::CasCorrupt => {
            return Ok(LockFileState::Corrupt {
                detail: e.detail,
                dev,
                ino,
            });
        }
        Err(e) => return Err(e),
    };
    match decode_lock_record_strict(&bytes, limits) {
        Ok(record) => {
            #[allow(unused_mut)]
            let mut liveness = classify_lock_liveness(&record);
            #[cfg(target_os = "linux")]
            if liveness == LockLiveness::Dead {
                // Under Linux hidepid=2 mounts, another user's live /proc/<pid>/stat returns
                // NotFound; only trust Dead when the lock file is owned by the current UID.
                let same_owner = fs::metadata("/proc/self")
                    .ok()
                    .is_some_and(|m| m.uid() == fmeta.uid());
                if !same_owner {
                    liveness = LockLiveness::Unknown;
                }
            }
            Ok(LockFileState::Valid {
                record,
                liveness,
                dev,
                ino,
            })
        }
        Err(e) => Ok(LockFileState::Corrupt {
            detail: e.detail,
            dev,
            ino,
        }),
    }
}

fn ensure_reclaim_permitted(
    state: &LockFileState,
    allow_reclaim_dead: bool,
    break_stale_lock: bool,
) -> Result<(), MtcError> {
    match state {
        LockFileState::Absent => Ok(()),
        LockFileState::Valid {
            record,
            liveness: LockLiveness::Live,
            ..
        } => Err(MtcError::new(
            ErrorCode::CasLocked,
            format!(
                "CAS GC lock is held by live process pid {} (cannot break a live lock)",
                record.pid
            ),
        )),
        LockFileState::Valid {
            record,
            liveness: LockLiveness::Dead,
            ..
        } => {
            if allow_reclaim_dead || break_stale_lock {
                Ok(())
            } else {
                Err(MtcError::new(
                    ErrorCode::CasLocked,
                    format!(
                        "stale CAS GC lock left by dead pid {}; rerun with --recover-journal or --break-stale-lock",
                        record.pid
                    ),
                ))
            }
        }
        LockFileState::Valid {
            record,
            liveness: LockLiveness::Unknown,
            ..
        } => {
            if break_stale_lock {
                Ok(())
            } else {
                Err(MtcError::new(
                    ErrorCode::CasLocked,
                    format!(
                        "CAS GC lock for pid {} has unknown liveness (foreign host, boot, PID namespace, or platform); confirm no process is using the CAS and rerun with --break-stale-lock",
                        record.pid
                    ),
                ))
            }
        }
        LockFileState::Corrupt { detail, .. } => {
            if break_stale_lock {
                Ok(())
            } else {
                Err(MtcError::new(
                    ErrorCode::CasLocked,
                    format!(
                        "corrupt CAS GC lock ({detail}); confirm no process is using the CAS and rerun with --break-stale-lock"
                    ),
                ))
            }
        }
    }
}

fn format_reclaim_breaker_busy_error(state: &LockFileState) -> MtcError {
    match state {
        LockFileState::Valid {
            record,
            liveness: LockLiveness::Live,
            ..
        } => MtcError::new(
            ErrorCode::CasLocked,
            format!(
                "concurrent stale-lock reclaim in progress by live pid {} (journal/gc.lock.reclaim)",
                record.pid
            ),
        ),
        _ => MtcError::new(
            ErrorCode::CasLocked,
            "stale reclaim breaker exists at journal/gc.lock.reclaim; confirm no GC process is running and remove journal/gc.lock.reclaim manually before retrying",
        ),
    }
}

fn check_no_blocking_gc_for_writer(
    canon: &Path,
    limits: &ResourceLimits,
    allow_pending_journal: bool,
) -> Result<(), MtcError> {
    match inspect_lock_file(canon, &["journal", "gc.lock"], limits)? {
        LockFileState::Absent => {}
        LockFileState::Valid {
            record,
            liveness: LockLiveness::Dead,
            ..
        } => {
            return Err(MtcError::new(
                ErrorCode::CasLocked,
                format!(
                    "CAS has a stale GC lock left by dead pid {}; run 'merkle-task-cas gc --cas <dir> --recover-journal' to recover",
                    record.pid
                ),
            ));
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
                    "CAS is locked by GC lock for pid {} with unknown liveness (foreign host/namespace or platform); confirm no GC is active and run 'merkle-task-cas gc --cas <dir> --break-stale-lock'",
                    record.pid
                ),
            ));
        }
        LockFileState::Corrupt { detail, .. } => {
            return Err(MtcError::new(
                ErrorCode::CasLocked,
                format!("CAS has corrupt GC lock ({detail})"),
            ));
        }
    }

    match inspect_lock_file(canon, &["journal", "gc.lock.reclaim"], limits)? {
        LockFileState::Absent => {}
        other => return Err(format_reclaim_breaker_busy_error(&other)),
    }

    if !allow_pending_journal {
        let journal_path = canon.join("journal").join("gc.journal");
        if check_regular_exists_no_symlink(&journal_path)? {
            return Err(MtcError::new(
                ErrorCode::JournalCorrupt,
                "CAS has an unrecovered journal/gc.journal; run 'merkle-task-cas gc --cas <dir> --recover-journal' before writing",
            ));
        }
    }
    Ok(())
}

fn scan_and_reap_leases_under_gc_lock(
    canon: &Path,
    break_stale_lock: bool,
    limits: &ResourceLimits,
) -> Result<(), MtcError> {
    let leases_dir = canon.join("journal").join("leases");
    match fs::symlink_metadata(&leases_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(MtcError::new(
                    ErrorCode::SymlinkForbidden,
                    "CAS journal/leases must not be a symlink",
                ));
            }
            if !meta.file_type().is_dir() {
                return Err(MtcError::new(
                    ErrorCode::SpecialFileForbidden,
                    "CAS journal/leases is not a directory",
                ));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(MtcError::new(
                ErrorCode::Io,
                format!("lstat failed on journal/leases: {e}"),
            ));
        }
    }

    let mut reaped_any = false;
    for p in read_sorted_dir_paths(&leases_dir)? {
        let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
            return Err(MtcError::new(
                ErrorCode::CasLocked,
                "non-UTF-8 entry in journal/leases",
            ));
        };
        match inspect_lock_file(canon, &["journal", "leases", fname], limits)? {
            LockFileState::Absent => continue,
            LockFileState::Valid {
                record,
                liveness: LockLiveness::Live,
                ..
            } => {
                return Err(MtcError::new(
                    ErrorCode::CasLocked,
                    format!("CAS writer lease held by live pid {}", record.pid),
                ));
            }
            LockFileState::Valid {
                record,
                liveness: LockLiveness::Dead,
                dev,
                ino,
            } => {
                verify_and_unlink_owned_lock(
                    canon,
                    &["journal", "leases", fname],
                    &record.token,
                    dev,
                    ino,
                    limits.max_lock_file_bytes,
                );
                reaped_any = true;
            }
            LockFileState::Valid {
                record,
                liveness: LockLiveness::Unknown,
                dev,
                ino,
            } => {
                if break_stale_lock {
                    verify_and_unlink_owned_lock(
                        canon,
                        &["journal", "leases", fname],
                        &record.token,
                        dev,
                        ino,
                        limits.max_lock_file_bytes,
                    );
                    reaped_any = true;
                } else {
                    return Err(MtcError::new(
                        ErrorCode::CasLocked,
                        format!(
                            "CAS writer lease for pid {} has unknown liveness (foreign host, boot, PID namespace, or platform); confirm no writer is active and pass --break-stale-lock",
                            record.pid
                        ),
                    ));
                }
            }
            LockFileState::Corrupt { detail, dev, ino } => {
                if break_stale_lock {
                    unlink_if_same_dev_ino(&p, dev, ino);
                    reaped_any = true;
                } else {
                    return Err(MtcError::new(
                        ErrorCode::CasLocked,
                        format!(
                            "corrupt CAS writer lease {fname} ({detail}); confirm no writer is active and pass --break-stale-lock"
                        ),
                    ));
                }
            }
        }
    }

    if reaped_any {
        fsync_dir_best_effort(&leases_dir);
    }
    Ok(())
}

enum PublishLockResult {
    Published(u64, u64),
    AlreadyExists,
}

fn publish_lock_atomic_hard_link(
    canon: &Path,
    target: &Path,
    rec: &LockRecord,
) -> Result<PublishLockResult, MtcError> {
    let tmp_dir = ensure_parent_dirs_no_symlink(canon, &["tmp"], 0o700)?;
    let pid = std::process::id();
    let seq = next_temp_seq();
    let stage = tmp_dir.join(format!("lock-{pid}-{seq}.tmp"));
    let guard = TempFileGuard::new(stage.clone());

    let payload = encode_lock_record(rec);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&stage)
        .map_err(|e| {
            MtcError::new(
                ErrorCode::CasWriteFailed,
                format!("failed staging lock file: {e}"),
            )
        })?;
    f.write_all(&payload).map_err(|e| {
        MtcError::new(
            ErrorCode::CasWriteFailed,
            format!("failed writing lock file: {e}"),
        )
    })?;
    f.sync_all().map_err(|e| {
        MtcError::new(
            ErrorCode::CasWriteFailed,
            format!("sync_all failed on lock file: {e}"),
        )
    })?;
    let meta = f
        .metadata()
        .map_err(|e| MtcError::new(ErrorCode::Io, format!("lock fstat failed: {e}")))?;
    let (dev, ino) = (meta.dev(), meta.ino());
    drop(f);

    match fs::hard_link(&stage, target) {
        Ok(()) => {
            guard.remove_now();
            if let Some(parent) = target.parent() {
                fsync_dir_best_effort(parent);
            }
            Ok(PublishLockResult::Published(dev, ino))
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            guard.remove_now();
            Ok(PublishLockResult::AlreadyExists)
        }
        Err(e) => {
            guard.remove_now();
            Err(MtcError::new(
                ErrorCode::CasWriteFailed,
                format!("hard_link failed publishing {}: {e}", target.display()),
            ))
        }
    }
}

/// Atomically replaces a verified dead/stale `gc.lock` while holding the `O_EXCL` reclaim breaker
/// using inode re-verification + atomic `fs::rename` (zero window where `gc.lock` is absent!)
/// followed by post-rename `(dev, ino)` and `token` verification.
fn replace_lock_atomic_verified(
    canon: &Path,
    journal_dir: &Path,
    gc_lock_path: &Path,
    our_rec: &LockRecord,
    expected_old_dev_ino: Option<(u64, u64)>,
    limits: &ResourceLimits,
) -> Result<(u64, u64), MtcError> {
    let tmp_dir = ensure_parent_dirs_no_symlink(canon, &["tmp"], 0o700)?;
    let pid = std::process::id();
    let seq = next_temp_seq();
    let stage = tmp_dir.join(format!("lock-reclaim-{pid}-{seq}.tmp"));
    let guard = TempFileGuard::new(stage.clone());

    let payload = encode_lock_record(our_rec);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&stage)
        .map_err(|e| {
            MtcError::new(
                ErrorCode::CasWriteFailed,
                format!("failed staging reclaimed gc.lock: {e}"),
            )
        })?;
    f.write_all(&payload).map_err(|e| {
        MtcError::new(
            ErrorCode::CasWriteFailed,
            format!("failed writing reclaimed gc.lock: {e}"),
        )
    })?;
    f.sync_all().map_err(|e| {
        MtcError::new(
            ErrorCode::CasWriteFailed,
            format!("sync_all failed on reclaimed gc.lock: {e}"),
        )
    })?;
    let smeta = f
        .metadata()
        .map_err(|e| MtcError::new(ErrorCode::Io, format!("fstat failed on staged lock: {e}")))?;
    let (our_dev, our_ino) = (smeta.dev(), smeta.ino());
    drop(f);

    // Re-stat gc.lock immediately before rename to confirm the exact dead inode we inspected.
    if let Some((old_dev, old_ino)) = expected_old_dev_ino {
        let cur_meta = fs::symlink_metadata(gc_lock_path).map_err(|_| {
            MtcError::new(
                ErrorCode::CasLocked,
                "gc.lock changed concurrently during stale-lock reclaim",
            )
        })?;
        if cur_meta.file_type().is_symlink()
            || !cur_meta.file_type().is_file()
            || cur_meta.dev() != old_dev
            || cur_meta.ino() != old_ino
        {
            return Err(MtcError::new(
                ErrorCode::CasLocked,
                "gc.lock inode changed concurrently during stale-lock reclaim",
            ));
        }
    }

    fs::rename(&stage, gc_lock_path).map_err(|e| {
        MtcError::new(
            ErrorCode::CasWriteFailed,
            format!("atomic rename failed reclaiming gc.lock: {e}"),
        )
    })?;
    guard.disarm();
    fsync_dir_best_effort(journal_dir);

    // Verify the live gc.lock now on disk matches our exact (dev, ino) and token.
    match inspect_lock_file(canon, &["journal", "gc.lock"], limits)? {
        LockFileState::Valid {
            record, dev, ino, ..
        } if dev == our_dev && ino == our_ino && record.token == our_rec.token => {
            Ok((our_dev, our_ino))
        }
        _ => Err(MtcError::new(
            ErrorCode::CasLocked,
            "gc.lock verification failed after reclaim",
        )),
    }
}

fn verify_and_unlink_owned_lock(
    canon: &Path,
    rel_comps: &[&str],
    expected_token: &str,
    expected_dev: u64,
    expected_ino: u64,
    max_lock_bytes: usize,
) {
    let Ok((mut f, fmeta)) =
        open_regular_components_checked(canon, rel_comps, ErrorCode::InputNotFound)
    else {
        return;
    };
    if fmeta.dev() != expected_dev || fmeta.ino() != expected_ino {
        return;
    }
    let lim = ResourceLimits {
        max_lock_file_bytes: max_lock_bytes,
        ..ResourceLimits::default()
    };
    let Ok(bytes) = read_file_bounded(
        &mut f,
        fmeta.len(),
        max_lock_bytes as u64,
        ErrorCode::CasCorrupt,
        ErrorCode::CasCorrupt,
    ) else {
        return;
    };
    let Ok(rec) = decode_lock_record_strict(&bytes, &lim) else {
        return;
    };
    if rec.token != expected_token {
        return;
    }
    drop(f);

    let mut full = canon.to_path_buf();
    for &c in rel_comps {
        full.push(c);
    }
    if let Ok(cur_meta) = fs::symlink_metadata(&full) {
        if cur_meta.file_type().is_file()
            && cur_meta.dev() == expected_dev
            && cur_meta.ino() == expected_ino
        {
            let _ = fs::remove_file(&full);
            if let Some(parent) = full.parent() {
                fsync_dir_best_effort(parent);
            }
        }
    }
}

fn unlink_if_same_dev_ino(path: &Path, expected_dev: u64, expected_ino: u64) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_file() && meta.dev() == expected_dev && meta.ino() == expected_ino {
            let _ = fs::remove_file(path);
        }
    }
}

fn write_file_atomic_rename(
    canon: &Path,
    dest_dir: &Path,
    filename: &str,
    payload: &[u8],
) -> Result<(), MtcError> {
    let tmp_dir = ensure_parent_dirs_no_symlink(canon, &["tmp"], 0o700)?;
    let pid = std::process::id();
    let seq = next_temp_seq();
    let stage = tmp_dir.join(format!("meta-{pid}-{seq}.tmp"));
    let guard = TempFileGuard::new(stage.clone());

    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&stage)
        .map_err(|e| {
            MtcError::new(
                ErrorCode::CasWriteFailed,
                format!("failed staging {filename}: {e}"),
            )
        })?;
    f.write_all(payload).map_err(|e| {
        MtcError::new(
            ErrorCode::CasWriteFailed,
            format!("failed writing {filename}: {e}"),
        )
    })?;
    f.sync_all().map_err(|e| {
        MtcError::new(
            ErrorCode::CasWriteFailed,
            format!("sync_all failed on {filename}: {e}"),
        )
    })?;
    drop(f);

    let target = dest_dir.join(filename);
    if let Ok(meta) = fs::symlink_metadata(&target) {
        if meta.file_type().is_symlink() {
            return Err(MtcError::new(
                ErrorCode::SymlinkForbidden,
                format!("refusing symlink at {}", target.display()),
            ));
        }
        if !meta.file_type().is_file() {
            return Err(MtcError::new(
                ErrorCode::SpecialFileForbidden,
                format!("non-regular file at {}", target.display()),
            ));
        }
    }

    fs::rename(&stage, &target).map_err(|e| {
        MtcError::new(
            ErrorCode::CasWriteFailed,
            format!("atomic rename failed for {filename}: {e}"),
        )
    })?;
    guard.disarm();
    fsync_dir_best_effort(dest_dir);
    Ok(())
}

pub(crate) fn check_regular_exists_no_symlink(path: &Path) -> Result<bool, MtcError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(MtcError::new(
                    ErrorCode::SymlinkForbidden,
                    format!("symlink forbidden at {}", path.display()),
                ));
            }
            if !meta.file_type().is_file() {
                return Err(MtcError::new(
                    ErrorCode::SpecialFileForbidden,
                    format!("non-regular file at {}", path.display()),
                ));
            }
            Ok(true)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(MtcError::new(
            ErrorCode::Io,
            format!("lstat failed on {}: {e}", path.display()),
        )),
    }
}

fn read_sorted_dir_paths(dir: &Path) -> Result<Vec<PathBuf>, MtcError> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(dir)
        .map_err(|e| MtcError::new(ErrorCode::Io, format!("read_dir {}: {e}", dir.display())))?
    {
        let entry = entry.map_err(|e| MtcError::new(ErrorCode::Io, format!("read_dir: {e}")))?;
        entries.push(entry.path());
    }
    entries.sort();
    Ok(entries)
}
