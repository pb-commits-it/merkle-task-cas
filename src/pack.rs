use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use crate::cas::{CasState, CasStore, PutStatus};
use crate::error::{ErrorCode, MtcError};
use crate::gc::{
    CasWriterLease, LockFileState, LockLiveness, PinRecord, check_regular_exists_no_symlink,
    compute_reachable_closure_for_roots, decode_pin_strict, encode_pin_json, inspect_lock_file,
    is_valid_pin_name, load_all_pins_verified, parse_canonical_cas_rel_path, read_gc_epoch,
    write_pin_under_lease,
};
use crate::limits::ResourceLimits;
use crate::merkle::{
    ModeTag, TAG_BLOB, TreeEntry, decode_action_strict, decode_receipt_strict, decode_tree_strict,
    encode_receipt_json,
};
use crate::path::{
    O_NOFOLLOW, O_NONBLOCK, RelPath, TempFileGuard, canonicalize_dir,
    check_regular_target_if_exists, ensure_parent_dirs_no_symlink, fsync_dir_best_effort,
    next_temp_seq, open_regular_components_checked, read_file_bounded, verify_open_flags_self_test,
};
use crate::sha256::{Digest, Sha256};

pub const PACK_MAGIC: &[u8; 8] = b"MTCP1\0\x01\0";
pub const PACK_RECORD_TAG: &[u8; 10] = b"MTCP1:rec\0";
pub const PACK_FOOTER_TAG: &[u8; 10] = b"MTCP1:END\0";
const PATHSET_TAG: &[u8] = b"MTCP1:pathset\0";

const KIND_BLOB: u8 = 1;
const KIND_TREE: u8 = 2;
const KIND_ACTION: u8 = 3;
const KIND_RECEIPT: u8 = 4;
const KIND_PIN: u8 = 5;

/// Options controlling `pack_cas`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct PackOptions {
    pub pin_name: Option<String>,
    pub action_roots: Vec<Digest>,
    pub limits: ResourceLimits,
}

/// Summary report returned by `pack_cas`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackReport {
    pub entries: usize,
    pub blobs: usize,
    pub trees: usize,
    pub actions: usize,
    pub receipts: usize,
    pub pins: usize,
    pub archive_bytes: u64,
    pub archive_sha256: Digest,
}

/// Options controlling `unpack_cas`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct UnpackOptions {
    pub verify_only: bool,
    pub overwrite_pins: bool,
    pub limits: ResourceLimits,
}

/// Summary report returned by `unpack_cas`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnpackReport {
    pub verify_only: bool,
    pub entries: usize,
    pub inserted: usize,
    pub existed: usize,
    pub archive_bytes: u64,
    pub archive_sha256: Digest,
}

#[derive(Clone, Copy, Debug)]
struct TreeAggregate {
    height: usize,
    leaf_count: u64,
    total_bytes: u64,
    path_set_digest: Digest,
}

struct HashWriter<W: Write> {
    inner: W,
    hasher: Sha256,
    written: u64,
    max_bytes: u64,
}

impl<W: Write> HashWriter<W> {
    fn new(inner: W, max_bytes: u64) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            written: 0,
            max_bytes,
        }
    }

    fn write_tracked(&mut self, data: &[u8]) -> Result<(), MtcError> {
        let next = self.written.saturating_add(data.len() as u64);
        if next > self.max_bytes {
            return Err(MtcError::new(
                ErrorCode::ResourceLimit,
                format!(
                    "pack archive size exceeds MAX_PACK_BYTES ({})",
                    self.max_bytes
                ),
            ));
        }
        self.inner
            .write_all(data)
            .map_err(|e| MtcError::new(ErrorCode::Io, format!("pack write failed: {e}")))?;
        self.hasher.update(data);
        self.written = next;
        Ok(())
    }

    fn write_footer_and_finalize(mut self) -> Result<(u64, Digest, W), MtcError> {
        self.write_tracked(PACK_FOOTER_TAG)?;
        let digest = self.hasher.clone().finalize();
        let final_len = self.written.saturating_add(32);
        if final_len > self.max_bytes {
            return Err(MtcError::new(
                ErrorCode::ResourceLimit,
                format!(
                    "pack archive size exceeds MAX_PACK_BYTES ({})",
                    self.max_bytes
                ),
            ));
        }
        self.inner
            .write_all(digest.as_bytes())
            .map_err(|e| MtcError::new(ErrorCode::Io, format!("pack footer write failed: {e}")))?;
        self.written = final_len;
        Ok((self.written, digest, self.inner))
    }
}

/// Packs a verified CAS store (or an explicit pin/action-root reachable subset) into a single
/// deterministic streaming `MTCP1` binary archive.
///
/// Strictly read-only on `cas`: snapshots `gc.epoch` and checks `gc.lock` / `gc.journal` absent
/// before and after streaming, failing closed with `ERR_CAS_LOCKED` / `ERR_JOURNAL_CORRUPT` if GC
/// overlaps. Trees are emitted in strict ascending `(height, digest)` bottom-up topological order
/// so every child tree strictly precedes every parent tree and `archive_sha256` is byte-for-byte
/// deterministic.
pub fn pack_cas(
    cas: &CasStore,
    out_path: &Path,
    opts: PackOptions,
) -> Result<PackReport, MtcError> {
    verify_open_flags_self_test()?;
    let canon = match cas.check_version_readonly()? {
        CasState::Initialized(c) => c,
        CasState::Uninitialized => {
            return Err(MtcError::cas_corrupt(
                "VERSION",
                "cannot pack uninitialized CAS directory",
            ));
        }
    };

    check_pack_source_unlocked(&canon, &opts.limits)?;
    let epoch_before = read_gc_epoch(&canon)?;

    let (blob_digests, tree_digests, action_digests, receipt_digests, pins) =
        if opts.pin_name.is_some() || !opts.action_roots.is_empty() {
            let closure = compute_reachable_closure_for_roots(
                cas,
                &canon,
                opts.pin_name.as_deref(),
                &opts.action_roots,
                &opts.limits,
            )?;
            (
                closure.blobs,
                closure.trees,
                closure.actions,
                closure.receipts,
                closure.pins,
            )
        } else {
            collect_full_cas_for_pack(cas, &canon, &opts.limits)?
        };

    // Compute exact bottom-up tree heights for deterministic (height, digest) topological order
    // while verifying every file entry resolves to a packed .blob (and never a .tree).
    let ordered_trees =
        compute_bottom_up_tree_order(cas, &canon, &tree_digests, &blob_digests, &opts.limits)?;

    let total_entries = blob_digests
        .len()
        .saturating_add(ordered_trees.len())
        .saturating_add(action_digests.len())
        .saturating_add(receipt_digests.len())
        .saturating_add(pins.len());
    let max_entries = opts
        .limits
        .max_cas_objects
        .saturating_add(opts.limits.max_pins);
    if total_entries > max_entries {
        return Err(MtcError::new(
            ErrorCode::ResourceLimit,
            format!("pack entry count {total_entries} exceeds cap {max_entries}"),
        ));
    }

    // Prepare atomic sibling temp file at out_path (refusing a symlink at the immediate parent or target path).
    let (parent_canon, target) = prepare_pack_output_target(out_path)?;
    let pid = std::process::id();
    let seq = next_temp_seq();
    let tmp_path = parent_canon.join(format!(".mtc-pack-{pid}-{seq}.tmp"));
    let guard = TempFileGuard::new(tmp_path.clone());

    let out_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|e| MtcError::new(ErrorCode::Io, format!("failed creating pack temp: {e}")))?;

    let mut hw = HashWriter::new(out_file, opts.limits.max_pack_bytes);
    hw.write_tracked(PACK_MAGIC)?;
    hw.write_tracked(&(total_entries as u64).to_le_bytes())?;

    // 1. Blobs (sorted strictly ascending by 32-byte digest; streamed in 64 KiB chunks!)
    for &bd in &blob_digests {
        write_blob_record(&mut hw, &canon, bd, &opts.limits)?;
    }

    // 2. Trees (sorted strictly ascending by (height, digest) — children before parents!)
    for &(_, td) in &ordered_trees {
        let raw = read_verified_tree_bytes(&canon, td, &opts.limits)?;
        write_memory_record(&mut hw, KIND_TREE, "", td, &raw)?;
    }

    // 3. Actions (sorted strictly ascending by 32-byte digest)
    for &ad in &action_digests {
        let raw = read_verified_action_bytes(&canon, ad, &opts.limits)?;
        write_memory_record(&mut hw, KIND_ACTION, "", ad, &raw)?;
    }

    // 4. Receipts (sorted strictly ascending by 32-byte action_digest)
    for &rd in &receipt_digests {
        let rec = cas.get_receipt_verified(&canon, rd, &opts.limits)?;
        let raw = encode_receipt_json(&rec);
        write_memory_record(&mut hw, KIND_RECEIPT, "", rd, &raw)?;
    }

    // 5. Pins (sorted strictly ascending by raw UTF-8 pin name)
    let mut sorted_pins = pins;
    sorted_pins.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
    for pin in &sorted_pins {
        let raw = encode_pin_json(pin);
        write_memory_record(&mut hw, KIND_PIN, &pin.name, pin.pin_sha256, &raw)?;
    }

    let (archive_bytes, archive_sha256, out_file) = hw.write_footer_and_finalize()?;
    out_file
        .sync_all()
        .map_err(|e| MtcError::new(ErrorCode::Io, format!("pack sync_all failed: {e}")))?;
    drop(out_file);

    // Re-verify the finished staged archive with Pass 1 before renaming so pack_cas never
    // publishes an archive that unpack_cas would reject.
    {
        let (mut staged_file, staged_len) = open_pack_file_safe(&tmp_path, &opts.limits)?;
        let verify_summary = run_pack_pass(
            &mut staged_file,
            staged_len,
            PassMode::VerifyOnly {
                dest_canon: None,
                overwrite_pins: false,
            },
            &opts.limits,
            false,
        )
        .map_err(|e| {
            if e.code == ErrorCode::PackCorrupt {
                MtcError::cas_corrupt(
                    "cas",
                    format!(
                        "source CAS failed MTCP1 archive integrity check: {}",
                        e.detail
                    ),
                )
            } else {
                e
            }
        })?;
        if verify_summary.archive_sha256 != archive_sha256
            || verify_summary.archive_bytes != archive_bytes
        {
            return Err(MtcError::cas_corrupt(
                "cas",
                "staged MTCP1 archive verification mismatch before publish",
            ));
        }
    }

    // Re-verify no concurrent GC ran while we packed.
    check_pack_source_unlocked(&canon, &opts.limits)?;
    if read_gc_epoch(&canon)? != epoch_before {
        return Err(MtcError::new(
            ErrorCode::CasLocked,
            "CAS gc.epoch changed during pack; concurrent GC detected",
        ));
    }

    fs::rename(&tmp_path, &target)
        .map_err(|e| MtcError::new(ErrorCode::Io, format!("pack atomic rename failed: {e}")))?;
    guard.disarm();
    fsync_dir_best_effort(&parent_canon);

    Ok(PackReport {
        entries: total_entries,
        blobs: blob_digests.len(),
        trees: ordered_trees.len(),
        actions: action_digests.len(),
        receipts: receipt_digests.len(),
        pins: sorted_pins.len(),
        archive_bytes,
        archive_sha256,
    })
}

/// Verifies (Pass 1) and optionally unpacks (Pass 2) a streaming `MTCP1` archive into `dest_cas`.
///
/// Memory bound: fixed `64 KiB` blob streaming buffer + single decoded metadata object (`<= 2 MiB`)
/// + per-object digest / 48-byte tree-aggregate tables bounded by `MAX_CAS_OBJECTS + MAX_PINS`.
///
/// Pass 1 verifies every record, canonical ordering including `(height, digest)` for trees, the
/// full cross-reference matrix, destination pin conflicts, footer `archive_sha256`, and exact EOF
/// before touching `dest_cas`. Pass 2 rewinds the already-opened file descriptor, re-verifies every
/// record kind, re-checks the full cross-reference matrix, commits children before parents under a
/// `CasWriterLease`, and asserts Pass 2's final `archive_sha256` equals Pass 1's `archive_sha256`.
pub fn unpack_cas(
    pack_path: &Path,
    dest_cas: Option<&CasStore>,
    opts: UnpackOptions,
) -> Result<UnpackReport, MtcError> {
    unpack_cas_inner(pack_path, dest_cas, opts, false)
}

/// Fault-injection variant (`mutants` feature): skips footer `archive_sha256` verification so tests
/// prove 1-bit footer tampering is caught.
#[cfg(feature = "mutants")]
#[doc(hidden)]
pub fn unpack_cas_mutant_skip_footer_hash(
    pack_path: &Path,
    dest_cas: Option<&CasStore>,
    opts: UnpackOptions,
) -> Result<UnpackReport, MtcError> {
    unpack_cas_inner(pack_path, dest_cas, opts, true)
}

fn unpack_cas_inner(
    pack_path: &Path,
    dest_cas: Option<&CasStore>,
    opts: UnpackOptions,
    skip_footer_hash: bool,
) -> Result<UnpackReport, MtcError> {
    verify_open_flags_self_test()?;
    if !opts.verify_only && dest_cas.is_none() {
        return Err(MtcError::new(
            ErrorCode::CliUsage,
            "unpack requires destination CAS unless --verify-only is set",
        ));
    }

    let (mut file, file_len) = open_pack_file_safe(pack_path, &opts.limits)?;

    // Acquire CasWriterLease before Pass 1 when writing so destination pin checks and Pass 2
    // commits cannot race with GC or concurrent pin writes.
    let lease_opt = if !opts.verify_only {
        let store = dest_cas.ok_or_else(|| {
            MtcError::new(ErrorCode::CliUsage, "missing destination CAS for unpack")
        })?;
        Some(CasWriterLease::acquire(store, &opts.limits)?)
    } else {
        None
    };

    // Pass 1: streaming verify without mutating destination CAS.
    let dest_check_canon = lease_opt.as_ref().map(|l| l.canon_root());
    let pass1 = run_pack_pass(
        &mut file,
        file_len,
        PassMode::VerifyOnly {
            dest_canon: dest_check_canon,
            overwrite_pins: opts.overwrite_pins,
        },
        &opts.limits,
        skip_footer_hash,
    )?;

    if opts.verify_only {
        return Ok(UnpackReport {
            verify_only: true,
            entries: pass1.entries,
            inserted: 0,
            existed: 0,
            archive_bytes: pass1.archive_bytes,
            archive_sha256: pass1.archive_sha256,
        });
    }

    // Pass 2: rewind ALREADY-OPENED fd, re-verify EVERY record kind + full cross-reference matrix
    // + final archive_sha256 == pass1.archive_sha256, committing children-before-parents.
    file.seek(SeekFrom::Start(0))
        .map_err(|e| MtcError::new(ErrorCode::Io, format!("pack rewind failed: {e}")))?;

    let store = dest_cas
        .ok_or_else(|| MtcError::new(ErrorCode::CliUsage, "missing destination CAS for unpack"))?;
    let lease = lease_opt
        .as_ref()
        .ok_or_else(|| MtcError::new(ErrorCode::Io, "missing writer lease during unpack pass 2"))?;
    let pass2 = run_pack_pass(
        &mut file,
        file_len,
        PassMode::Commit {
            store,
            lease,
            overwrite_pins: opts.overwrite_pins,
        },
        &opts.limits,
        skip_footer_hash,
    )?;

    if !skip_footer_hash && pass2.archive_sha256 != pass1.archive_sha256 {
        return Err(MtcError::new(
            ErrorCode::PackCorrupt,
            "pack archive_sha256 changed between Pass 1 verification and Pass 2 commit",
        ));
    }
    if pass2.entries != pass1.entries || pass2.archive_bytes != pass1.archive_bytes {
        return Err(MtcError::new(
            ErrorCode::PackCorrupt,
            "pack size or entry count changed between Pass 1 and Pass 2",
        ));
    }

    Ok(UnpackReport {
        verify_only: false,
        entries: pass2.entries,
        inserted: pass2.inserted,
        existed: pass2.existed,
        archive_bytes: pass2.archive_bytes,
        archive_sha256: pass2.archive_sha256,
    })
}

enum PassMode<'a> {
    VerifyOnly {
        dest_canon: Option<&'a Path>,
        overwrite_pins: bool,
    },
    Commit {
        store: &'a CasStore,
        lease: &'a CasWriterLease,
        overwrite_pins: bool,
    },
}

struct PassSummary {
    entries: usize,
    inserted: usize,
    existed: usize,
    archive_bytes: u64,
    archive_sha256: Digest,
}

struct HashReader<'a, R: Read> {
    inner: &'a mut R,
    hasher: Sha256,
    read_bytes: u64,
    max_bytes: u64,
}

impl<'a, R: Read> HashReader<'a, R> {
    fn new(inner: &'a mut R, max_bytes: u64) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            read_bytes: 0,
            max_bytes,
        }
    }

    fn read_exact_hashed(&mut self, buf: &mut [u8]) -> Result<(), MtcError> {
        let next = self.read_bytes.saturating_add(buf.len() as u64);
        if next > self.max_bytes {
            return Err(MtcError::new(
                ErrorCode::ResourceLimit,
                format!("pack archive exceeds MAX_PACK_BYTES ({})", self.max_bytes),
            ));
        }
        self.inner.read_exact(buf).map_err(|e| {
            if e.kind() == ErrorKind::UnexpectedEof {
                MtcError::new(ErrorCode::PackCorrupt, "unexpected EOF in MTCP1 archive")
            } else {
                MtcError::new(ErrorCode::Io, format!("pack read failed: {e}"))
            }
        })?;
        self.hasher.update(buf);
        self.read_bytes = next;
        Ok(())
    }

    fn read_exact_unhashed(&mut self, buf: &mut [u8]) -> Result<(), MtcError> {
        let next = self.read_bytes.saturating_add(buf.len() as u64);
        if next > self.max_bytes {
            return Err(MtcError::new(
                ErrorCode::ResourceLimit,
                format!("pack archive exceeds MAX_PACK_BYTES ({})", self.max_bytes),
            ));
        }
        self.inner.read_exact(buf).map_err(|e| {
            if e.kind() == ErrorKind::UnexpectedEof {
                MtcError::new(
                    ErrorCode::PackCorrupt,
                    "unexpected EOF reading MTCP1 footer digest",
                )
            } else {
                MtcError::new(ErrorCode::Io, format!("pack read failed: {e}"))
            }
        })?;
        self.read_bytes = next;
        Ok(())
    }

    fn check_eof(&mut self) -> Result<(), MtcError> {
        let mut probe = [0u8; 1];
        let n = self
            .inner
            .read(&mut probe)
            .map_err(|e| MtcError::new(ErrorCode::Io, format!("pack EOF check failed: {e}")))?;
        if n != 0 {
            return Err(MtcError::new(
                ErrorCode::PackCorrupt,
                "trailing bytes after MTCP1 footer",
            ));
        }
        Ok(())
    }
}

/// Adapter streaming exactly `remaining` bytes from `HashReader` while updating `rec_hasher` so
/// `CasWriterHandle::put_blob_from_reader` can stream blobs directly into CAS in 64 KiB chunks.
struct BlobRecordStream<'a, 'b, R: Read> {
    hr: &'a mut HashReader<'b, R>,
    rec_hasher: &'a mut Sha256,
    remaining: u64,
}

impl<R: Read> Read for BlobRecordStream<'_, '_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let want = (buf.len() as u64).min(self.remaining) as usize;
        let next = self.hr.read_bytes.saturating_add(want as u64);
        if next > self.hr.max_bytes {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "pack archive exceeded MAX_PACK_BYTES",
            ));
        }
        let n = self.hr.inner.read(&mut buf[..want])?;
        if n == 0 {
            return Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "unexpected EOF inside MTCP1 blob payload",
            ));
        }
        self.hr.hasher.update(&buf[..n]);
        self.hr.read_bytes = self.hr.read_bytes.saturating_add(n as u64);
        self.rec_hasher.update(&buf[..n]);
        self.remaining -= n as u64;
        Ok(n)
    }
}

fn run_pack_pass(
    file: &mut File,
    file_len: u64,
    mode: PassMode<'_>,
    limits: &ResourceLimits,
    skip_footer_hash: bool,
) -> Result<PassSummary, MtcError> {
    if file_len > limits.max_pack_bytes {
        return Err(MtcError::new(
            ErrorCode::ResourceLimit,
            format!(
                "pack file size {file_len} exceeds MAX_PACK_BYTES ({})",
                limits.max_pack_bytes
            ),
        ));
    }

    let mut hr = HashReader::new(file, limits.max_pack_bytes);
    let mut magic = [0u8; 8];
    hr.read_exact_hashed(&mut magic)?;
    if &magic != PACK_MAGIC {
        return Err(MtcError::new(
            ErrorCode::PackCorrupt,
            "invalid MTCP1 archive magic header",
        ));
    }
    let mut cnt_buf = [0u8; 8];
    hr.read_exact_hashed(&mut cnt_buf)?;
    let entry_count_u64 = u64::from_le_bytes(cnt_buf);
    let max_entries = limits.max_cas_objects.saturating_add(limits.max_pins) as u64;
    if entry_count_u64 > max_entries {
        return Err(MtcError::new(
            ErrorCode::ResourceLimit,
            format!("pack entry count {entry_count_u64} exceeds cap {max_entries}"),
        ));
    }
    let entry_count = usize::try_from(entry_count_u64)
        .map_err(|_| MtcError::new(ErrorCode::ResourceLimit, "pack entry count overflow"))?;

    let mut seen_blobs: BTreeMap<Digest, u64> = BTreeMap::new();
    let mut seen_trees: BTreeMap<Digest, TreeAggregate> = BTreeMap::new();
    let mut seen_actions: BTreeMap<Digest, Digest> = BTreeMap::new();
    let mut seen_receipts: BTreeSet<Digest> = BTreeSet::new();
    let mut seen_pins_folded: BTreeSet<String> = BTreeSet::new();

    let mut last_kind: u8 = 0;
    let mut prev_blob: Option<Digest> = None;
    let mut prev_tree: Option<(usize, Digest)> = None;
    let mut prev_action: Option<Digest> = None;
    let mut prev_receipt: Option<Digest> = None;
    let mut prev_pin: Option<String> = None;

    let mut inserted = 0usize;
    let mut existed = 0usize;

    for _ in 0..entry_count {
        let mut kind_buf = [0u8; 1];
        hr.read_exact_hashed(&mut kind_buf)?;
        let kind = kind_buf[0];
        if !(KIND_BLOB..=KIND_PIN).contains(&kind) {
            return Err(MtcError::new(
                ErrorCode::PackCorrupt,
                format!("unknown MTCP1 record kind {kind}"),
            ));
        }
        if kind < last_kind {
            return Err(MtcError::new(
                ErrorCode::PackCorrupt,
                format!("MTCP1 record kind {kind} out of canonical order after kind {last_kind}"),
            ));
        }
        last_kind = kind;

        let mut nlen_buf = [0u8; 2];
        hr.read_exact_hashed(&mut nlen_buf)?;
        let name_len = u16::from_le_bytes(nlen_buf) as usize;
        if kind != KIND_PIN && name_len != 0 {
            return Err(MtcError::new(
                ErrorCode::PackCorrupt,
                format!("non-empty record name ({name_len} B) forbidden for kind {kind}"),
            ));
        }
        if kind == KIND_PIN && (name_len == 0 || name_len > 128) {
            return Err(MtcError::new(
                ErrorCode::PackCorrupt,
                format!("invalid pin name length {name_len} in MTCP1 archive"),
            ));
        }
        let mut name_bytes = vec![0u8; name_len];
        if name_len > 0 {
            hr.read_exact_hashed(&mut name_bytes)?;
        }
        let name_str = std::str::from_utf8(&name_bytes)
            .map_err(|_| MtcError::new(ErrorCode::PackCorrupt, "non-UTF-8 record name in MTCP1"))?;

        let mut id_buf = [0u8; 32];
        hr.read_exact_hashed(&mut id_buf)?;
        let id_digest = Digest(id_buf);

        let mut plen_buf = [0u8; 8];
        hr.read_exact_hashed(&mut plen_buf)?;
        let payload_len = u64::from_le_bytes(plen_buf);

        // Enforce per-kind payload cap AND remaining MAX_PACK_BYTES upfront before reading.
        let kind_cap: u64 = match kind {
            KIND_BLOB => limits.max_file_bytes,
            KIND_TREE => limits.max_tree_bytes as u64,
            KIND_ACTION => limits.max_action_bytes as u64,
            KIND_RECEIPT => limits.max_receipt_bytes as u64,
            KIND_PIN => limits.max_pin_bytes as u64,
            _ => 0,
        };
        if payload_len > kind_cap {
            return Err(MtcError::new(
                ErrorCode::ResourceLimit,
                format!("MTCP1 kind {kind} payload {payload_len} exceeds cap {kind_cap}"),
            ));
        }
        if hr.read_bytes.saturating_add(payload_len).saturating_add(32) > limits.max_pack_bytes {
            return Err(MtcError::new(
                ErrorCode::ResourceLimit,
                format!(
                    "MTCP1 record would exceed MAX_PACK_BYTES ({})",
                    limits.max_pack_bytes
                ),
            ));
        }

        let mut rec_hasher = Sha256::new();
        rec_hasher.update(PACK_RECORD_TAG);
        rec_hasher.update(&kind_buf);
        rec_hasher.update(&nlen_buf);
        rec_hasher.update(&name_bytes);
        rec_hasher.update(&id_buf);
        rec_hasher.update(&plen_buf);

        match kind {
            KIND_BLOB => {
                if let Some(p) = prev_blob {
                    if p >= id_digest {
                        return Err(MtcError::new(
                            ErrorCode::PackCorrupt,
                            "MTCP1 blob records are not strictly ascending by digest",
                        ));
                    }
                }
                prev_blob = Some(id_digest);

                match &mode {
                    PassMode::VerifyOnly { .. } => {
                        let mut blob_hasher = Sha256::new();
                        blob_hasher.update(TAG_BLOB);
                        blob_hasher.update(&payload_len.to_le_bytes());
                        let mut rem = payload_len;
                        let mut buf = [0u8; 64 * 1024];
                        while rem > 0 {
                            let step = (buf.len() as u64).min(rem) as usize;
                            hr.read_exact_hashed(&mut buf[..step])?;
                            rec_hasher.update(&buf[..step]);
                            blob_hasher.update(&buf[..step]);
                            rem -= step as u64;
                        }
                        let obs = blob_hasher.finalize();
                        if obs != id_digest {
                            return Err(MtcError::new(
                                ErrorCode::PackCorrupt,
                                format!(
                                    "MTCP1 blob digest mismatch: expected {}, observed {}",
                                    id_digest.to_hex(),
                                    obs.to_hex()
                                ),
                            ));
                        }
                    }
                    PassMode::Commit { store, lease, .. } => {
                        let writer = store.writer(lease);
                        let mut stream = BlobRecordStream {
                            hr: &mut hr,
                            rec_hasher: &mut rec_hasher,
                            remaining: payload_len,
                        };
                        let st = writer.put_blob_from_reader(
                            id_digest,
                            &mut stream,
                            payload_len,
                            limits,
                        )?;
                        if stream.remaining != 0 {
                            return Err(MtcError::new(
                                ErrorCode::PackCorrupt,
                                "unconsumed bytes in MTCP1 blob record",
                            ));
                        }
                        match st {
                            PutStatus::Inserted => inserted += 1,
                            PutStatus::Existed => existed += 1,
                        }
                    }
                }
                seen_blobs.insert(id_digest, payload_len);
            }

            KIND_TREE => {
                let payload = read_bounded_record_payload(&mut hr, &mut rec_hasher, payload_len)?;
                let obs = Sha256::digest(&payload);
                if obs != id_digest {
                    return Err(MtcError::new(
                        ErrorCode::PackCorrupt,
                        format!("MTCP1 tree digest mismatch for {}", id_digest.to_hex()),
                    ));
                }
                let entries = decode_tree_strict(&payload, limits).map_err(|e| {
                    MtcError::new(
                        ErrorCode::PackCorrupt,
                        format!("invalid MTCP1 tree {}: {}", id_digest.to_hex(), e.detail),
                    )
                })?;

                let mut max_child_height: Option<usize> = None;
                let mut leaf_count: u64 = 0;
                let mut total_bytes: u64 = 0;
                let mut ps_hasher = Sha256::new();
                ps_hasher.update(PATHSET_TAG);
                ps_hasher.update(&(entries.len() as u32).to_le_bytes());

                for e in &entries {
                    ps_hasher.update(&(e.name.len() as u32).to_le_bytes());
                    ps_hasher.update(e.name.as_bytes());
                    match e.mode_tag {
                        ModeTag::Directory => {
                            let child_agg = seen_trees.get(&e.child_digest).ok_or_else(|| {
                                MtcError::new(
                                    ErrorCode::PackCorrupt,
                                    format!(
                                        "MTCP1 tree {} references unseen or out-of-order child tree {}",
                                        id_digest.to_hex(),
                                        e.child_digest.to_hex()
                                    ),
                                )
                            })?;
                            if child_agg.leaf_count == 0 {
                                return Err(MtcError::new(
                                    ErrorCode::PackCorrupt,
                                    format!(
                                        "MTCP1 non-root child tree {} must not be empty",
                                        e.child_digest.to_hex()
                                    ),
                                ));
                            }
                            max_child_height = Some(
                                max_child_height
                                    .map_or(child_agg.height, |h| h.max(child_agg.height)),
                            );
                            leaf_count =
                                leaf_count
                                    .checked_add(child_agg.leaf_count)
                                    .ok_or_else(|| {
                                        MtcError::new(
                                            ErrorCode::ResourceLimit,
                                            "tree leaf_count overflow in MTCP1",
                                        )
                                    })?;
                            total_bytes = total_bytes
                                .checked_add(child_agg.total_bytes)
                                .ok_or_else(|| {
                                    MtcError::new(
                                        ErrorCode::ResourceLimit,
                                        "tree total_bytes overflow in MTCP1",
                                    )
                                })?;
                            ps_hasher.update(&[1u8]);
                            ps_hasher.update(child_agg.path_set_digest.as_bytes());
                        }
                        ModeTag::RegularFile | ModeTag::ExecutableFile => {
                            let &blen = seen_blobs.get(&e.child_digest).ok_or_else(|| {
                                MtcError::new(
                                    ErrorCode::PackCorrupt,
                                    format!(
                                        "MTCP1 tree {} references missing blob {}",
                                        id_digest.to_hex(),
                                        e.child_digest.to_hex()
                                    ),
                                )
                            })?;
                            leaf_count = leaf_count.checked_add(1).ok_or_else(|| {
                                MtcError::new(
                                    ErrorCode::ResourceLimit,
                                    "tree leaf_count overflow in MTCP1",
                                )
                            })?;
                            total_bytes = total_bytes.checked_add(blen).ok_or_else(|| {
                                MtcError::new(
                                    ErrorCode::ResourceLimit,
                                    "tree total_bytes overflow in MTCP1",
                                )
                            })?;
                            ps_hasher.update(&[0u8]);
                        }
                    }
                }

                let height = match max_child_height {
                    None => 0,
                    Some(h) => h.saturating_add(1),
                };
                if height >= limits.max_path_depth {
                    return Err(MtcError::new(
                        ErrorCode::PackCorrupt,
                        format!(
                            "MTCP1 tree {} height {height} exceeds MAX_PATH_DEPTH ({})",
                            id_digest.to_hex(),
                            limits.max_path_depth
                        ),
                    ));
                }
                let key = (height, id_digest);
                if let Some(prev) = prev_tree {
                    if prev >= key {
                        return Err(MtcError::new(
                            ErrorCode::PackCorrupt,
                            "MTCP1 tree records are not strictly ascending by (height, digest)",
                        ));
                    }
                }
                prev_tree = Some(key);

                if let PassMode::Commit { store, lease, .. } = &mode {
                    let writer = store.writer(lease);
                    match writer.put_tree(id_digest, &payload, limits)? {
                        PutStatus::Inserted => inserted += 1,
                        PutStatus::Existed => existed += 1,
                    }
                }
                seen_trees.insert(
                    id_digest,
                    TreeAggregate {
                        height,
                        leaf_count,
                        total_bytes,
                        path_set_digest: ps_hasher.finalize(),
                    },
                );
            }

            KIND_ACTION => {
                if let Some(p) = prev_action {
                    if p >= id_digest {
                        return Err(MtcError::new(
                            ErrorCode::PackCorrupt,
                            "MTCP1 action records are not strictly ascending by digest",
                        ));
                    }
                }
                prev_action = Some(id_digest);

                let payload = read_bounded_record_payload(&mut hr, &mut rec_hasher, payload_len)?;
                let obs = Sha256::digest(&payload);
                if obs != id_digest {
                    return Err(MtcError::new(
                        ErrorCode::PackCorrupt,
                        format!("MTCP1 action digest mismatch for {}", id_digest.to_hex()),
                    ));
                }
                let decoded = decode_action_strict(&payload, limits).map_err(|e| {
                    MtcError::new(
                        ErrorCode::PackCorrupt,
                        format!("invalid MTCP1 action {}: {}", id_digest.to_hex(), e.detail),
                    )
                })?;
                let expected_paths_digest =
                    compute_declared_paths_digest(&decoded.declared_output_paths, limits)?;

                if let PassMode::Commit { store, lease, .. } = &mode {
                    let writer = store.writer(lease);
                    match writer.put_action(id_digest, &payload, limits)? {
                        PutStatus::Inserted => inserted += 1,
                        PutStatus::Existed => existed += 1,
                    }
                }
                seen_actions.insert(id_digest, expected_paths_digest);
            }

            KIND_RECEIPT => {
                if let Some(p) = prev_receipt {
                    if p >= id_digest {
                        return Err(MtcError::new(
                            ErrorCode::PackCorrupt,
                            "MTCP1 receipt records are not strictly ascending by digest",
                        ));
                    }
                }
                prev_receipt = Some(id_digest);

                let payload = read_bounded_record_payload(&mut hr, &mut rec_hasher, payload_len)?;
                let receipt = decode_receipt_strict(id_digest, &payload, limits).map_err(|e| {
                    MtcError::new(
                        ErrorCode::PackCorrupt,
                        format!("invalid MTCP1 receipt {}: {}", id_digest.to_hex(), e.detail),
                    )
                })?;

                let &expected_ps = seen_actions.get(&receipt.action_digest).ok_or_else(|| {
                    MtcError::new(
                        ErrorCode::PackCorrupt,
                        format!(
                            "MTCP1 receipt {} references missing action",
                            receipt.action_digest.to_hex()
                        ),
                    )
                })?;
                let &tree_agg = seen_trees.get(&receipt.output_tree_digest).ok_or_else(|| {
                    MtcError::new(
                        ErrorCode::PackCorrupt,
                        format!(
                            "MTCP1 receipt {} references missing output tree {}",
                            receipt.action_digest.to_hex(),
                            receipt.output_tree_digest.to_hex()
                        ),
                    )
                })?;

                if tree_agg.leaf_count != receipt.output_file_count
                    || tree_agg.total_bytes != receipt.output_total_bytes
                    || tree_agg.path_set_digest != expected_ps
                {
                    return Err(MtcError::new(
                        ErrorCode::PackCorrupt,
                        format!(
                            "MTCP1 receipt {} output tree count/bytes/path-set binding mismatch",
                            receipt.action_digest.to_hex()
                        ),
                    ));
                }

                if let PassMode::Commit { store, lease, .. } = &mode {
                    let writer = store.writer(lease);
                    match writer.put_receipt(&receipt, limits)? {
                        PutStatus::Inserted => inserted += 1,
                        PutStatus::Existed => existed += 1,
                    }
                }
                seen_receipts.insert(receipt.action_digest);
            }

            KIND_PIN => {
                if !is_valid_pin_name(name_str) {
                    return Err(MtcError::new(
                        ErrorCode::PackCorrupt,
                        format!("invalid pin name {name_str:?} in MTCP1 archive"),
                    ));
                }
                if let Some(prev) = &prev_pin {
                    if prev.as_bytes() >= name_str.as_bytes() {
                        return Err(MtcError::new(
                            ErrorCode::PackCorrupt,
                            "MTCP1 pin records are not strictly ascending by name",
                        ));
                    }
                }
                prev_pin = Some(name_str.to_owned());
                if !seen_pins_folded.insert(name_str.to_ascii_lowercase()) {
                    return Err(MtcError::new(
                        ErrorCode::PackCorrupt,
                        format!("case-fold pin name collision in MTCP1 archive: {name_str:?}"),
                    ));
                }

                let payload = read_bounded_record_payload(&mut hr, &mut rec_hasher, payload_len)?;
                let pin = decode_pin_strict(name_str, &payload, limits).map_err(|e| {
                    MtcError::new(
                        ErrorCode::PackCorrupt,
                        format!("invalid MTCP1 pin {name_str:?}: {}", e.detail),
                    )
                })?;
                if pin.pin_sha256 != id_digest {
                    return Err(MtcError::new(
                        ErrorCode::PackCorrupt,
                        format!("MTCP1 pin {name_str:?} id_digest != pin_sha256"),
                    ));
                }
                for act in &pin.action_digests {
                    if !seen_actions.contains_key(act) || !seen_receipts.contains(act) {
                        return Err(MtcError::new(
                            ErrorCode::PackCorrupt,
                            format!(
                                "MTCP1 pin {name_str:?} references missing action/receipt {}",
                                act.to_hex()
                            ),
                        ));
                    }
                }

                match &mode {
                    PassMode::VerifyOnly {
                        dest_canon: Some(canon),
                        overwrite_pins,
                    } => {
                        check_destination_pin_conflict(canon, &pin, *overwrite_pins, limits)?;
                    }
                    PassMode::VerifyOnly {
                        dest_canon: None, ..
                    } => {}
                    PassMode::Commit {
                        lease,
                        overwrite_pins,
                        ..
                    } => match write_pin_under_lease(lease, &pin, *overwrite_pins, limits)? {
                        PutStatus::Inserted => inserted += 1,
                        PutStatus::Existed => existed += 1,
                    },
                }
            }
            _ => unreachable!(),
        }

        // Verify per-record SHA-256 footer.
        let mut rsha_buf = [0u8; 32];
        hr.read_exact_hashed(&mut rsha_buf)?;
        let expected_rsha = rec_hasher.finalize();
        if Digest(rsha_buf) != expected_rsha {
            return Err(MtcError::new(
                ErrorCode::PackCorrupt,
                format!(
                    "MTCP1 record_sha256 mismatch for kind {kind} ({})",
                    id_digest.to_hex()
                ),
            ));
        }
    }

    // Verify footer tag + running archive_sha256 + exact EOF.
    let mut ftag = [0u8; 10];
    hr.read_exact_hashed(&mut ftag)?;
    if &ftag != PACK_FOOTER_TAG {
        return Err(MtcError::new(
            ErrorCode::PackCorrupt,
            "missing or invalid MTCP1:END\\0 footer tag",
        ));
    }
    let computed_archive = hr.hasher.clone().finalize();
    let mut fsha_buf = [0u8; 32];
    hr.read_exact_unhashed(&mut fsha_buf)?;
    let footer_digest = Digest(fsha_buf);
    if !skip_footer_hash && footer_digest != computed_archive {
        return Err(MtcError::new(
            ErrorCode::PackCorrupt,
            format!(
                "MTCP1 archive_sha256 mismatch: expected {}, observed {}",
                computed_archive.to_hex(),
                footer_digest.to_hex()
            ),
        ));
    }
    hr.check_eof()?;

    Ok(PassSummary {
        entries: entry_count,
        inserted,
        existed,
        archive_bytes: hr.read_bytes,
        archive_sha256: footer_digest,
    })
}

fn read_bounded_record_payload<R: Read>(
    hr: &mut HashReader<'_, R>,
    rec_hasher: &mut Sha256,
    payload_len: u64,
) -> Result<Vec<u8>, MtcError> {
    let len = usize::try_from(payload_len)
        .map_err(|_| MtcError::new(ErrorCode::ResourceLimit, "record payload length overflow"))?;
    let mut buf = vec![0u8; len];
    if len > 0 {
        hr.read_exact_hashed(&mut buf)?;
        rec_hasher.update(&buf);
    }
    Ok(buf)
}

enum PathTrieNode {
    File,
    Dir(BTreeMap<String, PathTrieNode>),
}

/// Computes the exact same hierarchical bottom-up `MTCP1:pathset\0` digest over declared output
/// relative paths as Pass 1 / Pass 2 compute over `.tree` records.
fn compute_declared_paths_digest(
    paths: &[String],
    limits: &ResourceLimits,
) -> Result<Digest, MtcError> {
    let mut root: BTreeMap<String, PathTrieNode> = BTreeMap::new();
    for p in paths {
        let rel = RelPath::parse_with_limits(p, limits).map_err(|_| {
            MtcError::new(
                ErrorCode::PackCorrupt,
                format!("invalid declared output path {p:?} in packed action"),
            )
        })?;
        let parts: Vec<&str> = rel.components().collect();
        let mut cursor = &mut root;
        for &part in &parts[..parts.len() - 1] {
            let entry = cursor
                .entry(part.to_owned())
                .or_insert_with(|| PathTrieNode::Dir(BTreeMap::new()));
            match entry {
                PathTrieNode::Dir(sub) => cursor = sub,
                PathTrieNode::File => {
                    return Err(MtcError::new(
                        ErrorCode::PackCorrupt,
                        format!("file/directory path conflict at {part:?} in packed action"),
                    ));
                }
            }
        }
        let leaf = parts[parts.len() - 1];
        if cursor.contains_key(leaf) {
            return Err(MtcError::new(
                ErrorCode::PackCorrupt,
                format!("duplicate/conflicting output path {p:?} in packed action"),
            ));
        }
        cursor.insert(leaf.to_owned(), PathTrieNode::File);
    }
    Ok(hash_path_trie_iterative(&root))
}

fn hash_path_trie_iterative(root: &BTreeMap<String, PathTrieNode>) -> Digest {
    struct Frame<'a> {
        node: &'a BTreeMap<String, PathTrieNode>,
        keys: Vec<&'a str>,
        idx: usize,
        hasher: Sha256,
    }
    fn make_frame(node: &BTreeMap<String, PathTrieNode>) -> Frame<'_> {
        let mut hasher = Sha256::new();
        hasher.update(PATHSET_TAG);
        hasher.update(&(node.len() as u32).to_le_bytes());
        Frame {
            node,
            keys: node.keys().map(String::as_str).collect(),
            idx: 0,
            hasher,
        }
    }

    let mut stack = vec![make_frame(root)];
    let mut last = Digest([0u8; 32]);
    while let Some(frame) = stack.last_mut() {
        if frame.idx < frame.keys.len() {
            let key = frame.keys[frame.idx];
            frame.idx += 1;
            frame.hasher.update(&(key.len() as u32).to_le_bytes());
            frame.hasher.update(key.as_bytes());
            match frame.node.get(key) {
                Some(PathTrieNode::File) => {
                    frame.hasher.update(&[0u8]);
                }
                Some(PathTrieNode::Dir(sub)) => {
                    frame.hasher.update(&[1u8]);
                    stack.push(make_frame(sub));
                }
                None => {}
            }
        } else {
            let done = stack.pop().expect("non-empty frame stack");
            let d = done.hasher.finalize();
            if let Some(parent) = stack.last_mut() {
                parent.hasher.update(d.as_bytes());
            } else {
                last = d;
            }
        }
    }
    last
}

fn check_destination_pin_conflict(
    canon: &Path,
    pin: &PinRecord,
    overwrite_pins: bool,
    limits: &ResourceLimits,
) -> Result<(), MtcError> {
    let existing_pins = load_all_pins_verified(canon, limits)?;
    let folded = pin.name.to_ascii_lowercase();
    for ex in &existing_pins {
        if ex.name == pin.name {
            if ex.pin_sha256 != pin.pin_sha256 && !overwrite_pins {
                return Err(MtcError::new(
                    ErrorCode::PackCorrupt,
                    format!(
                        "pin conflict (pack archive is intact): destination CAS already contains pin {:?} with differing digest {} (archive has {}); pass --overwrite-pins to replace",
                        pin.name,
                        ex.pin_sha256.to_hex(),
                        pin.pin_sha256.to_hex()
                    ),
                ));
            }
            return Ok(());
        } else if ex.name.to_ascii_lowercase() == folded {
            return Err(MtcError::new(
                ErrorCode::InvalidPinName,
                format!(
                    "pin name {:?} collides case-insensitively with existing destination pin {:?}",
                    pin.name, ex.name
                ),
            ));
        }
    }
    if existing_pins.len() >= limits.max_pins {
        return Err(MtcError::new(
            ErrorCode::ResourceLimit,
            format!(
                "destination CAS pin count would exceed MAX_PINS ({})",
                limits.max_pins
            ),
        ));
    }
    Ok(())
}

fn open_pack_file_safe(path: &Path, limits: &ResourceLimits) -> Result<(File, u64), MtcError> {
    let lmeta = fs::symlink_metadata(path).map_err(|e| {
        MtcError::new(
            ErrorCode::Io,
            format!("failed to stat pack file {}: {e}", path.display()),
        )
    })?;
    if lmeta.file_type().is_symlink() {
        return Err(MtcError::new(
            ErrorCode::SymlinkForbidden,
            format!("pack input {} must not be a symlink", path.display()),
        ));
    }
    if !lmeta.file_type().is_file() {
        return Err(MtcError::new(
            ErrorCode::SpecialFileForbidden,
            format!("pack input {} is not a regular file", path.display()),
        ));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)
        .map_err(|e| {
            #[cfg(target_os = "linux")]
            const ELOOP: i32 = 40;
            #[cfg(target_os = "macos")]
            const ELOOP: i32 = 62;
            if e.raw_os_error() == Some(ELOOP) {
                MtcError::new(
                    ErrorCode::SymlinkForbidden,
                    format!("kernel refused symlink at pack input {}", path.display()),
                )
            } else {
                MtcError::new(
                    ErrorCode::Io,
                    format!("failed opening pack input {}: {e}", path.display()),
                )
            }
        })?;
    let fmeta = file
        .metadata()
        .map_err(|e| MtcError::new(ErrorCode::Io, format!("pack fstat failed: {e}")))?;
    if !fmeta.file_type().is_file() || fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() {
        return Err(MtcError::new(
            ErrorCode::SpecialFileForbidden,
            format!(
                "pack input {} changed type or identity during open",
                path.display()
            ),
        ));
    }
    let len = fmeta.len();
    if len > limits.max_pack_bytes {
        return Err(MtcError::new(
            ErrorCode::ResourceLimit,
            format!(
                "pack input {} length {len} exceeds MAX_PACK_BYTES ({})",
                path.display(),
                limits.max_pack_bytes
            ),
        ));
    }
    Ok((file, len))
}

fn check_pack_source_unlocked(canon: &Path, limits: &ResourceLimits) -> Result<(), MtcError> {
    match inspect_lock_file(canon, &["journal", "gc.lock"], limits)? {
        LockFileState::Absent => {}
        LockFileState::Valid {
            record,
            liveness: LockLiveness::Live | LockLiveness::Unknown,
            ..
        } => {
            return Err(MtcError::new(
                ErrorCode::CasLocked,
                format!(
                    "cannot pack while GC lock for pid {} is active/unknown",
                    record.pid
                ),
            ));
        }
        LockFileState::Valid {
            record,
            liveness: LockLiveness::Dead,
            ..
        } => {
            return Err(MtcError::new(
                ErrorCode::CasLocked,
                format!(
                    "cannot pack while stale dead GC lock from pid {} exists; run gc --recover-journal first",
                    record.pid
                ),
            ));
        }
        LockFileState::Corrupt { detail, .. } => {
            return Err(MtcError::cas_corrupt(
                "journal/gc.lock",
                format!("corrupt GC lock: {detail}"),
            ));
        }
    }
    if !matches!(
        inspect_lock_file(canon, &["journal", "gc.lock.reclaim"], limits)?,
        LockFileState::Absent
    ) {
        return Err(MtcError::new(
            ErrorCode::CasLocked,
            "cannot pack while journal/gc.lock.reclaim exists",
        ));
    }
    if check_regular_exists_no_symlink(&canon.join("journal").join("gc.journal"))? {
        return Err(MtcError::new(
            ErrorCode::JournalCorrupt,
            "cannot pack while pending journal/gc.journal exists; run gc --recover-journal first",
        ));
    }
    Ok(())
}

type FullCasSets = (
    BTreeSet<Digest>,
    BTreeSet<Digest>,
    BTreeSet<Digest>,
    BTreeSet<Digest>,
    Vec<PinRecord>,
);

fn collect_full_cas_for_pack(
    cas: &CasStore,
    canon: &Path,
    limits: &ResourceLimits,
) -> Result<FullCasSets, MtcError> {
    let mut blobs = BTreeSet::new();
    let mut trees = BTreeSet::new();
    let mut actions = BTreeSet::new();
    let mut receipts = BTreeSet::new();

    for area in ["actions", "objects"] {
        let base = canon.join(area).join("sha256");
        if !base.exists() {
            continue;
        }
        let mut stack = vec![base];
        while let Some(dir) = stack.pop() {
            let mut entries = Vec::new();
            for e in fs::read_dir(&dir)
                .map_err(|e| MtcError::new(ErrorCode::Io, format!("read_dir failed: {e}")))?
            {
                entries.push(
                    e.map_err(|e| MtcError::new(ErrorCode::Io, format!("read_dir: {e}")))?
                        .path(),
                );
            }
            entries.sort();
            for p in entries {
                let m = fs::symlink_metadata(&p)
                    .map_err(|e| MtcError::new(ErrorCode::Io, format!("lstat failed: {e}")))?;
                if m.file_type().is_symlink() {
                    return Err(MtcError::new(
                        ErrorCode::SymlinkForbidden,
                        format!("symlink forbidden in CAS: {}", p.display()),
                    ));
                }
                if m.file_type().is_dir() {
                    stack.push(p);
                } else if m.file_type().is_file() {
                    let rel = p
                        .strip_prefix(canon)
                        .unwrap_or(&p)
                        .to_str()
                        .ok_or_else(|| MtcError::cas_corrupt("cas", "non-UTF-8 filename in CAS"))?;
                    let Some((a, d, ext)) = parse_canonical_cas_rel_path(rel) else {
                        return Err(MtcError::cas_corrupt(
                            rel,
                            "malformed sharded CAS path encountered during pack",
                        ));
                    };
                    match (a, ext) {
                        ("actions", "receipt") => {
                            receipts.insert(d);
                        }
                        ("objects", "action") => {
                            actions.insert(d);
                        }
                        ("objects", "tree") => {
                            trees.insert(d);
                        }
                        ("objects", "blob") => {
                            blobs.insert(d);
                        }
                        _ => {
                            return Err(MtcError::cas_corrupt(
                                rel,
                                "unexpected object kind during pack",
                            ));
                        }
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

    // Verify receipts reference present actions & trees before emitting.
    for &rd in &receipts {
        let rec = cas.get_receipt_verified(canon, rd, limits)?;
        if !actions.contains(&rec.action_digest) || !trees.contains(&rec.output_tree_digest) {
            return Err(MtcError::cas_corrupt(
                format!("receipt:{}", rd.to_hex()),
                "receipt references missing action or output tree during pack",
            ));
        }
    }

    let pins = load_all_pins_verified(canon, limits)?;
    for p in &pins {
        for act in &p.action_digests {
            if !actions.contains(act) || !receipts.contains(act) {
                return Err(MtcError::cas_corrupt(
                    format!("pin:{}", p.name),
                    format!("pin references missing action/receipt {}", act.to_hex()),
                ));
            }
        }
    }

    Ok((blobs, trees, actions, receipts, pins))
}

/// Computes exact bottom-up height for every tree in `tree_digests` (`0` for leaf-only trees,
/// `1 + max(height(child_tree))` for directory trees), rejecting missing child trees, missing
/// referenced blobs, tree/blob type confusion, cycles, and depths `>= max_path_depth`, and returns
/// trees sorted strictly ascending by `(height, digest)`.
fn compute_bottom_up_tree_order(
    cas: &CasStore,
    canon: &Path,
    tree_digests: &BTreeSet<Digest>,
    blob_digests: &BTreeSet<Digest>,
    limits: &ResourceLimits,
) -> Result<Vec<(usize, Digest)>, MtcError> {
    let mut children: BTreeMap<Digest, Vec<Digest>> = BTreeMap::new();
    for &td in tree_digests {
        let entries: Vec<TreeEntry> = cas.get_tree_verified(canon, td, limits)?;
        let mut dir_kids = Vec::new();
        for e in entries {
            match e.mode_tag {
                ModeTag::Directory => {
                    if blob_digests.contains(&e.child_digest) {
                        return Err(MtcError::cas_corrupt(
                            format!("tree:{}", td.to_hex()),
                            format!(
                                "directory entry {:?} references a .blob object {} during pack",
                                e.name,
                                e.child_digest.to_hex()
                            ),
                        ));
                    }
                    if !tree_digests.contains(&e.child_digest) {
                        return Err(MtcError::cas_corrupt(
                            format!("tree:{}", td.to_hex()),
                            format!(
                                "tree references missing child tree {} during pack",
                                e.child_digest.to_hex()
                            ),
                        ));
                    }
                    dir_kids.push(e.child_digest);
                }
                ModeTag::RegularFile | ModeTag::ExecutableFile => {
                    if tree_digests.contains(&e.child_digest) {
                        return Err(MtcError::cas_corrupt(
                            format!("tree:{}", td.to_hex()),
                            format!(
                                "file entry {:?} references a .tree object {} during pack",
                                e.name,
                                e.child_digest.to_hex()
                            ),
                        ));
                    }
                    if !blob_digests.contains(&e.child_digest) {
                        return Err(MtcError::cas_corrupt(
                            format!("tree:{}", td.to_hex()),
                            format!(
                                "tree references missing blob {} during pack",
                                e.child_digest.to_hex()
                            ),
                        ));
                    }
                }
            }
        }
        children.insert(td, dir_kids);
    }

    // Iterative 3-color DFS post-order height computation (cycle-safe!).
    let mut heights: BTreeMap<Digest, usize> = BTreeMap::new();
    let mut in_progress: BTreeSet<Digest> = BTreeSet::new();

    for &root in tree_digests {
        if heights.contains_key(&root) {
            continue;
        }
        let mut stack: Vec<(Digest, usize)> = vec![(root, 0)];
        in_progress.insert(root);
        while let Some((u, idx)) = stack.last_mut() {
            let u_d = *u;
            let kids = &children[&u_d];
            if *idx < kids.len() {
                let v = kids[*idx];
                *idx += 1;
                if heights.contains_key(&v) {
                    continue;
                }
                if in_progress.contains(&v) {
                    return Err(MtcError::cas_corrupt(
                        format!("tree:{}", u_d.to_hex()),
                        "cyclic .tree reference detected during pack",
                    ));
                }
                if stack.len() >= limits.max_path_depth {
                    return Err(MtcError::cas_corrupt(
                        format!("tree:{}", u_d.to_hex()),
                        format!(
                            "tree depth exceeds MAX_PATH_DEPTH ({}) during pack",
                            limits.max_path_depth
                        ),
                    ));
                }
                in_progress.insert(v);
                stack.push((v, 0));
            } else {
                let mut h = 0usize;
                if !kids.is_empty() {
                    let max_k = kids.iter().map(|k| heights[k]).max().unwrap_or(0);
                    h = max_k.saturating_add(1);
                }
                if h >= limits.max_path_depth {
                    return Err(MtcError::cas_corrupt(
                        format!("tree:{}", u_d.to_hex()),
                        "tree height exceeds MAX_PATH_DEPTH during pack",
                    ));
                }
                heights.insert(u_d, h);
                in_progress.remove(&u_d);
                stack.pop();
            }
        }
    }

    let mut ordered: Vec<(usize, Digest)> = heights.into_iter().map(|(d, h)| (h, d)).collect();
    ordered.sort();
    Ok(ordered)
}

fn write_blob_record<W: Write>(
    hw: &mut HashWriter<W>,
    canon: &Path,
    digest: Digest,
    limits: &ResourceLimits,
) -> Result<(), MtcError> {
    let hex = digest.to_hex();
    let fname = format!("{hex}.blob");
    let (file, fmeta) = open_regular_components_checked(
        canon,
        &["objects", "sha256", &hex[0..2], &hex[2..4], &fname],
        ErrorCode::CasCorrupt,
    )?;
    let len = fmeta.len();
    if len > limits.max_file_bytes {
        return Err(MtcError::cas_corrupt(
            format!("blob:{hex}"),
            format!("blob size {len} exceeds MAX_FILE_BYTES"),
        ));
    }

    let hdr_kind = [KIND_BLOB];
    let hdr_nlen = 0u16.to_le_bytes();
    let hdr_plen = len.to_le_bytes();

    hw.write_tracked(&hdr_kind)?;
    hw.write_tracked(&hdr_nlen)?;
    hw.write_tracked(digest.as_bytes())?;
    hw.write_tracked(&hdr_plen)?;

    let mut rec_hasher = Sha256::new();
    rec_hasher.update(PACK_RECORD_TAG);
    rec_hasher.update(&hdr_kind);
    rec_hasher.update(&hdr_nlen);
    rec_hasher.update(digest.as_bytes());
    rec_hasher.update(&hdr_plen);

    let mut blob_hasher = Sha256::new();
    blob_hasher.update(TAG_BLOB);
    blob_hasher.update(&hdr_plen);

    let mut buf = [0u8; 64 * 1024];
    let mut read_total: u64 = 0;
    let mut limited = file.take(limits.max_file_bytes.saturating_add(1));
    loop {
        let n = limited
            .read(&mut buf)
            .map_err(|e| MtcError::new(ErrorCode::Io, format!("pack blob read failed: {e}")))?;
        if n == 0 {
            break;
        }
        read_total = read_total.saturating_add(n as u64);
        if read_total > len {
            return Err(MtcError::cas_corrupt(
                format!("blob:{hex}"),
                "blob length changed during pack",
            ));
        }
        hw.write_tracked(&buf[..n])?;
        rec_hasher.update(&buf[..n]);
        blob_hasher.update(&buf[..n]);
    }
    if read_total != len {
        return Err(MtcError::cas_corrupt(
            format!("blob:{hex}"),
            "blob truncated during pack",
        ));
    }
    let obs = blob_hasher.finalize();
    if obs != digest {
        return Err(MtcError::cas_corrupt(
            format!("blob:{hex}"),
            format!(
                "blob digest mismatch during pack: expected {hex}, observed {}",
                obs.to_hex()
            ),
        ));
    }
    let rec_sha = rec_hasher.finalize();
    hw.write_tracked(rec_sha.as_bytes())?;
    Ok(())
}

fn write_memory_record<W: Write>(
    hw: &mut HashWriter<W>,
    kind: u8,
    name: &str,
    id_digest: Digest,
    payload: &[u8],
) -> Result<(), MtcError> {
    let nlen = u16::try_from(name.len())
        .map_err(|_| MtcError::new(ErrorCode::ResourceLimit, "record name exceeds u16"))?;
    let hdr_kind = [kind];
    let hdr_nlen = nlen.to_le_bytes();
    let hdr_plen = (payload.len() as u64).to_le_bytes();

    hw.write_tracked(&hdr_kind)?;
    hw.write_tracked(&hdr_nlen)?;
    if !name.is_empty() {
        hw.write_tracked(name.as_bytes())?;
    }
    hw.write_tracked(id_digest.as_bytes())?;
    hw.write_tracked(&hdr_plen)?;
    if !payload.is_empty() {
        hw.write_tracked(payload)?;
    }

    let mut rec_hasher = Sha256::new();
    rec_hasher.update(PACK_RECORD_TAG);
    rec_hasher.update(&hdr_kind);
    rec_hasher.update(&hdr_nlen);
    rec_hasher.update(name.as_bytes());
    rec_hasher.update(id_digest.as_bytes());
    rec_hasher.update(&hdr_plen);
    rec_hasher.update(payload);
    let rec_sha = rec_hasher.finalize();
    hw.write_tracked(rec_sha.as_bytes())?;
    Ok(())
}

fn read_verified_tree_bytes(
    canon: &Path,
    digest: Digest,
    limits: &ResourceLimits,
) -> Result<Vec<u8>, MtcError> {
    let hex = digest.to_hex();
    let fname = format!("{hex}.tree");
    let (mut f, fmeta) = open_regular_components_checked(
        canon,
        &["objects", "sha256", &hex[0..2], &hex[2..4], &fname],
        ErrorCode::CasCorrupt,
    )?;
    let raw = read_file_bounded(
        &mut f,
        fmeta.len(),
        limits.max_tree_bytes as u64,
        ErrorCode::CasCorrupt,
        ErrorCode::CasCorrupt,
    )?;
    if Sha256::digest(&raw) != digest {
        return Err(MtcError::cas_corrupt(
            format!("tree:{hex}"),
            "tree digest mismatch during pack",
        ));
    }
    let _ = decode_tree_strict(&raw, limits)?;
    Ok(raw)
}

fn read_verified_action_bytes(
    canon: &Path,
    digest: Digest,
    limits: &ResourceLimits,
) -> Result<Vec<u8>, MtcError> {
    let hex = digest.to_hex();
    let fname = format!("{hex}.action");
    let (mut f, fmeta) = open_regular_components_checked(
        canon,
        &["objects", "sha256", &hex[0..2], &hex[2..4], &fname],
        ErrorCode::CasCorrupt,
    )?;
    let raw = read_file_bounded(
        &mut f,
        fmeta.len(),
        limits.max_action_bytes as u64,
        ErrorCode::CasCorrupt,
        ErrorCode::CasCorrupt,
    )?;
    if Sha256::digest(&raw) != digest {
        return Err(MtcError::cas_corrupt(
            format!("action:{hex}"),
            "action digest mismatch during pack",
        ));
    }
    let _ = decode_action_strict(&raw, limits)?;
    Ok(raw)
}

fn prepare_pack_output_target(
    out_path: &Path,
) -> Result<(std::path::PathBuf, std::path::PathBuf), MtcError> {
    let abs = if out_path.is_absolute() {
        out_path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| MtcError::new(ErrorCode::Io, format!("current_dir failed: {e}")))?
            .join(out_path)
    };
    let parent = abs.parent().ok_or_else(|| {
        MtcError::new(
            ErrorCode::InvalidPath,
            format!("pack output {} has no parent directory", out_path.display()),
        )
    })?;
    let fname = abs.file_name().ok_or_else(|| {
        MtcError::new(
            ErrorCode::InvalidPath,
            format!("pack output {} has no filename", out_path.display()),
        )
    })?;

    let parent_canon = if parent.exists() {
        let pmeta = fs::symlink_metadata(parent)
            .map_err(|e| MtcError::new(ErrorCode::Io, format!("lstat failed: {e}")))?;
        if pmeta.file_type().is_symlink() {
            return Err(MtcError::new(
                ErrorCode::SymlinkForbidden,
                format!(
                    "symlink forbidden in pack output parent {}",
                    parent.display()
                ),
            ));
        }
        canonicalize_dir(parent)?
    } else {
        let mut tail = Vec::new();
        let mut cur = parent;
        while !cur.exists() {
            let seg = cur
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| {
                    MtcError::new(ErrorCode::InvalidPath, "non-UTF-8 pack output parent")
                })?
                .to_owned();
            tail.push(seg);
            cur = cur.parent().ok_or_else(|| {
                MtcError::new(
                    ErrorCode::Io,
                    "cannot locate existing ancestor for pack output",
                )
            })?;
        }
        let base_canon = canonicalize_dir(cur)?;
        tail.reverse();
        let refs: Vec<&str> = tail.iter().map(String::as_str).collect();
        ensure_parent_dirs_no_symlink(&base_canon, &refs, 0o755)?
    };

    let target = parent_canon.join(fname);
    check_regular_target_if_exists(&target)?;
    Ok((parent_canon, target))
}
