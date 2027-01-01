use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};

use crate::error::{ErrorCode, MtcError};
use crate::json::{self, JsonNumber, JsonValue};
use crate::limits::ResourceLimits;
use crate::path::{RelPath, is_reserved_component, is_valid_tree_component_lexical_with_limits};
use crate::sha256::{Digest, Sha256};

pub const TAG_BLOB: &[u8] = b"MTC1:blob\0";
pub const TAG_TREE: &[u8] = b"MTC1:tree\0";
pub const TAG_ACTION: &[u8] = b"MTC1:action\0";
pub const TAG_RECEIPT: &[u8] = b"MTC1:receipt\0";
pub const TAG_FINGERPRINT: &[u8] = b"MTC1:fingerprint\0";
pub const TAG_ARGV: &[u8] = b"MTC1:argv\0";
pub const TAG_ENV: &[u8] = b"MTC1:env\0";

/// Normalized MTC1 tree entry mode tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ModeTag {
    RegularFile = 0x01,
    ExecutableFile = 0x02,
    Directory = 0x03,
}

impl ModeTag {
    pub const fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x01 => Some(Self::RegularFile),
            0x02 => Some(Self::ExecutableFile),
            0x03 => Some(Self::Directory),
            _ => None,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Single entry inside a canonical `MTC1:tree\0` directory object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeEntry {
    pub name: String,
    pub mode_tag: ModeTag,
    pub child_digest: Digest,
}

/// Decoded canonical `MTC1:action\0` preimage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedAction {
    pub task_id: String,
    pub argv: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub input_tree_digest: Digest,
    pub dep_output_digests: BTreeMap<String, Digest>,
    pub declared_output_paths: Vec<String>,
}

/// Verified canonical `mtc.receipt.v1` action receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub action_digest: Digest,
    pub output_tree_digest: Digest,
    pub exit_code: u32,
    pub output_file_count: u64,
    pub output_total_bytes: u64,
    pub receipt_sha256: Digest,
}

/// Computes `SHA256(b"MTC1:blob\0" || U64_LE(bytes.len()) || bytes)`.
pub fn hash_blob_bytes(bytes: &[u8]) -> Digest {
    let mut hasher = Sha256::new();
    hasher.update(TAG_BLOB);
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
    hasher.finalize()
}

/// Computes canonical domain-separated `MTC1:argv\0` digest using little-endian `u32` length-prefixed framing.
pub fn hash_argv_canonical(argv: &[String]) -> Digest {
    let mut hasher = Sha256::new();
    hasher.update(TAG_ARGV);
    hasher.update(&(argv.len() as u32).to_le_bytes());
    for arg in argv {
        hasher.update(&(arg.len() as u32).to_le_bytes());
        hasher.update(arg.as_bytes());
    }
    hasher.finalize()
}

/// Computes canonical domain-separated `MTC1:env\0` digest using little-endian `u32` length-prefixed framing.
pub fn hash_env_canonical(env: &BTreeMap<String, String>) -> Digest {
    let mut hasher = Sha256::new();
    hasher.update(TAG_ENV);
    hasher.update(&(env.len() as u32).to_le_bytes());
    for (k, v) in env {
        hasher.update(&(k.len() as u32).to_le_bytes());
        hasher.update(k.as_bytes());
        hasher.update(&(v.len() as u32).to_le_bytes());
        hasher.update(v.as_bytes());
    }
    hasher.finalize()
}

/// Streams a reader through a 64 KiB buffer, computing its `MTC1:blob\0` digest while optionally
/// writing the exact read bytes to `sink` (single-read hash-what-you-stage).
pub fn hash_blob_streaming<R: Read, W: Write>(
    reader: &mut R,
    expected_len: u64,
    max_bytes: u64,
    limit_err: ErrorCode,
    mismatch_err: ErrorCode,
    mut sink: Option<&mut W>,
) -> Result<(Digest, u64), MtcError> {
    if expected_len > max_bytes {
        return Err(MtcError::new(
            limit_err,
            format!("blob length {expected_len} exceeds cap {max_bytes}"),
        ));
    }
    let mut hasher = Sha256::new();
    hasher.update(TAG_BLOB);
    hasher.update(&expected_len.to_le_bytes());

    let mut limited = reader.take(max_bytes.saturating_add(1));
    let mut buf = [0u8; 64 * 1024];
    let mut actual: u64 = 0;

    loop {
        let n = limited
            .read(&mut buf)
            .map_err(|e| MtcError::new(ErrorCode::Io, format!("blob read failed: {e}")))?;
        if n == 0 {
            break;
        }
        actual = actual.saturating_add(n as u64);
        if actual > max_bytes {
            return Err(MtcError::new(
                limit_err,
                format!("blob stream exceeded cap {max_bytes}"),
            ));
        }
        hasher.update(&buf[..n]);
        if let Some(w) = sink.as_deref_mut() {
            w.write_all(&buf[..n]).map_err(|e| {
                MtcError::new(ErrorCode::Io, format!("staged blob write failed: {e}"))
            })?;
        }
    }

    if actual != expected_len {
        return Err(MtcError::new(
            mismatch_err,
            format!("blob size changed during streaming: expected {expected_len}, read {actual}"),
        ));
    }
    Ok((hasher.finalize(), actual))
}

fn push_str(out: &mut Vec<u8>, s: &str) -> Result<(), MtcError> {
    let len = u32::try_from(s.len())
        .map_err(|_| MtcError::new(ErrorCode::ResourceLimit, "string length exceeds u32"))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

/// Encodes a canonical `MTC1:tree\0` preimage from a slice of entries (sorting ascending by raw
/// UTF-8 bytes and validating printable-ASCII components, `.git`/`.hg` reservation, and case-fold
/// uniqueness).
pub fn encode_tree_entries(
    entries: &[TreeEntry],
    limits: &ResourceLimits,
) -> Result<Vec<u8>, MtcError> {
    if entries.len() > limits.max_tree_entries {
        return Err(MtcError::new(
            ErrorCode::ResourceLimit,
            format!(
                "tree entry count {} exceeds {}",
                entries.len(),
                limits.max_tree_entries
            ),
        ));
    }
    let mut sorted: Vec<&TreeEntry> = entries.iter().collect();
    sorted.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));

    let mut folded_seen: BTreeSet<String> = BTreeSet::new();
    let mut out = Vec::with_capacity(TAG_TREE.len() + 4 + sorted.len() * 48);
    out.extend_from_slice(TAG_TREE);
    let count = u32::try_from(sorted.len())
        .map_err(|_| MtcError::new(ErrorCode::ResourceLimit, "tree entry count exceeds u32"))?;
    out.extend_from_slice(&count.to_le_bytes());

    let mut prev_name: Option<&[u8]> = None;
    for entry in sorted {
        if !is_valid_tree_component_lexical_with_limits(&entry.name, limits) {
            return Err(MtcError::new(
                ErrorCode::InvalidPath,
                format!("invalid tree component {:?}", entry.name),
            ));
        }
        if is_reserved_component(&entry.name) {
            return Err(MtcError::new(
                ErrorCode::ReservedPath,
                format!("reserved tree component {:?}", entry.name),
            ));
        }
        if let Some(prev) = prev_name {
            if prev == entry.name.as_bytes() {
                return Err(MtcError::new(
                    ErrorCode::DuplicatePath,
                    format!("duplicate tree component {:?}", entry.name),
                ));
            }
        }
        prev_name = Some(entry.name.as_bytes());

        let folded = entry.name.to_ascii_lowercase();
        if !folded_seen.insert(folded) {
            return Err(MtcError::new(
                ErrorCode::PathConflict,
                format!("ASCII case-fold collision in tree entry {:?}", entry.name),
            ));
        }

        push_str(&mut out, &entry.name)?;
        out.push(entry.mode_tag.as_u8());
        out.extend_from_slice(entry.child_digest.as_bytes());
        if out.len() > limits.max_tree_bytes {
            return Err(MtcError::new(
                ErrorCode::ResourceLimit,
                format!("encoded tree exceeds {} bytes", limits.max_tree_bytes),
            ));
        }
    }
    Ok(out)
}

/// Fault-injection variant (`mutants` feature): encodes tree entries without UTF-8 sorting.
#[cfg(feature = "mutants")]
#[doc(hidden)]
pub fn encode_tree_entries_mutant_unsorted(entries: &[TreeEntry]) -> Vec<u8> {
    let mut out = Vec::with_capacity(TAG_TREE.len() + 4 + entries.len() * 48);
    out.extend_from_slice(TAG_TREE);
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for entry in entries {
        out.extend_from_slice(&(entry.name.len() as u32).to_le_bytes());
        out.extend_from_slice(entry.name.as_bytes());
        out.push(entry.mode_tag.as_u8());
        out.extend_from_slice(entry.child_digest.as_bytes());
    }
    out
}

enum DirNode {
    File(ModeTag, Digest),
    Dir(BTreeMap<String, DirNode>),
}

/// Result of bottom-up hierarchical `MTC1:tree\0` construction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuiltTree {
    pub root_digest: Digest,
    pub objects: Vec<(Digest, Vec<u8>)>,
    pub dir_digests: BTreeMap<String, Digest>,
}

/// Builds hierarchical canonical `MTC1:tree\0` objects bottom-up from flat relative paths.
///
/// `objects` are returned in strict post-order (children before parents).
pub fn build_tree_hierarchy(
    files: &BTreeMap<RelPath, (ModeTag, Digest)>,
    limits: &ResourceLimits,
) -> Result<BuiltTree, MtcError> {
    let mut root: BTreeMap<String, DirNode> = BTreeMap::new();
    for (rel, &(mode, digest)) in files {
        let parts: Vec<&str> = rel.components().collect();
        let mut cursor = &mut root;
        for &part in &parts[..parts.len() - 1] {
            let entry = cursor
                .entry(part.to_owned())
                .or_insert_with(|| DirNode::Dir(BTreeMap::new()));
            match entry {
                DirNode::Dir(sub) => cursor = sub,
                DirNode::File(_, _) => {
                    return Err(MtcError::new(
                        ErrorCode::PathConflict,
                        format!("file/directory conflict at prefix {part:?}"),
                    ));
                }
            }
        }
        let leaf = parts[parts.len() - 1];
        if cursor.contains_key(leaf) {
            return Err(MtcError::new(
                ErrorCode::PathConflict,
                format!("duplicate or conflicting path {}", rel.as_str()),
            ));
        }
        cursor.insert(leaf.to_owned(), DirNode::File(mode, digest));
    }

    let mut objects: Vec<(Digest, Vec<u8>)> = Vec::new();
    let mut dir_digests: BTreeMap<String, Digest> = BTreeMap::new();
    let root_digest = fold_dir_iterative(&root, limits, &mut objects, &mut dir_digests)?;
    Ok(BuiltTree {
        root_digest,
        objects,
        dir_digests,
    })
}

fn fold_dir_iterative(
    root: &BTreeMap<String, DirNode>,
    limits: &ResourceLimits,
    objects: &mut Vec<(Digest, Vec<u8>)>,
    dir_digests: &mut BTreeMap<String, Digest>,
) -> Result<Digest, MtcError> {
    struct Frame<'a> {
        prefix: String,
        node: &'a BTreeMap<String, DirNode>,
        child_names: Vec<&'a str>,
        next_idx: usize,
        entries: Vec<TreeEntry>,
    }

    let mut stack: Vec<Frame<'_>> = vec![Frame {
        prefix: String::new(),
        node: root,
        child_names: root.keys().map(String::as_str).collect(),
        next_idx: 0,
        entries: Vec::with_capacity(root.len()),
    }];

    let mut last_digest: Option<Digest> = None;

    while !stack.is_empty() {
        let cur_depth = stack.len();
        let next_action: Option<(String, &BTreeMap<String, DirNode>)> = {
            let Some(frame) = stack.last_mut() else {
                break;
            };
            if frame.next_idx < frame.child_names.len() {
                let name = frame.child_names[frame.next_idx];
                frame.next_idx += 1;
                match frame.node.get(name) {
                    Some(DirNode::File(mode, digest)) => {
                        frame.entries.push(TreeEntry {
                            name: name.to_owned(),
                            mode_tag: *mode,
                            child_digest: *digest,
                        });
                        continue;
                    }
                    Some(DirNode::Dir(sub)) => {
                        if cur_depth > limits.max_path_depth {
                            return Err(MtcError::new(
                                ErrorCode::InvalidPath,
                                format!("directory nesting exceeds {}", limits.max_path_depth),
                            ));
                        }
                        let mut next_prefix = frame.prefix.clone();
                        next_prefix.push_str(name);
                        next_prefix.push('/');
                        Some((next_prefix, sub))
                    }
                    None => continue,
                }
            } else {
                None
            }
        };

        if let Some((next_prefix, sub)) = next_action {
            stack.push(Frame {
                prefix: next_prefix,
                node: sub,
                child_names: sub.keys().map(String::as_str).collect(),
                next_idx: 0,
                entries: Vec::with_capacity(sub.len()),
            });
        } else {
            let done = stack.pop().ok_or_else(|| {
                MtcError::new(ErrorCode::Io, "internal tree folding stack underflow")
            })?;
            let preimage = encode_tree_entries(&done.entries, limits)?;
            let digest = Sha256::digest(&preimage);
            dir_digests.insert(done.prefix.clone(), digest);
            objects.push((digest, preimage));

            if let Some(parent) = stack.last_mut() {
                let child_name = done
                    .prefix
                    .trim_end_matches('/')
                    .rsplit('/')
                    .next()
                    .unwrap_or("");
                parent.entries.push(TreeEntry {
                    name: child_name.to_owned(),
                    mode_tag: ModeTag::Directory,
                    child_digest: digest,
                });
            } else {
                last_digest = Some(digest);
            }
        }
    }

    last_digest.ok_or_else(|| MtcError::new(ErrorCode::Io, "empty tree folding result"))
}

/// Strictly decodes a canonical `MTC1:tree\0` byte slice; any violation maps to `ERR_CAS_CORRUPT`.
pub fn decode_tree_strict(
    bytes: &[u8],
    limits: &ResourceLimits,
) -> Result<Vec<TreeEntry>, MtcError> {
    if bytes.len() > limits.max_tree_bytes {
        return Err(MtcError::cas_corrupt(
            "tree",
            format!(
                "tree size {} exceeds cap {}",
                bytes.len(),
                limits.max_tree_bytes
            ),
        ));
    }
    if bytes.len() < TAG_TREE.len() + 4 || !bytes.starts_with(TAG_TREE) {
        return Err(MtcError::cas_corrupt("tree", "missing MTC1:tree\\0 header"));
    }
    let mut pos = TAG_TREE.len();
    let count = read_u32_corrupt(bytes, &mut pos, "tree")? as usize;
    if count > limits.max_tree_entries {
        return Err(MtcError::cas_corrupt(
            "tree",
            format!(
                "tree entry count {count} exceeds cap {}",
                limits.max_tree_entries
            ),
        ));
    }

    let mut entries = Vec::with_capacity(count.min(256));
    let mut prev_name: Option<Vec<u8>> = None;
    let mut folded_seen: BTreeSet<String> = BTreeSet::new();

    for _ in 0..count {
        let name = read_str_corrupt(bytes, &mut pos, "tree")?;
        if !is_valid_tree_component_lexical_with_limits(&name, limits)
            || is_reserved_component(&name)
        {
            return Err(MtcError::cas_corrupt(
                "tree",
                format!("invalid or reserved tree entry name {name:?}"),
            ));
        }
        if let Some(prev) = &prev_name {
            if prev.as_slice() >= name.as_bytes() {
                return Err(MtcError::cas_corrupt(
                    "tree",
                    format!("tree entries not strictly ascending at {name:?}"),
                ));
            }
        }
        let folded = name.to_ascii_lowercase();
        if !folded_seen.insert(folded) {
            return Err(MtcError::cas_corrupt(
                "tree",
                format!("case-fold collision in tree entry {name:?}"),
            ));
        }
        let mode_byte = *bytes
            .get(pos)
            .ok_or_else(|| MtcError::cas_corrupt("tree", "truncated tree mode_tag"))?;
        pos += 1;
        let mode_tag = ModeTag::from_byte(mode_byte).ok_or_else(|| {
            MtcError::cas_corrupt("tree", format!("invalid tree mode_tag 0x{mode_byte:02x}"))
        })?;
        let child_digest = read_digest_corrupt(bytes, &mut pos, "tree")?;
        prev_name = Some(name.as_bytes().to_vec());
        entries.push(TreeEntry {
            name,
            mode_tag,
            child_digest,
        });
    }

    if pos != bytes.len() {
        return Err(MtcError::cas_corrupt(
            "tree",
            format!("{} trailing bytes after tree entries", bytes.len() - pos),
        ));
    }
    Ok(entries)
}

/// Encodes canonical `MTC1:action\0` preimage, enforcing `limits.max_action_bytes` on write.
pub fn encode_action_preimage(
    task_id: &str,
    argv: &[String],
    env: &BTreeMap<String, String>,
    input_tree_digest: Digest,
    dep_output_digests: &BTreeMap<String, Digest>,
    declared_output_paths: &[RelPath],
    limits: &ResourceLimits,
) -> Result<Vec<u8>, MtcError> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(TAG_ACTION);
    push_str(&mut out, task_id)?;

    let argv_len = u32::try_from(argv.len())
        .map_err(|_| MtcError::new(ErrorCode::ResourceLimit, "argv length exceeds u32"))?;
    out.extend_from_slice(&argv_len.to_le_bytes());
    for arg in argv {
        push_str(&mut out, arg)?;
        check_action_write_cap(out.len(), limits)?;
    }

    let env_len = u32::try_from(env.len())
        .map_err(|_| MtcError::new(ErrorCode::ResourceLimit, "env length exceeds u32"))?;
    out.extend_from_slice(&env_len.to_le_bytes());
    for (k, v) in env {
        push_str(&mut out, k)?;
        push_str(&mut out, v)?;
        check_action_write_cap(out.len(), limits)?;
    }

    out.extend_from_slice(input_tree_digest.as_bytes());

    let deps_len = u32::try_from(dep_output_digests.len())
        .map_err(|_| MtcError::new(ErrorCode::ResourceLimit, "deps length exceeds u32"))?;
    out.extend_from_slice(&deps_len.to_le_bytes());
    for (dep_id, dep_tree) in dep_output_digests {
        push_str(&mut out, dep_id)?;
        out.extend_from_slice(dep_tree.as_bytes());
        check_action_write_cap(out.len(), limits)?;
    }

    let mut sorted_outs: Vec<&str> = declared_output_paths.iter().map(RelPath::as_str).collect();
    sorted_outs.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    let outs_len = u32::try_from(sorted_outs.len())
        .map_err(|_| MtcError::new(ErrorCode::ResourceLimit, "outputs length exceeds u32"))?;
    out.extend_from_slice(&outs_len.to_le_bytes());
    for out_path in sorted_outs {
        push_str(&mut out, out_path)?;
        check_action_write_cap(out.len(), limits)?;
    }

    check_action_write_cap(out.len(), limits)?;
    Ok(out)
}

fn check_action_write_cap(len: usize, limits: &ResourceLimits) -> Result<(), MtcError> {
    if len > limits.max_action_bytes {
        return Err(MtcError::new(
            ErrorCode::ResourceLimit,
            format!(
                "encoded action preimage size {len} exceeds MAX_ACTION_BYTES ({})",
                limits.max_action_bytes
            ),
        ));
    }
    Ok(())
}

/// Fault-injection variant (`mutants` feature): omits U32 length-prefixing on `argv` and `env` strings.
#[cfg(feature = "mutants")]
#[doc(hidden)]
pub fn encode_action_preimage_mutant_no_len_prefix(
    task_id: &str,
    argv: &[String],
    env: &BTreeMap<String, String>,
    input_tree_digest: Digest,
    dep_output_digests: &BTreeMap<String, Digest>,
    declared_output_paths: &[RelPath],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(TAG_ACTION);
    out.extend_from_slice(&(task_id.len() as u32).to_le_bytes());
    out.extend_from_slice(task_id.as_bytes());
    out.extend_from_slice(&(argv.len() as u32).to_le_bytes());
    for arg in argv {
        out.extend_from_slice(arg.as_bytes());
    }
    out.extend_from_slice(&(env.len() as u32).to_le_bytes());
    for (k, v) in env {
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(v.as_bytes());
    }
    out.extend_from_slice(input_tree_digest.as_bytes());
    out.extend_from_slice(&(dep_output_digests.len() as u32).to_le_bytes());
    for (dep_id, dep_tree) in dep_output_digests {
        out.extend_from_slice(&(dep_id.len() as u32).to_le_bytes());
        out.extend_from_slice(dep_id.as_bytes());
        out.extend_from_slice(dep_tree.as_bytes());
    }
    let mut sorted_outs: Vec<&str> = declared_output_paths.iter().map(RelPath::as_str).collect();
    sorted_outs.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    out.extend_from_slice(&(sorted_outs.len() as u32).to_le_bytes());
    for out_path in sorted_outs {
        out.extend_from_slice(&(out_path.len() as u32).to_le_bytes());
        out.extend_from_slice(out_path.as_bytes());
    }
    out
}

/// Fault-injection variant (`mutants` feature): encodes `dep_output_digests` as `U32(0)`.
#[cfg(feature = "mutants")]
#[doc(hidden)]
pub fn encode_action_preimage_mutant_zero_deps(
    task_id: &str,
    argv: &[String],
    env: &BTreeMap<String, String>,
    input_tree_digest: Digest,
    declared_output_paths: &[RelPath],
    limits: &ResourceLimits,
) -> Result<Vec<u8>, MtcError> {
    let empty_deps = BTreeMap::new();
    encode_action_preimage(
        task_id,
        argv,
        env,
        input_tree_digest,
        &empty_deps,
        declared_output_paths,
        limits,
    )
}

/// Strictly decodes a canonical `MTC1:action\0` byte slice; any violation maps to `ERR_CAS_CORRUPT`.
pub fn decode_action_strict(
    bytes: &[u8],
    limits: &ResourceLimits,
) -> Result<DecodedAction, MtcError> {
    if bytes.len() > limits.max_action_bytes {
        return Err(MtcError::cas_corrupt(
            "action",
            format!(
                "action size {} exceeds cap {}",
                bytes.len(),
                limits.max_action_bytes
            ),
        ));
    }
    if !bytes.starts_with(TAG_ACTION) {
        return Err(MtcError::cas_corrupt(
            "action",
            "missing MTC1:action\\0 header",
        ));
    }
    let mut pos = TAG_ACTION.len();
    let task_id = read_str_corrupt(bytes, &mut pos, "action")?;

    let argv_count = read_u32_corrupt(bytes, &mut pos, "action")? as usize;
    if argv_count > limits.max_argv_count {
        return Err(MtcError::cas_corrupt(
            "action",
            format!("action argv count {argv_count} exceeds cap"),
        ));
    }
    let mut argv = Vec::with_capacity(argv_count);
    for _ in 0..argv_count {
        argv.push(read_str_corrupt(bytes, &mut pos, "action")?);
    }

    let env_count = read_u32_corrupt(bytes, &mut pos, "action")? as usize;
    if env_count > limits.max_env_count {
        return Err(MtcError::cas_corrupt(
            "action",
            format!("action env count {env_count} exceeds cap"),
        ));
    }
    let mut env = BTreeMap::new();
    let mut prev_env_k: Option<String> = None;
    for _ in 0..env_count {
        let k = read_str_corrupt(bytes, &mut pos, "action")?;
        let v = read_str_corrupt(bytes, &mut pos, "action")?;
        if let Some(prev) = &prev_env_k {
            if prev.as_bytes() >= k.as_bytes() {
                return Err(MtcError::cas_corrupt(
                    "action",
                    "action env keys not strictly sorted",
                ));
            }
        }
        prev_env_k = Some(k.clone());
        env.insert(k, v);
    }

    let input_tree_digest = read_digest_corrupt(bytes, &mut pos, "action")?;

    let deps_count = read_u32_corrupt(bytes, &mut pos, "action")? as usize;
    if deps_count > limits.max_tasks {
        return Err(MtcError::cas_corrupt(
            "action",
            format!("action dep count {deps_count} exceeds cap"),
        ));
    }
    let mut dep_output_digests = BTreeMap::new();
    let mut prev_dep: Option<String> = None;
    for _ in 0..deps_count {
        let dep_id = read_str_corrupt(bytes, &mut pos, "action")?;
        let dep_digest = read_digest_corrupt(bytes, &mut pos, "action")?;
        if let Some(prev) = &prev_dep {
            if prev.as_bytes() >= dep_id.as_bytes() {
                return Err(MtcError::cas_corrupt(
                    "action",
                    "action dep keys not strictly sorted",
                ));
            }
        }
        prev_dep = Some(dep_id.clone());
        dep_output_digests.insert(dep_id, dep_digest);
    }

    let outs_count = read_u32_corrupt(bytes, &mut pos, "action")? as usize;
    if outs_count > limits.max_outputs_per_task {
        return Err(MtcError::cas_corrupt(
            "action",
            format!("action outputs count {outs_count} exceeds cap"),
        ));
    }
    let mut declared_output_paths = Vec::with_capacity(outs_count);
    let mut prev_out: Option<String> = None;
    for _ in 0..outs_count {
        let out_path = read_str_corrupt(bytes, &mut pos, "action")?;
        if let Some(prev) = &prev_out {
            if prev.as_bytes() >= out_path.as_bytes() {
                return Err(MtcError::cas_corrupt(
                    "action",
                    "action declared outputs not strictly sorted",
                ));
            }
        }
        prev_out = Some(out_path.clone());
        declared_output_paths.push(out_path);
    }

    if pos != bytes.len() {
        return Err(MtcError::cas_corrupt(
            "action",
            format!("{} trailing bytes in action preimage", bytes.len() - pos),
        ));
    }

    Ok(DecodedAction {
        task_id,
        argv,
        env,
        input_tree_digest,
        dep_output_digests,
        declared_output_paths,
    })
}

/// Computes `SHA256(b"MTC1:receipt\0" || action || output_tree || U32(exit) || U64(files) || U64(bytes))`.
pub fn compute_receipt_sha256(
    action_digest: Digest,
    output_tree_digest: Digest,
    exit_code: u32,
    output_file_count: u64,
    output_total_bytes: u64,
) -> Digest {
    let mut hasher = Sha256::new();
    hasher.update(TAG_RECEIPT);
    hasher.update(action_digest.as_bytes());
    hasher.update(output_tree_digest.as_bytes());
    hasher.update(&exit_code.to_le_bytes());
    hasher.update(&output_file_count.to_le_bytes());
    hasher.update(&output_total_bytes.to_le_bytes());
    hasher.finalize()
}

/// Serializes a `Receipt` into its canonical single-line `mtc.receipt.v1` JSON + `\n`.
pub fn encode_receipt_json(receipt: &Receipt) -> Vec<u8> {
    let mut obj = BTreeMap::new();
    obj.insert(
        "action_digest".to_owned(),
        JsonValue::String(receipt.action_digest.to_hex()),
    );
    obj.insert(
        "exit_code".to_owned(),
        JsonValue::Number(JsonNumber::U64(receipt.exit_code as u64)),
    );
    obj.insert(
        "output_file_count".to_owned(),
        JsonValue::Number(JsonNumber::U64(receipt.output_file_count)),
    );
    obj.insert(
        "output_total_bytes".to_owned(),
        JsonValue::Number(JsonNumber::U64(receipt.output_total_bytes)),
    );
    obj.insert(
        "output_tree_digest".to_owned(),
        JsonValue::String(receipt.output_tree_digest.to_hex()),
    );
    obj.insert(
        "receipt_sha256".to_owned(),
        JsonValue::String(receipt.receipt_sha256.to_hex()),
    );
    obj.insert(
        "schema".to_owned(),
        JsonValue::String("mtc.receipt.v1".to_owned()),
    );
    json::to_canonical_line(&JsonValue::Object(obj)).into_bytes()
}

/// Strictly decodes and verifies a `.receipt` JSON object (including byte-exact canonical
/// re-serialization and strictly lowercase hex); ALL failures map to `ERR_CAS_CORRUPT`.
pub fn decode_receipt_strict(
    expected_action: Digest,
    bytes: &[u8],
    limits: &ResourceLimits,
) -> Result<Receipt, MtcError> {
    let obj_label = format!("receipt:{}", expected_action.to_hex());
    if bytes.len() > limits.max_receipt_bytes {
        return Err(MtcError::cas_corrupt(
            &obj_label,
            format!(
                "receipt size {} exceeds cap {}",
                bytes.len(),
                limits.max_receipt_bytes
            ),
        ));
    }
    let parsed = json::parse(bytes, limits)
        .map_err(|e| MtcError::cas_corrupt(&obj_label, format!("invalid receipt JSON: {e}")))?;
    let map = parsed
        .as_object()
        .ok_or_else(|| MtcError::cas_corrupt(&obj_label, "receipt JSON root is not an object"))?;

    if map.len() != 7 {
        return Err(MtcError::cas_corrupt(
            &obj_label,
            format!("receipt must have exactly 7 keys, found {}", map.len()),
        ));
    }

    let schema = map
        .get("schema")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| MtcError::cas_corrupt(&obj_label, "missing or non-string schema"))?;
    if schema != "mtc.receipt.v1" {
        return Err(MtcError::cas_corrupt(
            &obj_label,
            format!("unsupported receipt schema {schema:?}"),
        ));
    }

    let action_str = map
        .get("action_digest")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| MtcError::cas_corrupt(&obj_label, "missing action_digest"))?;
    let action_digest = Digest::from_hex_lower(action_str)
        .ok_or_else(|| MtcError::cas_corrupt(&obj_label, "non-canonical action_digest hex"))?;

    let out_tree_str = map
        .get("output_tree_digest")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| MtcError::cas_corrupt(&obj_label, "missing output_tree_digest"))?;
    let output_tree_digest = Digest::from_hex_lower(out_tree_str)
        .ok_or_else(|| MtcError::cas_corrupt(&obj_label, "non-canonical output_tree_digest hex"))?;

    let receipt_str = map
        .get("receipt_sha256")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| MtcError::cas_corrupt(&obj_label, "missing receipt_sha256"))?;
    let receipt_sha256 = Digest::from_hex_lower(receipt_str)
        .ok_or_else(|| MtcError::cas_corrupt(&obj_label, "non-canonical receipt_sha256 hex"))?;

    let exit_code_u64 = map
        .get("exit_code")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| MtcError::cas_corrupt(&obj_label, "missing or invalid exit_code"))?;
    let exit_code = u32::try_from(exit_code_u64)
        .map_err(|_| MtcError::cas_corrupt(&obj_label, "exit_code exceeds u32"))?;

    let output_file_count = map
        .get("output_file_count")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| MtcError::cas_corrupt(&obj_label, "missing or invalid output_file_count"))?;

    let output_total_bytes = map
        .get("output_total_bytes")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| {
            MtcError::cas_corrupt(&obj_label, "missing or invalid output_total_bytes")
        })?;

    if action_digest != expected_action {
        return Err(MtcError::cas_corrupt(
            &obj_label,
            format!(
                "action_digest mismatch: expected {}, observed {}",
                expected_action.to_hex(),
                action_digest.to_hex()
            ),
        ));
    }
    if exit_code != 0 {
        return Err(MtcError::cas_corrupt(
            &obj_label,
            format!("non-zero cached exit_code {exit_code}"),
        ));
    }

    let recomputed = compute_receipt_sha256(
        action_digest,
        output_tree_digest,
        exit_code,
        output_file_count,
        output_total_bytes,
    );
    if recomputed != receipt_sha256 {
        return Err(MtcError::cas_corrupt(
            &obj_label,
            format!(
                "receipt_sha256 mismatch: expected {}, observed {}",
                recomputed.to_hex(),
                receipt_sha256.to_hex()
            ),
        ));
    }

    let receipt = Receipt {
        action_digest,
        output_tree_digest,
        exit_code,
        output_file_count,
        output_total_bytes,
        receipt_sha256,
    };

    let canonical = encode_receipt_json(&receipt);
    if canonical.as_slice() != bytes {
        return Err(MtcError::cas_corrupt(
            &obj_label,
            "receipt bytes are not byte-exact canonical JSON",
        ));
    }

    Ok(receipt)
}

/// Fault-injection variant (`mutants` feature): lenient receipt decoder accepting uppercase hex and skipping byte-exact canonical re-serialization.
#[cfg(feature = "mutants")]
#[doc(hidden)]
pub fn decode_receipt_mutant_lenient(
    expected_action: Digest,
    bytes: &[u8],
    limits: &ResourceLimits,
) -> Result<Receipt, MtcError> {
    let obj_label = format!("receipt:{}", expected_action.to_hex());
    let parsed = json::parse(bytes, limits)
        .map_err(|e| MtcError::cas_corrupt(&obj_label, format!("invalid receipt JSON: {e}")))?;
    let map = parsed
        .as_object()
        .ok_or_else(|| MtcError::cas_corrupt(&obj_label, "not an object"))?;
    if map.len() != 7 || map.get("schema").and_then(JsonValue::as_str) != Some("mtc.receipt.v1") {
        return Err(MtcError::cas_corrupt(&obj_label, "bad schema"));
    }
    let action_digest = map
        .get("action_digest")
        .and_then(JsonValue::as_str)
        .and_then(Digest::from_hex_lenient)
        .ok_or_else(|| MtcError::cas_corrupt(&obj_label, "bad action_digest"))?;
    let output_tree_digest = map
        .get("output_tree_digest")
        .and_then(JsonValue::as_str)
        .and_then(Digest::from_hex_lenient)
        .ok_or_else(|| MtcError::cas_corrupt(&obj_label, "bad output_tree_digest"))?;
    let receipt_sha256 = map
        .get("receipt_sha256")
        .and_then(JsonValue::as_str)
        .and_then(Digest::from_hex_lenient)
        .ok_or_else(|| MtcError::cas_corrupt(&obj_label, "bad receipt_sha256"))?;
    let exit_code = map
        .get("exit_code")
        .and_then(JsonValue::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| MtcError::cas_corrupt(&obj_label, "bad exit_code"))?;
    let output_file_count = map
        .get("output_file_count")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| MtcError::cas_corrupt(&obj_label, "bad output_file_count"))?;
    let output_total_bytes = map
        .get("output_total_bytes")
        .and_then(JsonValue::as_u64)
        .ok_or_else(|| MtcError::cas_corrupt(&obj_label, "bad output_total_bytes"))?;
    let recomputed = compute_receipt_sha256(
        action_digest,
        output_tree_digest,
        exit_code,
        output_file_count,
        output_total_bytes,
    );
    if action_digest != expected_action || exit_code != 0 || recomputed != receipt_sha256 {
        return Err(MtcError::cas_corrupt(&obj_label, "mismatch"));
    }
    Ok(Receipt {
        action_digest,
        output_tree_digest,
        exit_code,
        output_file_count,
        output_total_bytes,
        receipt_sha256,
    })
}

fn read_u32_corrupt(bytes: &[u8], pos: &mut usize, kind: &str) -> Result<u32, MtcError> {
    let slice = bytes
        .get(*pos..*pos + 4)
        .ok_or_else(|| MtcError::cas_corrupt(kind, "truncated u32 field"))?;
    *pos += 4;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_str_corrupt(bytes: &[u8], pos: &mut usize, kind: &str) -> Result<String, MtcError> {
    let len = read_u32_corrupt(bytes, pos, kind)? as usize;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| MtcError::cas_corrupt(kind, "string length overflow"))?;
    let slice = bytes
        .get(*pos..end)
        .ok_or_else(|| MtcError::cas_corrupt(kind, "truncated string field"))?;
    *pos = end;
    let s = std::str::from_utf8(slice)
        .map_err(|_| MtcError::cas_corrupt(kind, "invalid UTF-8 in binary field"))?;
    Ok(s.to_owned())
}

fn read_digest_corrupt(bytes: &[u8], pos: &mut usize, kind: &str) -> Result<Digest, MtcError> {
    let slice = bytes
        .get(*pos..*pos + 32)
        .ok_or_else(|| MtcError::cas_corrupt(kind, "truncated 32-byte digest"))?;
    *pos += 32;
    let mut arr = [0u8; 32];
    arr.copy_from_slice(slice);
    Ok(Digest(arr))
}
