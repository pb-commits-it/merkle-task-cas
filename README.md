# merkle-task-cas

Offline, pure-stdlib Rust (`edition = "2024"`, MSRV `1.85.0`, `#![forbid(unsafe_code)]`, zero external crates) deterministic Merkle-DAG task planner, content-addressed storage (`MTC1`), and three-pass hermeticity auditor library (`merkle_task_cas`) and CLI (`merkle-task-cas`).

## Architecture

- `src/sha256.rs` — Pure-stdlib streaming FIPS 180-4 SHA-256 and `Digest([u8; 32])`.
- `src/json.rs` — Iterative, stack-bounded strict RFC 8259 parser (rejecting UTF-8 BOM, invalid UTF-8, lone UTF-16 surrogates, and decoded duplicate keys in O(n) time) and canonical UTF-8-sorted serializer.
- `src/path.rs` — Printable-ASCII `RelPath` validator (`0x20..=0x7E`), `.git`/`.hg` reservation, `--cas` exclusion, per-target `O_NOFOLLOW | O_NONBLOCK` safe open with startup `ELOOP` kernel self-test, and private `0o700` `create_dir` RAII sandboxes.
- `src/merkle.rs` — Prefix-free binary wire codecs for `MTC1:blob\0`, `MTC1:tree\0`, `MTC1:action\0`, and `MTC1:receipt\0` with strict canonical decoding and `2 MiB` `MAX_ACTION_BYTES` write/read consistency.
- `src/manifest.rs` — Ordered 10-rule `mtc.manifest.v1` static validator with ASCII case-fold disjointness (including directory-prefix case-folding) and static `--out` binding.
- `src/dag.rs` — Deterministic Kahn lexicographical min-heap scheduler and iterative ascending `(node, next_neighbor_idx)` canonical cycle witness extractor.
- `src/cas.rs` — Local CAS with crash-safe concurrent `VERSION` (`MTC1\n`) initialization, dedicated `sandboxes/` directory, children-before-parents atomic `O_EXCL` + `sync_all` + `hard_link` commits, O(1) running budget counters, mandatory verify-on-read with bounded DAG-tree walk, and concurrent-safe `verify-cas`.
- `src/action.rs` — Frozen S1 pure-Rust built-in action engine (`builtin:copy`, `builtin:concat`, `builtin:replace`, `builtin:sort-lines`, `builtin:hash-manifest`, `builtin:count-bytes`, `builtin:audit-nondet`) with single-read hash-what-you-stage, copy-only dependency staging, `create_new` output creation, and atomic copy-only workspace materialization.
- `src/engine.rs` — Orchestration for `plan`, `run`, and total 3-pass `audit-hermetic` (32/32 pass-outcome states classified).
- `src/cli.rs` — Zero-dependency `OsString` CLI parser and canonical `--json` / human formatters with explicit `io::Write` error propagation.

## CLI Usage

```text
merkle-task-cas plan           --workspace <dir> --manifest <file> [--cas <dir>] [--json]
merkle-task-cas run            --workspace <dir> --manifest <file> [--cas <dir>] [--no-cache] [--cas-only] [--json]
merkle-task-cas verify-cas     --cas <dir> [--json]
merkle-task-cas audit-hermetic --workspace <dir> --manifest <file> [--cas <dir>] [--json]
```

## S1 CAS Layout & Resource Limits

Default `--cas` is `<workspace>/.mtc-cas`:

```text
<cas_root>/
├── VERSION                                         # Exact ASCII "MTC1\n"
├── tmp/                                            # Same-filesystem O_EXCL staging directory
├── sandboxes/                                      # Private 0o700 per-task execution/audit sandboxes
├── objects/sha256/<h[0..2]>/<h[2..4]>/
│   ├── <64hex>.blob                                # Raw blob payload
│   ├── <64hex>.tree                                # Canonical MTC1:tree\0 preimage
│   └── <64hex>.action                              # Canonical MTC1:action\0 preimage
└── actions/sha256/<h[0..2]>/<h[2..4]>/
    └── <action_digest_64hex>.receipt               # Canonical mtc.receipt.v1 JSON + '\n'
```

Approved default S1 resource caps (`src/limits.rs`):

| Constant | Default Cap |
|---|---|
| `MAX_MANIFEST_BYTES` | `4 MiB` (`4_194_304` B) |
| `MAX_JSON_DEPTH` / `MAX_JSON_NODES` / `MAX_JSON_STRING_BYTES` | `32` / `65_536` / `64 KiB` |
| `MAX_TASKS` / `MAX_EDGES` | `4_096` / `32_768` |
| `MAX_INPUTS_PER_TASK` / `MAX_OUTPUTS_PER_TASK` / `MAX_TOTAL_IO_FILES` | `1_024` / `256` / `16_384` |
| `MAX_FILE_BYTES` / `MAX_ACTION_OUTPUT_BYTES` | `16 MiB` / `32 MiB` |
| `MAX_REPLACE_EXPANSION` / `MAX_SORT_LINES` | `16 MiB` / `65_536` |
| `MAX_ARGV_COUNT` / `MAX_ARGV_BYTES` | `128` / `64 KiB` |
| `MAX_ENV_COUNT` / `MAX_ENV_BYTES` | `128` / `64 KiB` |
| `MAX_PATH_BYTES` / `MAX_PATH_DEPTH` / `MAX_COMPONENT_BYTES` | `1_024` / `32` / `255` |
| `MAX_TREE_ENTRIES` / `MAX_TREE_BYTES` | `4_096` / `1.5 MiB` (`1_572_864` B) |
| `MAX_ACTION_BYTES` / `MAX_RECEIPT_BYTES` | `2 MiB` (`2_097_152` B) / `4 KiB` (`4_096` B) |
| `MAX_CAS_OBJECTS` / `MAX_CAS_TOTAL_BYTES` | `65_536` / `512 MiB` |
| `MAX_WORKSPACE_SCAN_FILES` / `MAX_WORKSPACE_SCAN_BYTES` / `MAX_AUDIT_TOTAL_BYTES` | `4_096` / `64 MiB` / `256 MiB` |

## Verification

```bash
cargo fmt --check
cargo clippy --offline --locked --all-targets -- -D warnings
cargo clippy --offline --locked --all-targets --features mutants -- -D warnings
cargo test --offline --locked
cargo test --offline --locked --features mutants
cargo test --offline --locked --release
cargo build --offline --locked --release
cargo +1.85.0 test --offline --locked
```

## Threat Model & Boundaries

- Zero network access, zero third-party crates, zero `unsafe` code, and zero arbitrary process spawning (`std::process::Command` is never called in library or CLI code).
- Manifests are restricted to the closed `builtin:*` registry and cannot target `.git`, `.hg`, or the active `--cas` directory under ASCII case-folding.
- **Workspace overwrite scope:** An untrusted manifest can overwrite existing regular files inside `--workspace` outside `.git`, `.hg`, and the active `--cas` (for example build scripts or project configuration files) whenever `run` materializes declared `outputs` without `--cas-only`. Output materialization walks parent components without following symlinks, refuses symlinks/directories/special files at target paths, and atomically replaces existing regular files by copying verified CAS blobs via `O_EXCL` staging + `rename` (never hard-linking CAS blobs into the workspace).
- Residual boundaries: concurrent same-UID intermediate directory rename races inside a live `--workspace` require OS-level mount isolation; unkeyed local CAS integrity detects bit-rot, dangling refs, and partial writes while privileged same-UID full-CAS recomputation requires cryptographic receipt signing (deferred to a future generation).

## License

MIT. See `LICENSE`.
