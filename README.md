# merkle-task-cas

Offline, pure-stdlib Rust (`edition = "2024"`, MSRV `1.85.0`, `#![forbid(unsafe_code)]`, zero external crates) deterministic Merkle-DAG task planner, content-addressed storage (`MTC1`), and three-pass hermeticity auditor library (`merkle_task_cas`) and CLI (`merkle-task-cas`).

## Architecture

- `src/sha256.rs` — Pure-stdlib streaming FIPS 180-4 SHA-256 and `Digest([u8; 32])`.
- `src/json.rs` — Iterative, stack-bounded strict RFC 8259 parser (rejecting UTF-8 BOM, invalid UTF-8, lone UTF-16 surrogates, and decoded duplicate keys) and canonical UTF-8-sorted serializer.
- `src/path.rs` — Printable-ASCII `RelPath` validator (`0x20..=0x7E`), `.git`/`.hg` reservation, `--cas` exclusion, per-target `O_NOFOLLOW | O_NONBLOCK` safe open with startup kernel self-test, and private `0o700` `create_dir` RAII sandboxes.
- `src/merkle.rs` — Prefix-free binary wire codecs for `MTC1:blob\0`, `MTC1:tree\0`, `MTC1:action\0`, and `MTC1:receipt\0` with strict canonical decoding and `2 MiB` `MAX_ACTION_BYTES` write/read consistency.
- `src/manifest.rs` — Ordered 10-rule `mtc.manifest.v1` static validator with ASCII case-fold disjointness (including directory-prefix case-folding) and static `--out` binding.
- `src/dag.rs` — Deterministic Kahn lexicographical min-heap scheduler and iterative ascending `(node, next_neighbor_idx)` canonical cycle witness extractor.
- `src/cas.rs` — Local CAS with crash-safe `VERSION` (`MTC1\n`) initialization, dedicated `sandboxes/` directory, children-before-parents atomic `O_EXCL` + `sync_all` + `hard_link` commits, O(1) running budget counters, mandatory verify-on-read, and full `verify-cas` scanner.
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
- Manifests are restricted to the closed `builtin:*` registry and cannot target `.git`, `.hg`, or `--cas` paths under ASCII case-folding.
- Workspace output materialization atomically replaces existing regular files at declared output paths (never following symlinks and never hard-linking CAS blobs into the workspace).
- Residual boundaries: concurrent same-UID intermediate directory rename races inside a live `--workspace` require OS-level mount isolation; unkeyed local CAS integrity detects bit-rot, dangling refs, and partial writes while privileged same-UID full-CAS recomputation requires cryptographic receipt signing (deferred to a future generation).
