# merkle-task-cas

Offline, pure-stdlib Rust (`edition = "2024"`, MSRV `1.85.0`, `#![forbid(unsafe_code)]`, zero external crates) deterministic Merkle-DAG task planner, content-addressed storage (`MTC1`), and three-pass hermeticity auditor library (`merkle_task_cas`) and CLI (`merkle-task-cas`).

## Architecture

- `src/sha256.rs` — Pure-stdlib streaming FIPS 180-4 SHA-256 and `Digest([u8; 32])`.
- `src/error.rs` — Stable CLI `ExitCode` (0–3), 47 `ERR_*` `ErrorCode` variants with 1:1 exit-code mapping, and structured `MtcError`.
- `src/fingerprint.rs` — Canonical `MTC1:fingerprint\0` action-key fingerprinting, opt-in mid-run external workspace-drift detection (`--verify-inputs`), canonical decoded-action diffing, and read-only `explain_task`.
- `src/gc.rs` — Named reachability pin-sets (`mtc.pin.v1`), pure-stdlib Dekker shared-writer-lease / exclusive-GC-lock protocol with serialized stale-lock reclaim (`gc.lock.reclaim`) and cross-namespace/host fail-closed `Unknown` liveness, crash-safe WAL journal (`mtc.gc-journal.v1`), and Kahn-layered mark-and-sweep CAS garbage collection.
- `src/limits.rs` — Compile-time default resource caps (`MAX_*`) and runtime-configurable `ResourceLimits`.
- `src/json.rs` — Iterative, stack-bounded strict RFC 8259 parser (rejecting UTF-8 BOM, invalid UTF-8, lone UTF-16 surrogates, and decoded duplicate keys in O(n) time) and canonical UTF-8-sorted serializer.
- `src/path.rs` — Printable-ASCII `RelPath` validator (`0x20..=0x7E`), `.git`/`.hg` reservation, `--cas` exclusion, per-target `O_NOFOLLOW | O_NONBLOCK` safe open with startup `ELOOP` kernel self-test, and private `0o700` `create_dir` RAII sandboxes.
- `src/scheduler.rs` — Bounded-concurrency parallel DAG scheduler (`--jobs`), deterministic replay traces (`mtc.trace.v1`), overflow-safe critical-path DP profiler (`profile`), and root-cause trace diff (`diff`).
- `src/svg.rs` — Deterministic pure-integer-coordinate SVG 1.1 DAG & critical-path plate renderer (`render-svg`) with total XML 1.0 sanitization and zero active content.
- `benches/dag_cas_bench.rs` — Pure-stdlib offline benchmark harness covering SHA-256 streaming, manifest parsing, 1,000-task Kahn + critical-path DP, parallel DAG execution, `MTCP1` pack/unpack, and SVG rendering.
- `src/merkle.rs` — Prefix-free binary wire codecs for `MTC1:blob\0`, `MTC1:tree\0`, `MTC1:action\0`, `MTC1:receipt\0`, `MTC1:fingerprint\0`, `MTC1:argv\0`, and `MTC1:env\0` with strict canonical decoding and `2 MiB` `MAX_ACTION_BYTES` write/read consistency.
- `src/pack.rs` — Bounded-memory streaming `MTCP1` binary archive exporter (`pack`) with bottom-up `(height, digest)` tree ordering and 2-pass verified atomic importer (`unpack`; fixed 64 KiB blob buffer + single metadata object <= 2 MiB + per-object digest/tree-aggregate tables bounded by `MAX_CAS_OBJECTS + MAX_PINS`).
- `src/sarif.rs` — Pure-stdlib canonical SARIF 2.1.0 formatter (`verify-cas --format sarif`) with 7 unique rules (`MTC-CAS-001`..`MTC-CAS-007`) and single-pass RFC 3986 percent-encoding of artifact URIs.
- `src/manifest.rs` — Ordered 10-rule `mtc.manifest.v1` static validator with ASCII case-fold disjointness (including directory-prefix case-folding) and static `--out` binding.
- `src/dag.rs` — Deterministic Kahn lexicographical min-heap scheduler and iterative ascending `(node, next_neighbor_idx)` canonical cycle witness extractor.
- `src/cas.rs` — Local CAS with crash-safe concurrent `VERSION` (`MTC1\n`) initialization, dedicated `sandboxes/` directory, children-before-parents atomic `O_EXCL` + `sync_all` + `hard_link` commits, O(1) running budget counters, mandatory verify-on-read with bounded DAG-tree walk, and concurrent-safe `verify-cas`.
- `src/action.rs` — Pure-Rust built-in action engine (`builtin:copy`, `builtin:concat`, `builtin:replace`, `builtin:sort-lines`, `builtin:hash-manifest`, `builtin:count-bytes`, `builtin:audit-nondet`) with single-read hash-what-you-stage, copy-only dependency staging, `create_new` output creation, and atomic copy-only workspace materialization.
- `src/engine.rs` — Orchestration for `plan`, `run`, and total 3-pass `audit-hermetic` (32/32 pass-outcome states classified).
- `src/cli.rs` — Zero-dependency `OsString` CLI parser and canonical `--json` / human formatters with explicit `io::Write` error propagation.

## Quick Start

Build the release binary and run a 5-task diamond incremental workflow in a scratch directory:

```bash
cargo build --offline --locked --release
BIN=./target/release/merkle-task-cas
DEMO=$(mktemp -d)
mkdir -p "$DEMO/ws/src"

printf '# hdr v1\n' > "$DEMO/ws/src/hdr.txt"
printf 'left\n' > "$DEMO/ws/src/left.txt"
printf 'right\n' > "$DEMO/ws/src/right.txt"
printf 'side-data\n' > "$DEMO/ws/src/side.txt"

cat > "$DEMO/manifest.json" <<'JSON'
{
  "schema": "mtc.manifest.v1",
  "tasks": [
    {
      "id": "leaf_hdr",
      "deps": [],
      "inputs": ["src/hdr.txt"],
      "outputs": ["out/hdr.txt"],
      "env": {},
      "argv": ["builtin:copy", "--in", "src/hdr.txt", "--out", "out/hdr.txt"]
    },
    {
      "id": "mid_left",
      "deps": ["leaf_hdr"],
      "inputs": ["src/left.txt"],
      "outputs": ["out/left.txt"],
      "env": {"LANE": "L"},
      "argv": ["builtin:concat", "--in", "out/hdr.txt", "--in", "src/left.txt", "--out", "out/left.txt"]
    },
    {
      "id": "mid_right",
      "deps": ["leaf_hdr"],
      "inputs": ["src/right.txt"],
      "outputs": ["out/right.txt"],
      "env": {"LANE": "R"},
      "argv": ["builtin:concat", "--in", "out/hdr.txt", "--in", "src/right.txt", "--out", "out/right.txt"]
    },
    {
      "id": "app_bundle",
      "deps": ["mid_right", "mid_left"],
      "inputs": [],
      "outputs": ["out/bundle.txt"],
      "env": {},
      "argv": ["builtin:concat", "--sep", "---\n", "--in", "out/left.txt", "--in", "out/right.txt", "--out", "out/bundle.txt"]
    },
    {
      "id": "side_report",
      "deps": [],
      "inputs": ["src/side.txt"],
      "outputs": ["out/side.txt"],
      "env": {},
      "argv": ["builtin:copy", "--in", "src/side.txt", "--out", "out/side.txt"]
    }
  ]
}
JSON

# 1. Cold run: 5 executed, 0 cache hits
"$BIN" run --workspace "$DEMO/ws" --manifest "$DEMO/manifest.json" --json

# 2. Warm run: 0 executed, 5 cache hits
"$BIN" run --workspace "$DEMO/ws" --manifest "$DEMO/manifest.json" --json

# 3. Edit src/hdr.txt -> plan shows 1 dirty_direct, 3 dirty_transitive, 1 cache_hit
printf '# hdr v2\n' > "$DEMO/ws/src/hdr.txt"
"$BIN" plan --workspace "$DEMO/ws" --manifest "$DEMO/manifest.json"

# 4. Incremental run: 4 executed, 1 cache hit (side_report)
"$BIN" run --workspace "$DEMO/ws" --manifest "$DEMO/manifest.json" --json

# 5. End-to-end CAS integrity verification and 3-pass hermeticity audit
"$BIN" verify-cas --cas "$DEMO/ws/.mtc-cas"
"$BIN" audit-hermetic --workspace "$DEMO/ws" --manifest "$DEMO/manifest.json"

rm -rf "$DEMO"
```

## Manifest Format

Manifests are strict RFC 8259 UTF-8 JSON documents (no UTF-8 BOM, no lone UTF-16 surrogates, no duplicate keys after Unicode escape decoding):

- Top-level object keys (exact allowlist):
  - `schema`: must be `"mtc.manifest.v1"`.
  - `tasks`: array of task objects (at most `MAX_TASKS`).
- Per-task object keys (exact allowlist):
  - `id`: unique task identifier matching `[A-Za-z0-9._-]{1,128}`.
  - `deps`: array of distinct upstream task IDs defined in the same manifest.
  - `inputs`: array of workspace-relative `RelPath` source files.
  - `outputs`: non-empty array of workspace-relative `RelPath` outputs produced by the task.
  - `env`: object mapping environment keys matching `[A-Za-z_][A-Za-z0-9_]{0,127}` to string values.
  - `argv`: non-empty array starting with a `builtin:*` operator followed by its static flags and operands.
- `RelPath` grammar: printable ASCII (`0x20..=0x7E`), POSIX `/` separators only (no `\`), relative (no leading or trailing `/`, no empty components, no `.` or `..`), bounded by `MAX_PATH_BYTES`, `MAX_PATH_DEPTH`, and `MAX_COMPONENT_BYTES`.

Static validation executes in deterministic 10-rule precedence (`src/manifest.rs`):

1. **Rule 1:** Top-level and per-task schema, known-field allowlist, non-empty `outputs`/`argv`, and per-task resource caps.
2. **Rule 2:** Task ID syntax/uniqueness, env key syntax, and built-in `argv` operator/flag shape only (path operands are validated in Rule 4).
3. **Rule 3:** Dependency existence (`ERR_UNKNOWN_DEP`) and within-task uniqueness (`ERR_DUPLICATE_DEP`).
4. **Rule 4:** Manifest-wide staged path checks across `inputs`, `outputs`, and `argv` path operands: (a) lexical `RelPath` syntax, (b) `.git`/`.hg` reservation under ASCII case-folding, and (c) active `--cas` directory exclusion under ASCII case-folding.
5. **Rule 5:** Within-list `inputs` and `outputs` uniqueness under ASCII case-folding (`ERR_DUPLICATE_PATH`).
6. **Rule 6:** Cross-task output disjointness, including file/directory prefix overlap under ASCII case-folding (`ERR_OVERLAPPING_OUTPUT`).
7. **Rule 7:** Same-task input/output overlap (`ERR_SELF_IO_OVERLAP`), followed by forbidding generated outputs of other tasks in `inputs` (`ERR_GENERATED_PATH_IN_INPUTS`; consume generated files through `deps`).
8. **Rule 8:** Remaining file/directory prefix collisions, cross-case path collisions, and directory-prefix ASCII case-folding collisions (`ERR_PATH_CONFLICT`), plus static binding requiring every `--out` operand to appear in `task.outputs` (`ERR_INVALID_ARGV`).
9. **Rule 9:** DAG acyclicity via deterministic Kahn lexicographical topological sort (`ERR_TASK_CYCLE` with canonical cycle witness).
10. **Rule 10:** Manifest-wide unique I/O path cap (`MAX_TOTAL_IO_FILES`).

## Built-in Actions

Every task executes inside a private `0o700` per-task sandbox containing only its declared workspace `inputs` and copied outputs of its direct `deps`. New outputs are created via `create_new(true)` (`O_EXCL`) and verified against `task.outputs`.

| Operator | Flags | Behavior |
|---|---|---|
| `builtin:copy` | `--in <path>` (req), `--out <path>` (req), `--exec` (opt) | Copies a single input file byte-for-byte to `--out`; sets executable mode (`0o755`) when `--exec` is supplied, otherwise regular mode (`0o644`). |
| `builtin:concat` | `--in <path>` (rep), `--in-if-exists <path>` (rep), `--sep <str>` (opt), `--out <path>` (req) | Concatenates at least one `--in` or `--in-if-exists` operand in argv order, inserting `--sep` between present files; missing `--in-if-exists` paths are skipped. |
| `builtin:replace` | `--in <path>` (req), `--from <non-empty>` (req), `--to <str>` or `--to-env <KEY>` (mutually exclusive, req), `--out <path>` (req) | Replaces all occurrences of `--from` in a UTF-8 input file with literal `--to` or declared task env variable `--to-env` (bounded by `MAX_REPLACE_EXPANSION`). |
| `builtin:sort-lines` | `--in <path>` (req), `--unique` (opt), `--out <path>` (req) | Splits a UTF-8 input file on `\n` (up to `MAX_SORT_LINES`), sorts lines in ascending raw UTF-8 byte order, deduplicates if `--unique` is set, and writes `\n`-terminated output. |
| `builtin:hash-manifest` | `--in <path>` (req, rep), `--out <path>` (req) | Deduplicates and sorts `--in` paths lexicographically, computes FIPS 180-4 SHA-256 of each file, and writes `<64hex>  <path>\n` lines. |
| `builtin:count-bytes` | `--in <path>` (req), `--mode full\|bytes-only` (opt, default `full`), `--out <path>` (req) | Emits canonical JSON `{"bytes":N,"lines":L,"sha256":"..."}` (`full`) or `{"bytes":N}` (`bytes-only`) followed by `\n`. |
| `builtin:audit-nondet` | `--in <path>` (req), `--mode run-nonce\|sandbox-path` (req), `--out <path>` (req) | Test/audit probe that copies `--in` and appends either `nonce=<run_nonce>\n` or `root=<sandbox_root>\n` to exercise non-determinism detection. |

## CLI Usage

```text
merkle-task-cas plan           --workspace <dir> --manifest <file> [--cas <dir>] [--json]
merkle-task-cas run            --workspace <dir> --manifest <file> [--cas <dir>] [--no-cache] [--cas-only] [--verify-inputs] [--jobs <n>] [--trace-out <file>] [--json]
merkle-task-cas explain        --workspace <dir> --manifest <file> --task <id> [--cas <dir>] [--against-action <64hex>] [--json]
merkle-task-cas profile        --workspace <dir> --manifest <file> [--cas <dir>] [--weight hops|bytes|trace] [--trace <file>] [--json]
merkle-task-cas diff           --base <trace.json> --target <trace.json> [--cas <dir>] [--json]
merkle-task-cas pin            --cas <dir> (--list | --name <pin> (--remove | --action <64hex>... | --workspace <dir> --manifest <file>)) [--json]
merkle-task-cas gc             --cas <dir> [--dry-run] [--recover-journal] [--break-stale-lock] [--keep-action <64hex>...] [--json]
merkle-task-cas pack           --cas <dir> --out <file> [--pin <name>] [--action <64hex>...] [--json]
merkle-task-cas unpack         --in <file> [--cas <dir>] [--verify-only] [--overwrite-pins] [--json]
merkle-task-cas verify-cas     --cas <dir> [--format human|json|sarif] [--json]
merkle-task-cas render-svg     --workspace <dir> --manifest <file> --out <file.svg> [--cas <dir>] [--trace <file>] [--title <text>] [--json]
merkle-task-cas audit-hermetic --workspace <dir> --manifest <file> [--cas <dir>] [--json]
```

Additional flags and options:

- `-h`, `--help` — Print usage text to stdout and exit `0`.
- `-V`, `--version` — Print `merkle-task-cas <version>` to stdout and exit `0`.
- `--cas <dir>` — Override the default CAS directory (`<workspace>/.mtc-cas`). When `--cas` lies outside `--workspace`, `<workspace>/.mtc-cas` is not excluded.
- `--no-cache` (`run` only) — Force re-execution of every task and verify receipt determinism against any existing cached receipt.
- `--cas-only` (`run` only) — Commit task outputs to the CAS without materializing outputs into `--workspace`.
- `--verify-inputs` (`run` only) — Re-hash declared workspace inputs after task execution and before committing to CAS to detect external mid-run workspace drift (`ERR_INPUT_MODIFIED_DURING_RUN`, exit `1`).
- `--jobs <n>` (`run` only) — Execute independent DAG waves concurrently up to `n` threads (`1..=MAX_PARALLEL_JOBS`) with exact `--jobs 1` error equivalence and Kahn-prefix workspace materialization. Within one process, CAS object and byte caps are reserved atomically before staging so `--jobs <n>` cannot push the store past `MAX_CAS_OBJECTS` or `MAX_CAS_TOTAL_BYTES`. When a shared resource limit (CAS caps or disk space) is exhausted under `--jobs <n>`, the error matches `--jobs 1`, though concurrent tasks may exhaust the cap earlier so fewer lower-ranked outputs are materialized.
- `--trace-out <file>` (`run` only) — Atomically write a canonical `mtc.trace.v1` deterministic replay trace (`replay_digest` invariant across cold/warm and `--jobs 1..=64`).
- `--weight hops|bytes|trace` (`profile` only) — Select task weight model for overflow-safe critical-path DP (`trace` requires `--trace <file>`).
- `--against-action <64hex>` (`explain` only) — Diff the task's current action preimage field-by-field against a previously stored `.action` digest in `--cas`.
- `--dry-run` (`gc` only) — Compute mark-and-sweep reclamation strictly read-only without mutating any byte in `--cas`.
- `--recover-journal` (`gc` only) — Recover an interrupted `<cas>/journal/gc.journal` after re-marking against current pins, `--keep-action`, and any valid receipts absent from the journal; if only a dead `gc.lock` exists with no journal, reclaims the dead lock cleanly without sweeping.
- `--break-stale-lock` (`gc` only) — Reclaim an `Unknown`-liveness (foreign host/namespace, post-reboot, or macOS) or corrupt lock/lease; safe ONLY when the operator has verified no other process is accessing the CAS store (live locks are NEVER broken).
- `--json` — Emit canonical single-line JSON on stdout for command results and canonical `mtc.error.v1` JSON on stderr for errors.

## Exit Codes

Every `ERR_*` error code maps 1:1 to a stable exit code (`src/error.rs`):

| Exit Code | Meaning | Representative Error Codes |
|---|---|---|
| `0` | Success | — |
| `1` | Domain, CAS integrity, or hermeticity failure | `ERR_CAS_CORRUPT`, `ERR_UNDECLARED_INPUT`, `ERR_NONDETERMINISTIC_ACTION`, `ERR_INPUT_NOT_FOUND`, `ERR_MISSING_ENV`, `ERR_ACTION_FAILED`, `ERR_MISSING_OUTPUT`, `ERR_UNDECLARED_OUTPUT`, `ERR_INPUT_MODIFIED_DURING_RUN`, `ERR_PIN_NOT_FOUND`, `ERR_JOURNAL_CORRUPT`, `ERR_PACK_CORRUPT` |
| `2` | CLI usage, JSON/schema/DAG validation, CAS version mismatch, security refusal, or resource cap | `ERR_CLI_USAGE`, `ERR_UNKNOWN_TASK`, `ERR_INVALID_PIN_NAME`, `ERR_JSON_*`, `ERR_UNKNOWN_ACTION`, `ERR_TASK_CYCLE`, `ERR_RESERVED_PATH`, `ERR_PATH_IN_CAS`, `ERR_PATH_CONFLICT`, `ERR_CAS_VERSION_MISMATCH`, `ERR_SYMLINK_FORBIDDEN`, `ERR_RESOURCE_LIMIT` |
| `3` | OS I/O, CAS lock contention, or atomic CAS persistence error | `ERR_IO`, `ERR_CAS_WRITE_FAILED`, `ERR_CAS_LOCKED` |

Canonical JSON schemas:

| Schema | Surface | Key Fields |
|---|---|---|
| `mtc.plan.v1` | `plan --json` (stdout) | `schema`, `order`, `tasks[]` (`task_id`, `status`, `action_digest`, `cached_output_tree`, `dirty_deps`) |
| `mtc.run.v1` | `run --json` (stdout) | `schema`, `order`, `summary` (`executed`, `cache_hits`), `tasks[]` (`task_id`, `status`, `action_digest`, `input_tree_digest`, `output_tree_digest`, `receipt_sha256`) |
| `mtc.explain.v1` | `explain --json` (stdout) | `schema`, `task_id`, `cache_status`, `cached_output_tree`, `dirty_deps`, `action_digest`, `fingerprint_digest`, `argv_digest`, `env_digest`, `input_tree_digest`, `action_preimage_bytes`, `inputs[]`, `dep_output_digests`, `against_action`, `changes[]` |
| `mtc.trace.v1` | `run --trace-out <file>` | `schema`, `jobs`, `order`, `replay_digest`, `tasks[]` (`task_id`, `wave`, `kahn_rank`, `status`, digests, bytes, `duration_us`) |
| `mtc.profile.v1` | `profile --json` (stdout) | `schema`, `weight_model`, `total_tasks`, `total_edges`, `wave_count`, `max_wave_width`, `total_work`, `critical_path_weight`, `milli_parallelism`, `critical_path[]`, `tasks[]` |
| `mtc.diff.v1` | `diff --json` (stdout) | `schema`, `unchanged`, `changed`, `added`, `removed`, `tasks[]` (`task_id`, `kind`, `base_*`, `target_*`, `action_changes[]`) |
| `mtc.pin.v1` | `pin --json` (stdout) and `<cas>/pins/<name>.pin` | `schema`, `name`, `action_digests[]`, `pin_sha256` (or `pins[]` / `removed`) |
| `mtc.gc.v1` | `gc --json` (stdout) | `schema`, `status`, `dry_run`, `recovered_journal`, `recovered_torn_journal`, `reclaimed_stale_lock`, `pinned_roots`, `reachable_objects`, `reclaimed_*`, `remaining_*` |
| `mtc.pack.v1` | `pack --json` (stdout) | `schema`, `status`, `entries`, `blobs`, `trees`, `actions`, `receipts`, `pins`, `archive_bytes`, `archive_sha256` |
| `mtc.unpack.v1` | `unpack --json` (stdout) | `schema`, `status`, `verify_only`, `entries`, `inserted`, `existed`, `archive_bytes`, `archive_sha256` |
| `mtc.verify-cas.v1` / SARIF 2.1.0 | `verify-cas --format json\|sarif` (stdout) | `mtc.verify-cas.v1` (`schema`, `status`, counts, `pending_gc_journal`, `stale_gc_lock`, `corrupt[]`) or SARIF 2.1.0 (`$schema`, `version`, `runs[]`, `MTC-CAS-001`..`MTC-CAS-007`) |
| `mtc.render-svg.v1` | `render-svg --json` (stdout) | `schema`, `status`, `nodes`, `edges`, `waves`, `bytes`, `sha256`, `critical_path[]` |
| `mtc.audit.v1` | `audit-hermetic --json` (stdout) | `schema`, `status`, `error_code`, `order`, `tasks[]` (`task_id`, `verdict`, `error_code`, `pass1_code`, `detail`) |
| `mtc.error.v1` | Any failing `--json` command (stderr) | `schema`, `code`, `exit_code`, `detail` (plus optional `cycle`, `object`, `pass1_code`) |
| `mtc.receipt.v1` | On-disk `<cas>/actions/sha256/<h[0..2]>/<h[2..4]>/<64hex>.receipt` | `schema`, `action_digest`, `output_tree_digest`, `exit_code`, `output_file_count`, `output_total_bytes`, `receipt_sha256` |

## Supported Platforms

- **Operating systems & architectures:** Unix-only — **Linux (`x86_64`, `aarch64`)** and **macOS (`x86_64`, `aarch64`)**.
- **Rust toolchain:** Rust `edition = "2024"`, MSRV **`1.85.0`**, zero external dependencies.
- **Fail-closed platform gate:** `src/path.rs` pins architecture-specific `O_NOFOLLOW | O_NONBLOCK` constants and rejects unsupported targets at compile time via `compile_error!`, backed by a per-process startup `ELOOP` kernel self-test that verifies symlinks fail closed.

## CAS Layout & Resource Limits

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
├── actions/sha256/<h[0..2]>/<h[2..4]>/
│   └── <action_digest_64hex>.receipt               # Canonical mtc.receipt.v1 JSON + '\n'
├── pins/<name>.pin                                 # Canonical mtc.pin.v1 reachability pin-sets
└── journal/                                        # Single-host local-FS GC locks, leases, epoch & WAL
    ├── gc.lock                                     # Exclusive mtc.lock.v1 GC lock
    ├── gc.lock.reclaim                             # Serialized O_EXCL stale-lock reclaim breaker
    ├── gc.journal                                  # Crash-safe mtc.gc-journal.v1 sweep WAL
    ├── gc.epoch                                    # Monotonic GC epoch counter for read-only scans
    └── leases/w-<pid>-<seq>.lease                  # Shared writer mtc.lock.v1 leases
```

GC concurrency and compatibility boundaries:

- **Single-host, single-user, local filesystem:** Automatic dead-lock detection (`LockLiveness::Dead`) requires a single host, single user (matching lock-file UID, protecting against `hidepid=2` `/proc` mounts), local filesystem, and shared PID namespace on Linux. Locks or leases from a different host (`machine_id`), boot (`boot_id`), PID namespace (`pid_ns_ino`), different file owner UID, or on macOS are classified fail-closed as `Unknown` (never automatically reclaimed; `--break-stale-lock` is safe ONLY when the operator has verified no other process is accessing the CAS store).
- **Over-cap recovery & pending-journal pin removal:** `gc` (including `--dry-run` and `--recover-journal`) uses a separate 4x scan ceiling above the write caps (`MAX_CAS_OBJECTS` / `MAX_CAS_TOTAL_BYTES`) so an over-cap store (for example from multi-process overshoot) can always be reclaimed back under budget; `verify-cas` reports stores between 1x and 4x write caps as a finding rather than refusing verification. `pin --remove` is permitted on over-cap stores and while a pending `journal/gc.journal` exists (provided no `gc.lock` or `gc.lock.reclaim` is held) so recovery remains possible if a crashed GC coincides with a damaged pinned root.
- **Contention backoff:** Under publish-then-check contention between `gc` and concurrent writers (`run`, `pin`, `unpack`) or read-only scans (`verify-cas`, `pack`), either side may safely fail closed with `ERR_CAS_LOCKED` (exit `3`); retry the command or run `gc` during a quiet window.
- **Direct library callers & v0.1.0 interoperability:** Library callers invoking `CasStore::put_*` directly must hold a `CasWriterLease`. Unmodified `v0.1.0` binaries do not know about pins, leases, locks, or journals and must not write concurrently with `v0.2.0` `gc` or while `journal/gc.lock` or `journal/gc.journal` exists.

Default resource caps (`src/limits.rs`):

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
| `MAX_VERSION_FILE_BYTES` | `64` B |
| `MAX_PINS` / `MAX_PIN_ACTIONS` / `MAX_PIN_BYTES` | `1_024` / `8_192` / `1 MiB` |
| `MAX_GC_JOURNAL_BYTES` / `MAX_LOCK_FILE_BYTES` | `16 MiB` / `1 KiB` |
| `MAX_PARALLEL_JOBS` / `MAX_TRACE_BYTES` / `MAX_PACK_BYTES` | `64` / `16 MiB` / `576 MiB` |
| `MAX_SVG_TASKS` / `MAX_SVG_BYTES` | `512` / `4 MiB` |

## Verification

Run the offline, archive-safe verification and security scripts:

```bash
./scripts/verify.sh                  # Full format, clippy, rustdoc, compile-fail, test, bench-build, 12-subcommand smoke, and optional MSRV 1.85.0 matrix
./scripts/verify.sh --require-msrv   # Same matrix, failing closed if Rust 1.85.0 is not installed
./scripts/security.sh                # Contributor/worktree-friendly shipped-root scan, supply-chain, secret/PII/encoding sweep, optional gitleaks, and release_hygiene tests
./scripts/security.sh --strict-tree  # Same checks plus strict top-level tree allowlist (also enabled via MTC_STRICT_TREE=1)
./scripts/security.sh --require-gitleaks
MTC_PERF_BUDGET=1 cargo bench --offline --locked  # Run offline pure-stdlib benchmarks with opt-in sanity ceilings
```

Or run individual Cargo commands directly:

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

Notes:

- **Test-only `mutants` feature:** `mutants` enables `#[doc(hidden)]` fault-injection variants used solely to confirm that the test suite detects broken framing, scheduling, verification, and hermeticity logic in debug builds. It is unrelated to `cargo-mutants` and is rejected in `--release` builds by `compile_error!` in `src/lib.rs`.
- **Filesystem fsync timing:** The 1,599-task `MAX_ACTION_BYTES` boundary integration test exercises crash-safe `sync_all` commits for thousands of CAS objects, so its wall-clock time scales with host filesystem fsync latency (typically ~30–200 s in debug builds vs ~25 s in release builds on ext4).

## Threat Model & Boundaries

- Zero network access, zero third-party crates, zero `unsafe` code, and zero arbitrary process spawning (`std::process::Command` is never called in library or CLI code).
- Manifests are restricted to the closed `builtin:*` registry and cannot target `.git`, `.hg`, or the active `--cas` directory under ASCII case-folding.
- **Workspace overwrite scope:** An untrusted manifest can overwrite existing regular files inside `--workspace` outside `.git`, `.hg`, and the active `--cas` (for example build scripts or project configuration files) whenever `run` materializes declared `outputs` without `--cas-only`. Output materialization walks parent components without following symlinks, refuses symlinks/directories/special files at target paths, and atomically replaces existing regular files by copying verified CAS blobs via `O_EXCL` staging + `rename` (never hard-linking CAS blobs into the workspace).
- Residual boundaries: concurrent same-UID intermediate directory rename races inside a live `--workspace` require OS-level mount isolation; unkeyed local CAS integrity detects bit-rot, dangling refs, unexpected root entries, orphan tree corruption, and inconsistent receipt forgeries (count, total bytes, or declared output path-set mismatch), while a privileged same-UID attacker who recomputes a fully self-consistent receipt pointing at another valid tree with identical declared paths remains an unkeyed-CAS residual boundary requiring cryptographic receipt signing (not implemented). Always point `--cas` at a dedicated directory rather than a filesystem mount root containing entries such as `lost+found`.
- **Reporting security issues:** Report vulnerabilities privately via GitHub Private Vulnerability Reporting / Security Advisories on the repository rather than opening a public issue.

## License

MIT. See `LICENSE`.
