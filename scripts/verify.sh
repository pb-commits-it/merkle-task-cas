#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C CARGO_NET_OFFLINE=true

require_msrv=0
for arg in "$@"; do
  case "$arg" in
    --require-msrv) require_msrv=1 ;;
    *)
      echo "Usage: $0 [--require-msrv]" >&2
      exit 2
      ;;
  esac
done

ROOT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
MTC_WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/mtc-verify-work.XXXXXX")
MTC_TEST_TMPDIR=$(mktemp -d "${TMPDIR:-/tmp}/mtc-verify-tests.XXXXXX")
OWNED_TARGET_DIR=""

if [ -z "${CARGO_TARGET_DIR:-}" ]; then
  OWNED_TARGET_DIR=$(mktemp -d "${TMPDIR:-/tmp}/mtc-verify-target.XXXXXX")
  export CARGO_TARGET_DIR="$OWNED_TARGET_DIR"
fi

cleanup() {
  rm -rf "$MTC_WORK_DIR" "$MTC_TEST_TMPDIR"
  if [ -n "$OWNED_TARGET_DIR" ]; then
    rm -rf "$OWNED_TARGET_DIR"
  fi
}
trap cleanup EXIT

cd "$ROOT_DIR"

echo "==> [1/13] Optional ShellCheck"
if command -v shellcheck >/dev/null 2>&1; then
  shellcheck --enable=check-set-e-suppressed "$ROOT_DIR"/scripts/*.sh
else
  echo "INFO: shellcheck not installed; skipping shell lint"
fi

echo "==> [2/13] cargo fmt --check"
cargo fmt --check

echo "==> [3/13] cargo clippy (default)"
cargo clippy --all-targets --locked --offline -- -D warnings

echo "==> [4/13] cargo clippy (--features mutants)"
cargo clippy --all-targets --locked --offline --features mutants -- -D warnings

echo "==> [5/13] cargo doc (-D warnings)"
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked --offline

echo "==> [6/13] Release + mutants compile-fail check"
if cargo check --locked --offline --release --features mutants 2>"$MTC_WORK_DIR/mutants.err"; then
  echo 'FAIL: release build with the mutants feature compiled' >&2
  exit 1
fi
grep -Fq -e 'feature "mutants" is forbidden in release builds' "$MTC_WORK_DIR/mutants.err"

echo "==> [7/13] cargo test (debug; note: the 1,599-task sync_all boundary test scales with filesystem fsync latency, typically ~30-200 s in debug vs ~25 s in release)"
TMPDIR="$MTC_TEST_TMPDIR" cargo test --locked --offline

echo "==> [8/13] cargo test (--features mutants)"
TMPDIR="$MTC_TEST_TMPDIR" cargo test --locked --offline --features mutants

echo "==> [9/13] cargo test (--release)"
TMPDIR="$MTC_TEST_TMPDIR" cargo test --locked --offline --release

echo "==> [10/13] cargo build (--release)"
cargo build --locked --offline --release

echo "==> [11/13] MSRV 1.85.0 probe and verification"
if toolchains=$(rustup toolchain list 2>/dev/null); then
  :
else
  toolchains=""
fi
case "$toolchains" in
  *1.85.0*) have_msrv=1 ;;
  *) have_msrv=0 ;;
esac
if [ "$have_msrv" -eq 0 ] && [ "$require_msrv" -eq 1 ]; then
  echo 'FAIL: --require-msrv set but Rust 1.85.0 toolchain is not installed' >&2
  exit 1
fi
if [ "$have_msrv" -eq 1 ]; then
  cargo +1.85.0 clippy --all-targets --locked --offline -- -D warnings
  cargo +1.85.0 clippy --all-targets --locked --offline --features mutants -- -D warnings
  TMPDIR="$MTC_TEST_TMPDIR" cargo +1.85.0 test --locked --offline
else
  echo "INFO: Rust 1.85.0 toolchain not installed; skipping MSRV checks (pass --require-msrv to enforce)"
fi

echo "==> [12/13] Release CLI Quick-Start smoke run"
BIN="$CARGO_TARGET_DIR/release/merkle-task-cas"
SMOKE="$MTC_WORK_DIR/smoke"
mkdir -p "$SMOKE/ws/src"
printf '# hdr v1\n' > "$SMOKE/ws/src/hdr.txt"
printf 'left\n' > "$SMOKE/ws/src/left.txt"
printf 'right\n' > "$SMOKE/ws/src/right.txt"
printf 'side-data\n' > "$SMOKE/ws/src/side.txt"

cat > "$SMOKE/manifest.json" <<'JSON'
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

"$BIN" run --workspace "$SMOKE/ws" --manifest "$SMOKE/manifest.json" --cas "$SMOKE/cas" --json > "$SMOKE/cold.json"
grep -Fq -e '"schema":"mtc.run.v1"' "$SMOKE/cold.json"
grep -Fq -e '"summary":{"cache_hits":0,"executed":5}' "$SMOKE/cold.json"

"$BIN" run --workspace "$SMOKE/ws" --manifest "$SMOKE/manifest.json" --cas "$SMOKE/cas" --json > "$SMOKE/warm.json"
grep -Fq -e '"summary":{"cache_hits":5,"executed":0}' "$SMOKE/warm.json"

printf '# hdr v2\n' > "$SMOKE/ws/src/hdr.txt"

"$BIN" plan --workspace "$SMOKE/ws" --manifest "$SMOKE/manifest.json" --cas "$SMOKE/cas" --json > "$SMOKE/plan.json"
grep -Fq -e '"schema":"mtc.plan.v1"' "$SMOKE/plan.json"
grep -Fq -e '"status":"dirty_direct","task_id":"leaf_hdr"' "$SMOKE/plan.json"
grep -Fq -e '"status":"dirty_transitive","task_id":"mid_left"' "$SMOKE/plan.json"
grep -Fq -e '"status":"dirty_transitive","task_id":"mid_right"' "$SMOKE/plan.json"
grep -Fq -e '"status":"dirty_transitive","task_id":"app_bundle"' "$SMOKE/plan.json"
grep -Fq -e '"status":"cache_hit","task_id":"side_report"' "$SMOKE/plan.json"

"$BIN" run --workspace "$SMOKE/ws" --manifest "$SMOKE/manifest.json" --cas "$SMOKE/cas" --json > "$SMOKE/v2.json"
grep -Fq -e '"summary":{"cache_hits":1,"executed":4}' "$SMOKE/v2.json"

"$BIN" verify-cas --cas "$SMOKE/cas" --json > "$SMOKE/verify.json"
grep -Fq -e '"schema":"mtc.verify-cas.v1"' "$SMOKE/verify.json"
grep -Fq -e '"status":"ok"' "$SMOKE/verify.json"
grep -Fq -e '"corrupt":[]' "$SMOKE/verify.json"
grep -Fq -e '"tmp_leftovers":0' "$SMOKE/verify.json"

"$BIN" audit-hermetic --workspace "$SMOKE/ws" --manifest "$SMOKE/manifest.json" --cas "$SMOKE/cas" --json > "$SMOKE/audit.json"
grep -Fq -e '"schema":"mtc.audit.v1"' "$SMOKE/audit.json"
grep -Fq -e '"status":"ok"' "$SMOKE/audit.json"
grep -Fq -e '"task_id":"leaf_hdr","verdict":"hermetic_ok"' "$SMOKE/audit.json"
grep -Fq -e '"task_id":"app_bundle","verdict":"hermetic_ok"' "$SMOKE/audit.json"
grep -Fq -e '"task_id":"side_report","verdict":"hermetic_ok"' "$SMOKE/audit.json"

cat > "$SMOKE/bad.json" <<'JSON'
{
  "schema": "mtc.manifest.v1",
  "tasks": [
    {
      "id": "bad",
      "deps": [],
      "inputs": [],
      "outputs": ["out/bad.txt"],
      "env": {},
      "argv": ["/bin/sh", "-c", "id"]
    }
  ]
}
JSON

if "$BIN" run --workspace "$SMOKE/ws" --manifest "$SMOKE/bad.json" --cas "$SMOKE/cas" --json > "$SMOKE/bad.out" 2> "$SMOKE/bad.err"; then
  echo 'FAIL: /bin/sh action unexpectedly succeeded' >&2
  exit 1
fi
bad_rc=0
"$BIN" run --workspace "$SMOKE/ws" --manifest "$SMOKE/bad.json" --cas "$SMOKE/cas" --json > "$SMOKE/bad.out" 2> "$SMOKE/bad.err" || bad_rc=$?
if [ "$bad_rc" -ne 2 ]; then
  echo "FAIL: expected exit code 2 for /bin/sh refusal, got $bad_rc" >&2
  exit 1
fi
if [ -s "$SMOKE/bad.out" ]; then
  echo 'FAIL: expected empty stdout on /bin/sh refusal' >&2
  exit 1
fi
grep -Fq -e '"schema":"mtc.error.v1"' "$SMOKE/bad.err"
grep -Fq -e '"code":"ERR_UNKNOWN_ACTION"' "$SMOKE/bad.err"
grep -Fq -e '"exit_code":2' "$SMOKE/bad.err"
grep -Fq -e '"detail":"unknown action \"/bin/sh\"; only builtin:* actions are allowed"' "$SMOKE/bad.err"

rm -rf "$SMOKE"

echo "==> [13/13] Verify zero leaked test temp directories"
leaked=$(find "$MTC_TEST_TMPDIR" -mindepth 1 -maxdepth 1)
if [ -n "$leaked" ]; then
  echo "FAIL: leaked temporary entries after test runs:" >&2
  printf '%s\n' "$leaked" >&2
  exit 1
fi

echo "OK: verify.sh completed cleanly"
