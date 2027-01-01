#!/usr/bin/env bash
set -euo pipefail
unset RUSTUP_TOOLCHAIN
export LC_ALL=C CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0

require_gitleaks=0
strict_tree="${MTC_STRICT_TREE:-0}"
for arg in "$@"; do
  case "$arg" in
    --require-gitleaks) require_gitleaks=1 ;;
    --strict-tree) strict_tree=1 ;;
    *)
      echo "Usage: $0 [--require-gitleaks] [--strict-tree]" >&2
      exit 2
      ;;
  esac
done

ROOT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
MTC_SEC_TMP=$(mktemp -d "${TMPDIR:-/tmp}/mtc-security.XXXXXX")
OWNED_TARGET_DIR=""

if [ -z "${CARGO_TARGET_DIR:-}" ]; then
  OWNED_TARGET_DIR=$(mktemp -d "${TMPDIR:-/tmp}/mtc-security-target.XXXXXX")
  export CARGO_TARGET_DIR="$OWNED_TARGET_DIR"
fi

cleanup() {
  rm -rf "$MTC_SEC_TMP"
  if [ -n "$OWNED_TARGET_DIR" ]; then
    rm -rf "$OWNED_TARGET_DIR"
  fi
}
trap cleanup EXIT

no_match() {
  local label="$1"
  shift
  local rc=0
  grep "$@" > "$MTC_SEC_TMP/match.out" || rc=$?
  if [ "$rc" -eq 0 ]; then
    echo "FAIL: forbidden pattern matched ($label):" >&2
    cat "$MTC_SEC_TMP/match.out" >&2
    exit 1
  fi
  if [ "$rc" -ne 1 ]; then
    echo "FAIL: grep error (exit $rc) while checking $label" >&2
    exit 1
  fi
}

cd "$ROOT_DIR"

echo "==> [0/5] Optional ShellCheck"
if command -v shellcheck >/dev/null 2>&1; then
  shellcheck --enable=check-set-e-suppressed "$ROOT_DIR"/scripts/*.sh
else
  echo "INFO: shellcheck not installed; skipping shell lint"
fi

echo "==> [1/5] Shipped top-level surface check (strict_tree=${strict_tree})"
for required in .gitignore Cargo.lock Cargo.toml LICENSE README.md benches scripts src tests; do
  if [ -e "$ROOT_DIR/$required" ]; then
    :
  else
    echo "FAIL: required top-level entry missing: $required" >&2
    exit 1
  fi
done

if [ "$strict_tree" = "1" ]; then
  find "$ROOT_DIR" -mindepth 1 -maxdepth 1 -print | LC_ALL=C sort > "$MTC_SEC_TMP/top.list"
  while IFS= read -r entry; do
    name=$(basename -- "$entry")
    case "$name" in
      .git|target)
        ;;
      .gitignore|Cargo.lock|Cargo.toml|LICENSE|README.md|benches|scripts|src|tests)
        ;;
      *)
        echo "FAIL: unexpected top-level entry: $name" >&2
        exit 1
        ;;
    esac
  done < "$MTC_SEC_TMP/top.list"
fi

echo "==> [2/5] Supply-chain metadata checks"
if [ -e "$ROOT_DIR/build.rs" ] || [ -L "$ROOT_DIR/build.rs" ]; then
  echo 'FAIL: root build.rs build script is forbidden' >&2
  exit 1
fi
grep -Fq -e 'MIT License' "$ROOT_DIR/LICENSE"
grep -Fq -e 'Permission is hereby granted, free of charge' "$ROOT_DIR/LICENSE"
grep -Fq -e 'license = "MIT"' "$ROOT_DIR/Cargo.toml"
grep -Fq -e 'publish = false' "$ROOT_DIR/Cargo.toml"
no_match "package.build in Cargo.toml" -E -n -e '^[[:space:]]*["'\'']?(package\.)?build["'\'']?[[:space:]]*=' -- "$ROOT_DIR/Cargo.toml"
no_match "build-dependencies in Cargo.toml" -E -n -e '^[[:space:]]*\[[^]]*build-dependencies' -- "$ROOT_DIR/Cargo.toml"
pkg_count=$(grep -c -F -e '[[package]]' "$ROOT_DIR/Cargo.lock")
if [ "$pkg_count" -ne 1 ]; then
  echo "FAIL: Cargo.lock must contain exactly 1 package, found $pkg_count" >&2
  exit 1
fi
grep -Fq -e 'name = "merkle-task-cas"' "$ROOT_DIR/Cargo.lock"

echo "==> [3/5] Secrets, PII, encoding, and long-hex sweep across all shipped files"
find \
  "$ROOT_DIR/.gitignore" \
  "$ROOT_DIR/Cargo.lock" \
  "$ROOT_DIR/Cargo.toml" \
  "$ROOT_DIR/LICENSE" \
  "$ROOT_DIR/README.md" \
  "$ROOT_DIR/benches" \
  "$ROOT_DIR/scripts" \
  "$ROOT_DIR/src" \
  "$ROOT_DIR/tests" \
  -type f -print | LC_ALL=C sort > "$MTC_SEC_TMP/files.list"
if [ -s "$MTC_SEC_TMP/files.list" ]; then
  :
else
  echo 'FAIL: no shipped files found' >&2
  exit 1
fi

pat_pem='-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----'
pat_ssh='ssh-(ed25519|rsa|ecdsa) [A-Za-z0-9+/]{20,}'
pat_aws='(AKIA|ASIA)[0-9A-Z]{16}'
pat_gh='gh[pousr]_[A-Za-z0-9]{20,}'
pat_slack='xox[baprs]-[A-Za-z0-9-]{10,}'
pat_sk='sk-[A-Za-z0-9]{20,}'
pat_home='/(home|Users)/'
pat_email='[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}'
pat_privip='(^|[^0-9.])(10\.[0-9]{1,3}|192\.168|172\.(1[6-9]|2[0-9]|3[01]))\.[0-9]{1,3}\.[0-9]{1,3}([^0-9.]|$)'
cr_char=$(printf '\r')
bom_bytes=$(printf '\357\273\277')

while IFS= read -r file; do
  rel="${file#"$ROOT_DIR"/}"

  no_match "PEM private key in $rel" -E -n -e "$pat_pem" -- "$file"
  no_match "OpenSSH key material in $rel" -E -n -e "$pat_ssh" -- "$file"
  no_match "AWS credential prefix in $rel" -E -n -e "$pat_aws" -- "$file"
  no_match "GitHub token prefix in $rel" -E -n -e "$pat_gh" -- "$file"
  no_match "Slack token prefix in $rel" -E -n -e "$pat_slack" -- "$file"
  no_match "Secret key prefix in $rel" -E -n -e "$pat_sk" -- "$file"
  no_match "Local home path in $rel" -E -n -e "$pat_home" -- "$file"
  no_match "Email address in $rel" -E -n -e "$pat_email" -- "$file"
  no_match "Private IPv4 literal in $rel" -E -n -e "$pat_privip" -- "$file"
  no_match "CR byte in $rel" -F -e "$cr_char" -- "$file"
  no_match "UTF-8 BOM in $rel" -F -e "$bom_bytes" -- "$file"

  tr -d '\0' < "$file" > "$MTC_SEC_TMP/nonul"
  if cmp -s "$file" "$MTC_SEC_TMP/nonul"; then
    :
  else
    echo "FAIL: NUL byte found in $rel" >&2
    exit 1
  fi

  case "$rel" in
    tests/fixtures.json)
      ;;
    tests/cas_incremental.rs)
      hex_rc=0
      grep -E -n -e '[0-9a-fA-F]{64,}' -- "$file" > "$MTC_SEC_TMP/hex.out" || hex_rc=$?
      if [ "$hex_rc" -ne 0 ]; then
        echo "FAIL: expected 3 NIST SHA-256 KAT lines in $rel (grep exit $hex_rc)" >&2
        exit 1
      fi
      hex_lines=$(wc -l < "$MTC_SEC_TMP/hex.out" | tr -d ' ')
      if [ "$hex_lines" -ne 3 ]; then
        echo "FAIL: expected exactly 3 long-hex lines in $rel, found $hex_lines" >&2
        cat "$MTC_SEC_TMP/hex.out" >&2
        exit 1
      fi
      while IFS= read -r hline; do
        case "$hline" in
          *e3b0c44298fc1c14*|*ba7816bf8f01cfea*)
            ;;
          *)
            echo "FAIL: unexpected long hex literal in $rel: $hline" >&2
            exit 1
            ;;
        esac
      done < "$MTC_SEC_TMP/hex.out"
      ;;
    *)
      no_match "long hex literal in $rel" -E -n -e '[0-9a-fA-F]{64,}' -- "$file"
      ;;
  esac
done < "$MTC_SEC_TMP/files.list"

echo "==> [4/5] Optional gitleaks scan"
if command -v gitleaks >/dev/null 2>&1; then
  gitleaks detect --no-git --source "$ROOT_DIR" --redact
elif [ "$require_gitleaks" -eq 1 ]; then
  echo 'FAIL: --require-gitleaks set but gitleaks is not installed' >&2
  exit 1
else
  echo 'INFO: gitleaks not installed; skipping gitleaks scan (pass --require-gitleaks to enforce)'
fi

echo "==> [5/5] Rust release hygiene integration tests"
if command -v cargo >/dev/null 2>&1; then
  MTC_STRICT_TREE="$strict_tree" cargo test --locked --offline --test release_hygiene
else
  echo 'FAIL: cargo is required to run release_hygiene tests' >&2
  exit 1
fi

echo "OK: security.sh completed cleanly"
