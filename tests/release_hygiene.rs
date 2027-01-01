use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use merkle_task_cas::error::ErrorCode;
use merkle_task_cas::json::{self, JsonValue};
use merkle_task_cas::limits::ResourceLimits;
use merkle_task_cas::manifest::parse_manifest;

fn manifest_dir() -> PathBuf {
    std::env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")))
}

const SHIPPED_ROOTS: &[&str] = &[
    ".gitignore",
    "Cargo.lock",
    "Cargo.toml",
    "LICENSE",
    "README.md",
    "benches",
    "scripts",
    "src",
    "tests",
];

fn collect_shipped_files(root: &Path) -> Vec<(String, PathBuf)> {
    let strict_tree = std::env::var("MTC_STRICT_TREE").as_deref() == Ok("1");
    if strict_tree {
        for entry in fs::read_dir(root).expect("read_dir root") {
            let entry = entry.expect("root dir entry");
            let name = entry
                .file_name()
                .into_string()
                .expect("utf-8 root filename");
            if name == ".git" || name == "target" {
                continue;
            }
            assert!(
                SHIPPED_ROOTS.contains(&name.as_str()),
                "unexpected top-level entry under MTC_STRICT_TREE=1: {name}"
            );
        }
    }

    let mut out = Vec::new();
    let mut stack = Vec::new();
    for &entry_name in SHIPPED_ROOTS {
        let path = root.join(entry_name);
        let meta = fs::symlink_metadata(&path)
            .unwrap_or_else(|e| panic!("required shipped root {entry_name} missing: {e}"));
        if meta.file_type().is_dir() {
            stack.push(path);
        } else if meta.file_type().is_file() {
            out.push((entry_name.to_owned(), path));
        }
    }

    while let Some(dir) = stack.pop() {
        let mut entries: Vec<PathBuf> = fs::read_dir(&dir)
            .expect("read_dir")
            .map(|e| e.expect("dir entry").path())
            .collect();
        entries.sort();
        for path in entries {
            let meta = fs::symlink_metadata(&path).expect("lstat");
            if meta.file_type().is_dir() {
                stack.push(path);
            } else if meta.file_type().is_file() {
                let rel = path
                    .strip_prefix(root)
                    .expect("strip_prefix")
                    .to_str()
                    .expect("utf-8 relpath")
                    .to_owned();
                out.push((rel, path));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

#[derive(Debug, Default)]
struct RustLexed {
    code_tokens: Vec<String>,
    comments: Vec<String>,
    strings: Vec<String>,
}

fn lex_rust_source(src: &str) -> RustLexed {
    let mut res = RustLexed::default();
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;

    while i < n {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comment
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'/' {
            let start = i;
            i += 2;
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            res.comments.push(src[start..i].to_owned());
            continue;
        }
        // Nested block comment
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            let mut depth = 1usize;
            while i < n && depth > 0 {
                if bytes[i] == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            res.comments.push(src[start..i].to_owned());
            continue;
        }
        // Raw string literal: r###"..."###, br###"..."###, cr###"..."###
        let prev_is_ident = i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if !prev_is_ident {
            let r_pos = if b == b'r' {
                Some(i)
            } else if (b == b'b' || b == b'c') && i + 1 < n && bytes[i + 1] == b'r' {
                Some(i + 1)
            } else {
                None
            };
            if let Some(rp) = r_pos {
                let mut j = rp + 1;
                while j < n && bytes[j] == b'#' {
                    j += 1;
                }
                if j < n && bytes[j] == b'"' {
                    let hashes = j - (rp + 1);
                    let body_start = j + 1;
                    let mut k = body_start;
                    let mut found_end = None;
                    while k < n {
                        if bytes[k] == b'"' {
                            let mut h = 0usize;
                            while h < hashes && k + 1 + h < n && bytes[k + 1 + h] == b'#' {
                                h += 1;
                            }
                            if h == hashes {
                                found_end = Some((k, k + 1 + hashes));
                                break;
                            }
                        }
                        k += 1;
                    }
                    let (body_end, next_i) = found_end.expect("unterminated raw string");
                    res.strings.push(src[body_start..body_end].to_owned());
                    res.code_tokens.push("\"STR\"".to_owned());
                    i = next_i;
                    continue;
                }
            }
        }
        // Normal / byte / c string literal
        let str_quote = if b == b'"' {
            Some(i)
        } else if !prev_is_ident && (b == b'b' || b == b'c') && i + 1 < n && bytes[i + 1] == b'"' {
            Some(i + 1)
        } else {
            None
        };
        if let Some(q) = str_quote {
            let body_start = q + 1;
            let mut j = body_start;
            while j < n {
                if bytes[j] == b'\\' {
                    j += 2;
                } else if bytes[j] == b'"' {
                    break;
                } else {
                    j += 1;
                }
            }
            assert!(j < n, "unterminated string literal");
            res.strings.push(src[body_start..j].to_owned());
            res.code_tokens.push("\"STR\"".to_owned());
            i = j + 1;
            continue;
        }
        // Character or byte-character literal (distinct from lifetimes like 'a)
        let char_quote = if b == b'\'' {
            Some(i)
        } else if !prev_is_ident && b == b'b' && i + 1 < n && bytes[i + 1] == b'\'' {
            Some(i + 1)
        } else {
            None
        };
        if let Some(q) = char_quote {
            if q + 1 < n && bytes[q + 1] == b'\\' {
                let mut j = q + 2;
                while j < n && bytes[j] != b'\'' {
                    j += 1;
                }
                if j < n {
                    res.code_tokens.push("'CHR'".to_owned());
                    i = j + 1;
                    continue;
                }
            } else if q + 1 < n {
                let ch = src[q + 1..].chars().next().expect("char");
                let after = q + 1 + ch.len_utf8();
                if after < n && bytes[after] == b'\'' {
                    res.code_tokens.push("'CHR'".to_owned());
                    i = after + 1;
                    continue;
                }
            }
        }
        // Identifier or number token
        if b.is_ascii_alphanumeric() || b == b'_' {
            let start = i;
            i += 1;
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            res.code_tokens.push(src[start..i].to_owned());
            continue;
        }
        // Multi-char punctuation "::"
        if b == b':' && i + 1 < n && bytes[i + 1] == b':' {
            res.code_tokens.push("::".to_owned());
            i += 2;
            continue;
        }
        // Single punctuation byte
        let ch = src[i..].chars().next().expect("char");
        res.code_tokens.push(ch.to_string());
        i += ch.len_utf8();
    }

    res
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Pure character-class tracking-tag grammar check (zero embedded denylist tokens).
/// Rejects standalone tokens matching:
/// - `[A-Z][1-9]` with optional `(a)` / `(b)`
/// - `[A-Z]-[0-9]{2}` with optional trailing `[a-z]`
/// - `[A-Z]-[A-Z]{4,}`
fn find_tracking_tags(text: &str) -> Vec<String> {
    let mut hits = Vec::new();
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;

    while i < n {
        if bytes[i].is_ascii_uppercase() {
            let prev_ok = i == 0 || !is_word_byte(bytes[i - 1]);
            if prev_ok {
                // Pattern 1: [A-Z][1-9] (with optional (a)/(b))
                if i + 1 < n && matches!(bytes[i + 1], b'1'..=b'9') {
                    let after_digit = i + 2;
                    let has_sub = after_digit + 2 < n
                        && bytes[after_digit] == b'('
                        && matches!(bytes[after_digit + 1], b'a' | b'b')
                        && bytes[after_digit + 2] == b')';
                    let end = if has_sub {
                        after_digit + 3
                    } else {
                        after_digit
                    };
                    let next_ok = end == n || !is_word_byte(bytes[end]);
                    let prev_not_hyphen = i == 0 || bytes[i - 1] != b'-';
                    let next_not_hyphen = end == n || bytes[end] != b'-';
                    if next_ok && prev_not_hyphen && next_not_hyphen {
                        hits.push(text[i..end].to_owned());
                        i = end;
                        continue;
                    }
                }
                // Pattern 2: [A-Z]-[0-9]{2}[a-z]?
                if i + 3 < n
                    && bytes[i + 1] == b'-'
                    && bytes[i + 2].is_ascii_digit()
                    && bytes[i + 3].is_ascii_digit()
                {
                    let mut end = i + 4;
                    if end < n && bytes[end].is_ascii_lowercase() {
                        end += 1;
                    }
                    let next_ok = end == n || !is_word_byte(bytes[end]);
                    if next_ok {
                        hits.push(text[i..end].to_owned());
                        i = end;
                        continue;
                    }
                }
                // Pattern 3: [A-Z]-[A-Z]{4,}
                if i + 5 < n && bytes[i + 1] == b'-' {
                    let mut j = i + 2;
                    while j < n && bytes[j].is_ascii_uppercase() {
                        j += 1;
                    }
                    if j - (i + 2) >= 4 {
                        let next_ok = j == n || !is_word_byte(bytes[j]);
                        if next_ok {
                            hits.push(text[i..j].to_owned());
                            i = j;
                            continue;
                        }
                    }
                }
            }
        }
        i += 1;
    }

    hits
}

fn find_md_references(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    while i + 3 <= n {
        if &bytes[i..i + 3] == b".md" {
            let after_ok = i + 3 == n || !is_word_byte(bytes[i + 3]);
            if after_ok {
                let mut start = i;
                while start > 0
                    && (bytes[start - 1].is_ascii_alphanumeric()
                        || matches!(bytes[start - 1], b'_' | b'-' | b'.'))
                {
                    start -= 1;
                }
                if start < i {
                    out.push(text[start..i + 3].to_owned());
                }
            }
            i += 3;
            continue;
        }
        i += 1;
    }
    out
}

fn assert_exact_keys(label: &str, obj: &BTreeMap<String, JsonValue>, allowed: &[&str]) {
    let want: BTreeSet<&str> = allowed.iter().copied().collect();
    let got: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    assert_eq!(
        got, want,
        "positive key allowlist mismatch at {label}: got={got:?}, want={want:?}"
    );
}

fn collect_json_strings_and_keys(val: &JsonValue, out: &mut Vec<String>) {
    match val {
        JsonValue::String(s) => out.push(s.clone()),
        JsonValue::Array(items) => {
            for item in items {
                collect_json_strings_and_keys(item, out);
            }
        }
        JsonValue::Object(map) => {
            for (k, v) in map {
                out.push(k.clone());
                collect_json_strings_and_keys(v, out);
            }
        }
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) => {}
    }
}

fn strip_shell_comments(script: &str) -> String {
    let mut out = String::with_capacity(script.len());
    let bytes = script.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut at_word_start = true;

    while i < n {
        let b = bytes[i];
        if in_single {
            out.push(b as char);
            if b == b'\'' {
                in_single = false;
                at_word_start = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' && i + 1 < n {
                out.push(b as char);
                out.push(bytes[i + 1] as char);
                i += 2;
                continue;
            }
            out.push(b as char);
            if b == b'"' {
                in_double = false;
                at_word_start = false;
            }
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < n {
            out.push(b as char);
            out.push(bytes[i + 1] as char);
            at_word_start = false;
            i += 2;
            continue;
        }
        if b == b'\'' {
            in_single = true;
            out.push('\'');
            at_word_start = false;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_double = true;
            out.push('"');
            at_word_start = false;
            i += 1;
            continue;
        }
        if b == b'#' && at_word_start {
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        let ch = script[i..].chars().next().expect("char");
        out.push(ch);
        at_word_start = matches!(b, b' ' | b'\t' | b'\n' | b';' | b'&' | b'|' | b'(' | b')');
        i += ch.len_utf8();
    }
    out
}

fn contains_local_home_prefix(text: &str) -> bool {
    let bytes = text.as_bytes();
    let n = bytes.len();
    for i in 0..n {
        if bytes[i] != b'/' {
            continue;
        }
        let rest = &text[i + 1..];
        let seg_end = rest.find('/').unwrap_or(rest.len());
        if seg_end < rest.len() {
            let seg = &rest[..seg_end];
            if seg == "home" || seg == "Users" {
                return true;
            }
        }
    }
    false
}

fn is_email_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn is_email_domain_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
}

fn contains_email_shape(text: &str) -> bool {
    let bytes = text.as_bytes();
    let n = bytes.len();
    for i in 0..n {
        if bytes[i] != b'@' {
            continue;
        }
        let mut left = i;
        while left > 0 && is_email_local_byte(bytes[left - 1]) {
            left -= 1;
        }
        if left == i {
            continue;
        }
        let mut right = i + 1;
        while right < n && is_email_domain_byte(bytes[right]) {
            right += 1;
        }
        if right <= i + 1 {
            continue;
        }
        let domain = &text[i + 1..right];
        if let Some(dot) = domain.rfind('.') {
            let host = &domain[..dot];
            let tld = &domain[dot + 1..];
            if !host.is_empty() && tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()) {
                return true;
            }
        }
    }
    false
}

fn contains_pem_private_key_header(text: &str) -> bool {
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    while i + 11 <= n {
        if bytes[i..i + 5].iter().all(|&b| b == b'-') && &bytes[i + 5..i + 11] == b"BEGIN " {
            let line_end = text[i..].find('\n').map_or(n, |off| i + off);
            let rest = &text[i + 11..line_end];
            if let Some(pk_pos) = rest.find("PRIVATE ") {
                let between = &rest[..pk_pos];
                let after_private = &rest[pk_pos + 8..];
                if between
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ')
                    && after_private.len() >= 8
                    && &after_private.as_bytes()[..3] == b"KEY"
                    && after_private.as_bytes()[3..8].iter().all(|&b| b == b'-')
                {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

#[test]
fn license_and_package_metadata_hygiene() {
    let root = manifest_dir();

    let license = fs::read_to_string(root.join("LICENSE")).expect("read LICENSE");
    assert!(license.contains("MIT License"));
    assert!(license.contains("Copyright (c) 2026 pb-commits-it"));
    assert!(license.contains("Permission is hereby granted, free of charge"));

    let cargo_toml = fs::read_to_string(root.join("Cargo.toml")).expect("read Cargo.toml");
    assert!(cargo_toml.contains("license = \"MIT\""));
    assert!(cargo_toml.contains("edition = \"2024\""));
    assert!(cargo_toml.contains("rust-version = \"1.85.0\""));
    assert!(cargo_toml.contains("publish = false"));

    let lines: Vec<&str> = cargo_toml.lines().collect();
    let mut section = "";
    let mut mutants_line: Option<usize> = None;
    for (idx, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed;
            continue;
        }
        if (section == "[dependencies]"
            || section == "[dev-dependencies]"
            || section == "[build-dependencies]")
            && !trimmed.is_empty()
            && !trimmed.starts_with('#')
        {
            panic!("external dependency forbidden in {section}: {trimmed}");
        }
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            if let Some((lhs, _)) = trimmed.split_once('=') {
                let key = lhs.trim().trim_matches('"').trim_matches('\'');
                if (section == "[package]" && key == "build") || key == "package.build" {
                    panic!("Cargo.toml build script key is forbidden: {trimmed}");
                }
            }
        }
        if section == "[features]" && trimmed == "mutants = []" {
            mutants_line = Some(idx);
        }
    }
    let m_idx = mutants_line.expect("mutants = [] in [features]");
    assert!(
        m_idx > 0 && lines[m_idx - 1].trim().starts_with('#'),
        "mutants = [] must have an explanatory '#' comment immediately above it"
    );

    let cargo_lock = fs::read_to_string(root.join("Cargo.lock")).expect("read Cargo.lock");
    let pkg_count = cargo_lock
        .lines()
        .filter(|l| l.trim() == "[[package]]")
        .count();
    assert_eq!(pkg_count, 1, "Cargo.lock must contain exactly one package");
    assert!(cargo_lock.contains("name = \"merkle-task-cas\""));

    assert!(
        !root.join(".github").exists(),
        ".github directory must not exist"
    );
    assert!(
        !root.join("build.rs").exists(),
        "root build.rs build script is forbidden"
    );
    for (rel, _) in collect_shipped_files(&root) {
        let base = rel.rsplit('/').next().unwrap_or(&rel);
        assert_ne!(
            base, "build.rs",
            "build.rs build script is forbidden at any depth: {rel}"
        );
    }
}

#[test]
fn source_safety_and_mutants_hiding() {
    let root = manifest_dir();
    let mut src_files: Vec<PathBuf> = fs::read_dir(root.join("src"))
        .expect("read src/")
        .map(|e| e.expect("entry").path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("rs"))
        .collect();
    src_files.sort();
    assert_eq!(src_files.len(), 20, "expected 20 src/*.rs files");

    let forbid_unsafe_seq = ["#", "!", "[", "forbid", "(", "unsafe_code", ")", "]"];
    let release_mutants_cfg = [
        "#",
        "[",
        "cfg",
        "(",
        "all",
        "(",
        "feature",
        "=",
        "\"STR\"",
        ",",
        "not",
        "(",
        "debug_assertions",
        ")",
        ")",
        ")",
        "]",
        "compile_error",
        "!",
    ];

    let mut total_hidden_mutants_pub_fns = 0usize;

    for path in &src_files {
        let rel = path
            .strip_prefix(&root)
            .expect("strip")
            .to_str()
            .expect("utf-8");
        let src = fs::read_to_string(path).expect("read src file");
        let lexed = lex_rust_source(&src);
        let toks: Vec<&str> = lexed.code_tokens.iter().map(String::as_str).collect();

        if rel == "src/lib.rs" || rel == "src/main.rs" {
            assert!(
                toks.len() >= forbid_unsafe_seq.len()
                    && toks[..forbid_unsafe_seq.len()] == forbid_unsafe_seq,
                "{rel} must begin with active #![forbid(unsafe_code)]"
            );
        }
        if rel == "src/lib.rs" {
            let has_release_guard = toks
                .windows(release_mutants_cfg.len())
                .any(|w| w == release_mutants_cfg);
            assert!(
                has_release_guard,
                "src/lib.rs must contain active release mutants compile_error! guard"
            );
            // Also confirm the actual string literal is "mutants"
            assert!(
                lexed.strings.iter().any(|s| s == "mutants"),
                "src/lib.rs must gate the mutants feature"
            );
        }

        // Forbidden standalone keywords in code tokens: `unsafe` and `extern`
        for &tok in &toks {
            assert_ne!(tok, "unsafe", "forbidden unsafe keyword in {rel}");
            assert_ne!(tok, "extern", "forbidden extern keyword in {rel}");
        }

        // Forbidden path token sequences: process::Command, Command::new, std::net
        for w in toks.windows(3) {
            assert!(
                !(w[0] == "process" && w[1] == "::" && w[2] == "Command"),
                "forbidden process::Command in {rel}"
            );
            assert!(
                !(w[0] == "Command" && w[1] == "::" && w[2] == "new"),
                "forbidden Command::new in {rel}"
            );
            assert!(
                !(w[0] == "std" && w[1] == "::" && w[2] == "net"),
                "forbidden std::net in {rel}"
            );
        }

        // Check `use ...;` statements to also catch grouped imports like `use std::{net, ...};`
        // or `use std::process::{self, Command};`
        let mut idx = 0usize;
        while idx < toks.len() {
            if toks[idx] == "use" {
                let mut end = idx + 1;
                while end < toks.len() && toks[end] != ";" {
                    end += 1;
                }
                let stmt = &toks[idx..end];
                if stmt.contains(&"std") && stmt.contains(&"net") {
                    panic!("forbidden std::net grouped import in {rel}: {stmt:?}");
                }
                if stmt.contains(&"process") && stmt.contains(&"Command") {
                    panic!("forbidden process::Command import in {rel}: {stmt:?}");
                }
                idx = end + 1;
                continue;
            }
            idx += 1;
        }

        // Verify every #[cfg(feature = "mutants")] attached to a `pub fn` has #[doc(hidden)]
        // Walk attribute blocks preceding `pub fn`
        let mut i = 0usize;
        let mut str_idx = 0usize;
        // Build token-to-string-value map so we know which "STR" is "mutants"
        let mut tok_strings: Vec<Option<&str>> = Vec::with_capacity(toks.len());
        for &t in &toks {
            if t == "\"STR\"" {
                tok_strings.push(Some(lexed.strings[str_idx].as_str()));
                str_idx += 1;
            } else {
                tok_strings.push(None);
            }
        }
        assert_eq!(str_idx, lexed.strings.len());

        while i < toks.len() {
            if toks[i] == "#" && i + 1 < toks.len() && toks[i + 1] == "[" {
                let mut has_mutants_cfg = false;
                let mut has_doc_hidden = false;
                let mut j = i;
                while j + 1 < toks.len() && toks[j] == "#" && toks[j + 1] == "[" {
                    let attr_start = j;
                    let mut depth = 0usize;
                    let mut k = j + 1;
                    while k < toks.len() {
                        if toks[k] == "[" {
                            depth += 1;
                        } else if toks[k] == "]" {
                            depth -= 1;
                            if depth == 0 {
                                k += 1;
                                break;
                            }
                        }
                        k += 1;
                    }
                    let attr = &toks[attr_start..k];
                    if attr == ["#", "[", "doc", "(", "hidden", ")", "]"] {
                        has_doc_hidden = true;
                    }
                    if attr == ["#", "[", "cfg", "(", "feature", "=", "\"STR\"", ")", "]"]
                        && tok_strings[attr_start + 6] == Some("mutants")
                    {
                        has_mutants_cfg = true;
                    }
                    j = k;
                }
                if has_mutants_cfg && j + 1 < toks.len() && toks[j] == "pub" && toks[j + 1] == "fn"
                {
                    assert!(
                        has_doc_hidden,
                        "#[cfg(feature = \"mutants\")] pub fn {:?} in {rel} is missing #[doc(hidden)]",
                        toks.get(j + 2)
                    );
                    total_hidden_mutants_pub_fns += 1;
                }
                i = j;
                continue;
            }
            i += 1;
        }
    }

    assert_eq!(
        total_hidden_mutants_pub_fns, 22,
        "expected exactly 22 #[doc(hidden)] mutants pub fns across src/*.rs"
    );

    // Also enforce identical source safety invariants on benches/dag_cas_bench.rs.
    let bench_path = root.join("benches/dag_cas_bench.rs");
    let bench_src = fs::read_to_string(&bench_path).expect("read benches/dag_cas_bench.rs");
    let bench_lexed = lex_rust_source(&bench_src);
    let bench_toks: Vec<&str> = bench_lexed.code_tokens.iter().map(String::as_str).collect();
    assert!(
        bench_toks.len() >= forbid_unsafe_seq.len()
            && bench_toks[..forbid_unsafe_seq.len()] == forbid_unsafe_seq,
        "benches/dag_cas_bench.rs must begin with active #![forbid(unsafe_code)]"
    );
    for &tok in &bench_toks {
        assert_ne!(tok, "unsafe", "forbidden unsafe keyword in bench");
        assert_ne!(tok, "extern", "forbidden extern keyword in bench");
    }
    for w in bench_toks.windows(3) {
        assert!(!(w[0] == "process" && w[1] == "::" && w[2] == "Command"));
        assert!(!(w[0] == "Command" && w[1] == "::" && w[2] == "new"));
        assert!(!(w[0] == "std" && w[1] == "::" && w[2] == "net"));
    }

    // Behavioral check on non-builtin action refusal message
    let bad_manifest = br#"{
        "schema": "mtc.manifest.v1",
        "tasks": [{
            "id": "t",
            "deps": [],
            "inputs": [],
            "outputs": ["out/a.txt"],
            "env": {},
            "argv": ["/bin/sh", "-c", "id"]
        }]
    }"#;
    let err = parse_manifest(bad_manifest, &ResourceLimits::default())
        .expect_err("/bin/sh must be refused");
    assert_eq!(err.code, ErrorCode::UnknownAction);
    assert_eq!(
        err.detail,
        "unknown action \"/bin/sh\"; only builtin:* actions are allowed"
    );
}

#[test]
fn readme_matches_cli_help_and_required_sections() {
    let root = manifest_dir();
    let readme = fs::read_to_string(root.join("README.md")).expect("read README.md");

    let bin = env!("CARGO_BIN_EXE_merkle-task-cas");
    let out = Command::new(bin)
        .arg("--help")
        .output()
        .expect("run --help");
    assert_eq!(out.status.code(), Some(0), "--help must exit 0");
    let help = String::from_utf8(out.stdout).expect("utf-8 help");
    let usage_lines: Vec<&str> = help
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("merkle-task-cas "))
        .collect();
    assert_eq!(usage_lines.len(), 12, "expected 12 subcommand usage lines");
    for line in usage_lines {
        assert!(
            readme.contains(line),
            "README.md missing exact CLI usage line: {line}"
        );
    }

    for section in [
        "## Architecture",
        "## Quick Start",
        "## Manifest Format",
        "## Built-in Actions",
        "## CLI Usage",
        "## Exit Codes",
        "## Supported Platforms",
        "## CAS Layout & Resource Limits",
        "## Verification",
        "## Threat Model & Boundaries",
        "## License",
    ] {
        assert!(
            readme.contains(section),
            "README.md missing required section: {section}"
        );
    }

    for module in [
        "src/action.rs",
        "src/cas.rs",
        "src/cli.rs",
        "src/dag.rs",
        "src/engine.rs",
        "src/error.rs",
        "src/fingerprint.rs",
        "src/gc.rs",
        "src/json.rs",
        "src/limits.rs",
        "src/manifest.rs",
        "src/merkle.rs",
        "src/pack.rs",
        "src/path.rs",
        "src/sarif.rs",
        "src/scheduler.rs",
        "src/sha256.rs",
        "src/svg.rs",
    ] {
        assert!(
            readme.contains(module),
            "README.md missing public module documentation: {module}"
        );
    }

    for token in [
        "MAX_VERSION_FILE_BYTES",
        "`-h`",
        "`--help`",
        "`-V`",
        "`--version`",
        "builtin:copy",
        "builtin:concat",
        "builtin:replace",
        "builtin:sort-lines",
        "builtin:hash-manifest",
        "builtin:count-bytes",
        "builtin:audit-nondet",
        "mtc.plan.v1",
        "mtc.run.v1",
        "mtc.explain.v1",
        "mtc.trace.v1",
        "mtc.profile.v1",
        "mtc.diff.v1",
        "mtc.pin.v1",
        "mtc.gc.v1",
        "mtc.pack.v1",
        "mtc.unpack.v1",
        "mtc.verify-cas.v1",
        "mtc.render-svg.v1",
        "mtc.audit.v1",
        "mtc.error.v1",
        "mtc.receipt.v1",
        "MAX_SVG_TASKS",
        "MAX_SVG_BYTES",
        "MAX_PACK_BYTES",
        "MAX_PARALLEL_JOBS",
        "MAX_PINS",
        "benches/dag_cas_bench.rs",
    ] {
        assert!(
            readme.contains(token),
            "README.md missing required reference token: {token}"
        );
    }
}

#[test]
fn fixtures_schema_and_positive_key_allowlist() {
    let root = manifest_dir();
    let raw = fs::read(root.join("tests/fixtures.json")).expect("read tests/fixtures.json");
    let limits = ResourceLimits {
        max_json_nodes: 256_000,
        ..ResourceLimits::default()
    };
    let parsed = json::parse(&raw, &limits).expect("strict parse tests/fixtures.json");
    let top = parsed.as_object().expect("fixtures root object");

    assert_eq!(
        top.get("schema").and_then(JsonValue::as_str),
        Some("mtc.test-fixtures.v1")
    );
    assert_exact_keys(
        "/",
        top,
        &[
            "schema",
            "project",
            "description",
            "wire_spec_summary",
            "sha256_kat",
            "blobs",
            "trees",
            "action_framing",
            "dag_diamond_incremental",
            "dag_early_cutoff",
            "dag_permutation_invariance",
            "dag_cycle_detection",
            "audit_hermetic",
            "cas_integrity",
            "security_refusals",
        ],
    );

    let section_allowlists: &[(&str, &[&str])] = &[
        (
            "wire_spec_summary",
            &[
                "integer_endianness",
                "hash_algorithm",
                "domain_tags",
                "mode_tags",
            ],
        ),
        ("sha256_kat", &["vectors"]),
        ("blobs", &["vectors"]),
        ("trees", &["vectors"]),
        (
            "action_framing",
            &[
                "argv_collision_pair",
                "env_collision_pair",
                "env_order_invariance",
            ],
        ),
        (
            "dag_diamond_incremental",
            &[
                "workspace_v1",
                "workspace_v2_delta",
                "manifest",
                "expected_kahn_lex_order",
                "v1_cold_run",
                "v2_leaf_mutation",
            ],
        ),
        (
            "dag_early_cutoff",
            &[
                "workspace_v1",
                "workspace_v2",
                "manifest",
                "v1",
                "v2_same_byte_len",
            ],
        ),
        (
            "dag_permutation_invariance",
            &[
                "base_fixture",
                "task_order_permutations",
                "expected_kahn_lex_order",
                "expected_digest_equality",
            ],
        ),
        (
            "dag_cycle_detection",
            &["cycle_3node", "cycle_self_loop", "cycle_multi_branch"],
        ),
        (
            "audit_hermetic",
            &[
                "hermetic_clean",
                "undeclared_input_hard_fail",
                "undeclared_input_silent_drift",
                "undeclared_grandparent_output",
                "nondet_run_nonce",
                "nondet_sandbox_path",
                "ambient_env_not_inherited",
                "ambient_env_not_inherited_audit",
            ],
        ),
        (
            "cas_integrity",
            &[
                "atomic_dedup_and_clean_verify",
                "tamper_blob_1bit",
                "tamper_tree_1bit",
                "tamper_action_1bit",
                "tamper_receipt_1bit",
                "dangling_blob_ref",
                "version_mismatch",
                "corruption_laundering_blocked",
            ],
        ),
        ("security_refusals", &["cases"]),
    ];

    for &(sec, keys) in section_allowlists {
        let obj = top
            .get(sec)
            .and_then(JsonValue::as_object)
            .expect("section object");
        assert_exact_keys(sec, obj, keys);
    }

    // Verify nested objects that previously held tracking metadata stay strictly allowlisted
    let tree_vecs = top["trees"].as_object().expect("trees")["vectors"]
        .as_array()
        .expect("trees.vectors");
    assert_eq!(tree_vecs.len(), 4);
    assert_exact_keys(
        "trees.vectors[3]",
        tree_vecs[3].as_object().expect("vec3"),
        &[
            "id",
            "entries_order_a",
            "entries_order_b",
            "expected_canonical_tree_digest",
            "mutant_unsorted_cba_digest",
        ],
    );

    let cas_int = top["cas_integrity"].as_object().expect("cas_integrity");
    assert_exact_keys(
        "cas_integrity.corruption_laundering_blocked",
        cas_int["corruption_laundering_blocked"]
            .as_object()
            .expect("clb"),
        &[
            "base_fixture",
            "blob_mutation",
            "commands",
            "corrupted_blob_digest",
            "expected_error_code",
            "expected_exit_code",
            "expected_mid_left_action_digest",
            "expected_mid_left_receipt_written",
            "mutant_laundered_mid_left_output_tree_digest",
            "note",
            "truth_mid_left_output_tree_digest",
            "workspace_edit",
        ],
    );

    // Verify all 5 cold-run tasks retain all 4 core digest fields (20/20) + output blob digest (5/5)
    let dd = top["dag_diamond_incremental"].as_object().expect("dd");
    let v1_tasks = dd["v1_cold_run"].as_object().expect("v1")["tasks"]
        .as_object()
        .expect("v1.tasks");
    assert_eq!(v1_tasks.len(), 5);
    let mut core_digests = 0usize;
    let mut blob_digests = 0usize;
    for (tid, tval) in v1_tasks {
        let tobj = tval.as_object().expect("task obj");
        for field in [
            "expected_input_tree_digest",
            "expected_action_digest",
            "expected_output_tree_digest",
            "expected_receipt_sha256",
        ] {
            let hex = tobj
                .get(field)
                .and_then(JsonValue::as_str)
                .expect("core digest");
            assert_eq!(hex.len(), 64, "{tid}.{field} must be 64-hex");
            core_digests += 1;
        }
        let bhex = tobj
            .get("expected_output_blob_digest")
            .and_then(JsonValue::as_str)
            .expect("output blob digest");
        assert_eq!(bhex.len(), 64, "{tid}.expected_output_blob_digest");
        blob_digests += 1;
    }
    assert_eq!(core_digests, 20);
    assert_eq!(blob_digests, 5);

    // Verify all 5 v2 incremental plan statuses
    let v2_plan = dd["v2_leaf_mutation"].as_object().expect("v2")["expected_plan_statuses"]
        .as_object()
        .expect("v2 plan statuses");
    assert_eq!(v2_plan.len(), 5);
    for (tid, want) in [
        ("leaf_hdr", "dirty_direct"),
        ("mid_left", "dirty_transitive"),
        ("mid_right", "dirty_transitive"),
        ("app_bundle", "dirty_transitive"),
        ("side_report", "cache_hit"),
    ] {
        assert_eq!(
            v2_plan.get(tid).and_then(JsonValue::as_str),
            Some(want),
            "v2 plan status mismatch for {tid}"
        );
    }
}

fn is_bad_test_name(name: &str) -> bool {
    let b = name.as_bytes();
    // Starts with [a-z][1-9][a-b]?_
    if b.len() >= 3 && b[0].is_ascii_lowercase() && matches!(b[1], b'1'..=b'9') {
        if b[2] == b'_' {
            return true;
        }
        if b.len() >= 4 && matches!(b[2], b'a' | b'b') && b[3] == b'_' {
            return true;
        }
    }
    // Ends with _[a-z][0-9]{2}
    b.len() >= 4
        && b[b.len() - 4] == b'_'
        && b[b.len() - 3].is_ascii_lowercase()
        && b[b.len() - 2].is_ascii_digit()
        && b[b.len() - 1].is_ascii_digit()
}

fn is_bad_temp_dir_segment(seg: &str) -> bool {
    let b = seg.as_bytes();
    if b.len() < 2 || b.len() > 4 || !b[0].is_ascii_lowercase() {
        return false;
    }
    match b.len() {
        2 => b[1].is_ascii_digit(),
        3 => {
            (b[1].is_ascii_digit() && b[2].is_ascii_digit())
                || (b[1].is_ascii_digit() && matches!(b[2], b'a' | b'b'))
        }
        4 => b[1].is_ascii_digit() && b[2].is_ascii_digit() && matches!(b[3], b'a' | b'b'),
        _ => false,
    }
}

#[test]
fn structural_identifier_and_doc_link_hygiene() {
    let root = manifest_dir();
    let files = collect_shipped_files(&root);
    assert!(!files.is_empty());

    for (rel, path) in &files {
        let text = fs::read_to_string(path).expect("utf-8 shipped file");

        if rel.ends_with(".rs") {
            let lexed = lex_rust_source(&text);

            // 1. Zero section-sign characters in src/ or tests/ comments, and all *.md links exist
            for comment in &lexed.comments {
                assert!(
                    !comment.contains('\u{00A7}'),
                    "section-sign reference forbidden in {rel} comment: {comment}"
                );
                for md in find_md_references(comment) {
                    assert!(
                        root.join(&md).is_file(),
                        "unshipped markdown reference {md:?} in {rel} comment"
                    );
                }
                let tags = find_tracking_tags(comment);
                assert!(
                    tags.is_empty(),
                    "tracking tag(s) {tags:?} in {rel} comment: {comment}"
                );
            }

            for s in &lexed.strings {
                for md in find_md_references(s) {
                    assert!(
                        root.join(&md).is_file(),
                        "unshipped markdown reference {md:?} in {rel} string"
                    );
                }
                let tags = find_tracking_tags(s);
                assert!(
                    tags.is_empty(),
                    "tracking tag(s) {tags:?} in {rel} string: {s}"
                );
            }

            // 2. Test-name & temp_dir grammar checks on tests/**/*.rs
            if rel.starts_with("tests/") {
                let toks: Vec<&str> = lexed.code_tokens.iter().map(String::as_str).collect();
                let mut str_idx = 0usize;
                let mut tok_strings: Vec<Option<&str>> = Vec::with_capacity(toks.len());
                for &t in &toks {
                    if t == "\"STR\"" {
                        tok_strings.push(Some(lexed.strings[str_idx].as_str()));
                        str_idx += 1;
                    } else {
                        tok_strings.push(None);
                    }
                }

                for i in 0..toks.len() {
                    // Check #[test] ... fn <name>
                    if i + 3 < toks.len()
                        && toks[i] == "#"
                        && toks[i + 1] == "["
                        && toks[i + 2] == "test"
                        && toks[i + 3] == "]"
                    {
                        let mut j = i + 4;
                        while j + 1 < toks.len() && toks[j] == "#" && toks[j + 1] == "[" {
                            while j < toks.len() && toks[j] != "]" {
                                j += 1;
                            }
                            if j < toks.len() {
                                j += 1;
                            }
                        }
                        if j + 1 < toks.len() && toks[j] == "fn" {
                            let name = toks[j + 1];
                            assert!(
                                !is_bad_test_name(name),
                                "test function {name:?} in {rel} matches internal tracking-tag naming grammar"
                            );
                        }
                    }

                    // Check temp_dir("...") calls
                    if i + 3 < toks.len()
                        && toks[i] == "temp_dir"
                        && toks[i + 1] == "("
                        && toks[i + 2] == "\"STR\""
                        && toks[i + 3] == ")"
                    {
                        if let Some(prefix) = tok_strings[i + 2] {
                            for seg in prefix.split('-') {
                                assert!(
                                    !is_bad_temp_dir_segment(seg),
                                    "temp_dir({prefix:?}) in {rel} has tracking-tag segment {seg:?}"
                                );
                            }
                        }
                    }
                }
            }
        } else if rel == "tests/fixtures.json" {
            let limits = ResourceLimits {
                max_json_nodes: 256_000,
                ..ResourceLimits::default()
            };
            let parsed = json::parse(text.as_bytes(), &limits).expect("parse fixtures.json");
            let mut items = Vec::new();
            collect_json_strings_and_keys(&parsed, &mut items);
            for item in items {
                for md in find_md_references(&item) {
                    assert!(
                        root.join(&md).is_file(),
                        "unshipped markdown reference {md:?} in {rel}"
                    );
                }
                let tags = find_tracking_tags(&item);
                assert!(
                    tags.is_empty(),
                    "tracking tag(s) {tags:?} in {rel}: {item:?}"
                );
            }
        } else {
            // README.md, scripts/*.sh, Cargo.toml, LICENSE, Cargo.lock, .gitignore
            for md in find_md_references(&text) {
                assert!(
                    root.join(&md).is_file(),
                    "unshipped markdown reference {md:?} in {rel}"
                );
            }
            let tags = find_tracking_tags(&text);
            assert!(tags.is_empty(), "tracking tag(s) {tags:?} in {rel}");
        }
    }
}

#[test]
fn shell_script_fail_closed_hygiene() {
    let root = manifest_dir();
    let scripts_dir = root.join("scripts");
    let mut scripts: Vec<PathBuf> = fs::read_dir(&scripts_dir)
        .expect("read scripts/")
        .map(|e| e.expect("entry").path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("sh"))
        .collect();
    scripts.sort();
    assert!(
        !scripts.is_empty(),
        "expected shell scripts under scripts/*.sh"
    );

    for path in scripts {
        let rel = path
            .strip_prefix(&root)
            .expect("strip")
            .to_str()
            .expect("utf-8");
        let raw = fs::read_to_string(&path).expect("read script");
        let stripped = strip_shell_comments(&raw);

        assert!(
            stripped.contains("set -euo pipefail"),
            "{rel} must set 'set -euo pipefail'"
        );

        // Collect all shell helper function names defined in the script
        let mut fn_names: BTreeSet<String> = BTreeSet::new();
        for line in stripped.lines() {
            let trimmed = line.trim();
            if let Some(pos) = trimmed.find("()") {
                let candidate = trimmed[..pos].trim();
                let candidate = candidate
                    .strip_prefix("function ")
                    .unwrap_or(candidate)
                    .trim();
                if !candidate.is_empty()
                    && candidate
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    fn_names.insert(candidate.to_owned());
                }
            }
        }

        // Tokenize lines outside quotes to check fail-closed shell rules:
        // 1. No leading `!` command negation
        // 2. No subshell `(...)` or brace group `{ ...; }` on left of `||` or `&&`
        // 3. No defined helper function called in `if`/`elif`/`while`/`until` or on left of `||`/`&&`
        // 4. No `| grep -q` (or `| grep -[a-zA-Z]*q`) pipelines
        for (idx, line) in stripped.lines().enumerate() {
            let ln = idx + 1;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            // Strip quoted strings from the line for syntactic operator checks
            let mut unquoted = String::with_capacity(trimmed.len());
            let b = trimmed.as_bytes();
            let mut i = 0usize;
            let mut sq = false;
            let mut dq = false;
            while i < b.len() {
                if sq {
                    if b[i] == b'\'' {
                        sq = false;
                    }
                    i += 1;
                } else if dq {
                    if b[i] == b'\\' && i + 1 < b.len() {
                        i += 2;
                    } else {
                        if b[i] == b'"' {
                            dq = false;
                        }
                        i += 1;
                    }
                } else if b[i] == b'\\' && i + 1 < b.len() {
                    i += 2;
                } else if b[i] == b'\'' {
                    sq = true;
                    unquoted.push_str(" STR ");
                    i += 1;
                } else if b[i] == b'"' {
                    dq = true;
                    unquoted.push_str(" STR ");
                    i += 1;
                } else {
                    unquoted.push(b[i] as char);
                    i += 1;
                }
            }

            // Rule 1: leading `!` command negation at statement start or after control keywords/ops
            let words: Vec<&str> = unquoted.split_whitespace().collect();
            for (wi, &w) in words.iter().enumerate() {
                if w == "!" {
                    let at_cmd_pos = wi == 0
                        || matches!(
                            words[wi - 1],
                            ";" | "&&"
                                | "||"
                                | "if"
                                | "elif"
                                | "while"
                                | "until"
                                | "then"
                                | "do"
                                | "else"
                        )
                        || words[wi - 1].ends_with(';');
                    assert!(
                        !at_cmd_pos,
                        "{rel}:{ln}: forbidden leading '!' command negation: {trimmed}"
                    );
                }
            }

            // Rule 2: no `)` or `}` immediately preceding `||` or `&&`
            // (ignore command substitution `$(...)` by stripping `$(...)` first)
            let mut no_cmdsubst = String::with_capacity(unquoted.len());
            let ub = unquoted.as_bytes();
            let mut ui = 0usize;
            while ui < ub.len() {
                if ub[ui] == b'$' && ui + 1 < ub.len() && ub[ui + 1] == b'(' {
                    let mut depth = 1usize;
                    ui += 2;
                    while ui < ub.len() && depth > 0 {
                        if ub[ui] == b'(' {
                            depth += 1;
                        } else if ub[ui] == b')' {
                            depth -= 1;
                        }
                        ui += 1;
                    }
                    no_cmdsubst.push_str(" SUB ");
                } else {
                    no_cmdsubst.push(ub[ui] as char);
                    ui += 1;
                }
            }
            for op in ["||", "&&"] {
                let mut search_from = 0usize;
                while let Some(pos) = no_cmdsubst[search_from..].find(op) {
                    let abs = search_from + pos;
                    let before = no_cmdsubst[..abs].trim_end();
                    assert!(
                        !before.ends_with(')') && !before.ends_with('}'),
                        "{rel}:{ln}: forbidden compound group before {op}: {trimmed}"
                    );
                    search_from = abs + op.len();
                }
            }

            // Rule 2b: no helper function called under set -e suppression
            // (in if/elif/while/until condition, or on the left of || or &&)
            for fname in &fn_names {
                for (wi, &w) in words.iter().enumerate() {
                    if w == fname {
                        if wi > 0 && matches!(words[wi - 1], "if" | "elif" | "while" | "until") {
                            panic!(
                                "{rel}:{ln}: helper function {fname} called in conditional suppresses set -e: {trimmed}"
                            );
                        }
                        // Check if this statement has || or && later on the same line
                        if words[wi + 1..]
                            .iter()
                            .any(|&tok| tok == "||" || tok == "&&")
                        {
                            panic!(
                                "{rel}:{ln}: helper function {fname} on left of ||/&& suppresses set -e: {trimmed}"
                            );
                        }
                    }
                }
            }

            // Rule 3: no `| grep -q` or `| grep -[a-zA-Z]*q` pipelines
            for pipe_seg in unquoted.split('|').skip(1) {
                let pwords: Vec<&str> = pipe_seg.split_whitespace().collect();
                if pwords.first().copied() == Some("grep") {
                    for &flag in &pwords[1..] {
                        if flag == "--quiet"
                            || flag == "--silent"
                            || (flag.starts_with('-')
                                && !flag.starts_with("--")
                                && flag[1..].contains('q'))
                        {
                            panic!(
                                "{rel}:{ln}: forbidden '| grep -q' pipeline under pipefail: {trimmed}"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn encoding_pii_and_path_hygiene() {
    let root = manifest_dir();
    let files = collect_shipped_files(&root);
    assert!(!files.is_empty());

    for (rel, path) in &files {
        let raw = fs::read(path).expect("read bytes");
        assert!(
            !raw.starts_with(&[0xEF, 0xBB, 0xBF]),
            "UTF-8 BOM forbidden in {rel}"
        );
        assert!(!raw.contains(&0x0D), "CR/CRLF byte forbidden in {rel}");
        assert!(!raw.contains(&0x00), "NUL byte forbidden in {rel}");

        let text = std::str::from_utf8(&raw).expect("shipped file must be valid UTF-8");
        for ch in text.chars() {
            let is_bidi = matches!(
                ch,
                '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}'
            );
            let is_zw = matches!(ch, '\u{200B}'..='\u{200D}' | '\u{FEFF}');
            assert!(
                !is_bidi && !is_zw,
                "hidden bidi/zero-width character U+{:04X} forbidden in {rel}",
                ch as u32
            );
        }

        assert!(
            !contains_local_home_prefix(text),
            "local home path prefix forbidden in {rel}"
        );
        assert!(
            !contains_email_shape(text),
            "email-shaped token forbidden in {rel}"
        );
        assert!(
            !contains_pem_private_key_header(text),
            "PEM private-key header forbidden in {rel}"
        );
    }
}
