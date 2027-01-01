mod common;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::symlink;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use merkle_task_cas::cas::CasStore;
use merkle_task_cas::engine::{RunOptions, audit_hermetic, run_dag};
use merkle_task_cas::error::ErrorCode;
use merkle_task_cas::json::{self, JsonValue};
use merkle_task_cas::limits::ResourceLimits;
use merkle_task_cas::manifest::parse_manifest;
use merkle_task_cas::path::{RelPath, open_regular_jailed, run_open_flags_self_test_fresh};

use common::{
    bin_path, get_arr, get_str, get_u64, get_val, load_fixtures, parse_json_bytes, run_cli,
    temp_dir, write_file,
};

fn collect_error_pairs(node: &JsonValue, out: &mut Vec<(String, u8)>) {
    match node {
        JsonValue::Object(map) => {
            if let (Some(code), Some(exit)) = (
                map.get("expected_error_code").and_then(JsonValue::as_str),
                map.get("expected_exit_code").and_then(JsonValue::as_u64),
            ) {
                out.push((code.to_owned(), exit as u8));
            }
            for v in map.values() {
                collect_error_pairs(v, out);
            }
        }
        JsonValue::Array(arr) => {
            for v in arr {
                collect_error_pairs(v, out);
            }
        }
        _ => {}
    }
}

fn manifest_one_task(inputs: &[&str], outputs: &[&str], argv: &[&str]) -> Vec<u8> {
    let mut t = BTreeMap::new();
    t.insert("id".to_owned(), JsonValue::String("t".to_owned()));
    t.insert("deps".to_owned(), JsonValue::Array(Vec::new()));
    t.insert(
        "inputs".to_owned(),
        JsonValue::Array(
            inputs
                .iter()
                .map(|s| JsonValue::String((*s).to_owned()))
                .collect(),
        ),
    );
    t.insert(
        "outputs".to_owned(),
        JsonValue::Array(
            outputs
                .iter()
                .map(|s| JsonValue::String((*s).to_owned()))
                .collect(),
        ),
    );
    t.insert("env".to_owned(), JsonValue::Object(BTreeMap::new()));
    t.insert(
        "argv".to_owned(),
        JsonValue::Array(
            argv.iter()
                .map(|s| JsonValue::String((*s).to_owned()))
                .collect(),
        ),
    );

    let mut root = BTreeMap::new();
    root.insert(
        "schema".to_owned(),
        JsonValue::String("mtc.manifest.v1".to_owned()),
    );
    root.insert(
        "tasks".to_owned(),
        JsonValue::Array(vec![JsonValue::Object(t)]),
    );
    json::to_canonical_string(&JsonValue::Object(root)).into_bytes()
}

fn manifest_two_tasks(a_in: &[&str], a_out: &[&str], b_in: &[&str], b_out: &[&str]) -> Vec<u8> {
    let make = |id: &str, ins: &[&str], outs: &[&str]| {
        let mut t = BTreeMap::new();
        t.insert("id".to_owned(), JsonValue::String(id.to_owned()));
        t.insert("deps".to_owned(), JsonValue::Array(Vec::new()));
        t.insert(
            "inputs".to_owned(),
            JsonValue::Array(
                ins.iter()
                    .map(|s| JsonValue::String((*s).to_owned()))
                    .collect(),
            ),
        );
        t.insert(
            "outputs".to_owned(),
            JsonValue::Array(
                outs.iter()
                    .map(|s| JsonValue::String((*s).to_owned()))
                    .collect(),
            ),
        );
        t.insert("env".to_owned(), JsonValue::Object(BTreeMap::new()));
        let in_arg = ins.first().copied().unwrap_or("src/placeholder.txt");
        let out_arg = outs.first().copied().unwrap_or("out/default.txt");
        t.insert(
            "argv".to_owned(),
            JsonValue::Array(vec![
                JsonValue::String("builtin:copy".to_owned()),
                JsonValue::String("--in".to_owned()),
                JsonValue::String(in_arg.to_owned()),
                JsonValue::String("--out".to_owned()),
                JsonValue::String(out_arg.to_owned()),
            ]),
        );
        JsonValue::Object(t)
    };
    let mut root = BTreeMap::new();
    root.insert(
        "schema".to_owned(),
        JsonValue::String("mtc.manifest.v1".to_owned()),
    );
    root.insert(
        "tasks".to_owned(),
        JsonValue::Array(vec![
            make("task_a", a_in, a_out),
            make("task_b", b_in, b_out),
        ]),
    );
    json::to_canonical_string(&JsonValue::Object(root)).into_bytes()
}

#[test]
fn all_48_error_code_exit_code_pairs_in_fixtures_match_registry() {
    let fx = load_fixtures();
    let mut pairs = Vec::new();
    collect_error_pairs(&fx, &mut pairs);
    assert_eq!(
        pairs.len(),
        48,
        "tests/fixtures.json must have exactly 48 error pairs"
    );

    for (code_str, expected_exit) in pairs {
        let code = ErrorCode::from_str_code(&code_str)
            .unwrap_or_else(|| panic!("unregistered error code {code_str}"));
        assert_eq!(
            code.exit_code().as_u8(),
            expected_exit,
            "exit code mismatch for {code_str}"
        );
        assert_eq!(code.as_str(), code_str);
    }
}

#[test]
fn all_31_security_refusals_from_fixtures() {
    let fx = load_fixtures();
    let cases = get_arr(get_val(&fx, "security_refusals"), "cases");
    assert_eq!(cases.len(), 31);

    let limits = ResourceLimits::default();
    let fs_root = temp_dir("mtc-sec-fs");
    let src_dir = fs_root.path().join("src");
    fs::create_dir(&src_dir).unwrap();
    fs::write(src_dir.join("a.txt"), b"a\n").unwrap();
    symlink("/etc/hosts", src_dir.join("link_escape.txt")).unwrap();
    symlink("a.txt", src_dir.join("link_internal.txt")).unwrap();
    fs::create_dir(src_dir.join("adir")).unwrap();
    // Create real Unix FIFO for fifo_input check
    let fifo_path = src_dir.join("pipe.fifo");
    let mkfifo_status = Command::new("mkfifo")
        .arg(&fifo_path)
        .status()
        .expect("run mkfifo");
    assert!(mkfifo_status.success(), "mkfifo failed");
    let fs_canon = fs::canonicalize(fs_root.path()).unwrap();

    let mut verified = 0usize;
    for case in cases {
        let id = get_str(case, "id");
        let want_code = get_str(case, "expected_error_code");
        let want_exit = get_u64(case, "expected_exit_code") as u8;
        let map = case.as_object().unwrap();

        let got_err = if let Some(p) = map.get("path").and_then(JsonValue::as_str) {
            let raw = manifest_one_task(
                &[p],
                &["out/x.txt"],
                &["builtin:copy", "--in", p, "--out", "out/x.txt"],
            );
            parse_manifest(&raw, &limits).expect_err(id)
        } else if let Some(argv_val) = map.get("argv").and_then(JsonValue::as_array) {
            let argv: Vec<&str> = argv_val.iter().map(|v| v.as_str().unwrap()).collect();
            let raw = manifest_one_task(&["src/a.txt"], &["out/b.txt"], &argv);
            parse_manifest(&raw, &limits).expect_err(id)
        } else if let Some(raw_json) = map.get("raw_json").and_then(JsonValue::as_str) {
            parse_manifest(raw_json.as_bytes(), &limits).expect_err(id)
        } else if map.contains_key("inputs") && !map.contains_key("setup") {
            let ins: Vec<&str> = get_arr(case, "inputs")
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect();
            let raw = manifest_one_task(
                &ins,
                &["out/a.bin"],
                &["builtin:copy", "--in", ins[0], "--out", "out/a.bin"],
            );
            parse_manifest(&raw, &limits).expect_err(id)
        } else if map.keys().any(|k| k.starts_with("task_")) {
            let get_list = |k: &str, default: &[&'static str]| -> Vec<&str> {
                map.get(k)
                    .and_then(JsonValue::as_array)
                    .map(|a| a.iter().map(|v| v.as_str().unwrap()).collect())
                    .unwrap_or_else(|| default.to_vec())
            };
            let a_in = get_list("task_a_inputs", &[]);
            let a_out = get_list("task_a_outputs", &["out/a.bin"]);
            let b_in = get_list("task_b_inputs", &[]);
            let b_out = get_list("task_b_outputs", &["out/b.bin"]);
            let raw = manifest_two_tasks(&a_in, &a_out, &b_in, &b_out);
            parse_manifest(&raw, &limits).expect_err(id)
        } else {
            match id {
                "symlink_escaping_root" => {
                    open_regular_jailed(&fs_canon, &RelPath::parse("src/link_escape.txt").unwrap())
                        .expect_err(id)
                }
                "symlink_internal_refused" => open_regular_jailed(
                    &fs_canon,
                    &RelPath::parse("src/link_internal.txt").unwrap(),
                )
                .expect_err(id),
                "fifo_input" => {
                    open_regular_jailed(&fs_canon, &RelPath::parse("src/pipe.fifo").unwrap())
                        .expect_err(id)
                }
                "input_is_directory" => {
                    open_regular_jailed(&fs_canon, &RelPath::parse("src/adir").unwrap())
                        .expect_err(id)
                }
                "json_depth_33" => {
                    let deep = format!("{}{}", "[".repeat(33), "]".repeat(33));
                    parse_manifest(deep.as_bytes(), &limits).expect_err(id)
                }
                "resource_cap_oversize_file" => {
                    let ws = temp_dir("mtc-sec-bigfile");
                    let cas_dir = temp_dir("mtc-sec-bigcas");
                    // Create a sparse 16 MiB + 1 byte file (instantaneous, zero RAM spike).
                    let big_path = ws.path().join("src/big.bin");
                    fs::create_dir_all(big_path.parent().unwrap()).unwrap();
                    let f = File::create(&big_path).unwrap();
                    f.set_len(16 * 1024 * 1024 + 1).unwrap();
                    drop(f);
                    let raw = manifest_one_task(
                        &["src/big.bin"],
                        &["out/big.bin"],
                        &[
                            "builtin:copy",
                            "--in",
                            "src/big.bin",
                            "--out",
                            "out/big.bin",
                        ],
                    );
                    let m = parse_manifest(&raw, &limits).unwrap();
                    run_dag(
                        ws.path(),
                        &CasStore::open(cas_dir.path()),
                        &m,
                        RunOptions::default(),
                    )
                    .expect_err(id)
                }
                other => panic!("unhandled security refusal fixture {other}"),
            }
        };

        assert_eq!(got_err.code.as_str(), want_code, "fixture {id}");
        assert_eq!(got_err.exit_code().as_u8(), want_exit, "fixture {id}");
        verified += 1;
    }

    assert_eq!(verified, 31);
}

#[test]
fn mercurial_hg_reservation_and_lookalikes() {
    let limits = ResourceLimits::default();
    for bad in [".hg/hgrc", ".HG/hgrc", "sub/.Hg/requires", ".hg", "a/.hG"] {
        let raw = manifest_one_task(
            &["src/a.txt"],
            &[bad],
            &["builtin:copy", "--in", "src/a.txt", "--out", bad],
        );
        let err = parse_manifest(&raw, &limits).expect_err(bad);
        assert_eq!(err.code, ErrorCode::ReservedPath, "bad path {bad}");
        assert_eq!(err.exit_code().as_u8(), 2);
    }

    for good in [
        ".hgignore",
        "src/hg/x.txt",
        "x.hg",
        ".gitignore",
        ".github/ci.yml",
    ] {
        let raw = manifest_one_task(
            &["src/a.txt"],
            &[good],
            &["builtin:copy", "--in", "src/a.txt", "--out", good],
        );
        assert!(
            parse_manifest(&raw, &limits).is_ok(),
            "legal lookalike {good} must be accepted"
        );
    }
}

#[test]
fn open_flags_startup_self_test_succeeds() {
    run_open_flags_self_test_fresh().expect("O_NOFOLLOW|O_NONBLOCK startup self-test must pass");
}

#[test]
fn cli_dev_full_stdout_write_error_exits_nonzero_cleanly() {
    let dev_full = match File::options().write(true).open("/dev/full") {
        Ok(f) => f,
        Err(_) => return, // Skip only if platform lacks /dev/full (always present on Linux)
    };
    let ws = temp_dir("mtc-devfull-ws");
    let md = temp_dir("mtc-devfull-man");
    write_file(ws.path(), "src/a.txt", b"hello\n");
    let mp = md.path().join("m.json");
    fs::write(
        &mp,
        manifest_one_task(
            &["src/a.txt"],
            &["out/a.txt"],
            &["builtin:copy", "--in", "src/a.txt", "--out", "out/a.txt"],
        ),
    )
    .unwrap();

    let output = Command::new(bin_path())
        .args([
            "plan",
            "--workspace",
            ws.path().to_str().unwrap(),
            "--manifest",
            mp.to_str().unwrap(),
            "--json",
        ])
        .stdout(Stdio::from(dev_full))
        .stderr(Stdio::piped())
        .output()
        .expect("spawn against /dev/full");

    assert_eq!(
        output.status.code(),
        Some(3),
        "writing to /dev/full must exit cleanly with code 3 (ERR_IO), stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let err_j = parse_json_bytes(&output.stderr);
    assert_eq!(get_str(&err_j, "code"), "ERR_IO");
}

#[test]
fn cli_non_utf8_argv_exits_cleanly_without_panic() {
    let bad_arg = OsString::from_vec(vec![0xff, 0xfe, b'x']);
    let output = Command::new(bin_path())
        .arg(&bad_arg)
        .arg("--json")
        .output()
        .expect("spawn with non-UTF-8 argv");

    assert_eq!(output.status.code(), Some(2));
    let err_j = parse_json_bytes(&output.stderr);
    assert_eq!(get_str(&err_j, "code"), "ERR_CLI_USAGE");

    // Also test non-UTF-8 flag value
    let output2 = Command::new(bin_path())
        .arg("verify-cas")
        .arg("--cas")
        .arg(&bad_arg)
        .arg("--json")
        .output()
        .expect("spawn with non-UTF-8 flag val");
    assert_eq!(output2.status.code(), Some(2));
    assert_eq!(
        get_str(&parse_json_bytes(&output2.stderr), "code"),
        "ERR_CLI_USAGE"
    );
}

#[test]
fn resource_caps_manifest_cas_and_audit_enforced_fail_closed() {
    // 1. MAX_MANIFEST_BYTES
    let tiny = ResourceLimits {
        max_manifest_bytes: 16,
        ..ResourceLimits::default()
    };
    assert_eq!(
        parse_manifest(b"{\"schema\":\"mtc.manifest.v1\",\"tasks\":[]}", &tiny)
            .unwrap_err()
            .code,
        ErrorCode::ResourceLimit
    );

    // 2. MAX_CAS_OBJECTS
    let ws = temp_dir("mtc-cap-ws");
    let cas_dir = temp_dir("mtc-cap-cas");
    write_file(ws.path(), "src/a.txt", b"hello\n");
    let raw = manifest_one_task(
        &["src/a.txt"],
        &["out/a.txt"],
        &["builtin:copy", "--in", "src/a.txt", "--out", "out/a.txt"],
    );
    let m = parse_manifest(&raw, &ResourceLimits::default()).unwrap();
    let cap_cas = ResourceLimits {
        max_cas_objects: 2,
        ..ResourceLimits::default()
    };
    let err = run_dag(
        ws.path(),
        &CasStore::open(cas_dir.path()),
        &m,
        RunOptions {
            no_cache: false,
            cas_only: true,
            limits: cap_cas,
        },
    )
    .expect_err("exceeding max_cas_objects must fail");
    assert_eq!(err.code, ErrorCode::ResourceLimit);

    // 3. MAX_WORKSPACE_SCAN_FILES & MAX_AUDIT_TOTAL_BYTES
    write_file(ws.path(), "src/b.txt", b"1234567890");
    write_file(ws.path(), "src/c.txt", b"1234567890");
    let cap_scan = ResourceLimits {
        max_workspace_scan_files: 1,
        ..ResourceLimits::default()
    };
    assert_eq!(
        audit_hermetic(ws.path(), None, &m, &cap_scan)
            .unwrap_err()
            .code,
        ErrorCode::ResourceLimit
    );
    let cap_audit = ResourceLimits {
        max_audit_total_bytes: 8,
        ..ResourceLimits::default()
    };
    assert_eq!(
        audit_hermetic(ws.path(), None, &m, &cap_audit)
            .unwrap_err()
            .code,
        ErrorCode::ResourceLimit
    );

    // 4. CLI usage refusal on unknown subcommand, plus --help, --version, and human output modes
    let out = run_cli(&["bogus-subcommand", "--json"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(
        get_str(&parse_json_bytes(&out.stderr), "code"),
        "ERR_CLI_USAGE"
    );

    let help_out = run_cli(&["--help"]);
    assert_eq!(help_out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&help_out.stdout).contains("merkle-task-cas"));

    let ver_out = run_cli(&["--version"]);
    assert_eq!(ver_out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&ver_out.stdout).contains(env!("CARGO_PKG_VERSION")));

    // 5. MAX_REPLACE_EXPANSION and MAX_SORT_LINES caps
    let cap_replace = ResourceLimits {
        max_replace_expansion: 8,
        ..ResourceLimits::default()
    };
    let rep_m = parse_manifest(
        &manifest_one_task(
            &["src/a.txt"],
            &["out/r.txt"],
            &[
                "builtin:replace",
                "--in",
                "src/a.txt",
                "--out",
                "out/r.txt",
                "--from",
                "l",
                "--to",
                "1234567890",
            ],
        ),
        &cap_replace,
    )
    .unwrap();
    let rep_cas = temp_dir("mtc-cap-rep");
    let rep_err = run_dag(
        ws.path(),
        &CasStore::open(rep_cas.path()),
        &rep_m,
        RunOptions {
            no_cache: false,
            cas_only: true,
            limits: cap_replace,
        },
    )
    .expect_err("replace expansion cap must fail");
    assert_eq!(rep_err.code, ErrorCode::ResourceLimit);

    let cap_sort = ResourceLimits {
        max_sort_lines: 2,
        ..ResourceLimits::default()
    };
    write_file(ws.path(), "src/lines.txt", b"c\nb\na\n");
    let sort_m = parse_manifest(
        &manifest_one_task(
            &["src/lines.txt"],
            &["out/s.txt"],
            &[
                "builtin:sort-lines",
                "--in",
                "src/lines.txt",
                "--out",
                "out/s.txt",
            ],
        ),
        &cap_sort,
    )
    .unwrap();
    let sort_cas = temp_dir("mtc-cap-sort");
    let sort_err = run_dag(
        ws.path(),
        &CasStore::open(sort_cas.path()),
        &sort_m,
        RunOptions {
            no_cache: false,
            cas_only: true,
            limits: cap_sort,
        },
    )
    .expect_err("sort lines cap must fail");
    assert_eq!(sort_err.code, ErrorCode::ResourceLimit);

    // 6. Symlink VERSION inside CAS refused with ERR_SYMLINK_FORBIDDEN (exit 2)
    let sym_cas = temp_dir("mtc-sym-ver-cas");
    fs::write(sym_cas.path().join("real_ver"), b"MTC1\n").unwrap();
    symlink(
        sym_cas.path().join("real_ver"),
        sym_cas.path().join("VERSION"),
    )
    .unwrap();
    let sym_out = run_cli(&[
        "verify-cas",
        "--cas",
        sym_cas.path().to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(sym_out.status.code(), Some(2));
    assert_eq!(
        get_str(&parse_json_bytes(&sym_out.stderr), "code"),
        "ERR_SYMLINK_FORBIDDEN"
    );
}

#[test]
fn four_mib_utf8_manifest_parses_in_linear_time() {
    // Build a ~3.93 MiB valid JSON manifest filled with 2-byte UTF-8 ('é') strings,
    // staying strictly within MAX_JSON_STRING_BYTES (64 KiB), MAX_JSON_NODES, and
    // MAX_MANIFEST_BYTES (4 MiB), with an unknown top-level field ("extra") so validation
    // must reject it with ERR_UNKNOWN_FIELD (exit 2) in O(n) time (< 5 s, never quadratic).
    let chunk = "é".repeat(32_700); // 65,400 bytes <= 65,536 MAX_JSON_STRING_BYTES
    assert_eq!(chunk.len(), 65_400);
    let mut raw = String::with_capacity(4_130_000);
    raw.push_str(r#"{"schema":"mtc.manifest.v1","tasks":[],"extra":["#);
    for i in 0..63 {
        if i > 0 {
            raw.push(',');
        }
        raw.push('"');
        raw.push_str(&chunk);
        raw.push('"');
    }
    raw.push_str("]}");
    assert!(raw.len() > 4_000_000);
    assert!(raw.len() <= 4 * 1024 * 1024);

    let ws = temp_dir("mtc-utf8-ws");
    let md = temp_dir("mtc-utf8-man");
    let mp = md.path().join("manifest.json");
    let out_file = md.path().join("stdout.txt");
    let err_file = md.path().join("stderr.txt");
    fs::write(&mp, raw.as_bytes()).unwrap();

    let budget = Duration::from_secs(5);
    let started = Instant::now();
    let mut child = Command::new(bin_path())
        .args([
            "plan",
            "--workspace",
            ws.path().to_str().unwrap(),
            "--manifest",
            mp.to_str().unwrap(),
            "--json",
        ])
        .stdout(Stdio::from(File::create(&out_file).unwrap()))
        .stderr(Stdio::from(File::create(&err_file).unwrap()))
        .spawn()
        .expect("spawn CLI for 4 MiB UTF-8 manifest");

    let status = loop {
        if let Some(st) = child.try_wait().expect("try_wait 4 MiB UTF-8 child") {
            break st;
        }
        if started.elapsed() > budget {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "UTF-8 linear-time regression: parsing {}-byte 2-byte UTF-8 manifest exceeded {:?} budget",
                raw.len(),
                budget
            );
        }
        thread::sleep(Duration::from_millis(10));
    };

    assert!(
        started.elapsed() < budget,
        "4 MiB UTF-8 CLI parse took {:?}, expected < {:?}",
        started.elapsed(),
        budget
    );
    assert_eq!(status.code(), Some(2));
    let stderr_bytes = fs::read(&err_file).unwrap();
    let err_j = parse_json_bytes(&stderr_bytes);
    assert_eq!(get_str(&err_j, "code"), "ERR_UNKNOWN_FIELD");

    // Also verify in-process library parse is O(n) well within budget.
    let lib_start = Instant::now();
    let err = parse_manifest(raw.as_bytes(), &ResourceLimits::default())
        .expect_err("extra field must fail");
    assert!(
        lib_start.elapsed() < budget,
        "4 MiB UTF-8 library parse took {:?}, expected < {:?}",
        lib_start.elapsed(),
        budget
    );
    assert_eq!(err.code, ErrorCode::UnknownField);
    assert_eq!(err.exit_code().as_u8(), 2);
}
