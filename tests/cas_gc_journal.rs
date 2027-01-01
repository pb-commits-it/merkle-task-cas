mod common;

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use merkle_task_cas::cas::{CasStore, verify_cas};
use merkle_task_cas::engine::{RunOptions, run_dag};
use merkle_task_cas::error::ErrorCode;
use merkle_task_cas::gc::{
    CasGcLock, CasWriterLease, GcEvent, GcOptions, LockHolder, LockLiveness,
    classify_lock_liveness, current_host_lock_record, decode_lock_record_strict,
    encode_lock_record, gc_cas, gc_cas_with_observer, is_valid_pin_name, pin_list,
    pin_manifest_receipts, pin_remove, pin_set_actions,
};
use merkle_task_cas::limits::ResourceLimits;
use merkle_task_cas::manifest::parse_manifest;

use common::{get_arr, get_str, parse_json_bytes, run_cli, temp_dir, write_file};

fn single_copy_manifest(in_rel: &str, out_rel: &str) -> Vec<u8> {
    format!(
        r#"{{
  "schema": "mtc.manifest.v1",
  "tasks": [
    {{
      "id": "copy_one",
      "deps": [],
      "inputs": ["{in_rel}"],
      "outputs": ["{out_rel}"],
      "env": {{}},
      "argv": ["builtin:copy", "--in", "{in_rel}", "--out", "{out_rel}"]
    }}
  ]
}}"#
    )
    .into_bytes()
}

/// Manifest producing a shared directory subtree at BOTH depth 1 (`x/leaf.txt`) and depth 2
/// (`b/x/leaf.txt`) with identical leaf content so the subtree tree object has two distinct
/// parent trees at different depths!
fn shared_subtree_manifest() -> Vec<u8> {
    br#"{
  "schema": "mtc.manifest.v1",
  "tasks": [
    {
      "id": "shallow_x",
      "deps": [],
      "inputs": ["src/shared.txt"],
      "outputs": ["x/leaf.txt"],
      "env": {},
      "argv": ["builtin:copy", "--in", "src/shared.txt", "--out", "x/leaf.txt"]
    },
    {
      "id": "deep_bx",
      "deps": [],
      "inputs": ["src/shared.txt"],
      "outputs": ["b/x/leaf.txt"],
      "env": {},
      "argv": ["builtin:copy", "--in", "src/shared.txt", "--out", "b/x/leaf.txt"]
    }
  ]
}"#
    .to_vec()
}

fn snapshot_tree_bytes(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let mut entries: Vec<PathBuf> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        entries.sort();
        for p in entries {
            let meta = fs::symlink_metadata(&p).unwrap();
            let rel = p.strip_prefix(root).unwrap().to_string_lossy().into_owned();
            if meta.file_type().is_dir() {
                out.insert(format!("dir:{rel}"), Vec::new());
                stack.push(p);
            } else {
                out.insert(format!("file:{rel}"), fs::read(&p).unwrap());
            }
        }
    }
    out
}

#[test]
fn pin_crud_validation_and_gc_mark_sweep_with_strict_readonly_dry_run() {
    let ws = temp_dir("mtc-gc-basic-ws");
    let cas_dir = temp_dir("mtc-gc-basic-cas");
    let man_dir = temp_dir("mtc-gc-basic-man");
    let limits = ResourceLimits::default();
    let cas = CasStore::open(cas_dir.path());

    // Invalid pin names fail closed with ERR_INVALID_PIN_NAME (exit 2).
    for bad in [
        "", ".", "..", ".git", ".hg", ".hidden", "a/b", "a\\b", "a b",
    ] {
        assert!(!is_valid_pin_name(bad));
        let err = pin_set_actions(&cas, bad, &[], &limits).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidPinName);
        assert_eq!(err.exit_code().as_u8(), 2);
    }

    // Build v1 (unpinned) and v2 (pinned).
    write_file(ws.path(), "src/in.txt", b"payload-v1\n");
    let man_bytes = single_copy_manifest("src/in.txt", "out/nested/a.txt");
    let man_path = man_dir.path().join("m.json");
    fs::write(&man_path, &man_bytes).unwrap();
    let manifest = parse_manifest(&man_bytes, &limits).unwrap();

    let run_v1 = run_dag(
        ws.path(),
        &cas,
        &manifest,
        RunOptions {
            no_cache: false,
            cas_only: true,
            limits: limits.clone(),
        },
    )
    .unwrap();
    assert_eq!(run_v1.len(), 1);

    write_file(ws.path(), "src/in.txt", b"payload-v2\n");
    let run_v2 = run_dag(
        ws.path(),
        &cas,
        &manifest,
        RunOptions {
            no_cache: false,
            cas_only: true,
            limits: limits.clone(),
        },
    )
    .unwrap();
    assert_ne!(run_v1[0].action_digest, run_v2[0].action_digest);

    // Pin v2 via CLI --workspace --manifest.
    let pin_out = run_cli(&[
        "pin",
        "--cas",
        cas_dir.path().to_str().unwrap(),
        "--name",
        "release-v2",
        "--workspace",
        ws.path().to_str().unwrap(),
        "--manifest",
        man_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(pin_out.status.code(), Some(0));
    let pin_json = parse_json_bytes(&pin_out.stdout);
    assert_eq!(get_str(&pin_json, "schema"), "mtc.pin.v1");
    assert_eq!(get_str(&pin_json, "name"), "release-v2");

    // Case-fold collision on pin name must fail with ERR_INVALID_PIN_NAME.
    let err_cf = pin_set_actions(&cas, "Release-V2", &[run_v2[0].action_digest], &limits)
        .expect_err("case-fold pin collision must fail");
    assert_eq!(err_cf.code, ErrorCode::InvalidPinName);

    // List pins via CLI.
    let list_out = run_cli(&[
        "pin",
        "--cas",
        cas_dir.path().to_str().unwrap(),
        "--list",
        "--json",
    ]);
    assert_eq!(list_out.status.code(), Some(0));
    assert_eq!(
        get_arr(&parse_json_bytes(&list_out.stdout), "pins").len(),
        1
    );

    // Dry-run GC must mutate LITERALLY ZERO BYTES on disk!
    let snap_before = snapshot_tree_bytes(cas_dir.path());
    let dry_out = run_cli(&[
        "gc",
        "--cas",
        cas_dir.path().to_str().unwrap(),
        "--dry-run",
        "--json",
    ]);
    assert_eq!(dry_out.status.code(), Some(0));
    let dry_json = parse_json_bytes(&dry_out.stdout);
    assert_eq!(get_str(&dry_json, "schema"), "mtc.gc.v1");
    let snap_after = snapshot_tree_bytes(cas_dir.path());
    assert_eq!(
        snap_before, snap_after,
        "gc --dry-run must mutate literally zero bytes in CAS"
    );

    // Real GC reclaims v1 objects and keeps v2 intact.
    let gc_rep = gc_cas(
        &cas,
        GcOptions {
            limits: limits.clone(),
            ..GcOptions::default()
        },
    )
    .unwrap();
    assert!(!gc_rep.dry_run);
    assert_eq!(gc_rep.reclaimed_receipts, 1);
    assert_eq!(gc_rep.reclaimed_actions, 1);
    assert!(gc_rep.reclaimed_trees >= 2);
    assert_eq!(gc_rep.reclaimed_blobs, 1);
    assert!(gc_rep.reclaimed_bytes > 0);

    let vrep = verify_cas(&cas, &limits).unwrap();
    assert!(vrep.is_ok(), "corrupt={:?}", vrep.corrupt);
    assert_eq!(vrep.receipts, 1);
    assert!(!vrep.pending_gc_journal);
    assert!(!vrep.stale_gc_lock);

    // Warm run for v2 still hits cache 100%.
    let warm = run_dag(
        ws.path(),
        &cas,
        &manifest,
        RunOptions {
            no_cache: false,
            cas_only: true,
            limits: limits.clone(),
        },
    )
    .unwrap();
    assert_eq!(warm[0].status, merkle_task_cas::engine::RunStatus::CacheHit);

    // Remove pin and verify PinNotFound on second remove.
    pin_remove(&cas, "release-v2", &limits).unwrap();
    assert!(pin_list(&cas, &limits).unwrap().is_empty());
    let err_nf = pin_remove(&cas, "release-v2", &limits).unwrap_err();
    assert_eq!(err_nf.code, ErrorCode::PinNotFound);
    assert_eq!(err_nf.exit_code().as_u8(), 1);
}

#[test]
fn dekker_concurrency_barrier_blocks_overlapping_run_pin_and_gc() {
    let ws = temp_dir("mtc-gc-dekker-ws");
    let cas_dir = temp_dir("mtc-gc-dekker-cas");
    let limits = ResourceLimits::default();
    let cas = CasStore::open(cas_dir.path());

    write_file(ws.path(), "src/a.txt", b"alpha\n");
    let manifest =
        parse_manifest(&single_copy_manifest("src/a.txt", "out/a.txt"), &limits).unwrap();
    let entries = run_dag(
        ws.path(),
        &cas,
        &manifest,
        RunOptions {
            no_cache: false,
            cas_only: true,
            limits: limits.clone(),
        },
    )
    .unwrap();
    let act = entries[0].action_digest;

    // Case 1: Writer holds CasWriterLease -> GC fails closed with ERR_CAS_LOCKED (exit 3).
    {
        let _lease = CasWriterLease::acquire(&cas, &limits).unwrap();
        let err = gc_cas(
            &cas,
            GcOptions {
                limits: limits.clone(),
                ..GcOptions::default()
            },
        )
        .expect_err("GC must fail closed while writer lease is live");
        assert_eq!(err.code, ErrorCode::CasLocked);
        assert_eq!(err.exit_code().as_u8(), 3);
    }

    // Case 2: GC pauses at MarkComplete -> concurrent run, pin, and verify-cas fail closed with ERR_CAS_LOCKED.
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let entered_t = Arc::clone(&entered);
    let release_t = Arc::clone(&release);
    let cas_path_t = cas_dir.path().to_path_buf();
    let lim_t = limits.clone();

    let gc_handle = thread::spawn(move || {
        let store = CasStore::open(&cas_path_t);
        gc_cas_with_observer(
            &store,
            GcOptions {
                extra_keep_actions: vec![act],
                limits: lim_t,
                ..GcOptions::default()
            },
            |ev| {
                if matches!(ev, GcEvent::MarkComplete { .. }) {
                    entered_t.wait();
                    release_t.wait();
                }
            },
        )
    });

    entered.wait();

    let run_err = run_dag(
        ws.path(),
        &cas,
        &manifest,
        RunOptions {
            no_cache: true,
            cas_only: true,
            limits: limits.clone(),
        },
    )
    .expect_err("run must fail closed while GC holds gc.lock");
    assert_eq!(run_err.code, ErrorCode::CasLocked);
    assert_eq!(run_err.exit_code().as_u8(), 3);

    let pin_err = pin_set_actions(&cas, "during-gc", &[act], &limits)
        .expect_err("pin must fail closed while GC holds gc.lock");
    assert_eq!(pin_err.code, ErrorCode::CasLocked);
    assert_eq!(pin_err.exit_code().as_u8(), 3);

    let verify_err =
        verify_cas(&cas, &limits).expect_err("verify-cas must fail closed while GC is live");
    assert_eq!(verify_err.code, ErrorCode::CasLocked);
    assert_eq!(verify_err.exit_code().as_u8(), 3);

    release.wait();
    let gc_rep = gc_handle.join().unwrap().unwrap();
    assert_eq!(gc_rep.reclaimed_receipts, 0);
    assert!(verify_cas(&cas, &limits).unwrap().is_ok());
}

#[test]
fn foreign_host_boot_and_pid_namespace_locks_classify_unknown_and_refuse_auto_reclaim() {
    let ws = temp_dir("mtc-gc-foreign-ws");
    let cas_dir = temp_dir("mtc-gc-foreign-cas");
    let limits = ResourceLimits::default();
    let cas = CasStore::open(cas_dir.path());

    write_file(ws.path(), "src/a.txt", b"foreign-test\n");
    let manifest =
        parse_manifest(&single_copy_manifest("src/a.txt", "out/a.txt"), &limits).unwrap();
    let run_res = run_dag(
        ws.path(),
        &cas,
        &manifest,
        RunOptions {
            no_cache: false,
            cas_only: true,
            limits: limits.clone(),
        },
    )
    .unwrap();
    pin_manifest_receipts(&cas, ws.path(), &manifest, "keep", &limits).unwrap();
    assert_eq!(run_res.len(), 1);

    let base = current_host_lock_record(LockHolder::Gc);

    // 1. Foreign machine_id (different host sharing a volume) with nonexistent PID.
    let mut foreign_host = base.clone();
    foreign_host.pid = 999_999_991;
    foreign_host.machine_id = Some("foreign-machine-id-000000000000".to_owned());

    // 2. Foreign boot_id (same machine_id & pid_ns_ino, different boot/VM) with nonexistent PID.
    let mut foreign_boot = base.clone();
    foreign_boot.pid = 999_999_992;
    foreign_boot.boot_id = Some("00000000-0000-4000-8000-000000000001".to_owned());

    // 3. Foreign PID namespace inode (containers sharing a cache volume) with nonexistent PID.
    let mut foreign_pid_ns = base.clone();
    foreign_pid_ns.pid = 999_999_993;
    foreign_pid_ns.pid_ns_ino = Some(base.pid_ns_ino.unwrap_or(1).wrapping_add(12345));

    // 4. Missing identity fields.
    let mut missing_ns = base.clone();
    missing_ns.pid = 999_999_994;
    missing_ns.pid_ns_ino = None;

    for (label, rec) in [
        ("foreign_host", &foreign_host),
        ("foreign_boot", &foreign_boot),
        ("foreign_pid_ns", &foreign_pid_ns),
        ("missing_ns", &missing_ns),
    ] {
        // Must NEVER classify as Dead!
        assert_eq!(
            classify_lock_liveness(rec),
            LockLiveness::Unknown,
            "{label} lock must classify as Unknown, never Dead"
        );

        let journal_dir = cas_dir.path().join("journal");
        fs::create_dir_all(&journal_dir).unwrap();
        let lock_path = journal_dir.join("gc.lock");
        fs::write(&lock_path, encode_lock_record(rec)).unwrap();

        // Plain GC refuses.
        let err_plain = gc_cas(
            &cas,
            GcOptions {
                limits: limits.clone(),
                ..GcOptions::default()
            },
        )
        .expect_err("plain gc must refuse Unknown lock");
        assert_eq!(err_plain.code, ErrorCode::CasLocked);

        // Automatic --recover-journal MUST ALSO refuse Unknown lock (never auto-reclaim)!
        let err_rec = gc_cas(
            &cas,
            GcOptions {
                recover_journal: true,
                limits: limits.clone(),
                ..GcOptions::default()
            },
        )
        .expect_err("--recover-journal must refuse Unknown lock");
        assert_eq!(err_rec.code, ErrorCode::CasLocked);

        // verify-cas must fail closed with ERR_CAS_LOCKED (exit 3) on Unknown lock.
        let err_ver = verify_cas(&cas, &limits).expect_err("verify-cas must refuse Unknown lock");
        assert_eq!(err_ver.code, ErrorCode::CasLocked);

        // Explicit --break-stale-lock succeeds and reclaims.
        let rep = gc_cas(
            &cas,
            GcOptions {
                break_stale_lock: true,
                limits: limits.clone(),
                ..GcOptions::default()
            },
        )
        .unwrap();
        assert!(rep.reclaimed_stale_lock);
        assert!(!lock_path.exists());
    }

    // Also verify foreign writer .lease is classified Unknown and NOT auto-reaped by gc or --recover-journal!
    let mut foreign_lease = current_host_lock_record(LockHolder::Writer);
    foreign_lease.pid = 999_999_995;
    foreign_lease.pid_ns_ino = Some(base.pid_ns_ino.unwrap_or(1).wrapping_add(54321));
    assert_eq!(
        classify_lock_liveness(&foreign_lease),
        LockLiveness::Unknown
    );

    let leases_dir = cas_dir.path().join("journal").join("leases");
    fs::create_dir_all(&leases_dir).unwrap();
    let lease_path = leases_dir.join("w-999999995-1.lease");
    fs::write(&lease_path, encode_lock_record(&foreign_lease)).unwrap();

    let err_lease_gc = gc_cas(
        &cas,
        GcOptions {
            recover_journal: true,
            limits: limits.clone(),
            ..GcOptions::default()
        },
    )
    .expect_err("gc --recover-journal must refuse Unknown foreign writer lease");
    assert_eq!(err_lease_gc.code, ErrorCode::CasLocked);
    assert!(
        lease_path.exists(),
        "foreign writer lease must not be auto-reaped"
    );

    // Explicit --break-stale-lock reaps the Unknown lease.
    let rep_break = gc_cas(
        &cas,
        GcOptions {
            break_stale_lock: true,
            limits: limits.clone(),
            ..GcOptions::default()
        },
    )
    .unwrap();
    assert!(!lease_path.exists());
    assert_eq!(rep_break.reclaimed_receipts, 0);
}

/// Child-process helper test invoked via `--exact gc_child_helper_abort_at_step`.
#[test]
fn gc_child_helper_abort_at_step() {
    let Ok(cas_str) = std::env::var("MTC_GC_CHILD_CAS") else {
        return;
    };
    let mode = std::env::var("MTC_GC_CHILD_MODE").unwrap_or_default();
    let cas = CasStore::open(Path::new(&cas_str));
    let limits = ResourceLimits::default();

    match mode.as_str() {
        "abort_at_step" => {
            let target_step: usize = std::env::var("MTC_GC_ABORT_STEP").unwrap().parse().unwrap();
            let _ = gc_cas_with_observer(
                &cas,
                GcOptions {
                    limits,
                    ..GcOptions::default()
                },
                |ev| match ev {
                    GcEvent::JournalCommitted if target_step == 0 => {
                        std::process::abort();
                    }
                    GcEvent::AfterUnlink { step, .. } if step == target_step => {
                        std::process::abort();
                    }
                    _ => {}
                },
            );
        }
        "hold_live_lock" => {
            let ready_file = std::env::var("MTC_GC_READY_FILE").unwrap();
            let release_file = std::env::var("MTC_GC_RELEASE_FILE").unwrap();
            let (_lock, _) = CasGcLock::acquire(&cas, false, false, &limits).unwrap();
            fs::write(&ready_file, b"ready\n").unwrap();
            while !Path::new(&release_file).exists() {
                thread::sleep(Duration::from_millis(10));
            }
        }
        "reclaim_and_hold" => {
            let ready_file = std::env::var("MTC_GC_READY_FILE").unwrap();
            let release_file = std::env::var("MTC_GC_RELEASE_FILE").unwrap();
            let (_lock, reclaimed) = CasGcLock::acquire(&cas, true, false, &limits).unwrap();
            assert!(reclaimed, "winner child must have reclaimed the dead lock");
            fs::write(&ready_file, b"ready\n").unwrap();
            while !Path::new(&release_file).exists() {
                thread::sleep(Duration::from_millis(10));
            }
        }
        "reclaim_once" => {
            let break_flag = std::env::var("MTC_GC_BREAK_FLAG").unwrap_or_default() == "1";
            let res = gc_cas(
                &cas,
                GcOptions {
                    recover_journal: true,
                    break_stale_lock: break_flag,
                    limits,
                    ..GcOptions::default()
                },
            );
            match res {
                Ok(_) => std::process::exit(0),
                Err(e) => std::process::exit(e.exit_code().as_u8() as i32),
            }
        }
        _ => panic!("unknown MTC_GC_CHILD_MODE {mode:?}"),
    }
}

fn spawn_child_helper(env_pairs: &[(&str, &str)]) -> std::process::Child {
    let exe = std::env::current_exe().expect("current_exe");
    let mut cmd = Command::new(exe);
    cmd.args(["--exact", "gc_child_helper_abort_at_step", "--nocapture"]);
    for &(k, v) in env_pairs {
        cmd.env(k, v);
    }
    cmd.spawn().expect("spawn child test helper")
}

#[test]
fn concurrent_stale_lock_reclaim_never_unlinks_winners_live_lock() {
    let ws = temp_dir("mtc-gc-reclaim-race-ws");
    let cas_dir = temp_dir("mtc-gc-reclaim-race-cas");
    let sig_dir = temp_dir("mtc-gc-reclaim-race-sig");
    let limits = ResourceLimits::default();
    let cas = CasStore::open(cas_dir.path());

    write_file(ws.path(), "src/a.txt", b"race\n");
    let manifest =
        parse_manifest(&single_copy_manifest("src/a.txt", "out/a.txt"), &limits).unwrap();
    run_dag(
        ws.path(),
        &cas,
        &manifest,
        RunOptions {
            no_cache: false,
            cas_only: true,
            limits: limits.clone(),
        },
    )
    .unwrap();

    // Plant a genuine dead lock (same host/boot/pid_ns, nonexistent PID).
    let mut dead = current_host_lock_record(LockHolder::Gc);
    dead.pid = 999_999_990;
    assert_eq!(classify_lock_liveness(&dead), LockLiveness::Dead);
    let journal_dir = cas_dir.path().join("journal");
    fs::create_dir_all(&journal_dir).unwrap();
    let lock_path = journal_dir.join("gc.lock");
    fs::write(&lock_path, encode_lock_record(&dead)).unwrap();

    // Part A: Child 1 reclaims the dead lock and holds its fresh live lock while Child 2
    // simultaneously attempts --recover-journal --break-stale-lock. Child 2 MUST fail with exit 3
    // (ERR_CAS_LOCKED) and Child 1's live lock inode & token MUST remain untouched!
    let ready = sig_dir.path().join("ready");
    let release = sig_dir.path().join("release");
    let mut winner = spawn_child_helper(&[
        ("MTC_GC_CHILD_CAS", cas_dir.path().to_str().unwrap()),
        ("MTC_GC_CHILD_MODE", "reclaim_and_hold"),
        ("MTC_GC_READY_FILE", ready.to_str().unwrap()),
        ("MTC_GC_RELEASE_FILE", release.to_str().unwrap()),
    ]);
    for _ in 0..200 {
        if ready.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(ready.exists(), "winner child failed to signal ready");

    let winner_meta_before = fs::symlink_metadata(&lock_path).unwrap();
    let winner_rec_before =
        decode_lock_record_strict(&fs::read(&lock_path).unwrap(), &limits).unwrap();
    assert_eq!(
        classify_lock_liveness(&winner_rec_before),
        LockLiveness::Live
    );

    let mut racer = spawn_child_helper(&[
        ("MTC_GC_CHILD_CAS", cas_dir.path().to_str().unwrap()),
        ("MTC_GC_CHILD_MODE", "reclaim_once"),
        ("MTC_GC_BREAK_FLAG", "1"),
    ]);
    let racer_status = racer.wait().unwrap();
    assert_eq!(
        racer_status.code(),
        Some(3),
        "racing reclaimer must fail closed with exit 3 (ERR_CAS_LOCKED)"
    );

    // Winner's live gc.lock MUST STILL EXIST with the EXACT same (dev, ino) and token!
    let winner_meta_after = fs::symlink_metadata(&lock_path).unwrap();
    let winner_rec_after =
        decode_lock_record_strict(&fs::read(&lock_path).unwrap(), &limits).unwrap();
    assert_eq!(winner_meta_before.dev(), winner_meta_after.dev());
    assert_eq!(winner_meta_before.ino(), winner_meta_after.ino());
    assert_eq!(winner_rec_before.token, winner_rec_after.token);

    fs::write(&release, b"go\n").unwrap();
    assert!(winner.wait().unwrap().success());
    assert!(!lock_path.exists());

    // Part B: 8 rounds of two child processes racing unsynchronized to reclaim the SAME dead lock.
    for round in 0..8usize {
        let mut d = current_host_lock_record(LockHolder::Gc);
        d.pid = 999_999_800 + round as u32;
        fs::write(&lock_path, encode_lock_record(&d)).unwrap();

        let mut c1 = spawn_child_helper(&[
            ("MTC_GC_CHILD_CAS", cas_dir.path().to_str().unwrap()),
            ("MTC_GC_CHILD_MODE", "reclaim_once"),
            ("MTC_GC_BREAK_FLAG", "0"),
        ]);
        let mut c2 = spawn_child_helper(&[
            ("MTC_GC_CHILD_CAS", cas_dir.path().to_str().unwrap()),
            ("MTC_GC_CHILD_MODE", "reclaim_once"),
            ("MTC_GC_BREAK_FLAG", "0"),
        ]);
        let s1 = c1.wait().unwrap().code().unwrap_or(-1);
        let s2 = c2.wait().unwrap().code().unwrap_or(-1);
        assert!(
            s1 == 0 || s2 == 0,
            "at least one concurrent reclaimer must succeed (round {round}: s1={s1}, s2={s2})"
        );
        assert!(
            (s1 == 0 || s1 == 3) && (s2 == 0 || s2 == 3),
            "every concurrent reclaimer must exit 0 or 3 (round {round}: s1={s1}, s2={s2})"
        );
        assert!(
            !lock_path.exists(),
            "gc.lock must be released after round {round}"
        );
        assert!(
            !journal_dir.join("gc.lock.reclaim").exists(),
            "gc.lock.reclaim must be released after round {round}"
        );
    }

    // Part C: Stale gc.lock.reclaim breaker fails closed with manual-removal instructions.
    fs::write(&lock_path, encode_lock_record(&dead)).unwrap();
    let mut stale_breaker = current_host_lock_record(LockHolder::Reclaim);
    stale_breaker.pid = 999_999_989;
    let breaker_path = journal_dir.join("gc.lock.reclaim");
    fs::write(&breaker_path, encode_lock_record(&stale_breaker)).unwrap();

    let err_breaker = gc_cas(
        &cas,
        GcOptions {
            recover_journal: true,
            break_stale_lock: true,
            limits: limits.clone(),
            ..GcOptions::default()
        },
    )
    .expect_err("stale gc.lock.reclaim must fail closed");
    assert_eq!(err_breaker.code, ErrorCode::CasLocked);
    assert!(
        err_breaker.detail.contains("gc.lock.reclaim") && err_breaker.detail.contains("manually"),
        "expected manual-removal instructions, got: {}",
        err_breaker.detail
    );

    fs::remove_file(&breaker_path).unwrap();
    // Dead-lock-only --recover-journal (no gc.journal) reclaims cleanly without sweeping!
    let rec_only = gc_cas(
        &cas,
        GcOptions {
            recover_journal: true,
            limits: limits.clone(),
            ..GcOptions::default()
        },
    )
    .unwrap();
    assert!(rec_only.reclaimed_stale_lock);
    assert!(!rec_only.recovered_journal);
    assert_eq!(rec_only.reclaimed_receipts, 0);
    assert_eq!(verify_cas(&cas, &limits).unwrap().receipts, 1);
}

#[test]
fn real_child_abort_at_every_sweep_step_with_shared_subtree_leaves_zero_dangling_refs_and_remarks_on_recovery()
 {
    let ws = temp_dir("mtc-gc-abort-ws");
    let limits = ResourceLimits::default();
    write_file(ws.path(), "src/shared.txt", b"shared-subtree-leaf\n");
    let shared_manifest = parse_manifest(&shared_subtree_manifest(), &limits).unwrap();

    // Measure total sweep steps for the 2-task shared-subtree store (has shared tree `x/` at depth 1 & depth 2!).
    let probe_cas_dir = temp_dir("mtc-gc-abort-probe");
    let probe_cas = CasStore::open(probe_cas_dir.path());
    run_dag(
        ws.path(),
        &probe_cas,
        &shared_manifest,
        RunOptions {
            no_cache: false,
            cas_only: true,
            limits: limits.clone(),
        },
    )
    .unwrap();
    let dry = gc_cas(
        &probe_cas,
        GcOptions {
            dry_run: true,
            limits: limits.clone(),
            ..GcOptions::default()
        },
    )
    .unwrap();
    let total_steps =
        dry.reclaimed_receipts + dry.reclaimed_actions + dry.reclaimed_trees + dry.reclaimed_blobs;
    // 2 receipts + 2 actions + 3 deduplicated trees (root_deep -> (root_shallow == b) -> x) + 1 shared blob = 8 steps!
    // Notably (root_shallow == b) is both a depth-0 root and a depth-1 child of root_deep,
    // directly exercising Kahn topological peel order over shortest-path depth.
    assert_eq!(total_steps, 8, "expected exact shared-subtree sweep length");

    // Crash via real child-process std::process::abort() at EVERY step k = 0..=total_steps!
    for step in 0..=total_steps {
        let cas_dir = temp_dir("mtc-gc-abort-step");
        let cas = CasStore::open(cas_dir.path());
        let runs = run_dag(
            ws.path(),
            &cas,
            &shared_manifest,
            RunOptions {
                no_cache: false,
                cas_only: true,
                limits: limits.clone(),
            },
        )
        .unwrap();
        let deep_action = runs
            .iter()
            .find(|r| r.task_id == "deep_bx")
            .unwrap()
            .action_digest;

        let mut child = spawn_child_helper(&[
            ("MTC_GC_CHILD_CAS", cas_dir.path().to_str().unwrap()),
            ("MTC_GC_CHILD_MODE", "abort_at_step"),
            ("MTC_GC_ABORT_STEP", &step.to_string()),
        ]);
        let status = child.wait().unwrap();
        assert!(
            !status.success(),
            "child must abort with signal at step {step}"
        );

        // Both gc.lock AND gc.journal remain on disk because abort() skips Drop!
        assert!(cas_dir.path().join("journal/gc.lock").exists());
        assert!(cas_dir.path().join("journal/gc.journal").exists());

        // Plain GC refuses with ERR_CAS_LOCKED (exit 3).
        let err_plain = gc_cas(
            &cas,
            GcOptions {
                limits: limits.clone(),
                ..GcOptions::default()
            },
        )
        .expect_err("plain gc must refuse dead lock after crash");
        assert_eq!(err_plain.code, ErrorCode::CasLocked);
        assert_eq!(err_plain.exit_code().as_u8(), 3);

        // Writer refuses with ERR_CAS_LOCKED advising --recover-journal.
        let err_writer = run_dag(
            ws.path(),
            &cas,
            &shared_manifest,
            RunOptions {
                no_cache: false,
                cas_only: true,
                limits: limits.clone(),
            },
        )
        .expect_err("writer must refuse dead gc.lock after crash");
        assert_eq!(err_writer.code, ErrorCode::CasLocked);
        assert!(
            err_writer.detail.contains("--recover-journal"),
            "writer error should advise --recover-journal, got: {}",
            err_writer.detail
        );

        // verify_cas MUST exit clean with ZERO corrupt / ZERO dangling references at EVERY crash point!
        let vrep = verify_cas(&cas, &limits).unwrap();
        assert!(
            vrep.is_ok(),
            "step {step}/{total_steps} left dangling/corrupt references: {:?}",
            vrep.corrupt
        );
        assert!(vrep.pending_gc_journal);
        assert!(vrep.stale_gc_lock);

        // At step 0 (before any unlink), simulate a pin created between crash and recovery
        // referencing deep_bx (whose receipt & shared subtree are in gc.journal!) ->
        // --recover-journal MUST re-mark and PRESERVE deep_bx while sweeping shallow_x!
        if step == 0 {
            let pins_dir = cas_dir.path().join("pins");
            fs::create_dir_all(&pins_dir).unwrap();
            let pin = merkle_task_cas::gc::PinRecord {
                name: "rescued".to_owned(),
                action_digests: vec![deep_action],
                pin_sha256: merkle_task_cas::gc::compute_pin_sha256("rescued", &[deep_action]),
            };
            fs::write(
                pins_dir.join("rescued.pin"),
                merkle_task_cas::gc::encode_pin_json(&pin),
            )
            .unwrap();

            let rec = gc_cas(
                &cas,
                GcOptions {
                    recover_journal: true,
                    limits: limits.clone(),
                    ..GcOptions::default()
                },
            )
            .unwrap();
            assert!(rec.recovered_journal);
            assert!(rec.reclaimed_stale_lock);
            assert_eq!(rec.reclaimed_receipts, 1, "only shallow_x receipt swept");
            assert_eq!(rec.reclaimed_blobs, 0, "shared blob preserved for deep_bx");

            let post = verify_cas(&cas, &limits).unwrap();
            assert!(post.is_ok(), "post-recovery corrupt={:?}", post.corrupt);
            assert_eq!(post.receipts, 1);
            assert!(!post.pending_gc_journal);
            assert!(!post.stale_gc_lock);
        } else {
            let rec = gc_cas(
                &cas,
                GcOptions {
                    recover_journal: true,
                    limits: limits.clone(),
                    ..GcOptions::default()
                },
            )
            .unwrap();
            assert!(rec.recovered_journal);
            assert!(rec.reclaimed_stale_lock);

            let post = verify_cas(&cas, &limits).unwrap();
            assert!(post.is_ok(), "post-recovery corrupt={:?}", post.corrupt);
            assert_eq!(post.receipts, 0);
            assert_eq!(post.actions, 0);
            assert_eq!(post.trees, 0);
            assert_eq!(post.blobs, 0);
            assert!(!post.pending_gc_journal);
            assert!(!post.stale_gc_lock);
        }
    }

    // Also verify a LIVE child holding gc.lock refuses BOTH plain gc AND gc --break-stale-lock!
    let live_cas_dir = temp_dir("mtc-gc-live-child");
    let live_sig = temp_dir("mtc-gc-live-sig");
    let live_cas = CasStore::open(live_cas_dir.path());
    run_dag(
        ws.path(),
        &live_cas,
        &shared_manifest,
        RunOptions {
            no_cache: false,
            cas_only: true,
            limits: limits.clone(),
        },
    )
    .unwrap();
    let ready = live_sig.path().join("ready");
    let release = live_sig.path().join("release");
    let mut live_child = spawn_child_helper(&[
        ("MTC_GC_CHILD_CAS", live_cas_dir.path().to_str().unwrap()),
        ("MTC_GC_CHILD_MODE", "hold_live_lock"),
        ("MTC_GC_READY_FILE", ready.to_str().unwrap()),
        ("MTC_GC_RELEASE_FILE", release.to_str().unwrap()),
    ]);
    for _ in 0..200 {
        if ready.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(ready.exists());

    let err_break = gc_cas(
        &live_cas,
        GcOptions {
            break_stale_lock: true,
            recover_journal: true,
            limits: limits.clone(),
            ..GcOptions::default()
        },
    )
    .expect_err("--break-stale-lock must NEVER break a Live GC lock");
    assert_eq!(err_break.code, ErrorCode::CasLocked);
    assert_eq!(err_break.exit_code().as_u8(), 3);

    fs::write(&release, b"done\n").unwrap();
    assert!(live_child.wait().unwrap().success());
}

#[test]
fn torn_journal_damaged_pin_unlisted_receipt_recovery_and_mutant_blob_order() {
    let ws = temp_dir("mtc-gc-edge-ws");
    let cas_dir = temp_dir("mtc-gc-edge-cas");
    let limits = ResourceLimits::default();
    let cas = CasStore::open(cas_dir.path());

    write_file(ws.path(), "src/a.txt", b"item-a\n");
    let man_a = parse_manifest(&single_copy_manifest("src/a.txt", "out/a.txt"), &limits).unwrap();
    let run_a = run_dag(
        ws.path(),
        &cas,
        &man_a,
        RunOptions {
            no_cache: false,
            cas_only: true,
            limits: limits.clone(),
        },
    )
    .unwrap();
    let act_a = run_a[0].action_digest;

    // 1. Torn/truncated gc.journal -> verify-cas flags it in corrupt; --recover-journal unlinks
    // cleanly without touching any CAS object.
    let journal_dir = cas_dir.path().join("journal");
    fs::create_dir_all(&journal_dir).unwrap();
    fs::write(journal_dir.join("gc.journal"), b"{\"schema\":\"mtc.gc-jour").unwrap();

    let vrep_torn = verify_cas(&cas, &limits).unwrap();
    assert!(!vrep_torn.is_ok());
    assert!(
        vrep_torn
            .corrupt
            .iter()
            .any(|c| c.object == "journal/gc.journal")
    );

    let rec_torn = gc_cas(
        &cas,
        GcOptions {
            recover_journal: true,
            limits: limits.clone(),
            ..GcOptions::default()
        },
    )
    .unwrap();
    assert!(rec_torn.recovered_torn_journal);
    assert!(!rec_torn.recovered_journal);
    assert_eq!(rec_torn.reclaimed_receipts, 0);
    assert_eq!(verify_cas(&cas, &limits).unwrap().receipts, 1);

    // 2. Unpinned receipt written between crash and recovery (not in gc.journal) sharing a blob
    // with a journaled receipt is PRESERVED during --recover-journal!
    write_file(ws.path(), "src/b.txt", b"item-a\n"); // identical blob payload!
    let man_b = parse_manifest(&single_copy_manifest("src/b.txt", "out/b.txt"), &limits).unwrap();
    let _run_b = run_dag(
        ws.path(),
        &cas,
        &man_b,
        RunOptions {
            no_cache: false,
            cas_only: true,
            limits: limits.clone(),
        },
    )
    .unwrap();

    // Simulate a pending journal that only planned to sweep `act_a` and its blob (written before `b` ran).
    let hex_a = act_a.to_hex();
    let blob_hex = merkle_task_cas::merkle::hash_blob_bytes(b"item-a\n").to_hex();
    let entries = vec![
        format!(
            "actions/sha256/{}/{}/{hex_a}.receipt",
            &hex_a[0..2],
            &hex_a[2..4]
        ),
        format!(
            "objects/sha256/{}/{}/{hex_a}.action",
            &hex_a[0..2],
            &hex_a[2..4]
        ),
        format!(
            "objects/sha256/{}/{}/{blob_hex}.blob",
            &blob_hex[0..2],
            &blob_hex[2..4]
        ),
    ];
    let mut j_hasher = merkle_task_cas::sha256::Sha256::new();
    j_hasher.update(merkle_task_cas::gc::TAG_GC_JOURNAL);
    j_hasher.update(&(entries.len() as u32).to_le_bytes());
    for e in &entries {
        j_hasher.update(&(e.len() as u32).to_le_bytes());
        j_hasher.update(e.as_bytes());
    }
    let j_digest = j_hasher.finalize();
    let j_json = format!(
        "{{\"journal_sha256\":\"{}\",\"schema\":\"mtc.gc-journal.v1\",\"sweep_entries\":[\"{}\",\"{}\",\"{}\"]}}\n",
        j_digest.to_hex(),
        entries[0],
        entries[1],
        entries[2]
    );
    fs::write(journal_dir.join("gc.journal"), j_json.as_bytes()).unwrap();

    let rec_unlisted = gc_cas(
        &cas,
        GcOptions {
            recover_journal: true,
            limits: limits.clone(),
            ..GcOptions::default()
        },
    )
    .unwrap();
    assert!(rec_unlisted.recovered_journal);
    assert_eq!(rec_unlisted.reclaimed_receipts, 1);
    assert_eq!(
        rec_unlisted.reclaimed_blobs, 0,
        "shared blob used by unlisted receipt must be preserved"
    );
    assert!(verify_cas(&cas, &limits).unwrap().is_ok());

    // 3. Damaged pinned root aborts GC before writing gc.journal or deleting anything!
    let cas_dmg_dir = temp_dir("mtc-gc-damaged-pin");
    let cas_dmg = CasStore::open(cas_dmg_dir.path());
    let run_d = run_dag(
        ws.path(),
        &cas_dmg,
        &man_a,
        RunOptions {
            no_cache: false,
            cas_only: true,
            limits: limits.clone(),
        },
    )
    .unwrap();
    pin_set_actions(&cas_dmg, "pinned", &[run_d[0].action_digest], &limits).unwrap();
    // Corrupt the pinned action's blob on disk.
    let blob_path = cas_dmg_dir.path().join(format!(
        "objects/sha256/{}/{}/{blob_hex}.blob",
        &blob_hex[0..2],
        &blob_hex[2..4]
    ));
    fs::write(&blob_path, b"CORRUPT").unwrap();
    let err_dmg = gc_cas(
        &cas_dmg,
        GcOptions {
            limits: limits.clone(),
            ..GcOptions::default()
        },
    )
    .expect_err("damaged pinned root must abort GC");
    assert_eq!(err_dmg.code, ErrorCode::CasCorrupt);
    assert!(
        !cas_dmg_dir.path().join("journal/gc.journal").exists(),
        "damaged pinned root must abort before writing gc.journal"
    );

    // 4. Mutant test: sweeping blobs before receipts leaves dangling blob ref detected by verify_cas!
    #[cfg(feature = "mutants")]
    {
        let cas_mut_dir = temp_dir("mtc-gc-mutant");
        let cas_mut = CasStore::open(cas_mut_dir.path());
        run_dag(
            ws.path(),
            &cas_mut,
            &man_a,
            RunOptions {
                no_cache: false,
                cas_only: true,
                limits: limits.clone(),
            },
        )
        .unwrap();
        let mrep = merkle_task_cas::gc::gc_sweep_mutant_blobs_before_receipts(
            &cas_mut,
            GcOptions {
                limits: limits.clone(),
                ..GcOptions::default()
            },
        )
        .unwrap();
        assert_eq!(mrep.reclaimed_blobs, 1);
        let v_mut = verify_cas(&cas_mut, &limits).unwrap();
        assert!(
            !v_mut.is_ok(),
            "blobs-before-receipts mutant must be caught by verify_cas"
        );
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let meta = fs::symlink_metadata(entry.path()).unwrap();
        let target = dst.join(entry.file_name());
        if meta.file_type().is_dir() {
            copy_dir_recursive(&entry.path(), &target);
        } else if meta.file_type().is_file() {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn plant_valid_unreferenced_blob(cas_root: &Path, payload: &[u8]) {
    let digest = merkle_task_cas::merkle::hash_blob_bytes(payload);
    let hex = digest.to_hex();
    let dir = cas_root
        .join("objects")
        .join("sha256")
        .join(&hex[0..2])
        .join(&hex[2..4]);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(format!("{hex}.blob")), payload).unwrap();
}

#[test]
fn overcap_cas_recovered_by_gc_and_reported_by_verify_cas() {
    let limits = ResourceLimits::default();
    let ws = temp_dir("mtc-overcap-ws");
    write_file(ws.path(), "src/keep.txt", b"pinned-keep-payload\n");
    write_file(ws.path(), "src/extra.txt", b"post-gc-payload\n");
    let man_keep = parse_manifest(
        &single_copy_manifest("src/keep.txt", "out/keep.txt"),
        &limits,
    )
    .unwrap();
    let man_extra = parse_manifest(
        &single_copy_manifest("src/extra.txt", "out/extra.txt"),
        &limits,
    )
    .unwrap();

    let cas_dir = temp_dir("mtc-overcap-cas");
    let cas = CasStore::open(cas_dir.path());
    run_dag(
        ws.path(),
        &cas,
        &man_keep,
        RunOptions {
            no_cache: false,
            cas_only: true,
            limits: limits.clone(),
        },
    )
    .unwrap();
    pin_manifest_receipts(&cas, ws.path(), &man_keep, "keep", &limits).unwrap();

    // Plant 18 valid unreferenced blobs (120 bytes each -> 2,160 extra bytes) pushing the store
    // past both max_cas_objects=12 and max_cas_total_bytes=1_500 while staying within the 4x scan ceiling.
    for i in 0..18usize {
        let mut payload = vec![b'x'; 120];
        let tag = format!("unreferenced-blob-{i:02}:");
        payload[..tag.len()].copy_from_slice(tag.as_bytes());
        plant_valid_unreferenced_blob(cas_dir.path(), &payload);
    }

    let tight_limits = ResourceLimits {
        max_cas_objects: 12,
        max_cas_total_bytes: 1_500,
        ..ResourceLimits::default()
    };

    // Clone before GC so we can also test --recover-journal on an over-cap store.
    let cas_rec_dir = temp_dir("mtc-overcap-rec-cas");
    copy_dir_recursive(cas_dir.path(), cas_rec_dir.path());

    // 1. Write path refuses over-cap store with ERR_RESOURCE_LIMIT.
    let cas_tight = CasStore::open(cas_dir.path());
    let run_err = run_dag(
        ws.path(),
        &cas_tight,
        &man_extra,
        RunOptions {
            no_cache: false,
            cas_only: true,
            limits: tight_limits.clone(),
        },
    )
    .expect_err("write path must refuse over-cap store");
    assert_eq!(run_err.code, ErrorCode::ResourceLimit);

    // 2. verify_cas reports over-cap store as a finding rather than refusing verification.
    let vrep_over = verify_cas(&cas_tight, &tight_limits).expect("verify_cas over-cap store");
    assert!(!vrep_over.is_ok(), "over-cap store must report a finding");
    assert_eq!(
        vrep_over.corrupt.len(),
        1,
        "expected only the over-cap finding, got: {:?}",
        vrep_over.corrupt
    );
    assert!(
        vrep_over
            .corrupt
            .iter()
            .any(|c| c.object == "cas" && c.reason.contains("exceeds write caps")),
        "expected over-cap finding, got: {:?}",
        vrep_over.corrupt
    );

    // 3. gc --dry-run succeeds read-only on over-cap store.
    let dry = gc_cas(
        &cas_tight,
        GcOptions {
            dry_run: true,
            limits: tight_limits.clone(),
            ..GcOptions::default()
        },
    )
    .expect("gc --dry-run must succeed on over-cap store");
    assert!(dry.dry_run);
    assert_eq!(dry.reclaimed_blobs, 18);
    assert!(dry.remaining_objects <= tight_limits.max_cas_objects);

    // 4. Real gc succeeds on over-cap store, capturing gc.journal bytes for recovery test below.
    let mut captured_journal: Option<Vec<u8>> = None;
    let gc_rep = gc_cas_with_observer(
        &cas_tight,
        GcOptions {
            limits: tight_limits.clone(),
            ..GcOptions::default()
        },
        |ev| {
            if matches!(ev, GcEvent::JournalCommitted) {
                captured_journal =
                    Some(fs::read(cas_dir.path().join("journal/gc.journal")).unwrap());
            }
        },
    )
    .expect("gc must reclaim over-cap store back under budget");
    assert_eq!(gc_rep.reclaimed_blobs, 18);
    assert!(gc_rep.remaining_objects <= tight_limits.max_cas_objects);
    assert!(gc_rep.remaining_bytes <= tight_limits.max_cas_total_bytes);

    // 5. After GC, verify_cas is clean and normal writes succeed again!
    let vrep_after = verify_cas(&cas_tight, &tight_limits).expect("verify_cas after GC");
    assert!(
        vrep_after.is_ok(),
        "store should be clean after GC: {vrep_after:?}"
    );
    run_dag(
        ws.path(),
        &cas_tight,
        &man_extra,
        RunOptions {
            no_cache: false,
            cas_only: true,
            limits: tight_limits.clone(),
        },
    )
    .expect("run must succeed once GC reclaims store under cap");

    // 6. gc --recover-journal also succeeds on an over-cap store with pending gc.journal.
    let journal_bytes = captured_journal.expect("journal bytes captured");
    fs::create_dir_all(cas_rec_dir.path().join("journal")).unwrap();
    fs::write(
        cas_rec_dir.path().join("journal/gc.journal"),
        &journal_bytes,
    )
    .unwrap();
    let cas_rec = CasStore::open(cas_rec_dir.path());
    let rec_rep = gc_cas(
        &cas_rec,
        GcOptions {
            recover_journal: true,
            limits: tight_limits.clone(),
            ..GcOptions::default()
        },
    )
    .expect("gc --recover-journal must succeed on over-cap store");
    assert!(rec_rep.recovered_journal);
    assert_eq!(rec_rep.reclaimed_blobs, 18);
    assert!(verify_cas(&cas_rec, &tight_limits).unwrap().is_ok());

    // 7. Stores exceeding the hard 4x scan ceiling still fail closed with ERR_RESOURCE_LIMIT.
    let tiny_limits = ResourceLimits {
        max_cas_objects: 2,
        ..ResourceLimits::default()
    };
    let cas_hard_dir = temp_dir("mtc-overcap-hard-cas");
    copy_dir_recursive(cas_dir.path(), cas_hard_dir.path());
    for i in 0..10usize {
        plant_valid_unreferenced_blob(
            cas_hard_dir.path(),
            format!("beyond-4x-ceiling-{i:02}").as_bytes(),
        );
    }
    let cas_hard = CasStore::open(cas_hard_dir.path());
    assert_eq!(
        verify_cas(&cas_hard, &tiny_limits).unwrap_err().code,
        ErrorCode::ResourceLimit
    );
    assert_eq!(
        gc_cas(
            &cas_hard,
            GcOptions {
                limits: tiny_limits,
                ..GcOptions::default()
            }
        )
        .unwrap_err()
        .code,
        ErrorCode::ResourceLimit
    );
}

#[test]
fn pin_remove_succeeds_during_pending_gc_journal_for_damaged_root_recovery() {
    let limits = ResourceLimits::default();
    let ws = temp_dir("mtc-pinrem-journal-ws");
    write_file(ws.path(), "src/keep.txt", b"pinned-blob-to-corrupt\n");
    write_file(ws.path(), "src/unpinned.txt", b"unpinned-garbage-blob\n");
    let man_keep = parse_manifest(
        &single_copy_manifest("src/keep.txt", "out/keep.txt"),
        &limits,
    )
    .unwrap();
    let man_unp = parse_manifest(
        &single_copy_manifest("src/unpinned.txt", "out/unpinned.txt"),
        &limits,
    )
    .unwrap();

    let cas_src_dir = temp_dir("mtc-pinrem-src-cas");
    let cas_src = CasStore::open(cas_src_dir.path());
    run_dag(
        ws.path(),
        &cas_src,
        &man_keep,
        RunOptions {
            no_cache: false,
            cas_only: true,
            limits: limits.clone(),
        },
    )
    .unwrap();
    run_dag(
        ws.path(),
        &cas_src,
        &man_unp,
        RunOptions {
            no_cache: false,
            cas_only: true,
            limits: limits.clone(),
        },
    )
    .unwrap();
    pin_manifest_receipts(&cas_src, ws.path(), &man_keep, "damaged_pin", &limits).unwrap();

    // Snapshot store before GC, then capture a real committed gc.journal.
    let cas_crash_dir = temp_dir("mtc-pinrem-crash-cas");
    copy_dir_recursive(cas_src_dir.path(), cas_crash_dir.path());

    let mut journal_bytes: Option<Vec<u8>> = None;
    gc_cas_with_observer(
        &cas_src,
        GcOptions {
            limits: limits.clone(),
            ..GcOptions::default()
        },
        |ev| {
            if matches!(ev, GcEvent::JournalCommitted) {
                journal_bytes =
                    Some(fs::read(cas_src_dir.path().join("journal/gc.journal")).unwrap());
            }
        },
    )
    .unwrap();
    let journal_bytes = journal_bytes.expect("captured gc.journal");
    fs::create_dir_all(cas_crash_dir.path().join("journal")).unwrap();
    fs::write(
        cas_crash_dir.path().join("journal/gc.journal"),
        &journal_bytes,
    )
    .unwrap();

    // Corrupt the pinned blob inside the crashed store.
    let keep_digest = merkle_task_cas::merkle::hash_blob_bytes(b"pinned-blob-to-corrupt\n");
    let keep_hex = keep_digest.to_hex();
    let keep_blob_path = cas_crash_dir
        .path()
        .join("objects/sha256")
        .join(&keep_hex[0..2])
        .join(&keep_hex[2..4])
        .join(format!("{keep_hex}.blob"));
    let mut raw = fs::read(&keep_blob_path).unwrap();
    raw[0] ^= 0x01;
    fs::write(&keep_blob_path, &raw).unwrap();

    let cas_crash = CasStore::open(cas_crash_dir.path());

    // 1. gc --recover-journal fails closed with ERR_CAS_CORRUPT due to damaged pinned blob.
    let err_rec = gc_cas(
        &cas_crash,
        GcOptions {
            recover_journal: true,
            limits: limits.clone(),
            ..GcOptions::default()
        },
    )
    .expect_err("recover-journal must fail while damaged root is pinned");
    assert_eq!(err_rec.code, ErrorCode::CasCorrupt);

    // 2. Normal writers still fail closed with ERR_JOURNAL_CORRUPT.
    let err_run = run_dag(
        ws.path(),
        &cas_crash,
        &man_unp,
        RunOptions {
            no_cache: true,
            cas_only: true,
            limits: limits.clone(),
        },
    )
    .expect_err("run must refuse pending gc.journal");
    assert_eq!(err_run.code, ErrorCode::JournalCorrupt);

    // 3. While an active gc.lock is held, pin --remove still fails closed with ERR_CAS_LOCKED.
    {
        let (_gc_lock, _) = CasGcLock::acquire(&cas_crash, false, false, &limits).unwrap();
        let err_locked = pin_remove(&cas_crash, "damaged_pin", &limits)
            .expect_err("pin_remove must respect active gc.lock");
        assert_eq!(err_locked.code, ErrorCode::CasLocked);
    }

    // 4. With no gc.lock held, pin --remove succeeds cleanly even though gc.journal is pending!
    let cli_rem = run_cli(&[
        "pin",
        "--cas",
        cas_crash_dir.path().to_str().unwrap(),
        "--name",
        "damaged_pin",
        "--remove",
        "--json",
    ]);
    assert_eq!(
        cli_rem.status.code(),
        Some(0),
        "pin --remove must succeed with pending gc.journal; stderr={}",
        String::from_utf8_lossy(&cli_rem.stderr)
    );
    assert!(pin_list(&cas_crash, &limits).unwrap().is_empty());

    // 5. Now gc --recover-journal succeeds cleanly!
    let rec = gc_cas(
        &cas_crash,
        GcOptions {
            recover_journal: true,
            limits: limits.clone(),
            ..GcOptions::default()
        },
    )
    .expect("gc --recover-journal must succeed after unpinning damaged root");
    assert!(rec.recovered_journal);
    assert!(!cas_crash_dir.path().join("journal/gc.journal").exists());

    // 6. A subsequent gc sweeps the now-unpinned damaged objects and leaves verify-cas clean.
    gc_cas(
        &cas_crash,
        GcOptions {
            limits: limits.clone(),
            ..GcOptions::default()
        },
    )
    .expect("follow-up gc must sweep unpinned damaged objects");
    assert!(verify_cas(&cas_crash, &limits).unwrap().is_ok());
}
