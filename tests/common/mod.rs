#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use merkle_task_cas::json::{self, JsonValue};
use merkle_task_cas::limits::ResourceLimits;
use merkle_task_cas::path::TempDirGuard;

/// Deterministic hand-rolled SplitMix64 PRNG (zero external dev-dependencies).
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn gen_range(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }

    pub fn shuffle<T>(&mut self, slice: &mut [T]) {
        for i in (1..slice.len()).rev() {
            let j = self.gen_range(i + 1);
            slice.swap(i, j);
        }
    }
}

pub fn load_fixtures() -> JsonValue {
    let raw = fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures.json"))
        .expect("read frozen tests/fixtures.json");
    let limits = ResourceLimits {
        max_json_nodes: 200_000,
        ..ResourceLimits::default()
    };
    json::parse(&raw, &limits).expect("parse frozen tests/fixtures.json")
}

pub fn get_obj<'a>(v: &'a JsonValue, key: &str) -> &'a BTreeMap<String, JsonValue> {
    v.as_object()
        .expect("expected object")
        .get(key)
        .expect("missing key")
        .as_object()
        .expect("expected child object")
}

pub fn get_val<'a>(v: &'a JsonValue, key: &str) -> &'a JsonValue {
    v.as_object()
        .expect("expected object")
        .get(key)
        .expect("missing key")
}

pub fn get_str<'a>(v: &'a JsonValue, key: &str) -> &'a str {
    get_val(v, key).as_str().expect("expected string")
}

pub fn get_arr<'a>(v: &'a JsonValue, key: &str) -> &'a [JsonValue] {
    get_val(v, key).as_array().expect("expected array")
}

pub fn get_u64(v: &JsonValue, key: &str) -> u64 {
    get_val(v, key).as_u64().expect("expected u64")
}

pub fn decode_hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    for i in 0..(b.len() / 2) {
        let hi = hex_val(b[2 * i]);
        let lo = hex_val(b[2 * i + 1]);
        out.push((hi << 4) | lo);
    }
    out
}

fn hex_val(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => panic!("invalid hex byte {c}"),
    }
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn temp_dir(prefix: &str) -> TempDirGuard {
    TempDirGuard::create_in(&std::env::temp_dir(), prefix).expect("create temp test dir")
}

pub fn write_ws_files(root: &Path, files: &JsonValue) {
    for (rel, val) in files.as_object().expect("workspace files map") {
        let full = root.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("mkdir parent");
        }
        fs::write(&full, val.as_str().expect("file utf8").as_bytes()).expect("write ws file");
    }
}

pub fn write_file(root: &Path, rel: &str, bytes: &[u8]) -> PathBuf {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("mkdir parent");
    }
    fs::write(&full, bytes).expect("write file");
    full
}

pub fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_merkle-task-cas")
}

pub fn run_cli(args: &[&str]) -> Output {
    Command::new(bin_path())
        .args(args)
        .output()
        .expect("spawn merkle-task-cas binary")
}

pub fn run_cli_with_env(args: &[&str], extra_env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(bin_path());
    cmd.args(args);
    for &(k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("spawn merkle-task-cas binary with env")
}

pub fn parse_json_bytes(bytes: &[u8]) -> JsonValue {
    json::parse(bytes, &ResourceLimits::default()).expect("parse CLI JSON output")
}

pub fn all_permutations<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
    fn heap_perm<T: Clone>(k: usize, a: &mut Vec<T>, out: &mut Vec<Vec<T>>) {
        if k == 1 {
            out.push(a.clone());
            return;
        }
        heap_perm(k - 1, a, out);
        for i in 0..(k - 1) {
            if k % 2 == 0 {
                a.swap(i, k - 1);
            } else {
                a.swap(0, k - 1);
            }
            heap_perm(k - 1, a, out);
        }
    }
    let mut a = items.to_vec();
    let mut out = Vec::new();
    if !a.is_empty() {
        heap_perm(a.len(), &mut a, &mut out);
    }
    out
}
