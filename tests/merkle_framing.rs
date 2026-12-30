mod common;

use std::collections::BTreeMap;

use merkle_task_cas::error::ErrorCode;
use merkle_task_cas::limits::ResourceLimits;
use merkle_task_cas::merkle::{
    ModeTag, TAG_TREE, TreeEntry, build_tree_hierarchy, decode_tree_strict, encode_action_preimage,
    encode_tree_entries, hash_blob_bytes,
};
use merkle_task_cas::path::RelPath;
use merkle_task_cas::sha256::{Digest, Sha256};

use common::{
    SplitMix64, decode_hex, encode_hex, get_arr, get_str, get_u64, get_val, load_fixtures,
};

#[test]
fn blobs_domain_separation_and_reference_vectors() {
    let fx = load_fixtures();
    let blobs = get_arr(get_val(&fx, "blobs"), "vectors");
    assert_eq!(blobs.len(), 5);

    for vec_val in blobs {
        let id = get_str(vec_val, "id");
        let map = vec_val.as_object().expect("obj");
        let data = if let Some(hex) = map.get("content_hex") {
            decode_hex(hex.as_str().expect("hex"))
        } else {
            get_str(vec_val, "content_utf8").as_bytes().to_vec()
        };
        assert_eq!(data.len() as u64, get_u64(vec_val, "byte_len"), "{id}");
        let got = hash_blob_bytes(&data).to_hex();
        assert_eq!(got, get_str(vec_val, "expected_blob_digest"), "{id}");

        if let Some(not_tree) = map.get("must_not_equal_tree_empty") {
            assert_ne!(got, not_tree.as_str().expect("str"), "{id}");
        }
    }
}

#[test]
fn trees_nested_modes_order_invariance_and_unsorted_tree_fault() {
    let fx = load_fixtures();
    let limits = ResourceLimits::default();
    let trees = get_arr(get_val(&fx, "trees"), "vectors");
    assert_eq!(trees.len(), 4);

    let mut by_id = BTreeMap::new();
    for v in trees {
        by_id.insert(get_str(v, "id"), v);
    }

    // tree_empty
    let t_empty = by_id["tree_empty"];
    let empty_pre = encode_tree_entries(&[], &limits).expect("empty tree");
    assert_eq!(
        encode_hex(&empty_pre),
        get_str(t_empty, "canonical_preimage_hex")
    );
    assert_eq!(
        Sha256::digest(&empty_pre).to_hex(),
        get_str(t_empty, "expected_tree_digest")
    );

    // tree_nested_regular & tree_nested_exec
    for tid in ["tree_nested_regular", "tree_nested_exec"] {
        let v = by_id[tid];
        let mut listing = BTreeMap::new();
        for (p, fval) in get_val(v, "files").as_object().expect("files") {
            let mode = ModeTag::from_byte(get_u64(fval, "mode_tag") as u8).expect("mode");
            let blob = hash_blob_bytes(get_str(fval, "content_utf8").as_bytes());
            listing.insert(RelPath::parse(p).expect("relpath"), (mode, blob));
        }
        let built = build_tree_hierarchy(&listing, &limits).expect("build tree");
        assert_eq!(
            built.root_digest.to_hex(),
            get_str(v, "expected_tree_digest"),
            "{tid}"
        );
        if let Some(sub) = v
            .as_object()
            .expect("obj")
            .get("expected_subdir_src_digest")
        {
            assert_eq!(
                built.dir_digests["src/"].to_hex(),
                sub.as_str().expect("str")
            );
        }
        if let Some(reg) = v.as_object().expect("obj").get("must_not_equal_regular") {
            assert_ne!(built.root_digest.to_hex(), reg.as_str().expect("str"));
        }
    }

    // tree_order_invariance
    let oi = by_id["tree_order_invariance"];
    let mut map_entries = BTreeMap::new();
    let mut order_a = Vec::new();
    for e in get_arr(oi, "entries_order_a") {
        let name = get_str(e, "name").to_owned();
        let mode = ModeTag::from_byte(get_u64(e, "mode_tag") as u8).expect("mode");
        let blob = hash_blob_bytes(get_str(e, "content_utf8").as_bytes());
        assert_eq!(blob.to_hex(), get_str(e, "expected_blob_digest"));
        let entry = TreeEntry {
            name: name.clone(),
            mode_tag: mode,
            child_digest: blob,
        };
        map_entries.insert(name, entry.clone());
        order_a.push(entry);
    }
    let order_b: Vec<TreeEntry> = get_arr(oi, "entries_order_b")
        .iter()
        .map(|v| map_entries[v.as_str().expect("name")].clone())
        .collect();

    let pre_a = encode_tree_entries(&order_a, &limits).expect("encode a");
    let pre_b = encode_tree_entries(&order_b, &limits).expect("encode b");
    let want = get_str(oi, "expected_canonical_tree_digest");
    assert_eq!(Sha256::digest(&pre_a).to_hex(), want);
    assert_eq!(Sha256::digest(&pre_b).to_hex(), want);

    #[cfg(feature = "mutants")]
    {
        let mutant_pre = merkle_task_cas::merkle::encode_tree_entries_mutant_unsorted(&order_b);
        let mutant_hex = Sha256::digest(&mutant_pre).to_hex();
        assert_eq!(mutant_hex, get_str(oi, "mutant_unsorted_cba_digest"));
        assert_ne!(mutant_hex, want);
        // Strict decoder rejects the unsorted mutant as ERR_CAS_CORRUPT.
        assert_eq!(
            decode_tree_strict(&mutant_pre, &limits).unwrap_err().code,
            ErrorCode::CasCorrupt
        );
    }
}

#[test]
fn action_framing_is_injective_and_unprefixed_fault_collides() {
    let fx = load_fixtures();
    let limits = ResourceLimits::default();
    let af = get_val(&fx, "action_framing");

    let encode_case = |spec: &merkle_task_cas::json::JsonValue,
                       argv: &[String],
                       env: &BTreeMap<String, String>| {
        let task_id = get_str(spec, "task_id");
        let in_tree = Digest::from_hex_lower(get_str(spec, "input_tree_digest")).expect("digest");
        let outs: Vec<RelPath> = get_arr(spec, "declared_output_paths")
            .iter()
            .map(|v| RelPath::parse(v.as_str().expect("str")).expect("relpath"))
            .collect();
        encode_action_preimage(
            task_id,
            argv,
            env,
            in_tree,
            &BTreeMap::new(),
            &outs,
            &limits,
        )
        .expect("encode action")
    };

    // argv_collision_pair
    let ap = get_val(af, "argv_collision_pair");
    let empty_env = BTreeMap::new();
    let argv_a: Vec<String> = get_arr(get_val(ap, "case_a"), "argv")
        .iter()
        .map(|v| v.as_str().expect("str").to_owned())
        .collect();
    let argv_b: Vec<String> = get_arr(get_val(ap, "case_b"), "argv")
        .iter()
        .map(|v| v.as_str().expect("str").to_owned())
        .collect();
    let pre_a = encode_case(ap, &argv_a, &empty_env);
    let pre_b = encode_case(ap, &argv_b, &empty_env);
    assert_eq!(
        encode_hex(&pre_a),
        get_str(get_val(ap, "case_a"), "canonical_preimage_hex")
    );
    assert_eq!(
        encode_hex(&pre_b),
        get_str(get_val(ap, "case_b"), "canonical_preimage_hex")
    );
    let dig_a = Sha256::digest(&pre_a).to_hex();
    let dig_b = Sha256::digest(&pre_b).to_hex();
    assert_eq!(
        dig_a,
        get_str(get_val(ap, "case_a"), "expected_action_digest")
    );
    assert_eq!(
        dig_b,
        get_str(get_val(ap, "case_b"), "expected_action_digest")
    );
    assert_ne!(dig_a, dig_b);

    // env_collision_pair
    let ep = get_val(af, "env_collision_pair");
    let ep_argv: Vec<String> = get_arr(ep, "argv")
        .iter()
        .map(|v| v.as_str().expect("str").to_owned())
        .collect();
    let mut env_a = BTreeMap::new();
    for (k, v) in get_val(get_val(ep, "case_a"), "env")
        .as_object()
        .expect("env")
    {
        env_a.insert(k.clone(), v.as_str().expect("str").to_owned());
    }
    let mut env_b = BTreeMap::new();
    for (k, v) in get_val(get_val(ep, "case_b"), "env")
        .as_object()
        .expect("env")
    {
        env_b.insert(k.clone(), v.as_str().expect("str").to_owned());
    }
    let edig_a = Sha256::digest(&encode_case(ep, &ep_argv, &env_a)).to_hex();
    let edig_b = Sha256::digest(&encode_case(ep, &ep_argv, &env_b)).to_hex();
    assert_eq!(
        edig_a,
        get_str(get_val(ep, "case_a"), "expected_action_digest")
    );
    assert_eq!(
        edig_b,
        get_str(get_val(ep, "case_b"), "expected_action_digest")
    );
    assert_ne!(edig_a, edig_b);

    // env_order_invariance
    let eo = get_val(af, "env_order_invariance");
    let eo_argv: Vec<String> = get_arr(eo, "argv")
        .iter()
        .map(|v| v.as_str().expect("str").to_owned())
        .collect();
    for key in ["env_order_a", "env_order_b"] {
        let mut env = BTreeMap::new();
        for pair in get_arr(eo, key) {
            let arr = pair.as_array().expect("pair");
            env.insert(
                arr[0].as_str().expect("k").to_owned(),
                arr[1].as_str().expect("v").to_owned(),
            );
        }
        assert_eq!(
            Sha256::digest(&encode_case(eo, &eo_argv, &env)).to_hex(),
            get_str(eo, "expected_action_digest")
        );
    }

    #[cfg(feature = "mutants")]
    {
        let in_tree = Digest::from_hex_lower(get_str(ap, "input_tree_digest")).expect("digest");
        let outs: Vec<RelPath> = get_arr(ap, "declared_output_paths")
            .iter()
            .map(|v| RelPath::parse(v.as_str().expect("str")).expect("relpath"))
            .collect();
        let ma = merkle_task_cas::merkle::encode_action_preimage_mutant_no_len_prefix(
            get_str(ap, "task_id"),
            &argv_a,
            &empty_env,
            in_tree,
            &BTreeMap::new(),
            &outs,
        );
        let mb = merkle_task_cas::merkle::encode_action_preimage_mutant_no_len_prefix(
            get_str(ap, "task_id"),
            &argv_b,
            &empty_env,
            in_tree,
            &BTreeMap::new(),
            &outs,
        );
        assert_eq!(
            ma, mb,
            "unprefixed fault-injection variant must collide on argv pair"
        );

        let ema = merkle_task_cas::merkle::encode_action_preimage_mutant_no_len_prefix(
            get_str(ep, "task_id"),
            &ep_argv,
            &env_a,
            in_tree,
            &BTreeMap::new(),
            &outs,
        );
        let emb = merkle_task_cas::merkle::encode_action_preimage_mutant_no_len_prefix(
            get_str(ep, "task_id"),
            &ep_argv,
            &env_b,
            in_tree,
            &BTreeMap::new(),
            &outs,
        );
        assert_eq!(
            ema, emb,
            "unprefixed fault-injection variant must collide on env pair"
        );
    }
}

#[test]
fn strict_tree_decoder_rejects_crafted_and_reserved_git_hg_trees() {
    let limits = ResourceLimits::default();
    let zero = [0u8; 32];

    let raw_tree = |entries: &[(&[u8], u8)]| -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(TAG_TREE);
        out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        for &(name, mode) in entries {
            out.extend_from_slice(&(name.len() as u32).to_le_bytes());
            out.extend_from_slice(name);
            out.push(mode);
            out.extend_from_slice(&zero);
        }
        out
    };

    let crafted: Vec<(&str, Vec<u8>)> = vec![
        ("case_fold", raw_tree(&[(b"A.txt", 1), (b"a.txt", 1)])),
        ("git_lower", raw_tree(&[(b".git", 3)])),
        ("git_upper", raw_tree(&[(b".GIT", 3)])),
        ("hg_lower", raw_tree(&[(b".hg", 3)])),
        ("hg_mixed", raw_tree(&[(b".Hg", 3)])),
        ("non_ascii", raw_tree(&[("caf\u{00e9}".as_bytes(), 1)])),
        ("unsorted", raw_tree(&[(b"b", 1), (b"a", 1)])),
        ("duplicate", raw_tree(&[(b"a", 1), (b"a", 1)])),
        ("slash_in_name", raw_tree(&[(b"a/b", 1)])),
        ("dot_dot", raw_tree(&[(b"..", 3)])),
        ("bad_mode", raw_tree(&[(b"a", 4)])),
        ("trailing_byte", {
            let mut b = raw_tree(&[(b"a", 1)]);
            b.push(0);
            b
        }),
        ("truncated", {
            let mut b = raw_tree(&[(b"a", 1)]);
            b.pop();
            b
        }),
        ("count_4097", {
            let mut b = TAG_TREE.to_vec();
            b.extend_from_slice(&4097u32.to_le_bytes());
            b
        }),
    ];

    for (label, bytes) in crafted {
        let err = decode_tree_strict(&bytes, &limits)
            .expect_err(&format!("crafted tree {label} must fail"));
        assert_eq!(err.code, ErrorCode::CasCorrupt, "case {label}");
    }

    // Legal lookalikes (.gitignore, .hgignore) decode cleanly
    let ok = raw_tree(&[(b".gitignore", 1), (b".hgignore", 1)]);
    assert_eq!(decode_tree_strict(&ok, &limits).expect("legal").len(), 2);
}

#[test]
fn property_splitmix64_tree_order_and_framing_injectivity() {
    let mut prng = SplitMix64::new(0x1337_5EED_0075_2026u64);
    let limits = ResourceLimits::default();

    for trial in 0..32 {
        let count = 2 + prng.gen_range(12);
        let mut entries = Vec::with_capacity(count);
        for i in 0..count {
            let name = format!("f_{trial:02}_{i:02}.dat");
            let blob = hash_blob_bytes(format!("payload-{trial}-{i}").as_bytes());
            let mode = if (prng.next_u64() & 1) == 0 {
                ModeTag::RegularFile
            } else {
                ModeTag::ExecutableFile
            };
            entries.push(TreeEntry {
                name,
                mode_tag: mode,
                child_digest: blob,
            });
        }
        let baseline = Sha256::digest(&encode_tree_entries(&entries, &limits).expect("encode"));
        let mut shuffled = entries.clone();
        prng.shuffle(&mut shuffled);
        let perm_dig = Sha256::digest(&encode_tree_entries(&shuffled, &limits).expect("encode"));
        assert_eq!(baseline, perm_dig, "trial {trial}");
    }

    // Random distinct split points of a string produce distinct action digests.
    let empty_tree = Sha256::digest(&encode_tree_entries(&[], &limits).expect("empty"));
    let outs = vec![RelPath::parse("out/a.txt").expect("rel")];
    let alphabet = b"abcdefghijkl";
    for _ in 0..64 {
        let split_a = 1 + prng.gen_range(alphabet.len() - 1);
        let mut split_b = 1 + prng.gen_range(alphabet.len() - 1);
        if split_a == split_b {
            split_b = if split_a == 1 { 2 } else { split_a - 1 };
        }
        let s = std::str::from_utf8(alphabet).expect("ascii");
        let argv_a = vec![
            "builtin:concat".to_owned(),
            s[..split_a].to_owned(),
            s[split_a..].to_owned(),
        ];
        let argv_b = vec![
            "builtin:concat".to_owned(),
            s[..split_b].to_owned(),
            s[split_b..].to_owned(),
        ];
        let da = Sha256::digest(
            &encode_action_preimage(
                "t",
                &argv_a,
                &BTreeMap::new(),
                empty_tree,
                &BTreeMap::new(),
                &outs,
                &limits,
            )
            .expect("a"),
        );
        let db = Sha256::digest(
            &encode_action_preimage(
                "t",
                &argv_b,
                &BTreeMap::new(),
                empty_tree,
                &BTreeMap::new(),
                &outs,
                &limits,
            )
            .expect("b"),
        );
        assert_ne!(da, db);
    }
}
