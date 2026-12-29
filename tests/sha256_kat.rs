mod common;

use merkle_task_cas::error::ErrorCode;
use merkle_task_cas::json;
use merkle_task_cas::limits::ResourceLimits;
use merkle_task_cas::sha256::Sha256;

use common::{SplitMix64, get_arr, get_str, get_u64, get_val, load_fixtures};

#[test]
fn sha256_nist_kat_vectors_from_fixtures() {
    let fx = load_fixtures();
    let kat = get_val(&fx, "sha256_kat");
    let vectors = get_arr(kat, "vectors");
    assert_eq!(vectors.len(), 7);

    for vec_val in vectors {
        let id = get_str(vec_val, "id");
        let expected = get_str(vec_val, "expected_sha256");
        let input: Vec<u8> =
            if let Some(rep) = vec_val.as_object().expect("obj").get("input_repeat") {
                let ch = get_str(rep, "char");
                let cnt = get_u64(rep, "count") as usize;
                ch.repeat(cnt).into_bytes()
            } else {
                get_str(vec_val, "input_utf8").as_bytes().to_vec()
            };

        let got = Sha256::digest(&input).to_hex();
        assert_eq!(got, expected, "SHA-256 KAT mismatch for {id}");
    }
}

#[test]
fn sha256_streaming_chunk_split_invariance_1_to_257() {
    let mut prng = SplitMix64::new(0x5A25_6001_CAFE_BABEu64);
    let mut data = vec![0u8; 4_113];
    for b in &mut data {
        *b = (prng.next_u64() & 0xff) as u8;
    }
    let baseline = Sha256::digest(&data);

    for chunk_size in 1..=257usize {
        let mut h = Sha256::new();
        for chunk in data.chunks(chunk_size) {
            h.update(chunk);
        }
        assert_eq!(
            h.finalize(),
            baseline,
            "streaming mismatch at chunk_size={chunk_size}"
        );
    }

    // Random uneven splits with empty updates interspersed.
    for _ in 0..32 {
        let mut h = Sha256::new();
        let mut pos = 0usize;
        while pos < data.len() {
            let step = prng.gen_range(130);
            let end = (pos + step).min(data.len());
            h.update(&data[pos..end]);
            pos = end;
        }
        assert_eq!(h.finalize(), baseline);
    }
}

#[test]
fn strict_json_bom_utf8_surrogates_duplicates_depth_and_limits() {
    let limits = ResourceLimits::default();

    // Reject leading UTF-8 BOM
    let mut bom = vec![0xEF, 0xBB, 0xBF];
    bom.extend_from_slice(b"{}");
    assert_eq!(
        json::parse(&bom, &limits).unwrap_err().code,
        ErrorCode::JsonSyntax
    );

    // Reject invalid UTF-8
    assert_eq!(
        json::parse(&[b'"', 0xff, b'"'], &limits).unwrap_err().code,
        ErrorCode::JsonSyntax
    );

    // Reject unpaired high & low UTF-16 surrogates
    assert_eq!(
        json::parse(br#""\uD800""#, &limits).unwrap_err().code,
        ErrorCode::JsonSyntax
    );
    assert_eq!(
        json::parse(br#""\uDC00""#, &limits).unwrap_err().code,
        ErrorCode::JsonSyntax
    );
    assert_eq!(
        json::parse(br#""\uD83D\u0041""#, &limits).unwrap_err().code,
        ErrorCode::JsonSyntax
    );

    // Accept valid UTF-16 surrogate pair
    let ok = json::parse(br#""\uD83D\uDE00""#, &limits).expect("valid surrogate pair");
    assert_eq!(ok.as_str(), Some("\u{1F600}"));

    // Duplicate decoded keys at root and inside nested env
    assert_eq!(
        json::parse(br#"{"a":1,"a":2}"#, &limits).unwrap_err().code,
        ErrorCode::JsonDuplicateKey
    );
    assert_eq!(
        json::parse(br#"{"schema":"x","sch\u0065ma":"y"}"#, &limits)
            .unwrap_err()
            .code,
        ErrorCode::JsonDuplicateKey
    );
    assert_eq!(
        json::parse(br#"{"env":{"K":"1","\u004b":"2"}}"#, &limits)
            .unwrap_err()
            .code,
        ErrorCode::JsonDuplicateKey
    );

    // Depth 32 OK, Depth 33 fails closed with ERR_JSON_DEPTH_LIMIT
    let d32 = format!("{}{}", "[".repeat(32), "]".repeat(32));
    assert!(json::parse(d32.as_bytes(), &limits).is_ok());
    let d33 = format!("{}{}", "[".repeat(33), "]".repeat(33));
    assert_eq!(
        json::parse(d33.as_bytes(), &limits).unwrap_err().code,
        ErrorCode::JsonDepthLimit
    );

    // Node cap and string byte cap
    let small_nodes = ResourceLimits {
        max_json_nodes: 4,
        ..ResourceLimits::default()
    };
    assert_eq!(
        json::parse(b"[1,2,3,4]", &small_nodes).unwrap_err().code,
        ErrorCode::ResourceLimit
    );
    let small_str = ResourceLimits {
        max_json_string_bytes: 4,
        ..ResourceLimits::default()
    };
    assert_eq!(
        json::parse(br#""12345""#, &small_str).unwrap_err().code,
        ErrorCode::ResourceLimit
    );

    // Canonical serialization sorts keys strictly by UTF-8 bytes
    let parsed = json::parse(br#"{"z":1,"a":2,"m":"hi\n"}"#, &limits).expect("parse");
    assert_eq!(
        json::to_canonical_string(&parsed),
        r#"{"a":2,"m":"hi\n","z":1}"#
    );
}
