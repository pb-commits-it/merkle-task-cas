mod common;

use std::fs;
use std::os::unix::fs::symlink;

use merkle_task_cas::cas::CasStore;
use merkle_task_cas::engine::RunOptions;
use merkle_task_cas::error::ErrorCode;
use merkle_task_cas::limits::ResourceLimits;
use merkle_task_cas::manifest::parse_manifest;
use merkle_task_cas::scheduler::{
    ParallelRunOptions, WeightModel, analyze_critical_path, run_dag_parallel,
};
use merkle_task_cas::svg::{SvgOptions, escape_xml, render_dag_svg, write_svg_atomic};

use common::{get_str, get_u64, parse_json_bytes, run_cli, temp_dir, write_file};

fn sample_diamond_manifest() -> Vec<u8> {
    br#"{
  "schema": "mtc.manifest.v1",
  "tasks": [
    {"id":"root","deps":[],"inputs":["src/a.txt"],"outputs":["out/r.txt"],"env":{},"argv":["builtin:copy","--in","src/a.txt","--out","out/r.txt"]},
    {"id":"fast","deps":["root"],"inputs":["src/b.txt"],"outputs":["out/f.txt"],"env":{},"argv":["builtin:copy","--in","src/b.txt","--out","out/f.txt"]},
    {"id":"slow_one","deps":["root"],"inputs":["src/c.txt"],"outputs":["out/s1.txt"],"env":{},"argv":["builtin:copy","--in","src/c.txt","--out","out/s1.txt"]},
    {"id":"slow_two","deps":["slow_one"],"inputs":["src/d.txt"],"outputs":["out/s2.txt"],"env":{},"argv":["builtin:copy","--in","src/d.txt","--out","out/s2.txt"]},
    {"id":"sink","deps":["fast","slow_two"],"inputs":["src/e.txt"],"outputs":["out/sink.txt"],"env":{},"argv":["builtin:copy","--in","src/e.txt","--out","out/sink.txt"]}
  ]
}"#
    .to_vec()
}

#[test]
fn escape_xml_strips_illegal_xml10_chars_and_escapes_markup() {
    let hostile =
        "A & <script onload=\"x\">'\" \x00\x01\x07\x08\x0B\x0C\x1F\x7F\u{FFFE}\u{FFFF}\t\nOK";
    let safe = escape_xml(hostile);
    assert_eq!(
        safe,
        "A &amp; &lt;script onload=&quot;x&quot;&gt;&apos;&quot; \t\nOK"
    );
    assert!(!safe.contains('<'));
    assert!(!safe.contains('\x00'));
    assert!(!safe.contains('\x7F'));
    assert!(!safe.contains('\u{FFFE}'));
    assert!(!safe.contains('\u{FFFF}'));
}

#[test]
fn svg_render_is_byte_deterministic_xss_free_and_highlights_critical_path() {
    let ws = temp_dir("mtc-svg-det-ws");
    let cas_dir = temp_dir("mtc-svg-det-cas");
    let limits = ResourceLimits::default();
    for f in [
        "src/a.txt",
        "src/b.txt",
        "src/c.txt",
        "src/d.txt",
        "src/e.txt",
    ] {
        write_file(ws.path(), f, b"data\n");
    }
    let manifest = parse_manifest(&sample_diamond_manifest(), &limits).unwrap();
    let (_, trace) = run_dag_parallel(
        ws.path(),
        &CasStore::open(cas_dir.path()),
        &manifest,
        ParallelRunOptions {
            base: RunOptions {
                no_cache: false,
                cas_only: true,
                limits: limits.clone(),
            },
            jobs: 2,
            verify_input_stability: false,
        },
    )
    .unwrap();
    let profile =
        analyze_critical_path(ws.path(), &manifest, WeightModel::Hops, None, &limits).unwrap();

    let opts = SvgOptions {
        title: "<script>alert('xss')</script><foreignObject onclick=\"evil()\">\"&'\u{FFFE}\u{FFFF}\x00"
            .to_owned(),
        limits: limits.clone(),
    };
    let (svg1, rep1) = render_dag_svg(&manifest, &profile, None, Some(&trace), &opts).unwrap();
    let (svg2, rep2) = render_dag_svg(&manifest, &profile, None, Some(&trace), &opts).unwrap();

    assert_eq!(svg1, svg2, "SVG output must be byte-for-byte deterministic");
    assert_eq!(rep1, rep2);
    assert_eq!(rep1.nodes, 5);
    assert_eq!(rep1.edges, 5);
    assert_eq!(rep1.waves, 4);
    assert_eq!(
        rep1.critical_path,
        vec!["root", "slow_one", "slow_two", "sink"]
    );

    // Strict XSS / active-content invariants across ALL actual XML tags `<...>` in the SVG:
    let lower = svg1.to_ascii_lowercase();
    assert!(!lower.contains("<script"));
    assert!(!lower.contains("<foreignobject"));
    let mut pos = 0usize;
    while let Some(lt) = lower[pos..].find('<') {
        let start = pos + lt;
        let end = lower[start..]
            .find('>')
            .map(|off| start + off + 1)
            .expect("unclosed XML tag in SVG");
        let tag = &lower[start..end];
        assert!(!tag.starts_with("<script"), "forbidden script tag: {tag}");
        assert!(
            !tag.starts_with("<foreignobject"),
            "forbidden foreignObject tag: {tag}"
        );
        assert!(
            !tag.contains("href="),
            "forbidden href attribute in SVG tag: {tag}"
        );
        for tok in tag.split_ascii_whitespace().skip(1) {
            assert!(
                !(tok.starts_with("on") && tok.contains('=')),
                "forbidden event handler attribute {tok:?} in SVG tag: {tag}"
            );
        }
        pos = end;
    }
    // Confirm the hostile title text was safely XML-escaped inside text nodes only.
    assert!(svg1.contains("&lt;script&gt;"));
    assert!(svg1.contains("&lt;foreignObject onclick=&quot;evil()&quot;&gt;"));
    assert!(!svg1.contains('\u{FFFE}'));
    assert!(!svg1.contains('\u{FFFF}'));
    assert!(!svg1.contains('\x00'));
    assert!(svg1.contains("marker-end=\"url(#cp-arrow)\""));
    assert!(svg1.contains("stroke=\"#d9381e\""));
    assert!(svg1.contains("viewBox=\"0 0 "));
}

#[test]
fn svg_limits_symlink_refusal_and_cli_render_svg() {
    let ws = temp_dir("mtc-svg-cli-ws");
    let cas_dir = temp_dir("mtc-svg-cli-cas");
    let out_dir = temp_dir("mtc-svg-cli-out");
    let limits = ResourceLimits::default();
    for f in [
        "src/a.txt",
        "src/b.txt",
        "src/c.txt",
        "src/d.txt",
        "src/e.txt",
    ] {
        write_file(ws.path(), f, b"data\n");
    }
    let man_path = out_dir.path().join("m.json");
    fs::write(&man_path, sample_diamond_manifest()).unwrap();
    let manifest = parse_manifest(&sample_diamond_manifest(), &limits).unwrap();
    let profile =
        analyze_critical_path(ws.path(), &manifest, WeightModel::Hops, None, &limits).unwrap();

    // MAX_SVG_TASKS cap -> ERR_RESOURCE_LIMIT (exit 2)
    let err_tasks = render_dag_svg(
        &manifest,
        &profile,
        None,
        None,
        &SvgOptions {
            title: "cap".to_owned(),
            limits: ResourceLimits {
                max_svg_tasks: 4,
                ..ResourceLimits::default()
            },
        },
    )
    .expect_err("MAX_SVG_TASKS cap must fail");
    assert_eq!(err_tasks.code, ErrorCode::ResourceLimit);
    assert_eq!(err_tasks.exit_code().as_u8(), 2);

    // MAX_SVG_BYTES cap -> ERR_RESOURCE_LIMIT (exit 2)
    let err_bytes = render_dag_svg(
        &manifest,
        &profile,
        None,
        None,
        &SvgOptions {
            title: "cap".to_owned(),
            limits: ResourceLimits {
                max_svg_bytes: 128,
                ..ResourceLimits::default()
            },
        },
    )
    .expect_err("MAX_SVG_BYTES cap must fail");
    assert_eq!(err_bytes.code, ErrorCode::ResourceLimit);

    // CLI render-svg produces canonical mtc.render-svg.v1 JSON and deterministic SVG file.
    let svg_path_1 = out_dir.path().join("plate_one.svg");
    let svg_path_2 = out_dir.path().join("plate_two.svg");
    for sp in [&svg_path_1, &svg_path_2] {
        let out = run_cli(&[
            "render-svg",
            "--workspace",
            ws.path().to_str().unwrap(),
            "--manifest",
            man_path.to_str().unwrap(),
            "--cas",
            cas_dir.path().to_str().unwrap(),
            "--out",
            sp.to_str().unwrap(),
            "--title",
            "Release Plate & Summary",
            "--json",
        ]);
        assert_eq!(out.status.code(), Some(0));
        let j = parse_json_bytes(&out.stdout);
        assert_eq!(get_str(&j, "schema"), "mtc.render-svg.v1");
        assert_eq!(get_u64(&j, "nodes"), 5);
        assert_eq!(get_u64(&j, "edges"), 5);
        assert_eq!(get_u64(&j, "waves"), 4);
    }
    assert_eq!(
        fs::read(&svg_path_1).unwrap(),
        fs::read(&svg_path_2).unwrap(),
        "repeated CLI render-svg runs must produce byte-identical SVG files"
    );

    // Symlink target on --out must fail closed with ERR_SYMLINK_FORBIDDEN (exit 2).
    let link_svg = out_dir.path().join("link.svg");
    symlink(&svg_path_1, &link_svg).unwrap();
    let err_sym = write_svg_atomic(&link_svg, "<svg/>").expect_err("symlink --out must fail");
    assert_eq!(err_sym.code, ErrorCode::SymlinkForbidden);
    assert_eq!(err_sym.exit_code().as_u8(), 2);
}
