use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

use crate::engine::{PlanStatus, RunStatus, TaskPlanEntry};
use crate::error::{ErrorCode, MtcError};
use crate::limits::ResourceLimits;
use crate::manifest::Manifest;
use crate::scheduler::{ProfileReport, ReplayTrace, TaskProfileEntry, write_output_file_atomic};
use crate::sha256::{Digest, Sha256};

/// Options controlling `render_dag_svg`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SvgOptions {
    pub title: String,
    pub limits: ResourceLimits,
}

impl Default for SvgOptions {
    fn default() -> Self {
        Self {
            title: "merkle-task-cas DAG".to_owned(),
            limits: ResourceLimits::default(),
        }
    }
}

/// Summary report returned by `render_dag_svg`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SvgRenderReport {
    pub bytes: usize,
    pub sha256: Digest,
    pub nodes: usize,
    pub edges: usize,
    pub waves: usize,
    pub critical_path: Vec<String>,
}

/// Deterministic total XML 1.0 sanitizer:
/// - Strips illegal XML 1.0 characters (control characters `< 0x20` other than `\t` and `\n`,
///   `0x7F`, `U+FFFE`, and `U+FFFF`).
/// - Escapes `&`, `<`, `>`, `"`, and `'`.
pub fn escape_xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let code = ch as u32;
        if (code < 0x20 && ch != '\t' && ch != '\n')
            || code == 0x7F
            || code == 0xFFFE
            || code == 0xFFFF
        {
            continue;
        }
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Renders a deterministic, pure-integer-coordinate SVG 1.1 plate of the DAG and its critical
/// path (`viewBox`, wave columns, Bezier edges, critical-path highlight, status badges, and short
/// digest prefixes).
///
/// Security contract:
/// - User-supplied `--title` text is strictly sanitized via `escape_xml` and emitted ONLY inside
///   `<title>` and `<text>` text nodes (never in `id`, `href`, `style`, or `url(#...)`).
/// - Output never contains `<script`, `on*=` attributes, `href`, or `<foreignObject`.
/// - Zero timestamps, zero host paths, zero floating-point formatting.
pub fn render_dag_svg(
    manifest: &Manifest,
    profile: &ProfileReport,
    plan: Option<&[TaskPlanEntry]>,
    trace: Option<&ReplayTrace>,
    opts: &SvgOptions,
) -> Result<(String, SvgRenderReport), MtcError> {
    if manifest.tasks.len() > opts.limits.max_svg_tasks {
        return Err(MtcError::new(
            ErrorCode::ResourceLimit,
            format!(
                "task count {} exceeds MAX_SVG_TASKS ({})",
                manifest.tasks.len(),
                opts.limits.max_svg_tasks
            ),
        ));
    }

    let mut by_wave: BTreeMap<usize, Vec<&TaskProfileEntry>> = BTreeMap::new();
    for entry in &profile.tasks {
        by_wave.entry(entry.wave).or_default().push(entry);
    }
    for col in by_wave.values_mut() {
        col.sort_by(|a, b| a.task_id.as_bytes().cmp(b.task_id.as_bytes()));
    }

    let plan_map: BTreeMap<&str, &TaskPlanEntry> = plan
        .map(|slice| slice.iter().map(|e| (e.task_id.as_str(), e)).collect())
        .unwrap_or_default();
    let trace_map: BTreeMap<&str, &crate::scheduler::TaskTraceEntry> = trace
        .map(|tr| tr.tasks.iter().map(|e| (e.task_id.as_str(), e)).collect())
        .unwrap_or_default();

    let mut cp_edges: BTreeSet<(&str, &str)> = BTreeSet::new();
    for pair in profile.critical_path.windows(2) {
        cp_edges.insert((pair[0].as_str(), pair[1].as_str()));
    }
    let cp_nodes: BTreeSet<&str> = profile.critical_path.iter().map(String::as_str).collect();

    const CARD_W: u32 = 240;
    const CARD_H: u32 = 92;
    const COL_STRIDE: u32 = 304;
    const ROW_STRIDE: u32 = 118;
    const PAD_X: u32 = 32;
    const HEADER_H: u32 = 88;
    const FOOTER_H: u32 = 40;

    let wave_count = profile.wave_count.max(1) as u32;
    let max_rows = by_wave.values().map(Vec::len).max().unwrap_or(1).max(1) as u32;

    let width = PAD_X * 2 + (wave_count.saturating_sub(1)) * COL_STRIDE + CARD_W;
    let height = HEADER_H + (max_rows.saturating_sub(1)) * ROW_STRIDE + CARD_H + FOOTER_H;

    let mut coords: BTreeMap<&str, (u32, u32)> = BTreeMap::new();
    for (&wave, col) in &by_wave {
        let x = PAD_X + (wave as u32) * COL_STRIDE;
        for (row_idx, item) in col.iter().enumerate() {
            let y = HEADER_H + (row_idx as u32) * ROW_STRIDE;
            coords.insert(item.task_id.as_str(), (x, y));
        }
    }

    let safe_title = escape_xml(&opts.title);
    let par_whole = profile.milli_parallelism / 1000;
    let par_frac = profile.milli_parallelism % 1000;

    let mut svg = String::with_capacity(4096);
    let _ = writeln!(
        svg,
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {width} {height}\" width=\"{width}\" height=\"{height}\" role=\"img\">"
    );
    let _ = writeln!(svg, "  <title>{safe_title}</title>");
    let _ = writeln!(
        svg,
        "  <desc>Deterministic Merkle-DAG plate: {} tasks, {} edges, {} waves, critical path weight {}</desc>",
        profile.total_tasks, profile.total_edges, profile.wave_count, profile.critical_path_weight
    );
    svg.push_str("  <defs>\n");
    svg.push_str("    <marker id=\"edge-arrow\" viewBox=\"0 0 10 10\" refX=\"9\" refY=\"5\" markerWidth=\"6\" markerHeight=\"6\" orient=\"auto-start-reverse\">\n");
    svg.push_str("      <path d=\"M 0 1 L 10 5 L 0 9 z\" fill=\"#64748b\"/>\n");
    svg.push_str("    </marker>\n");
    svg.push_str("    <marker id=\"cp-arrow\" viewBox=\"0 0 10 10\" refX=\"9\" refY=\"5\" markerWidth=\"7\" markerHeight=\"7\" orient=\"auto-start-reverse\">\n");
    svg.push_str("      <path d=\"M 0 1 L 10 5 L 0 9 z\" fill=\"#d9381e\"/>\n");
    svg.push_str("    </marker>\n");
    svg.push_str("  </defs>\n");

    // Background & header bar
    let _ = writeln!(
        svg,
        "  <rect x=\"0\" y=\"0\" width=\"{width}\" height=\"{height}\" fill=\"#f8fafc\"/>"
    );
    let _ = writeln!(
        svg,
        "  <rect x=\"0\" y=\"0\" width=\"{width}\" height=\"68\" fill=\"#0f172a\"/>"
    );
    let _ = writeln!(
        svg,
        "  <text x=\"24\" y=\"28\" fill=\"#f8fafc\" font-family=\"monospace\" font-size=\"16\" font-weight=\"bold\">{safe_title}</text>"
    );
    let _ = writeln!(
        svg,
        "  <text x=\"24\" y=\"50\" fill=\"#cbd5e1\" font-family=\"monospace\" font-size=\"12\">tasks={}  edges={}  waves={}  weight_model={}  cp_weight={}  parallelism={}.{:03}x</text>",
        profile.total_tasks,
        profile.total_edges,
        profile.wave_count,
        profile.weight_model.as_str(),
        profile.critical_path_weight,
        par_whole,
        par_frac
    );

    // Directed Bezier edges in deterministic sorted (src, dst) order.
    let mut edges_sorted: Vec<(&str, &str)> = Vec::with_capacity(profile.total_edges);
    for t in &manifest.tasks {
        for dep in &t.deps {
            edges_sorted.push((dep.as_str(), t.id.as_str()));
        }
    }
    edges_sorted.sort_by(|a, b| {
        a.0.as_bytes()
            .cmp(b.0.as_bytes())
            .then_with(|| a.1.as_bytes().cmp(b.1.as_bytes()))
    });

    svg.push_str("  <g id=\"dag-edges\">\n");
    for &(src, dst) in &edges_sorted {
        if let (Some(&(sx, sy)), Some(&(dx, dy))) = (coords.get(src), coords.get(dst)) {
            let x1 = sx + CARD_W;
            let y1 = sy + CARD_H / 2;
            let x2 = dx;
            let y2 = dy + CARD_H / 2;
            let mid_x = (x1 + x2) / 2;
            let is_cp = cp_edges.contains(&(src, dst));
            let (stroke, sw, marker) = if is_cp {
                ("#d9381e", "3", "url(#cp-arrow)")
            } else {
                ("#64748b", "1.5", "url(#edge-arrow)")
            };
            let _ = writeln!(
                svg,
                "    <path d=\"M {x1} {y1} C {mid_x} {y1} {mid_x} {y2} {x2} {y2}\" fill=\"none\" stroke=\"{stroke}\" stroke-width=\"{sw}\" marker-end=\"{marker}\"/>"
            );
        }
    }
    svg.push_str("  </g>\n");

    // Task cards
    svg.push_str("  <g id=\"dag-nodes\">\n");
    for (&wave, col) in &by_wave {
        for item in col {
            let (x, y) = coords[item.task_id.as_str()];
            let is_cp = cp_nodes.contains(item.task_id.as_str());
            let (status_label, badge_fill, digest_short) =
                if let Some(te) = trace_map.get(item.task_id.as_str()) {
                    let (lbl, col_hex) = match te.status {
                        RunStatus::CacheHit => ("cache_hit", "#15803d"),
                        RunStatus::Executed => ("executed", "#1d4ed8"),
                    };
                    (lbl, col_hex, te.action_digest.to_hex()[..12].to_owned())
                } else if let Some(pe) = plan_map.get(item.task_id.as_str()) {
                    match &pe.status {
                        PlanStatus::CacheHit { action_digest, .. } => (
                            "cache_hit",
                            "#15803d",
                            action_digest.to_hex()[..12].to_owned(),
                        ),
                        PlanStatus::DirtyDirect { action_digest } => (
                            "dirty_direct",
                            "#b45309",
                            action_digest.to_hex()[..12].to_owned(),
                        ),
                        PlanStatus::DirtyTransitive { .. } => {
                            ("dirty_transitive", "#9a3412", "transitive".to_owned())
                        }
                    }
                } else {
                    ("planned", "#475569", "-".to_owned())
                };

            let card_stroke = if is_cp { "#d9381e" } else { "#334155" };
            let card_sw = if is_cp { "2.5" } else { "1" };
            let safe_tid = escape_xml(&item.task_id);
            let _ = writeln!(
                svg,
                "    <rect x=\"{x}\" y=\"{y}\" width=\"{CARD_W}\" height=\"{CARD_H}\" rx=\"8\" fill=\"#ffffff\" stroke=\"{card_stroke}\" stroke-width=\"{card_sw}\"/>"
            );
            let _ = writeln!(
                svg,
                "    <rect x=\"{}\" y=\"{}\" width=\"112\" height=\"18\" rx=\"4\" fill=\"{badge_fill}\"/>",
                x + 12,
                y + 10
            );
            let _ = writeln!(
                svg,
                "    <text x=\"{}\" y=\"{}\" fill=\"#ffffff\" font-family=\"monospace\" font-size=\"10\">{status_label}</text>",
                x + 18,
                y + 22
            );
            let _ = writeln!(
                svg,
                "    <text x=\"{}\" y=\"{}\" fill=\"#0f172a\" font-family=\"monospace\" font-size=\"13\" font-weight=\"bold\">{safe_tid}</text>",
                x + 12,
                y + 46
            );
            let _ = writeln!(
                svg,
                "    <text x=\"{}\" y=\"{}\" fill=\"#475569\" font-family=\"monospace\" font-size=\"11\">key={digest_short}</text>",
                x + 12,
                y + 64
            );
            let _ = writeln!(
                svg,
                "    <text x=\"{}\" y=\"{}\" fill=\"#475569\" font-family=\"monospace\" font-size=\"10\">wave={wave} weight={} slack={}</text>",
                x + 12,
                y + 81,
                item.weight,
                item.slack
            );
        }
    }
    svg.push_str("  </g>\n");

    // Legend footer
    let leg_y = height.saturating_sub(14);
    let _ = writeln!(
        svg,
        "  <text x=\"24\" y=\"{leg_y}\" fill=\"#334155\" font-family=\"monospace\" font-size=\"11\">Legend: red border/edge = critical path | green = cache_hit | blue = executed | amber = dirty</text>"
    );
    svg.push_str("</svg>\n");

    if svg.len() > opts.limits.max_svg_bytes {
        return Err(MtcError::new(
            ErrorCode::ResourceLimit,
            format!(
                "rendered SVG size {} exceeds MAX_SVG_BYTES ({})",
                svg.len(),
                opts.limits.max_svg_bytes
            ),
        ));
    }

    let report = SvgRenderReport {
        bytes: svg.len(),
        sha256: Sha256::digest(svg.as_bytes()),
        nodes: profile.total_tasks,
        edges: profile.total_edges,
        waves: profile.wave_count,
        critical_path: profile.critical_path.clone(),
    };
    Ok((svg, report))
}

/// Atomically writes a rendered SVG plate via `O_EXCL` sibling temp + `sync_all` + `rename`,
/// refusing a symlink at the immediate parent directory or target path (and walking newly created
/// parent segments without following symlinks; existing higher ancestors are canonicalized before
/// rename).
pub fn write_svg_atomic(out_path: &Path, svg: &str) -> Result<(), MtcError> {
    write_output_file_atomic(out_path, svg.as_bytes(), "svg")
}
