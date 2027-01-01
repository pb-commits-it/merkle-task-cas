use std::collections::BTreeMap;

use crate::cas::{CasVerifyReport, CorruptEntry};
use crate::json::{self, JsonNumber, JsonValue};

struct SarifRuleSpec {
    id: &'static str,
    name: &'static str,
    short_description: &'static str,
}

const SARIF_RULES: [SarifRuleSpec; 7] = [
    SarifRuleSpec {
        id: "MTC-CAS-001",
        name: "CasBlobIntegrity",
        short_description: "CAS blob digest or framing mismatch",
    },
    SarifRuleSpec {
        id: "MTC-CAS-002",
        name: "CasTreeIntegrity",
        short_description: "CAS tree digest, depth, cycle, or canonical decode failure",
    },
    SarifRuleSpec {
        id: "MTC-CAS-003",
        name: "CasActionIntegrity",
        short_description: "CAS action digest or canonical decode failure",
    },
    SarifRuleSpec {
        id: "MTC-CAS-004",
        name: "CasReceiptIntegrity",
        short_description: "CAS receipt digest, declared-output binding, or canonical decode failure",
    },
    SarifRuleSpec {
        id: "MTC-CAS-005",
        name: "CasDanglingReference",
        short_description: "CAS dangling action, tree, or blob object reference",
    },
    SarifRuleSpec {
        id: "MTC-CAS-006",
        name: "CasLayoutHygiene",
        short_description: "Unexpected or malformed CAS root or shard layout entry",
    },
    SarifRuleSpec {
        id: "MTC-CAS-007",
        name: "CasPinLockJournalIntegrity",
        short_description: "CAS pin-set, lock, or GC journal corruption",
    },
];

/// RFC 3986 percent-encoding over raw bytes for SARIF `artifactLocation.uri`.
///
/// Leaves RFC 3986 unreserved characters (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`) and POSIX path
/// separator `/` unescaped; encodes every other byte (including spaces, `?`, `#`, `%`, `:`, and
/// non-UTF-8 OS bytes) deterministically as uppercase `%XX`.
pub fn percent_encode_uri_bytes(raw: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(raw.len());
    for &b in raw {
        let keep = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/');
        if keep {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Classifies a `CorruptEntry` into its deterministic SARIF `(rule_id, rule_index)` pair.
pub fn classify_corrupt_rule(entry: &CorruptEntry) -> (&'static str, usize) {
    let obj = entry.object.as_str();
    let idx = if entry.reason.contains("top-level entry in CAS root") {
        5
    } else if obj.starts_with("missing-action:")
        || obj.starts_with("missing-tree:")
        || obj.starts_with("missing-blob:")
    {
        4
    } else if obj.starts_with("pins/") || obj.starts_with("pin:") || obj.starts_with("journal/") {
        6
    } else if obj.starts_with("blob:")
        || (obj.starts_with("objects/sha256/") && obj.ends_with(".blob"))
    {
        0
    } else if obj.starts_with("tree:")
        || (obj.starts_with("objects/sha256/") && obj.ends_with(".tree"))
    {
        1
    } else if obj.starts_with("action:")
        || (obj.starts_with("objects/sha256/") && obj.ends_with(".action"))
    {
        2
    } else if obj.starts_with("receipt:")
        || (obj.starts_with("actions/sha256/") && obj.ends_with(".receipt"))
    {
        3
    } else {
        5
    };
    (SARIF_RULES[idx].id, idx)
}

/// Formats a `CasVerifyReport` as deterministic, canonical single-line SARIF 2.1.0 JSON + `\n`.
///
/// Emits `$schema`, `version: "2.1.0"`, all 7 unique rule descriptors (`MTC-CAS-001`..`MTC-CAS-007`),
/// and findings sorted strictly by `(ruleId, uri, message)` with single-pass RFC 3986
/// percent-encoded `artifactLocation.uri` and zero timestamps or host paths.
pub fn format_verify_cas_sarif(report: &CasVerifyReport) -> String {
    let rules_arr: Vec<JsonValue> = SARIF_RULES
        .iter()
        .map(|spec| {
            let mut short_desc = BTreeMap::new();
            short_desc.insert(
                "text".to_owned(),
                JsonValue::String(spec.short_description.to_owned()),
            );
            let mut rule = BTreeMap::new();
            rule.insert("id".to_owned(), JsonValue::String(spec.id.to_owned()));
            rule.insert("name".to_owned(), JsonValue::String(spec.name.to_owned()));
            rule.insert("shortDescription".to_owned(), JsonValue::Object(short_desc));
            JsonValue::Object(rule)
        })
        .collect();

    let mut driver = BTreeMap::new();
    driver.insert(
        "name".to_owned(),
        JsonValue::String("merkle-task-cas".to_owned()),
    );
    driver.insert("rules".to_owned(), JsonValue::Array(rules_arr));
    driver.insert(
        "version".to_owned(),
        JsonValue::String(env!("CARGO_PKG_VERSION").to_owned()),
    );

    let mut tool = BTreeMap::new();
    tool.insert("driver".to_owned(), JsonValue::Object(driver));

    let mut findings: Vec<(&'static str, usize, String, String)> = report
        .corrupt
        .iter()
        .map(|c| {
            let (rule_id, rule_idx) = classify_corrupt_rule(c);
            let uri = percent_encode_uri_bytes(c.uri_source_bytes());
            (rule_id, rule_idx, uri, c.reason.clone())
        })
        .collect();
    findings.sort_by(|a, b| {
        a.0.as_bytes()
            .cmp(b.0.as_bytes())
            .then_with(|| a.2.as_bytes().cmp(b.2.as_bytes()))
            .then_with(|| a.3.as_bytes().cmp(b.3.as_bytes()))
    });

    let results_arr: Vec<JsonValue> = findings
        .into_iter()
        .map(|(rule_id, rule_idx, uri, msg_text)| {
            let mut art_loc = BTreeMap::new();
            art_loc.insert("uri".to_owned(), JsonValue::String(uri));
            let mut phys_loc = BTreeMap::new();
            phys_loc.insert("artifactLocation".to_owned(), JsonValue::Object(art_loc));
            let mut loc = BTreeMap::new();
            loc.insert("physicalLocation".to_owned(), JsonValue::Object(phys_loc));

            let mut msg = BTreeMap::new();
            msg.insert("text".to_owned(), JsonValue::String(msg_text));

            let mut res = BTreeMap::new();
            res.insert("level".to_owned(), JsonValue::String("error".to_owned()));
            res.insert(
                "locations".to_owned(),
                JsonValue::Array(vec![JsonValue::Object(loc)]),
            );
            res.insert("message".to_owned(), JsonValue::Object(msg));
            res.insert("ruleId".to_owned(), JsonValue::String(rule_id.to_owned()));
            res.insert(
                "ruleIndex".to_owned(),
                JsonValue::Number(JsonNumber::U64(rule_idx as u64)),
            );
            JsonValue::Object(res)
        })
        .collect();

    let mut run = BTreeMap::new();
    run.insert("results".to_owned(), JsonValue::Array(results_arr));
    run.insert("tool".to_owned(), JsonValue::Object(tool));

    let mut root = BTreeMap::new();
    root.insert(
        "$schema".to_owned(),
        JsonValue::String("https://json.schemastore.org/sarif-2.1.0.json".to_owned()),
    );
    root.insert(
        "runs".to_owned(),
        JsonValue::Array(vec![JsonValue::Object(run)]),
    );
    root.insert("version".to_owned(), JsonValue::String("2.1.0".to_owned()));
    json::to_canonical_line(&JsonValue::Object(root))
}
