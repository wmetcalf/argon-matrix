//! Structured-field matching: compare (numeric/string) and exists.

use argon_matrix::{parse_ruleset, Document, RuleSet};

fn doc() -> Document {
    let json = serde_json::json!({
        "extraction": { "entries": [
            { "content_type": "text/html",            "size_bytes": 1200,    "ocr": "hi" },
            { "content_type": "application/x-dosexec", "size_bytes": 5000000, "ExploitClass": "PE_DROPPER" }
        ]}
    });
    Document::from_json(&json)
}

#[test]
fn embedded_pe_via_compare_and_exists() {
    // No literal atoms anywhere (eq/gt/exists) -> always-eval rule.
    let r = r#"
    [{
      "id": "mal:embedded_pe",
      "name": "Embedded PE in document",
      "category": "weaponized_document",
      "severity": 85,
      "confidence": 0.95,
      "strings": {
        "pe":  { "buffer": "content_type", "eq": "application/x-dosexec" },
        "big": { "buffer": "size_bytes",   "gt": 1000000 },
        "xc":  { "buffer": "ExploitClass", "exists": true }
      },
      "condition": "pe and big and xc"
    }]"#;
    let rs = RuleSet::compile(parse_ruleset(r).unwrap()).unwrap();
    let hits = rs.scan(&doc());
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].rule_id, "mal:embedded_pe");
    assert_eq!(hits[0].risk_score, 81); // round(85 * 0.95) = 80.75 -> 81
}

#[test]
fn compare_does_not_fire_when_threshold_not_met() {
    let r = r#"
    [{
      "id": "x:huge",
      "name": "n", "category": "c", "severity": 10,
      "strings": { "huge": { "buffer": "size_bytes", "gt": 9000000 } },
      "condition": "huge"
    }]"#;
    let rs = RuleSet::compile(parse_ruleset(r).unwrap()).unwrap();
    assert!(rs.scan(&doc()).is_empty(), "no entry exceeds 9MB");
}

#[test]
fn string_eq_mismatch() {
    let r = r#"
    [{
      "id": "x:pdf",
      "name": "n", "category": "c", "severity": 10,
      "strings": { "pdf": { "buffer": "content_type", "eq": "application/pdf" } },
      "condition": "pdf"
    }]"#;
    let rs = RuleSet::compile(parse_ruleset(r).unwrap()).unwrap();
    assert!(rs.scan(&doc()).is_empty(), "no application/pdf entry");
}

#[test]
fn rejects_multiple_matchers_in_one_predicate() {
    let r = r#"
    [{
      "id": "x:bad",
      "name": "n", "category": "c", "severity": 10,
      "strings": { "p": { "buffer": "content_type", "eq": "x", "exists": true } },
      "condition": "p"
    }]"#;
    let err = parse_ruleset(r).unwrap_err();
    assert!(err.to_string().contains("multiple matchers"), "got: {err}");
}
