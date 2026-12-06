//! Cross-run correlation: a finding in one engine run + a finding in another,
//! on the same subject, fire a correlation rule. "Findings are data too."

use argon_matrix::{parse_ruleset, Correlator, Document, RuleSet};

const BASE_RULES: &str = r#"
[
  {
    "id": "phish:credential_language",
    "name": "Credential language", "category": "social_engineering",
    "severity": 60, "confidence": 0.8,
    "strings": { "pw": { "buffer": "ocr", "content": "password", "nocase": true } },
    "condition": "pw"
  },
  {
    "id": "img:brand_lookalike",
    "name": "Brand lookalike", "category": "phishing_visual",
    "severity": 80, "confidence": 0.9,
    "strings": { "brand": { "buffer": "phash", "hamming": "f0f0f0f0f0f0f0f0", "max_distance": 6 } },
    "condition": "brand"
  }
]
"#;

// Correlation rule: a credential page AND a brand-lookalike image, seen on the
// SAME subject across runs -> high-confidence phishing kit.
const CORR_RULES: &str = r#"
[
  {
    "id": "corr:visual_plus_text_phish",
    "name": "Credential language + brand-lookalike image on same sample",
    "category": "phishing_kit",
    "severity": 95,
    "confidence": 0.95,
    "strings": {
      "creds":  { "buffer": "rule", "content": "phish:credential_language" },
      "visual": { "buffer": "rule", "content": "img:brand_lookalike" }
    },
    "condition": "creds and visual"
  }
]
"#;

#[test]
fn correlates_across_two_engine_runs() {
    let base = RuleSet::compile(parse_ruleset(BASE_RULES).unwrap()).unwrap();
    let corr = RuleSet::compile(parse_ruleset(CORR_RULES).unwrap()).unwrap();

    let subject = "sha256:deadbeef";
    let mut c = Correlator::new();

    // RedTusk run: extracted text has credential language (no image hash here).
    let redtusk_doc = Document::from_json(&serde_json::json!({
        "extraction": { "entries": [ { "ocr": "enter your PASSWORD" } ] }
    }));
    c.ingest(subject, "redtusk", base.scan(&redtusk_doc));

    // ClippyShot run: a rendered page visually matches a brand login (no text here).
    let clippyshot_doc = Document::from_json(&serde_json::json!({
        "pages": [ { "phash": "f0f0f0f0f0f0f0f1" } ]
    }));
    c.ingest(subject, "clippyshot", base.scan(&clippyshot_doc));

    // Two base findings accumulated for the subject, from two different runs.
    assert_eq!(c.findings(subject).len(), 2);
    assert!(c
        .findings(subject)
        .iter()
        .any(|f| f.run.as_deref() == Some("redtusk")));
    assert!(c
        .findings(subject)
        .iter()
        .any(|f| f.run.as_deref() == Some("clippyshot")));

    // Neither base run alone would trip the correlation rule; together they do.
    let correlated = c.correlate(subject, &corr);
    assert_eq!(correlated.len(), 1);
    assert_eq!(correlated[0].rule_id, "corr:visual_plus_text_phish");
    assert_eq!(correlated[0].subject.as_deref(), Some(subject));
    assert_eq!(correlated[0].risk_score, 90); // round(95 * 0.95) = 90.25 -> 90
}

#[test]
fn no_correlation_when_only_one_signal_present() {
    let base = RuleSet::compile(parse_ruleset(BASE_RULES).unwrap()).unwrap();
    let corr = RuleSet::compile(parse_ruleset(CORR_RULES).unwrap()).unwrap();

    let subject = "sha256:cafe";
    let mut c = Correlator::new();
    // Only the text signal — no brand-lookalike image anywhere.
    let doc = Document::from_json(&serde_json::json!({
        "extraction": { "entries": [ { "ocr": "enter your password" } ] }
    }));
    c.ingest(subject, "redtusk", base.scan(&doc));

    assert!(c.correlate(subject, &corr).is_empty());
}
