//! Perceptual-hash (Hamming-distance) predicate tests — capability 7.
//! Hashes are 8x8 (16 hex chars). `f0` = 11110000, so `f0..f1` differs from
//! `f0..f0` by 1 bit, and `0f..` differs from `f0..` by all 64 bits.

use argon_matrix::{parse_ruleset, Document, RuleSet};

fn doc_with_phashes(a: &str, b: &str) -> Document {
    let json = serde_json::json!({
        "pages": [ { "phash": a }, { "phash": b } ]
    });
    Document::from_json(&json)
}

const BRAND_RULE: &str = r#"
[{
  "id": "img:brand_login_lookalike",
  "name": "Brand login page lookalike",
  "category": "phishing_visual",
  "severity": 75,
  "confidence": 0.85,
  "strings": {
    "brand": { "buffer": "phash", "hamming": "f0f0f0f0f0f0f0f0", "max_distance": 4 }
  },
  "condition": "brand"
}]
"#;

#[test]
fn fires_on_near_perceptual_match() {
    let rules = parse_ruleset(BRAND_RULE).expect("hamming rule should parse");
    let rs = RuleSet::compile(rules).unwrap();
    // page 0 phash is 1 bit away (<=4); page 1 is 64 bits away.
    let hits = rs.scan(&doc_with_phashes("f0f0f0f0f0f0f0f1", "0f0f0f0f0f0f0f0f"));
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].rule_id, "img:brand_login_lookalike");
    assert_eq!(hits[0].risk_score, 64); // round(75 * 0.85) = 63.75 -> 64
}

#[test]
fn does_not_fire_when_all_far() {
    let rules = parse_ruleset(BRAND_RULE).unwrap();
    let rs = RuleSet::compile(rules).unwrap();
    // both pages 64 bits away -> nothing within distance 4.
    let hits = rs.scan(&doc_with_phashes("0f0f0f0f0f0f0f0f", "0f0f0f0f0f0f0f0f"));
    assert!(hits.is_empty());
}

#[test]
fn exact_match_distance_zero() {
    let r = r#"
    [{
      "id": "img:exact",
      "name": "n", "category": "c", "severity": 50, "confidence": 1.0,
      "strings": { "h": { "buffer": "phash", "hamming": "f0f0f0f0f0f0f0f0", "max_distance": 0 } },
      "condition": "h"
    }]"#;
    let rs = RuleSet::compile(parse_ruleset(r).unwrap()).unwrap();
    assert_eq!(
        rs.scan(&doc_with_phashes("f0f0f0f0f0f0f0f0", "abcdef0123456789"))
            .len(),
        1
    );
    assert!(rs
        .scan(&doc_with_phashes("f0f0f0f0f0f0f0f1", "abcdef0123456789"))
        .is_empty());
}

#[test]
fn malformed_stored_hash_does_not_panic() {
    let rules = parse_ruleset(BRAND_RULE).unwrap();
    let rs = RuleSet::compile(rules).unwrap();
    // "zzzz" is not valid hex; should be ignored, not panic.
    let hits = rs.scan(&doc_with_phashes("zzzz", "f0f0f0f0f0f0f0f1"));
    assert_eq!(hits.len(), 1, "valid near hash on page 1 still matches");
}
