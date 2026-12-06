//! `entropy` matcher — Shannon-entropy gate (bits/byte, 0–8). High `min` flags
//! packed/encrypted payloads; low `max` flags suspiciously uniform data. No literal
//! atom, so it's a Stage-2-only confirm that never anchors the prefilter.

use argon_matrix::{parse_ruleset, Document, RuleSet};

fn rs(json: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(json).unwrap()).unwrap()
}

/// A document with one bytes buffer named `blob`.
fn blob(bytes: Vec<u8>) -> Document {
    let mut d = Document::from_json(&serde_json::json!({}));
    d.push_bytes_buffer("blob".to_string(), bytes);
    d
}

/// Perfectly uniform over all 256 byte values → entropy == 8.0 (max).
fn high_entropy() -> Vec<u8> {
    (0..=255u8).cycle().take(4096).collect()
}

/// A single repeated byte → entropy == 0.0 (min).
fn low_entropy() -> Vec<u8> {
    vec![b'A'; 4096]
}

fn rule(spec: &str) -> String {
    format!(
        r#"[{{"id":"e","name":"n","category":"c","severity":50,
            "strings":{{"h":{{"buffer":"blob","entropy":{spec}}}}},"condition":"h"}}]"#
    )
}

#[test]
fn high_min_fires_on_packed_not_on_text() {
    let engine = rs(&rule(r#"{"min":7.5}"#));
    assert_eq!(
        engine.scan(&blob(high_entropy())).len(),
        1,
        "uniform bytes are high entropy"
    );
    assert!(
        engine.scan(&blob(low_entropy())).is_empty(),
        "repeated byte is low entropy"
    );
}

#[test]
fn low_max_fires_on_uniform_not_on_packed() {
    let engine = rs(&rule(r#"{"max":1.0}"#));
    assert_eq!(
        engine.scan(&blob(low_entropy())).len(),
        1,
        "repeated byte is below 1.0"
    );
    assert!(
        engine.scan(&blob(high_entropy())).is_empty(),
        "packed bytes exceed 1.0"
    );
}

#[test]
fn band_excludes_both_ends() {
    // A mid-entropy buffer: two symbols 50/50 → exactly 1.0 bit/byte.
    let two_symbol: Vec<u8> = (0..4096)
        .map(|i| if i % 2 == 0 { b'A' } else { b'B' })
        .collect();
    let engine = rs(&rule(r#"{"min":0.5,"max":2.0}"#));
    assert_eq!(
        engine.scan(&blob(two_symbol)).len(),
        1,
        "1.0 is inside [0.5,2.0]"
    );
    assert!(
        engine.scan(&blob(high_entropy())).is_empty(),
        "8.0 is above the band"
    );
    assert!(
        engine.scan(&blob(low_entropy())).is_empty(),
        "0.0 is below the band"
    );
}

// Entropy has no atom, so a rule that ALSO carries a content atom must still fire
// via Stage-2 confirm — the prefilter is driven by the content, entropy refines.
#[test]
fn composes_with_a_content_atom() {
    let r = r#"[{"id":"e2","name":"n","category":"c","severity":50,
        "strings":{
          "magic":{"buffer":"blob","content":"PACKED"},
          "ent":{"buffer":"blob","entropy":{"min":7.0}}},
        "condition":"magic and ent"}]"#;
    let engine = rs(r);
    // "PACKED" prefix + high-entropy tail → both fire.
    let mut bytes = b"PACKED".to_vec();
    bytes.extend(high_entropy());
    assert_eq!(engine.scan(&blob(bytes)).len(), 1);
    // marker present but the body is low-entropy → entropy refinement rejects.
    let mut low = b"PACKED".to_vec();
    low.extend(low_entropy());
    assert!(engine.scan(&blob(low)).is_empty());
}

// An entropy-only rule has no anchor → always-eval, and must still detect (the
// prefilter must not drop a rule whose sole predicate is unanchorable).
#[test]
fn entropy_only_rule_is_recall_complete() {
    let engine = rs(&rule(r#"{"min":7.5}"#));
    assert_eq!(engine.scan(&blob(high_entropy())).len(), 1);
}

fn compiles(json: &str) -> bool {
    match parse_ruleset(json) {
        Ok(rules) => RuleSet::compile(rules).is_ok(),
        Err(_) => false,
    }
}

#[test]
fn bad_bounds_rejected() {
    assert!(!compiles(&rule("{}")), "empty spec needs min or max");
    assert!(
        !compiles(&rule(r#"{"min":7.0,"max":3.0}"#)),
        "min>max rejected"
    );
    assert!(!compiles(&rule(r#"{"min":9.0}"#)), "out of 0..=8 rejected");
}
