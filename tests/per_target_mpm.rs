//! Per-target MPM routing — general-lib G6. Correctness-preserving: a buffer-
//! bound atom only makes its rule a candidate via that buffer, and derived `cap:`
//! buffers stay sound (routed through the Any-MPM).

use argon_matrix::{Document, RuleSet};

fn rs(json: &str) -> RuleSet {
    RuleSet::compile(argon_matrix::parse_ruleset(json).unwrap()).unwrap()
}

// A `buffer:"a"` atom that appears only in buffer "b" must not produce a
// detection (Stage-2 selector already guarantees this; per-target MPM also keeps
// it from even being a candidate — and must not break the true-match case).
#[test]
fn atom_does_not_cross_buffers() {
    let r = r#"[{"id":"x","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"a","content":"ZZZ"}},"condition":"m"}]"#;
    let engine = rs(r);
    // "ZZZ" only in buffer "b" → no detection.
    let other = Document::from_json(&serde_json::json!({"a":"clean","b":"has ZZZ here"}));
    assert!(engine.scan(&other).is_empty());
    // "ZZZ" in buffer "a" → detection (per-target routing still fires true match).
    let hit = Document::from_json(&serde_json::json!({"a":"has ZZZ here","b":"clean"}));
    assert_eq!(engine.scan(&hit).len(), 1);
}

// Regression lock: a `cap:` consumer is still a candidate under per-target MPM.
// The capture is a substring of its (real) source buffer, so the consumer's atom
// is routed to the Any-MPM and found there; routing it to a target MPM for the
// derived `cap:` buffer (absent at Stage 1) would silently drop the detection.
#[test]
fn capture_consumer_still_fires_under_per_target() {
    let r = r#"[{
      "id":"cap","name":"n","category":"c","severity":50,
      "strings":{
        "u":{"buffer":"text","re":"href=\"(?P<u>https?://[^\"]+)\""},
        "bad":{"buffer":"cap:u","content":"evil.com"}
      },
      "condition":"u and bad"
    }]"#;
    let engine = rs(r);
    let doc =
        Document::from_json(&serde_json::json!({"text":"<a href=\"http://evil.com/x\">go</a>"}));
    assert_eq!(engine.scan(&doc).len(), 1);
    // a captured URL without the literal → no detection.
    let clean =
        Document::from_json(&serde_json::json!({"text":"<a href=\"http://ok.com/x\">go</a>"}));
    assert!(engine.scan(&clean).is_empty());
}

// `*` (Any) atoms still match in every buffer.
#[test]
fn any_buffer_atoms_match_anywhere() {
    let r = r#"[{"id":"y","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*","content":"ZZZ"}},"condition":"m"}]"#;
    let engine = rs(r);
    assert_eq!(
        engine
            .scan(&Document::from_json(
                &serde_json::json!({"a":"x","deep":{"k":"ZZZ"}})
            ))
            .len(),
        1
    );
}
