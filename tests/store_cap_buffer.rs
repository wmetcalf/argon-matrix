//! Regression: a consumer predicate on a DERIVED `cap:<name>` buffer must not be
//! dropped by the AND-within-clause store-pushdown tightening.
//!
//! A `cap:<name>` buffer is produced only during Stage-2 eval (a regex capture);
//! it does not exist in the stored document at Stage-1 candidacy. Its matched
//! bytes are a substring of the (present) source node, so `prefilter_ir` routes a
//! cap: predicate's atoms to `Any` ("appears somewhere"), mirroring the in-process
//! Any-MPM. Without that, AND-ing a forever-absent cap: group would drop a real
//! match — found by the AND-tightening adversarial soundness review.
#![cfg(feature = "store")]

use argon_matrix::{
    parse_ruleset, CorpusBackend, Document, MemoryCorpusBackend, RuleSet, StoreScanner,
};

// The exact shape from tests/captures.rs::capture_then_match_inside: a regex on
// `html` captures `u`, and a content predicate matches inside `cap:u`.
const RULE: &str = r#"[{
  "id":"x:url","name":"n","category":"c","severity":50,
  "strings":{
    "bad":{"buffer":"cap:u","content":"evil.com"},
    "url":{"buffer":"html","re":"href=\"(?P<u>https?://[^\"]+)\""}
  },
  "condition":"url and bad"
}]"#;

#[test]
fn cap_consumer_in_and_clause_is_a_candidate_and_detects() {
    let rs = RuleSet::compile(parse_ruleset(RULE).unwrap()).unwrap();
    let doc =
        Document::from_json(&serde_json::json!({ "html": "<a href=\"http://evil.com/x\">go</a>" }));

    // Stage-2 (full in-process scan) fires.
    assert_eq!(rs.scan(&doc).len(), 1, "Stage-2 must fire on this doc");

    // The store path must keep it as a candidate (soundness) ...
    let irs: Vec<_> = rs.rules().iter().filter_map(|r| r.prefilter_ir()).collect();
    let refs: Vec<&_> = irs.iter().collect();
    let mut b = MemoryCorpusBackend::new();
    b.insert("d", doc);
    assert!(
        b.candidates(&refs).contains(&"d".to_string()),
        "cap: consumer dropped the candidate — AND-tightening regression"
    );

    // ... and the store-backed scan emits the same detection as a full scan.
    assert_eq!(StoreScanner::new(rs).scan(&b).len(), 1);
}

// The cap: buffer can also be selected via `path` (→ Selector::Path), which the
// scanner's consumed_cap treats as derived too. prefilter_ir must classify both.
const RULE_PATH: &str = r#"[{
  "id":"x:url","name":"n","category":"c","severity":50,
  "strings":{
    "bad":{"path":"cap:u","content":"evil.com"},
    "url":{"buffer":"html","re":"href=\"(?P<u>https?://[^\"]+)\""}
  },
  "condition":"url and bad"
}]"#;

#[test]
fn cap_consumer_via_path_is_a_candidate() {
    let rs = RuleSet::compile(parse_ruleset(RULE_PATH).unwrap()).unwrap();
    let doc =
        Document::from_json(&serde_json::json!({ "html": "<a href=\"http://evil.com/x\">go</a>" }));
    assert_eq!(rs.scan(&doc).len(), 1, "Stage-2 must fire");
    let irs: Vec<_> = rs.rules().iter().filter_map(|r| r.prefilter_ir()).collect();
    let refs: Vec<&_> = irs.iter().collect();
    let mut b = MemoryCorpusBackend::new();
    b.insert("d", doc);
    assert!(
        b.candidates(&refs).contains(&"d".to_string()),
        "cap: via path dropped the candidate — AND-tightening regression"
    );
}
