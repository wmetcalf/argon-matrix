//! Condition-level `N of (...)` count quantifier (Y4) — DSL + engine.

use argon_matrix::{parse_ruleset, Document, RuleSet};

fn rs(json: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(json).unwrap()).unwrap()
}

fn d(bytes: &[u8]) -> Document {
    Document::from_bytes("f", bytes.to_vec())
}

// `2 of (a, b, c)` fires iff at least two members match.
#[test]
fn two_of_three() {
    let e = rs(r#"[{"id":"x","name":"n","category":"c","severity":10,
        "strings":{
            "a":{"buffer":"*","content":"alpha"},
            "b":{"buffer":"*","content":"bravo"},
            "c":{"buffer":"*","content":"charlie"}},
        "condition":"2 of (a, b, c)"}]"#);
    assert!(e.scan(&d(b"only alpha")).is_empty()); // 1
    assert_eq!(e.scan(&d(b"alpha bravo")).len(), 1); // 2
    assert_eq!(e.scan(&d(b"alpha bravo charlie")).len(), 1); // 3
    assert!(e.scan(&d(b"nothing")).is_empty()); // 0
}

// `1 of (...)` is an OR; `N == len` is an AND; mixes with boolean operators.
#[test]
fn nof_composes_with_boolean() {
    let e = rs(r#"[{"id":"x","name":"n","category":"c","severity":10,
        "strings":{
            "g":{"buffer":"*","content":"GATE"},
            "a":{"buffer":"*","content":"aaa"},
            "b":{"buffer":"*","content":"bbb"}},
        "condition":"g and 1 of (a, b)"}]"#);
    assert_eq!(e.scan(&d(b"GATE aaa")).len(), 1); // gate + 1 of set
    assert!(e.scan(&d(b"aaa bbb")).is_empty()); // set ok but no gate
    assert!(e.scan(&d(b"GATE")).is_empty()); // gate but 0 of set
}

// Soundness/recall: the count clause prefilters on member atoms — a doc with NONE
// of the members present is not even a candidate, yet a doc with >=N still fires
// (over-selection is fine; a true match is never dropped). We check the verdict,
// which is decided by Stage 2 over the candidate set.
#[test]
fn nof_prefilter_is_recall_complete() {
    let e = rs(r#"[{"id":"x","name":"n","category":"c","severity":10,
        "strings":{
            "p":{"buffer":"*","content":"NEEDLE_ONE"},
            "q":{"buffer":"*","content":"NEEDLE_TWO"},
            "r":{"buffer":"*","content":"NEEDLE_THREE"}},
        "condition":"2 of (p, q, r)"}]"#);
    // exactly the two-present case must fire (would be dropped if the prefilter
    // required all members, or the wrong member, to anchor).
    assert_eq!(e.scan(&d(b"... NEEDLE_ONE ... NEEDLE_THREE ...")).len(), 1);
    assert_eq!(e.scan(&d(b"NEEDLE_TWO and NEEDLE_THREE")).len(), 1);
    assert!(e.scan(&d(b"NEEDLE_TWO only")).is_empty());
}

// `0 of (...)` is always-true → no positive anchor → rejected at compile, like
// any purely-negative rule (argon-matrix requires a rule to match the presence of
// something). This keeps the soundness gate intact for the new count node.
#[test]
fn zero_of_is_rejected_as_anchorless() {
    let r = parse_ruleset(
        r#"[{"id":"x","name":"n","category":"c","severity":10,
        "strings":{"a":{"buffer":"*","content":"zzz"}},
        "condition":"0 of (a)"}]"#,
    );
    assert!(r.is_err(), "0 of (...) should be rejected as anchorless");
}
