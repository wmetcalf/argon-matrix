//! Negation of the positional/count terms (`not (#a > N)`, `not (a at N)`, …).
//! These exercise the `to_dnf(negate=true)` path: a negated count/offset/length/at/
//! in term imposes NO positive anchor, so the rule must be anchored by a sibling and
//! the negated term is confirmed in Stage 2 — recall-complete and correct.

use argon_matrix::{parse_ruleset, Document, RuleSet};

fn rs(json: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(json).unwrap()).unwrap()
}

fn blob(bytes: &[u8]) -> Document {
    let mut d = Document::from_json(&serde_json::json!({}));
    d.push_bytes_buffer("data".to_string(), bytes.to_vec());
    d
}

// `magic` anchors; the negated term refines in Stage 2.
fn rule(cond: &str) -> String {
    format!(
        r##"[{{"id":"r","name":"n","category":"c","severity":50,
            "strings":{{
              "magic":{{"buffer":"data","content":"ZZ"}},
              "a":{{"buffer":"data","content":"AB"}}}},
            "condition":"{cond}"}}]"##
    )
}

#[test]
fn not_count() {
    let e = rs(&rule("magic and not (#a > 5)"));
    // #a == 2 → not(2>5) = true → fire.
    assert_eq!(e.scan(&blob(b"ZZ AB AB")).len(), 1);
    // #a == 6 → not(6>5) = false → no fire.
    assert!(e.scan(&blob(b"ZZ AB AB AB AB AB AB")).is_empty());
    // a absent → #a == 0 → not(0>5) = true → fire (the count term doesn't anchor).
    assert_eq!(e.scan(&blob(b"ZZ only")).len(), 1);
    // no magic → no anchor → no fire.
    assert!(e.scan(&blob(b"AB AB")).is_empty());
}

#[test]
fn not_at() {
    let e = rs(&rule("magic and not (a at 2)"));
    // ZZAB: AB at offset 2 → not(at 2) = false → no fire.
    assert!(e.scan(&blob(b"ZZAB")).is_empty());
    // ZZxAB: AB at 3, not at 2 → not(false) = true → fire.
    assert_eq!(e.scan(&blob(b"ZZxAB")).len(), 1);
}

#[test]
fn not_offset() {
    let e = rs(&rule("magic and not (@a[1] < 4)"));
    // ZZAB: @a[1] == 2 < 4 → not(true) = false → no fire.
    assert!(e.scan(&blob(b"ZZAB")).is_empty());
    // ZZxxxxAB: @a[1] == 6, not < 4 → not(false) = true → fire.
    assert_eq!(e.scan(&blob(b"ZZxxxxAB")).len(), 1);
}

#[test]
fn not_in_range() {
    let e = rs(&rule("magic and not (a in (0..3))"));
    // ZZAB: AB at 2 in [0,3] → not(true) = false → no fire.
    assert!(e.scan(&blob(b"ZZAB")).is_empty());
    // ZZxxAB: AB at 4, not in [0,3] → not(false) = true → fire.
    assert_eq!(e.scan(&blob(b"ZZxxAB")).len(), 1);
}

// A doubly-nested negation still evaluates correctly.
#[test]
fn double_negation_count() {
    let e = rs(&rule("magic and not (not (#a > 1))"));
    assert_eq!(e.scan(&blob(b"ZZ AB AB")).len(), 1, "#a==2 > 1");
    assert!(e.scan(&blob(b"ZZ AB")).is_empty(), "#a==1 not > 1");
}
