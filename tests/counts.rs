//! `#pred <op> N` — YARA-style occurrence counts. The count is total matches
//! across the selected nodes (overlapping occurrences within a buffer, summed over
//! nodes). A count only anchors Stage-1 when it requires the string present
//! (e.g. `> 0`, `>= 3`); otherwise it always-evals and Stage-2 enforces the count.
//!
//! (Rule literals use `r##"…"##` so a condition's `#` next to a JSON quote — `"#` —
//! doesn't close the raw string.)

use argon_matrix::{parse_ruleset, Document, RuleSet};

fn rs(json: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(json).unwrap()).unwrap()
}

fn compiles(json: &str) -> bool {
    match parse_ruleset(json) {
        Ok(rules) => RuleSet::compile(rules).is_ok(),
        Err(_) => false,
    }
}

/// One raw-bytes buffer named `data`.
fn blob(bytes: &[u8]) -> Document {
    let mut d = Document::from_json(&serde_json::json!({}));
    d.push_bytes_buffer("data".to_string(), bytes.to_vec());
    d
}

#[test]
fn gt_counts_occurrences_in_one_buffer() {
    let r = r##"[{"id":"c","name":"n","category":"c","severity":50,
        "strings":{"a":{"buffer":"data","content":"AB"}},
        "condition":"#a > 2"}]"##;
    let engine = rs(r);
    assert_eq!(
        engine.scan(&blob(b"AB xx AB yy AB")).len(),
        1,
        "3 occurrences > 2"
    );
    assert!(engine.scan(&blob(b"AB xx AB")).is_empty(), "2 is not > 2");
    // Requires-present anchor: absent string → no detection (sound recall: a
    // matching doc must contain the string, so anchoring on it can't drop a match).
    assert!(engine.scan(&blob(b"nothing here")).is_empty());
}

#[test]
fn overlapping_occurrences_counted_like_yara() {
    // "aa" in "aaaa" → offsets 0,1,2 → 3 (overlapping, matching YARA's `#`).
    let r = r##"[{"id":"c","name":"n","category":"c","severity":50,
        "strings":{"a":{"buffer":"data","content":"aa"}},
        "condition":"#a >= 3"}]"##;
    let engine = rs(r);
    assert_eq!(engine.scan(&blob(b"aaaa")).len(), 1, "3 overlapping >= 3");
    assert!(
        engine.scan(&blob(b"aaa")).is_empty(),
        "only 2 overlapping in 'aaa'"
    );
}

#[test]
fn exact_count() {
    let r = r##"[{"id":"c","name":"n","category":"c","severity":50,
        "strings":{"a":{"buffer":"data","content":"X"}},
        "condition":"#a == 2"}]"##;
    let engine = rs(r);
    assert_eq!(engine.scan(&blob(b"X.X")).len(), 1);
    assert!(engine.scan(&blob(b"X")).is_empty());
    assert!(engine.scan(&blob(b"X.X.X")).is_empty());
}

#[test]
fn nocase_counts_all_forms() {
    let r = r##"[{"id":"c","name":"n","category":"c","severity":50,
        "strings":{"a":{"buffer":"data","content":"ab","nocase":true}},
        "condition":"#a >= 3"}]"##;
    assert_eq!(
        rs(r).scan(&blob(b"AB ab Ab")).len(),
        1,
        "3 case-insensitive"
    );
}

#[test]
fn regex_count() {
    let r = r##"[{"id":"c","name":"n","category":"c","severity":50,
        "strings":{"a":{"buffer":"data","re":"x[0-9]"}},
        "condition":"#a == 3"}]"##;
    let engine = rs(r);
    assert_eq!(engine.scan(&blob(b"x1 x2 x3")).len(), 1);
    assert!(engine.scan(&blob(b"x1 x2")).is_empty());
}

// Count summed across multiple structured nodes selected by the same buffer name.
#[test]
fn count_sums_across_nodes() {
    let doc = Document::from_json(&serde_json::json!({
        "logs": ["err", "err and ok", "ok"]
    }));
    let r = r##"[{"id":"c","name":"n","category":"c","severity":50,
        "strings":{"a":{"buffer":"logs","content":"err"}},
        "condition":"#a >= 2"}]"##;
    assert_eq!(
        rs(r).scan(&doc).len(),
        1,
        "err appears in two of the three nodes"
    );
}

// A non-present-requiring count (`< 3`) must be anchored by a sibling and is
// recall-complete even when the counted string is ABSENT (count 0 < 3 is true).
#[test]
fn less_than_with_sibling_anchor_is_recall_complete() {
    let r = r##"[{"id":"c","name":"n","category":"c","severity":50,
        "strings":{"magic":{"buffer":"data","content":"ZZ"},"a":{"buffer":"data","content":"AB"}},
        "condition":"magic and #a < 3"}]"##;
    let engine = rs(r);
    // magic present, a absent → 0 < 3 → fire (the count term doesn't anchor; magic does).
    assert_eq!(
        engine.scan(&blob(b"ZZ only")).len(),
        1,
        "absent a, count 0 < 3"
    );
    // magic present, a twice → 2 < 3 → fire.
    assert_eq!(engine.scan(&blob(b"ZZ AB AB")).len(), 1);
    // magic present, a four times → 4 not < 3 → no fire.
    assert!(engine.scan(&blob(b"ZZ AB AB AB AB")).is_empty());
    // no magic → not a candidate / no anchor → no fire even though 0 < 3.
    assert!(engine.scan(&blob(b"no anchor")).is_empty());
}

#[test]
fn parser_accepts_spacing_and_ops() {
    let no_space = r##"[{"id":"c","name":"n","category":"c","severity":50,
        "strings":{"a":{"buffer":"data","content":"AB"}},
        "condition":"#a>=2"}]"##;
    let ne = r##"[{"id":"c","name":"n","category":"c","severity":50,
        "strings":{"a":{"buffer":"data","content":"AB"}},
        "condition":"#a != 0"}]"##;
    assert!(compiles(no_space));
    assert!(compiles(ne));
}

#[test]
fn unknown_counted_predicate_rejected() {
    let bogus = r##"[{"id":"c","name":"n","category":"c","severity":50,
        "strings":{"a":{"buffer":"data","content":"AB"}},
        "condition":"a and #bogus < 3"}]"##;
    assert!(!compiles(bogus));
}
