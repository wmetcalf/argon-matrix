//! The correlation explainer: `explain_stateful` shows, per correlation rule, the
//! resolved key, the event ts, each `isset`/`count` term's observed value +
//! satisfied flag, and the writes a match would apply — read-only against the store.

use argon_matrix::explain::{explain_rule_stateful, explain_stateful};
use argon_matrix::{parse_ruleset, Document, MemoryState, RuleSet};
use serde_json::{json, Value};

fn rs(j: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(j).unwrap()).unwrap()
}
fn ev(v: Value) -> Document {
    Document::from_json(&v)
}

const RULES: &str = r#"[
  {"id":"set:c2","name":"c2","category":"net","severity":40,
   "key":[{"path":"job"}],
   "strings":{"c2":{"buffer":"dst","content":"paste.ee"}},
   "condition":"c2","state":{"set":"c2_seen"}},
  {"id":"c2_then_dl","name":"dl after c2","category":"net","severity":90,
   "key":[{"path":"job"}],
   "strings":{"dl":{"buffer":"api","content":"InternetReadFile"}},
   "condition":"dl and isset(c2_seen)"}
]"#;

#[test]
fn isset_term_shown_set_and_satisfied() {
    let engine = rs(RULES);
    let mut store = MemoryState::new();
    engine.scan_stateful(&ev(json!({"job":"A","dst":"paste.ee"})), &mut store);

    let e = explain_rule_stateful(
        &engine,
        "c2_then_dl",
        &ev(json!({"job":"A","api":"InternetReadFile"})),
        &store,
    )
    .unwrap();
    assert!(e.fired);
    let ct = e.correlation.as_ref().expect("correlation trace");
    assert_eq!(ct.key.as_deref(), Some("A"));
    assert_eq!(ct.terms.len(), 1);
    assert_eq!(ct.terms[0].expr, "isset(c2_seen)");
    assert!(ct.terms[0].satisfied);
    assert_eq!(ct.terms[0].observed, "set");
    assert!(e.render().contains("correlation: key=A"));
}

#[test]
fn isset_term_shown_not_set_for_other_key() {
    let engine = rs(RULES);
    let mut store = MemoryState::new();
    engine.scan_stateful(&ev(json!({"job":"A","dst":"paste.ee"})), &mut store);

    // job B never contacted C2 -> isset not satisfied, no fire.
    let e = explain_rule_stateful(
        &engine,
        "c2_then_dl",
        &ev(json!({"job":"B","api":"InternetReadFile"})),
        &store,
    )
    .unwrap();
    assert!(!e.fired);
    let t = &e.correlation.as_ref().unwrap().terms[0];
    assert!(!t.satisfied);
    assert_eq!(t.observed, "not set");
}

#[test]
fn setter_shows_its_write() {
    let engine = rs(RULES);
    let store = MemoryState::new();
    // The setter rule explains its `on match` write.
    let e = explain_rule_stateful(
        &engine,
        "set:c2",
        &ev(json!({"job":"A","dst":"paste.ee"})),
        &store,
    )
    .unwrap();
    let ct = e.correlation.as_ref().unwrap();
    assert_eq!(ct.writes, vec!["set c2_seen".to_string()]);
    assert!(e.render().contains("on match: set c2_seen"));
}

#[test]
fn count_term_shows_actual_and_threshold() {
    // Clean setter/checker split so the count is meaningful.
    let engine = rs(r#"[
      {"id":"rec","name":"r","category":"c","severity":10,
       "key":[{"path":"user"}],"ts":{"path":"t"},
       "strings":{"a":{"buffer":"evt","content":"fail"}},
       "condition":"a","state":{"set":"f"}},
      {"id":"bf","name":"b","category":"c","severity":80,
       "key":[{"path":"user"}],"ts":{"path":"t"},
       "strings":{"a":{"buffer":"evt","content":"fail"}},
       "condition":"a and count(f, 60) >= 3"}
    ]"#);
    let mut store = MemoryState::new();
    engine.scan_stateful(&ev(json!({"user":"bob","t":100,"evt":"fail"})), &mut store);
    engine.scan_stateful(&ev(json!({"user":"bob","t":120,"evt":"fail"})), &mut store);

    // At t=140, two fails already recorded in window -> count=2, threshold 3 -> not yet.
    let e = explain_rule_stateful(
        &engine,
        "bf",
        &ev(json!({"user":"bob","t":140,"evt":"fail"})),
        &store,
    )
    .unwrap();
    let t = &e.correlation.as_ref().unwrap().terms[0];
    assert_eq!(t.expr, "count(f, 60) >= 3");
    assert_eq!(t.observed, "count=2");
    assert!(!t.satisfied, "2 < 3");
    assert!(!e.fired);
}

#[test]
fn unresolved_key_is_reported() {
    let engine = rs(RULES);
    let store = MemoryState::new();
    // Event has no `job` field -> the key selector doesn't resolve.
    let e = explain_rule_stateful(
        &engine,
        "c2_then_dl",
        &ev(json!({"api":"InternetReadFile"})),
        &store,
    )
    .unwrap();
    let ct = e.correlation.as_ref().unwrap();
    assert!(ct.key.is_none());
    assert!(!e.fired);
    assert!(e.render().contains("key did not resolve"));
}

#[test]
fn plain_rule_has_no_correlation_section() {
    let engine = rs(r#"[{"id":"p","name":"p","category":"c","severity":10,
        "strings":{"a":{"buffer":"evt","content":"hi"}},"condition":"a"}]"#);
    let store = MemoryState::new();
    let all = explain_stateful(&engine, &ev(json!({"evt":"hi"})), &store);
    assert_eq!(all.len(), 1);
    assert!(all[0].correlation.is_none());
    assert!(all[0].fired);
}

#[test]
fn explain_does_not_mutate_the_store() {
    let engine = rs(RULES);
    let mut store = MemoryState::new();
    engine.scan_stateful(&ev(json!({"job":"A","dst":"paste.ee"})), &mut store);
    let before = store.key_count();
    // Explaining the setter on a NEW job must not actually set its flag.
    let _ = explain_rule_stateful(
        &engine,
        "set:c2",
        &ev(json!({"job":"Z","dst":"paste.ee"})),
        &store,
    );
    assert_eq!(store.key_count(), before, "explain is read-only");
}
