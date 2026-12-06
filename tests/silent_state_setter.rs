//! A `silent` rule maintains correlation state (set/unset) and can be referenced by
//! other rules, but never raises a detection itself — the standard SIEM model where
//! the building-block events aren't alerts; only the correlation is. This is what
//! lets the store pushdown prune keys whose only activity is silent state-setting.

use argon_matrix::{parse_ruleset, Document, MemoryState, RuleSet};
use serde_json::json;

fn rs(j: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(j).unwrap()).unwrap()
}

#[test]
fn silent_rule_sets_state_without_emitting() {
    let engine = rs(r#"[
      {"id":"prod","name":"prod","category":"c","severity":10,"silent":true,
       "strings":{"m":{"buffer":"event","content":"login"}},
       "condition":"m","key":[{"buffer":"host"}],"state":{"set":["seen"]}},
      {"id":"cons","name":"cons","category":"c","severity":50,
       "strings":{"m":{"buffer":"event","content":"exfil"}},
       "condition":"m and isset(seen)","key":[{"buffer":"host"}]}
    ]"#);
    let mut store = MemoryState::new();
    let mk = |h: &str, e: &str| Document::from_json(&json!({"host": h, "event": e}));
    // The silent producer matches "login" → sets state, emits NOTHING.
    assert!(engine
        .scan_stateful(&mk("a", "login"), &mut store)
        .is_empty());
    // The consumer sees the state set by the silent producer and fires.
    let d = engine.scan_stateful(&mk("a", "exfil"), &mut store);
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].rule_id, "cons");
}

#[test]
fn silent_rule_suppressed_in_plain_scan() {
    let engine = rs(r#"[
      {"id":"s","name":"s","category":"c","severity":10,"silent":true,
       "strings":{"m":{"buffer":"x","content":"hit"}},"condition":"m"}
    ]"#);
    assert!(
        engine
            .scan(&Document::from_json(&json!({"x": "hit"})))
            .is_empty(),
        "a silent rule never emits, even when it matches"
    );
}

#[test]
fn silent_rule_still_usable_as_cross_rule_ref() {
    // A silent rule's firing verdict is still visible to a `RuleRef` — it just
    // doesn't appear in output itself.
    let engine = rs(r#"[
      {"id":"base","name":"base","category":"c","severity":10,"silent":true,
       "strings":{"m":{"buffer":"x","content":"trigger"}},"condition":"m"},
      {"id":"top","name":"top","category":"c","severity":50,
       "strings":{"m":{"buffer":"y","content":"go"}},"condition":"m and base"}
    ]"#);
    let dets = engine.scan(&Document::from_json(&json!({"x": "trigger", "y": "go"})));
    assert_eq!(dets.len(), 1, "only the non-silent referrer emits");
    assert_eq!(dets[0].rule_id, "top");
}
