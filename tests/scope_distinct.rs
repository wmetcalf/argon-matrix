//! `distinct: true` on an anchored scope — the matched sibling must be a
//! DIFFERENT record than the anchor. The case it exists for: two entries that
//! share a value (e.g. two `-enc` flags), which a plain `back: list` would
//! satisfy from a SINGLE entry (both predicates land on the same node).

use argon_matrix::{parse_ruleset, Document, RuleSet};
use serde_json::json;

fn rs(j: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(j).unwrap()).unwrap()
}

// Two predicates with the SAME content; condition needs both.
fn rule(distinct: bool) -> String {
    format!(
        r#"[{{
      "id":"two_enc","name":"n","category":"c","severity":50,
      "strings":{{
        "enc1":{{"buffer":"flag","content":"-enc"}},
        "enc2":{{"buffer":"flag","content":"-enc"}}
      }},
      "condition":"enc1 and enc2",
      "scope":{{"from":"enc1","back":"list","distinct":{distinct}}}
    }}]"#
    )
}

fn args(n: usize) -> Document {
    let elems: Vec<_> = (0..n).map(|_| json!({ "flag": "-enc" })).collect();
    Document::from_json(&json!({ "args": elems }))
}

#[test]
fn distinct_requires_two_records() {
    // ONE -enc entry: both preds collapse to the same node.
    // - non-distinct: scope=list, enc1 & enc2 both match args[0] -> fire.
    assert_eq!(rs(&rule(false)).scan(&args(1)).len(), 1);
    // - distinct: anchor's own record excluded, no OTHER -enc -> no fire.
    assert!(rs(&rule(true)).scan(&args(1)).is_empty());
}

#[test]
fn distinct_fires_with_two_records() {
    // TWO -enc entries: the anchor's record is excluded but the sibling supplies
    // the second -enc -> distinct fires.
    assert_eq!(rs(&rule(true)).scan(&args(2)).len(), 1);
}

#[test]
fn distinct_still_rejects_cross_list() {
    // Two -enc, but in SEPARATE lists -> the anchor's list has only its own
    // (excluded) record -> no distinct sibling -> no fire.
    let doc = Document::from_json(&json!({
        "procs": [
            { "args": [ { "flag": "-enc" } ] },
            { "args": [ { "flag": "-enc" } ] }
        ]
    }));
    assert!(rs(&rule(true)).scan(&doc).is_empty());
}

#[test]
fn distinct_surfaces_in_explainer() {
    use argon_matrix::explain::explain_rule;
    let e = explain_rule(&rs(&rule(true)), "two_enc", &args(2)).unwrap();
    assert!(e.fired);
    let st = e.scope.as_ref().unwrap();
    assert!(st.description.contains("distinct"), "{}", st.description);
}

#[test]
fn anchors_with_different_excluded_records_are_evaluated() {
    let rules = rs(
        r#"[{"id":"distinct","name":"n","category":"c","severity":50,
        "strings":{
          "anchor":{"buffer":"flag","content":"Anchor"},
          "target":{"buffer":"status","content":"Ready"}
        },
        "condition":"anchor and target",
        "scope":{"from":"anchor","back":"list","distinct":true}
    }]"#,
    );
    let doc = Document::from_json(&json!({"items":[
        {"flag":"Anchor","status":"Ready"},
        {"flag":"Anchor"}
    ]}));
    assert_eq!(rules.scan(&doc).len(), 1);
    let explanation = argon_matrix::explain::explain_rule(&rules, "distinct", &doc).unwrap();
    let trace = explanation.scope.as_ref().unwrap();
    assert_eq!(trace.instances.len(), 2);
    assert!(!trace.instances[0].fired);
    assert!(trace.instances[1].fired);
}
