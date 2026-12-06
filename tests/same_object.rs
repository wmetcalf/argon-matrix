//! Same-object correlation binding (`same`) — item 8. Bound predicates must all
//! match within ONE container instance (e.g. `entries[N]`), not independently
//! across the whole document.

use argon_matrix::{parse_ruleset, Document, RuleSet};

fn rs(json: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(json).unwrap()).unwrap()
}

const RULE: &str = r#"[{
  "id":"x:same","name":"n","category":"c","severity":50,
  "strings":{
    "ocr":{"buffer":"ocr","content":"verify","nocase":true},
    "kind":{"buffer":"kind","content":"login"}
  },
  "same":[ {"as":"entry","container":"entries","of":["ocr","kind"]} ],
  "condition":"entry"
}]"#;

// Both bound predicates match the SAME entry -> fire, evidence is the instance.
#[test]
fn same_entry_matches() {
    let doc = Document::from_json(&serde_json::json!({
        "entries": [
            { "ocr": "please verify now", "kind": "login" },
            { "ocr": "unrelated", "kind": "other" }
        ]
    }));
    let hits = rs(RULE).scan(&doc);
    assert_eq!(hits.len(), 1);
    // evidence includes the matched instance prefix (alongside the bound
    // predicates' own global match paths).
    assert!(hits[0].evidence.contains(&"entries[0]".to_string()));
}

// The two predicates match, but in DIFFERENT entries -> the binding fails.
#[test]
fn cross_entry_does_not_match() {
    let doc = Document::from_json(&serde_json::json!({
        "entries": [
            { "ocr": "please verify now", "kind": "other" },
            { "ocr": "unrelated", "kind": "login" }
        ]
    }));
    assert!(rs(RULE).scan(&doc).is_empty());
}

// Sanity: WITHOUT the binding the same cross-entry document matches (proving the
// binding is what makes the difference).
#[test]
fn without_binding_cross_entry_matches() {
    let doc = Document::from_json(&serde_json::json!({
        "entries": [
            { "ocr": "please verify now", "kind": "other" },
            { "ocr": "unrelated", "kind": "login" }
        ]
    }));
    let unbound = r#"[{
      "id":"x:unbound","name":"n","category":"c","severity":50,
      "strings":{
        "ocr":{"buffer":"ocr","content":"verify","nocase":true},
        "kind":{"buffer":"kind","content":"login"}
      },
      "condition":"ocr and kind"
    }]"#;
    assert_eq!(rs(unbound).scan(&doc).len(), 1);
}

// A group can be combined with ordinary predicates in the condition.
#[test]
fn group_combined_with_plain_predicate() {
    let doc = Document::from_json(&serde_json::json!({
        "flag": "active",
        "entries": [ { "ocr": "verify", "kind": "login" } ]
    }));
    let r = r#"[{
      "id":"x:combo","name":"n","category":"c","severity":50,
      "strings":{
        "ocr":{"buffer":"ocr","content":"verify"},
        "kind":{"buffer":"kind","content":"login"},
        "flag":{"buffer":"flag","content":"active"}
      },
      "same":[ {"as":"entry","container":"entries","of":["ocr","kind"]} ],
      "condition":"flag and entry"
    }]"#;
    assert_eq!(rs(r).scan(&doc).len(), 1);
    // flip the flag -> condition fails even though the entry binding holds.
    let doc2 = Document::from_json(&serde_json::json!({
        "flag": "off",
        "entries": [ { "ocr": "verify", "kind": "login" } ]
    }));
    assert!(rs(r).scan(&doc2).is_empty());
}

// nested containers: only entries[N] sharing the same N count as one instance.
#[test]
fn instance_boundaries_are_exact() {
    // entries[10] must not be confused with entries[1].
    let doc = Document::from_json(&serde_json::json!({
        "entries": [
            { "ocr": "verify", "kind": "other" },
            { "ocr": "nope", "kind": "other" },
            { "ocr": "nope", "kind": "other" },
            { "ocr": "nope", "kind": "other" },
            { "ocr": "nope", "kind": "other" },
            { "ocr": "nope", "kind": "other" },
            { "ocr": "nope", "kind": "other" },
            { "ocr": "nope", "kind": "other" },
            { "ocr": "nope", "kind": "other" },
            { "ocr": "nope", "kind": "other" },
            { "ocr": "nope", "kind": "login" }
        ]
    }));
    // ocr "verify" is in entries[0], kind "login" in entries[10] -> no shared
    // instance -> no match (prefix matching must not treat [1] as [10]).
    assert!(rs(RULE).scan(&doc).is_empty());
}

// Validation: a same-group referencing an unknown predicate is rejected.
#[test]
fn unknown_bound_predicate_rejected() {
    let r = r#"[{
      "id":"x:bad","name":"n","category":"c","severity":50,
      "strings":{ "ocr":{"buffer":"ocr","content":"verify"} },
      "same":[ {"as":"entry","container":"entries","of":["ocr","missing"]} ],
      "condition":"entry"
    }]"#;
    let err = parse_ruleset(r).unwrap_err();
    assert!(
        format!("{err}").contains("unknown predicate/group 'missing'"),
        "got: {err}"
    );
}
