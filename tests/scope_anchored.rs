//! Anchored (relative) `scope: {from, back, ...}` — anchor at a `from` match,
//! walk UP to a shared enclosing level, evaluate the rest there. This binds
//! SIBLING records of one list (two key/value pairs in `host_process_maps`) whose
//! only relationship is a common parent — the case the string/`same` forms miss,
//! because they enumerate at element granularity.

use argon_matrix::{parse_ruleset, Document, RuleSet};
use serde_json::json;

fn rs(j: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(j).unwrap()).unwrap()
}

// A flat list of {key,value} pairs. host paste.ee and process powershell.exe are
// SIBLINGS (different elements) under one `host_process_maps` list.
fn flat(host: &str, proc: &str) -> Document {
    Document::from_json(&json!({
        "host_process_maps": [
            { "key": "host",    "value": host },
            { "key": "process", "value": proc }
        ]
    }))
}

const SIB: &str = r#"[{
  "id":"sib","name":"n","category":"c","severity":50,
  "strings":{
    "host":{"buffer":"value","content":"paste.ee"},
    "proc":{"buffer":"value","re":"(?i)powershell\\.exe$"}
  },
  "condition":"host and proc",
  "scope":{"from":"host","back":"list"}
}]"#;

#[test]
fn binds_siblings_in_one_list() {
    // host paste.ee + sibling process powershell -> walk up to the list -> fire.
    assert_eq!(rs(SIB).scan(&flat("paste.ee", "powershell.exe")).len(), 1);
    // benign siblings -> no fire.
    assert!(rs(SIB).scan(&flat("benign.com", "chrome.exe")).is_empty());
    // host present but no powershell sibling -> no fire.
    assert!(rs(SIB).scan(&flat("paste.ee", "chrome.exe")).is_empty());
}

#[test]
fn rejects_siblings_across_separate_lists() {
    // paste.ee in one list, powershell in ANOTHER list -> the anchor's list does
    // not contain the process -> no fire (the cross-record FP stays rejected).
    let doc = Document::from_json(&json!({
        "analyses": [
            { "host_process_maps": [
                { "key": "host",    "value": "paste.ee" },
                { "key": "process", "value": "chrome.exe" }
            ]},
            { "host_process_maps": [
                { "key": "host",    "value": "benign.com" },
                { "key": "process", "value": "powershell.exe" }
            ]}
        ]
    }));
    assert!(rs(SIB).scan(&doc).is_empty());
}

#[test]
fn binds_correct_list_among_many() {
    // Two lists; only the second pairs paste.ee with powershell -> exactly that
    // list's anchor fires.
    let doc = Document::from_json(&json!({
        "analyses": [
            { "host_process_maps": [
                { "key": "host",    "value": "benign.com" },
                { "key": "process", "value": "powershell.exe" }
            ]},
            { "host_process_maps": [
                { "key": "host",    "value": "paste.ee" },
                { "key": "process", "value": "powershell.exe" }
            ]}
        ]
    }));
    assert_eq!(rs(SIB).scan(&doc).len(), 1);
}

// `back: "record"` localizes to the nearest enclosing element, NOT the list — so
// two siblings can't bind (they're different records). Proves record != list.
const REC: &str = r#"[{
  "id":"rec","name":"n","category":"c","severity":50,
  "strings":{
    "host":{"buffer":"value","content":"paste.ee"},
    "proc":{"buffer":"value","re":"(?i)powershell\\.exe$"}
  },
  "condition":"host and proc",
  "scope":{"from":"host","back":"record"}
}]"#;

#[test]
fn record_level_cannot_bind_siblings() {
    // host and proc are in different records; scoping to the host's own record
    // can't see the process sibling -> no fire.
    assert!(rs(REC).scan(&flat("paste.ee", "powershell.exe")).is_empty());
}

// `back: "record"` DOES bind two fields of ONE record (key + value in the same
// pair) — the in-record case.
const REC_PAIR: &str = r#"[{
  "id":"recpair","name":"n","category":"c","severity":50,
  "strings":{
    "k":{"buffer":"key","content":"host"},
    "v":{"buffer":"value","content":"paste.ee"}
  },
  "condition":"k and v",
  "scope":{"from":"v","back":"record"}
}]"#;

#[test]
fn record_level_binds_fields_of_one_record() {
    // key=host paired with value=paste.ee in the SAME element -> fire.
    assert_eq!(rs(REC_PAIR).scan(&flat("paste.ee", "x")).len(), 1);
    // value paste.ee present but under a record whose key is "process" would not
    // pair; here element[0] is {host, paste.ee} so it pairs -> fire above is right.
    // Negative: no value paste.ee at all -> no fire.
    assert!(rs(REC_PAIR).scan(&flat("benign.com", "x")).is_empty());
}

// on_missing: anchor not inside any list, back:list unreachable.
const NO_LIST: &str = r#"[{
  "id":"nolist","name":"n","category":"c","severity":50,
  "strings":{
    "host":{"buffer":"value","content":"paste.ee"},
    "proc":{"buffer":"name","content":"powershell"}
  },
  "condition":"host and proc",
  "scope":{"from":"host","back":"list","on_missing":"no_match"}
}]"#;

const NO_LIST_CLAMP: &str = r#"[{
  "id":"nolistc","name":"n","category":"c","severity":50,
  "strings":{
    "host":{"buffer":"value","content":"paste.ee"},
    "proc":{"buffer":"name","content":"powershell"}
  },
  "condition":"host and proc",
  "scope":{"from":"host","back":"list","on_missing":"clamp"}
}]"#;

#[test]
fn on_missing_no_match_vs_clamp() {
    // `value` is a top-level scalar, not in any array. back:list is unreachable.
    let doc = Document::from_json(&json!({ "value": "paste.ee", "name": "powershell" }));
    // no_match (default behavior): unreachable -> skip the anchor -> no fire.
    assert!(rs(NO_LIST).scan(&doc).is_empty());
    // clamp: widen up to the root -> the whole doc is in scope -> both match -> fire.
    assert_eq!(rs(NO_LIST_CLAMP).scan(&doc).len(), 1);
}

// `from` must name a real predicate.
#[test]
fn unknown_from_rejected() {
    let bad = r#"[{
      "id":"bad","name":"n","category":"c","severity":50,
      "strings":{"host":{"buffer":"value","content":"paste.ee"}},
      "condition":"host",
      "scope":{"from":"nope","back":"list"}
    }]"#;
    assert!(parse_ruleset(bad).is_err());
}

// Unknown named level is a compile error.
#[test]
fn unknown_level_rejected() {
    let bad = r#"[{
      "id":"bad2","name":"n","category":"c","severity":50,
      "strings":{"host":{"buffer":"value","content":"paste.ee"}},
      "condition":"host",
      "scope":{"from":"host","back":"galaxy"}
    }]"#;
    assert!(parse_ruleset(bad).is_err());
}

// String form still parses (back-compat) alongside the object form.
#[test]
fn string_form_still_works() {
    let j = r#"[{
      "id":"strform","name":"n","category":"c","severity":50,
      "strings":{
        "host":{"buffer":"value","content":"paste.ee"},
        "proc":{"buffer":"value","re":"(?i)powershell\\.exe$"}
      },
      "condition":"host and proc",
      "scope":"analyses"
    }]"#;
    let doc = Document::from_json(&json!({
        "analyses": [
            { "host_process_maps": [
                { "key": "host",    "value": "paste.ee" },
                { "key": "process", "value": "powershell.exe" }
            ]}
        ]
    }));
    assert_eq!(rs(j).scan(&doc).len(), 1);
}

#[test]
fn empty_list_prefix_and_root_keep_distinct_scope_identity() {
    let rules = rs(r#"[{"id":"anchor","name":"n","category":"c","severity":50,
        "strings":{"anchor":{"buffer":"*","content":"Anchor"},
                   "kind":{"buffer":"kind","content":"Ready"}},
        "same":[{"as":"pair","container":"report.entries","of":["kind"]}],
        "condition":"anchor and pair",
        "scope":{"from":"anchor","back":"list","on_missing":"clamp"}}]"#);
    let mut doc = Document::from_json(&json!(["Anchor"]));
    doc.push_bytes_buffer("label", b"Anchor".to_vec());
    doc.push_json_buffer("report", &json!({"entries":[{"kind":"Ready"}]}));
    assert_eq!(rules.scan(&doc).len(), 1);
}
