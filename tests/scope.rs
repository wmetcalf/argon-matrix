//! `scope: <path>` — the rule fires iff SOME instance of that container satisfies
//! the whole condition with predicates scoped under it. Unlike a same-object AND
//! group, it handles arbitrary conditions (OR/not/N-of) per instance. The name
//! `scope` avoids colliding with a content chain step's byte-position `within`.

use argon_matrix::{parse_ruleset, Document, RuleSet};
use serde_json::json;

fn rs(j: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(j).unwrap()).unwrap()
}

// host AND (lolbin OR suspicious) — an OR inside, localized to one host record.
const OR_RULE: &str = r#"[{
  "id":"w_or","name":"n","category":"c","severity":50,
  "strings":{
    "host":{"buffer":"hostname","content":"paste.ee"},
    "lolbin":{"buffer":"name","re":"(?i)powershell\\.exe$"},
    "suspicious":{"buffer":"name","content":"evil"}
  },
  "condition":"host and (lolbin or suspicious)",
  "scope":"network.hosts"
}]"#;

#[test]
fn general_condition_per_instance() {
    let e = rs(OR_RULE);
    // paste.ee host with evil.exe (not powershell): host AND (F or T) -> fire.
    // A same-object AND group of [host,lolbin,suspicious] could NOT express this.
    let hit = Document::from_json(&json!({
        "network": { "hosts": [
            { "hostname": "paste.ee", "processes": [ { "name": "evil.exe" } ] }
        ]}
    }));
    assert_eq!(e.scan(&hit).len(), 1, "OR branch satisfied within the host");
}

#[test]
fn rejects_cross_record_under_or() {
    let e = rs(OR_RULE);
    // paste.ee has only chrome; evil.exe is under a DIFFERENT host -> no instance
    // satisfies host AND (lolbin OR suspicious) -> no fire.
    let cross = Document::from_json(&json!({
        "network": { "hosts": [
            { "hostname": "paste.ee",  "processes": [ { "name": "chrome.exe" } ] },
            { "hostname": "other.com", "processes": [ { "name": "evil.exe" } ] }
        ]}
    }));
    assert!(
        e.scan(&cross).is_empty(),
        "OR branch in a different record must not count"
    );
}

// `scope` as ergonomic sugar for the AND case (no explicit `same:` block).
const AND_RULE: &str = r#"[{
  "id":"w_and","name":"n","category":"c","severity":50,
  "strings":{
    "host":{"buffer":"hostname","content":"paste.ee"},
    "lolbin":{"buffer":"name","re":"(?i)powershell\\.exe$"}
  },
  "condition":"host and lolbin",
  "scope":"network.hosts"
}]"#;

#[test]
fn and_sugar_localizes() {
    let e = rs(AND_RULE);
    let hit = Document::from_json(&json!({
        "network": { "hosts": [
            { "hostname": "paste.ee", "processes": [ { "name": "powershell.exe" } ] }
        ]}
    }));
    assert_eq!(e.scan(&hit).len(), 1);
    let cross = Document::from_json(&json!({
        "network": { "hosts": [
            { "hostname": "paste.ee",   "processes": [ { "name": "chrome.exe" } ] },
            { "hostname": "benign.com", "processes": [ { "name": "powershell.exe" } ] }
        ]}
    }));
    assert!(
        e.scan(&cross).is_empty(),
        "scope prevents the cross-record FP"
    );
}

#[test]
fn no_matching_instance_no_fire() {
    let e = rs(AND_RULE);
    // the container path isn't present at all -> no instance -> no fire (on_missing
    // = no-match at the rule level).
    let doc = Document::from_json(&json!({ "hostname": "paste.ee", "name": "powershell.exe" }));
    assert!(
        e.scan(&doc).is_empty(),
        "no network.hosts instance to bind to"
    );
}
