//! Localization already works via same-object: `under_instance` is depth-agnostic,
//! so binding a host field + a DEEPLY NESTED process name to one host record both
//! fires correctly and prevents the cross-record false positive. `scope:` is
//! ergonomic sugar over exactly this.

use argon_matrix::{parse_ruleset, Document, RuleSet};
use serde_json::json;

fn rs(j: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(j).unwrap()).unwrap()
}

// host (direct field) + lolbin (process name nested under the host) bound to ONE
// network.hosts instance.
const RULE: &str = r#"[{
  "id":"lolbin_to_pastebin","name":"n","category":"c","severity":80,
  "strings":{
    "host":{"buffer":"hostname","content":"paste.ee"},
    "lolbin":{"buffer":"name","re":"(?i)powershell\\.exe$"}
  },
  "condition":"hg",
  "same":[{"as":"hg","container":"network.hosts","of":["host","lolbin"]}]
}]"#;

#[test]
fn binds_host_and_nested_process_to_one_record() {
    let e = rs(RULE);
    // paste.ee host with a powershell process nested under it -> fire.
    let hit = Document::from_json(&json!({
        "network": { "hosts": [
            { "hostname": "paste.ee", "processes": [ { "name": "powershell.exe" } ] }
        ]}
    }));
    assert_eq!(
        e.scan(&hit).len(),
        1,
        "host + nested process in the same host record"
    );
}

#[test]
fn rejects_cross_record() {
    let e = rs(RULE);
    // paste.ee host has only chrome; powershell is under a DIFFERENT host -> NO fire.
    let cross = Document::from_json(&json!({
        "network": { "hosts": [
            { "hostname": "paste.ee",   "processes": [ { "name": "chrome.exe" } ] },
            { "hostname": "benign.com", "processes": [ { "name": "powershell.exe" } ] }
        ]}
    }));
    assert!(
        e.scan(&cross).is_empty(),
        "cross-record must NOT match (the iexplore-talks-to-paste.ee case)"
    );
}
