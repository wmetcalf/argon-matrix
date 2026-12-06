//! The debug explainer: per-predicate match/no-match + where, plus the verdict.

use argon_matrix::explain::explain_rule;
use argon_matrix::{parse_ruleset, Document, RuleSet};
use serde_json::json;

fn rs(json: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(json).unwrap()).unwrap()
}

const RULE: &str = r#"[{
  "id": "lolbin_to_host", "name": "n", "category": "c", "severity": 50,
  "strings": {
    "host":   { "buffer": "hostname", "content": "paste.ee" },
    "lolbin": { "buffer": "name", "re": "(?i)powershell\\.exe$" }
  },
  "condition": "host and lolbin"
}]"#;

#[test]
fn shows_where_each_predicate_matched_and_the_verdict() {
    let engine = rs(RULE);
    // Both parts present (in different subtrees — no localization here, so it fires).
    let doc = Document::from_json(&json!({
        "network": { "hosts": [ { "hostname": "paste.ee" } ] },
        "behavior": { "processes": [ { "name": "powershell.exe" } ] }
    }));
    let e = explain_rule(&engine, "lolbin_to_host", &doc).expect("explain");
    assert!(e.fired);
    let host = e.predicates.iter().find(|p| p.name == "host").unwrap();
    let lolbin = e.predicates.iter().find(|p| p.name == "lolbin").unwrap();
    assert!(host.matched && lolbin.matched);
    // It reports the concrete paths where each matched — the localization diagnostic.
    assert_eq!(host.evidence, vec!["network.hosts[0].hostname".to_string()]);
    assert_eq!(
        lolbin.evidence,
        vec!["behavior.processes[0].name".to_string()]
    );
    // render is human-readable and names the paths.
    let r = e.render();
    assert!(r.contains("MATCH"), "{r}");
    assert!(r.contains("network.hosts[0].hostname"), "{r}");
}

#[test]
fn explains_a_no_match_reason() {
    let engine = rs(RULE);
    // hostname present, but there is no `name` node at all → lolbin can't select.
    let doc = Document::from_json(&json!({ "hostname": "paste.ee" }));
    let e = explain_rule(&engine, "lolbin_to_host", &doc).unwrap();
    assert!(!e.fired);
    let lolbin = e.predicates.iter().find(|p| p.name == "lolbin").unwrap();
    assert!(!lolbin.matched);
    assert_eq!(lolbin.selected, 0);
    assert!(
        lolbin.note.as_deref().unwrap().contains("no nodes"),
        "{:?}",
        lolbin.note
    );
    // a predicate that selected nodes but didn't satisfy the matcher gets a distinct reason.
    let doc2 = Document::from_json(&json!({ "hostname": "paste.ee", "name": "chrome.exe" }));
    let e2 = explain_rule(&engine, "lolbin_to_host", &doc2).unwrap();
    let lolbin2 = e2.predicates.iter().find(|p| p.name == "lolbin").unwrap();
    assert!(!lolbin2.matched && lolbin2.selected == 1);
    assert!(
        lolbin2
            .note
            .as_deref()
            .unwrap()
            .contains("wasn't satisfied"),
        "{:?}",
        lolbin2.note
    );
}

// A same-object rule gets the "compare the paths" note — the cross-record diagnostic.
#[test]
fn notes_same_object_binding() {
    let engine = rs(r#"[{
      "id": "kv", "name": "n", "category": "c", "severity": 50,
      "strings": {
        "k": { "buffer": "key", "content": "process" },
        "v": { "buffer": "value", "content": "powershell" }
      },
      "condition": "pair",
      "same": [ { "as": "pair", "container": "attrs", "of": ["k", "v"] } ]
    }]"#);
    let doc = Document::from_json(&json!({
        "attrs": [ { "key": "process", "value": "powershell.exe" } ]
    }));
    let e = explain_rule(&engine, "kv", &doc).unwrap();
    assert!(
        e.notes.iter().any(|n| n.contains("same-object")),
        "{:?}",
        e.notes
    );
}

// A container-scoped rule over a sibling list: the breakdown shows each instance
// matched only PART of the condition (host in [0], proc in [1]) → no fire, and the
// note points at the cross-instance gap.
#[test]
fn scope_container_shows_per_instance_partial_hits() {
    let engine = rs(r#"[{
      "id": "sib", "name": "n", "category": "c", "severity": 50,
      "strings": {
        "host": { "buffer": "value", "content": "paste.ee" },
        "proc": { "buffer": "value", "re": "(?i)powershell\\.exe$" }
      },
      "condition": "host and proc",
      "scope": "host_process_maps"
    }]"#);
    let doc = Document::from_json(&json!({
        "host_process_maps": [
            { "key": "host",    "value": "paste.ee" },
            { "key": "process", "value": "powershell.exe" }
        ]
    }));
    let e = explain_rule(&engine, "sib", &doc).unwrap();
    assert!(!e.fired, "element-granularity scope can't bind siblings");
    let st = e.scope.as_ref().expect("scope trace present");
    assert_eq!(st.instances.len(), 2, "two list elements");
    // No single instance fired; each matched exactly one predicate.
    assert!(st.instances.iter().all(|i| !i.fired));
    let hits_true =
        |i: &argon_matrix::ScopeInstanceTrace| i.pred_hits.iter().filter(|(_, m)| *m).count();
    assert!(st.instances.iter().all(|i| hits_true(i) == 1));
    let r = e.render();
    assert!(r.contains("scope:"), "{r}");
    assert!(
        e.notes.iter().any(|n| n.contains("different instances")),
        "{:?}",
        e.notes
    );
}

// The anchored form (back: list) DOES bind the siblings — the breakdown shows the
// anchor walked up to the list and the whole condition was satisfied there.
#[test]
fn scope_anchored_breakdown_shows_the_bind() {
    let engine = rs(r#"[{
      "id": "sibanchor", "name": "n", "category": "c", "severity": 50,
      "strings": {
        "host": { "buffer": "value", "content": "paste.ee" },
        "proc": { "buffer": "value", "re": "(?i)powershell\\.exe$" }
      },
      "condition": "host and proc",
      "scope": { "from": "host", "back": "list" }
    }]"#);
    let doc = Document::from_json(&json!({
        "host_process_maps": [
            { "key": "host",    "value": "paste.ee" },
            { "key": "process", "value": "powershell.exe" }
        ]
    }));
    let e = explain_rule(&engine, "sibanchor", &doc).unwrap();
    assert!(e.fired);
    let st = e.scope.as_ref().expect("scope trace");
    assert!(st.description.contains("anchored"), "{}", st.description);
    // The single resolved scope (the list) fired with BOTH predicates true.
    let fired_inst = st
        .instances
        .iter()
        .find(|i| i.fired)
        .expect("a fired scope");
    assert!(fired_inst.label.contains("host_process_maps"));
    assert!(fired_inst.pred_hits.iter().all(|(_, m)| *m));
    let r = e.render();
    assert!(r.contains("→ scope"), "{r}");
}
