//! Nested same-object: a group's `of` can reference another group, evaluated
//! restricted to the outer instance. The canonical case is CAPE-style
//! `calls[].arguments[]{name,value}` — bind name+value within ONE argument AND
//! that argument with `api` within ONE call.

use argon_matrix::{parse_ruleset, Document, RuleSet};
use serde_json::json;

fn rs() -> RuleSet {
    let r = r#"[{
      "id":"raw_disk_create","name":"n","category":"c","severity":50,
      "strings":{
        "api":{"buffer":"api","content":"NtCreateFile"},
        "argname":{"buffer":"name","content":"FileName"},
        "argval":{"buffer":"value","content":"physicaldrive"}
      },
      "condition":"call",
      "same":[
        {"as":"argpair","container":"arguments","of":["argname","argval"]},
        {"as":"call","container":"calls","of":["api","argpair"]}
      ]
    }]"#;
    RuleSet::compile(parse_ruleset(r).unwrap()).unwrap()
}

#[test]
fn binds_argument_pair_within_one_call() {
    let e = rs();
    let hit = Document::from_json(&json!({
        "calls": [
            { "api": "NtCreateFile",
              "arguments": [ { "name": "FileName", "value": "physicaldrive0" } ] }
        ]
    }));
    assert_eq!(
        e.scan(&hit).len(),
        1,
        "api + (FileName,physicaldrive) in one call"
    );
}

#[test]
fn rejects_cross_argument_pairing() {
    let e = rs();
    // name==FileName is in arg[0]; the physicaldrive value is in arg[1] → the pair
    // is NOT within one argument → no match.
    let doc = Document::from_json(&json!({
        "calls": [
            { "api": "NtCreateFile", "arguments": [
                { "name": "FileName", "value": "benign.txt" },
                { "name": "Other",    "value": "physicaldrive0" }
            ]}
        ]
    }));
    assert!(
        e.scan(&doc).is_empty(),
        "name+value must bind within one argument"
    );
}

#[test]
fn rejects_cross_call() {
    let e = rs();
    // api in call 0; the matching FileName arg is in call 1 → not one call → no match.
    let doc = Document::from_json(&json!({
        "calls": [
            { "api": "NtCreateFile", "arguments": [ { "name": "X", "value": "y" } ] },
            { "api": "Other",        "arguments": [ { "name": "FileName", "value": "physicaldrive0" } ] }
        ]
    }));
    assert!(
        e.scan(&doc).is_empty(),
        "api and the arg pair must be in the same call"
    );
}

#[test]
fn cyclic_nesting_rejected() {
    let r = r#"[{
      "id":"cyc","name":"n","category":"c","severity":50,
      "strings":{"a":{"buffer":"x","content":"v"}},
      "condition":"g1",
      "same":[
        {"as":"g1","container":"c","of":["a","g2"]},
        {"as":"g2","container":"c","of":["a","g1"]}
      ]
    }]"#;
    assert!(
        parse_ruleset(r).is_err(),
        "cyclic same-group nesting must be rejected"
    );
}
