//! Structured, machine-consumable explain trace (the agentic-triage enabler): the AI
//! reads `to_json()` — per-predicate match, with concrete spans/samples — not text.

use argon_matrix::{explain_rule, Document, RuleSet};

#[test]
fn explain_json_has_match_spans_and_samples() {
    let rs = RuleSet::from_json(
        r#"[{"id":"cred","name":"credential text","category":"phishing","severity":70,
            "strings":{"pw":{"buffer":"body","content":"password"},
                       "verify":{"buffer":"body","content":"verify"}},
            "condition":"pw and verify"}]"#,
    )
    .unwrap();
    let doc = Document::from_json(&serde_json::json!({
        "body": "please verify your password now"
    }));

    let ex = explain_rule(&rs, "cred", &doc).expect("rule exists");
    assert!(ex.fired);

    let j = ex.to_json();
    assert_eq!(j["rule_id"], "cred");
    assert_eq!(j["fired"], true);
    let preds = j["predicates"].as_array().unwrap();
    assert_eq!(preds.len(), 2);

    // The `pw` predicate reports WHERE it matched: body offset 21, sample "password".
    let pw = preds.iter().find(|p| p["name"] == "pw").unwrap();
    assert_eq!(pw["matched"], true);
    let hits = pw["matches"].as_array().unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0]["sample"], "password");
    assert_eq!(hits[0]["offset"], 19);
    assert!(hits[0]["path"].as_str().unwrap().contains("body"));
}

#[test]
fn non_match_predicate_has_no_hits_and_a_note() {
    let rs = RuleSet::from_json(
        r#"[{"id":"r","name":"n","category":"c","severity":10,
            "strings":{"a":{"buffer":"body","content":"absent"}},"condition":"a"}]"#,
    )
    .unwrap();
    let doc = Document::from_json(&serde_json::json!({ "body": "nothing to see" }));
    let ex = explain_rule(&rs, "r", &doc).unwrap();
    assert!(!ex.fired);
    let j = ex.to_json();
    let a = &j["predicates"][0];
    assert_eq!(a["matched"], false);
    assert!(a["matches"].as_array().unwrap().is_empty());
    assert!(a["note"].is_string());
}
