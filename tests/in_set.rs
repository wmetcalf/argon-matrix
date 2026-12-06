//! Set-membership matcher (`in`): the node value equals ANY list member — string
//! or numeric equality (NOT substring), element-wise over array nodes.

use argon_matrix::{parse_ruleset, Document, RuleSet};

fn rs(json: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(json).unwrap()).unwrap()
}
fn doc(j: serde_json::Value) -> Document {
    Document::from_json(&j)
}

#[test]
fn string_in_set_matches_members_only() {
    let e = rs(r#"[{"id":"x:proto","name":"n","category":"c","severity":50,
        "strings":{"m":{"buffer":"protocol","in":["rdp","ssh","ldap"]}},"condition":"m"}]"#);
    assert_eq!(e.scan(&doc(serde_json::json!({"protocol":"ssh"}))).len(), 1);
    assert_eq!(e.scan(&doc(serde_json::json!({"protocol":"rdp"}))).len(), 1);
    assert_eq!(
        e.scan(&doc(serde_json::json!({"protocol":"http"}))).len(),
        0
    );
}

#[test]
fn in_set_is_equality_not_substring() {
    // "rdp" is a member, but a value that merely CONTAINS "rdp" is not equal to it.
    let e = rs(r#"[{"id":"x","name":"n","category":"c","severity":50,
        "strings":{"m":{"buffer":"protocol","in":["rdp"]}},"condition":"m"}]"#);
    assert_eq!(
        e.scan(&doc(serde_json::json!({"protocol":"rdp extra"})))
            .len(),
        0
    );
    assert_eq!(e.scan(&doc(serde_json::json!({"protocol":"rdp"}))).len(), 1);
}

#[test]
fn numeric_in_set_matches() {
    let e = rs(r#"[{"id":"x:port","name":"n","category":"c","severity":50,
        "strings":{"m":{"buffer":"port","in":[22,80,443]}},"condition":"m"}]"#);
    assert_eq!(e.scan(&doc(serde_json::json!({"port":443}))).len(), 1);
    assert_eq!(e.scan(&doc(serde_json::json!({"port":8080}))).len(), 0);
}

#[test]
fn in_set_array_field_matches_elementwise() {
    // Array elements become sibling nodes named `protocol`; default `any`
    // quantifier → matches if ANY element is in the set.
    let e = rs(r#"[{"id":"x","name":"n","category":"c","severity":50,
        "strings":{"m":{"buffer":"protocol","in":["rdp","ssh"]}},"condition":"m"}]"#);
    assert_eq!(
        e.scan(&doc(serde_json::json!({"protocol":["http","ssh"]})))
            .len(),
        1
    );
    assert_eq!(
        e.scan(&doc(serde_json::json!({"protocol":["http","dns"]})))
            .len(),
        0
    );
}

#[test]
fn in_set_combines_with_boolean_and_negation() {
    let e = rs(r#"[{"id":"x","name":"n","category":"c","severity":50,
        "strings":{
            "p":{"buffer":"protocol","in":["rdp","ssh"]},
            "deny":{"buffer":"tag","content":"allowlisted"}
        },"condition":"p and not deny"}]"#);
    assert_eq!(
        e.scan(&doc(serde_json::json!({"protocol":"ssh","tag":"x"})))
            .len(),
        1
    );
    assert_eq!(
        e.scan(&doc(
            serde_json::json!({"protocol":"ssh","tag":"allowlisted"})
        ))
        .len(),
        0
    );
}
