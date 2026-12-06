//! Ruleset `$schema` wrapper form + schema-file sanity — item 11.

use argon_matrix::{Document, RuleSet};

const ARRAY_FORM: &str = r#"[
  {"id":"x:evil","name":"n","category":"c","severity":50,
   "strings":{"m":{"buffer":"*","content":"evil"}},"condition":"m"}
]"#;

const WRAPPER_FORM: &str = r#"{
  "$schema": "https://github.com/wmetcalf/argon-matrix/schemas/rule.schema.json",
  "rules": [
    {"id":"x:evil","name":"n","category":"c","severity":50,
     "strings":{"m":{"buffer":"*","content":"evil"}},"condition":"m"}
  ]
}"#;

fn hits(rules: &str) -> usize {
    let rs = RuleSet::from_json(rules).unwrap();
    rs.scan(&Document::from_bytes("f", b"this is evil".to_vec()))
        .len()
}

#[test]
fn wrapper_form_scans_like_array_form() {
    assert_eq!(hits(ARRAY_FORM), 1);
    assert_eq!(hits(WRAPPER_FORM), 1);
}

#[test]
fn wrapper_without_schema_key_is_fine() {
    let no_schema = r#"{"rules":[
        {"id":"y","name":"n","category":"c","severity":10,
         "strings":{"m":{"buffer":"*","content":"evil"}},"condition":"m"}]}"#;
    assert_eq!(hits(no_schema), 1);
}

#[test]
fn object_without_rules_is_an_error() {
    let bad = r#"{"$schema":"x"}"#;
    let err = RuleSet::from_json(bad).unwrap_err();
    assert!(
        format!("{err}").contains("rules"),
        "expected a 'rules' error, got: {err}"
    );
}

#[test]
fn schema_file_is_well_formed_json() {
    let schema = include_str!("../schemas/rule.schema.json");
    let v: serde_json::Value = serde_json::from_str(schema).expect("schema must be valid JSON");
    // basic shape: draft 2020-12, a oneOf root, and the rule definition.
    assert_eq!(
        v["$schema"], "https://json-schema.org/draft/2020-12/schema",
        "schema should declare draft 2020-12"
    );
    assert!(v["oneOf"].is_array());
    assert!(v["$defs"]["rule"].is_object());
    assert!(v["$defs"]["predicate"].is_object());
}
