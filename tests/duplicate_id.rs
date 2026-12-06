//! Rule ids must be unique — a duplicate is rejected at compile time rather than
//! silently first-wins (which would mis-bind cross-rule references and emit two
//! detections under the same id).

use argon_matrix::{parse_ruleset, CompileError, RuleSet};

const DUP: &str = r#"[
  {"id":"dup","name":"a","category":"c","severity":10,
   "strings":{"m":{"buffer":"*","content":"foo"}},"condition":"m"},
  {"id":"dup","name":"b","category":"c","severity":20,
   "strings":{"m":{"buffer":"*","content":"bar"}},"condition":"m"}
]"#;

#[test]
fn duplicate_rule_id_rejected() {
    let rules = parse_ruleset(DUP).unwrap();
    let err = RuleSet::compile(rules).unwrap_err();
    match err {
        CompileError::DuplicateId(id) => assert_eq!(id, "dup"),
        other => panic!("expected DuplicateId, got {other:?}"),
    }
}

#[test]
fn unique_rule_ids_compile() {
    let ok = r#"[
      {"id":"a","name":"a","category":"c","severity":10,
       "strings":{"m":{"buffer":"*","content":"foo"}},"condition":"m"},
      {"id":"b","name":"b","category":"c","severity":20,
       "strings":{"m":{"buffer":"*","content":"bar"}},"condition":"m"}
    ]"#;
    assert!(RuleSet::compile(parse_ruleset(ok).unwrap()).is_ok());
}
