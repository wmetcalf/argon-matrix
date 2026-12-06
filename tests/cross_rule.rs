//! Cross-rule references: a rule's condition may name ANOTHER rule, true iff that
//! rule fired on the same document. Rules evaluate in dependency order (referent
//! before referrer); cycles and unknown references are compile errors.

use argon_matrix::{parse_ruleset, Document, RuleSet};

fn rs(json: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(json).unwrap()).unwrap()
}
fn d(bytes: &[u8]) -> Document {
    Document::from_bytes("f", bytes.to_vec())
}
fn fired(rs: &RuleSet, bytes: &[u8]) -> Vec<String> {
    let mut ids: Vec<String> = rs.scan(&d(bytes)).into_iter().map(|x| x.rule_id).collect();
    ids.sort();
    ids
}

// base rule `b` ($b="trigger"); rule `a` fires iff b fired AND $a present.
const AND_REF: &str = r#"[
  {"id":"b","name":"b","category":"c","severity":50,
   "strings":{"sb":{"buffer":"*","content":"trigger"}},"condition":"sb"},
  {"id":"a","name":"a","category":"c","severity":50,
   "strings":{"sa":{"buffer":"*","content":"payload"}},"condition":"b and sa"}
]"#;

#[test]
fn and_reference() {
    let e = rs(AND_REF);
    assert_eq!(fired(&e, b"trigger and payload"), vec!["a", "b"]); // both
    assert_eq!(fired(&e, b"only payload here"), Vec::<String>::new()); // b didn't fire → a can't
    assert_eq!(fired(&e, b"only trigger here"), vec!["b"]); // b fires, a lacks payload
}

#[test]
fn bare_reference_mirrors_referent() {
    // `a` fires exactly when `b` does.
    let e = rs(r#"[
      {"id":"b","name":"b","category":"c","severity":50,
       "strings":{"sb":{"buffer":"*","content":"trigger"}},"condition":"sb"},
      {"id":"a","name":"a","category":"c","severity":50,
       "strings":{},"condition":"b"}
    ]"#);
    assert_eq!(fired(&e, b"trigger"), vec!["a", "b"]);
    assert_eq!(fired(&e, b"nope"), Vec::<String>::new());
}

#[test]
fn negated_reference() {
    // `a` fires when `b` did NOT fire and $a is present.
    let e = rs(r#"[
      {"id":"b","name":"b","category":"c","severity":50,
       "strings":{"sb":{"buffer":"*","content":"trigger"}},"condition":"sb"},
      {"id":"a","name":"a","category":"c","severity":50,
       "strings":{"sa":{"buffer":"*","content":"payload"}},"condition":"sa and not b"}
    ]"#);
    assert_eq!(fired(&e, b"payload only"), vec!["a"]); // b absent → not b true
    assert_eq!(fired(&e, b"payload and trigger"), vec!["b"]); // b fires → not b false
}

#[test]
fn chained_references_evaluate_in_order() {
    // c → b → a ; declaration order is reversed to prove topo eval.
    let e = rs(r#"[
      {"id":"c","name":"c","category":"x","severity":50,"strings":{},"condition":"b"},
      {"id":"b","name":"b","category":"x","severity":50,"strings":{},"condition":"a"},
      {"id":"a","name":"a","category":"x","severity":50,
       "strings":{"sa":{"buffer":"*","content":"go"}},"condition":"sa"}
    ]"#);
    assert_eq!(fired(&e, b"go"), vec!["a", "b", "c"]);
    assert_eq!(fired(&e, b"stop"), Vec::<String>::new());
}

#[test]
fn refs_resolve_under_scan_stateful() {
    // Cross-rule refs must fire in the correlation/streaming path too (not just
    // plain scan) — regression for the silent recall loss found in review.
    use argon_matrix::MemoryState;
    let e = rs(AND_REF);
    let d = d(b"trigger and payload");
    let mut st = MemoryState::new();
    let mut ids: Vec<String> = e
        .scan_stateful(&d, &mut st)
        .into_iter()
        .map(|x| x.rule_id)
        .collect();
    ids.sort();
    assert_eq!(ids, vec!["a", "b"]);
}

#[test]
fn cycle_is_a_compile_error() {
    let err = RuleSet::compile(
        parse_ruleset(
            r#"[
      {"id":"a","name":"a","category":"x","severity":50,"strings":{},"condition":"b"},
      {"id":"b","name":"b","category":"x","severity":50,"strings":{},"condition":"a"}
    ]"#,
        )
        .unwrap(),
    )
    .unwrap_err();
    assert!(format!("{err}").contains("cyclic"), "{err}");
}

#[test]
fn unknown_reference_is_a_compile_error() {
    let err = RuleSet::compile(
        parse_ruleset(
            r#"[{"id":"a","name":"a","category":"x","severity":50,"strings":{},"condition":"nonesuch"}]"#,
        )
        .unwrap(),
    )
    .unwrap_err();
    assert!(
        format!("{err}").contains("unknown predicate or rule"),
        "{err}"
    );
}
