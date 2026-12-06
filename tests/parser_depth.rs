//! Recursion-depth guard: a condition nested past the cap returns a clean error
//! instead of overflowing the stack (DoS hardening for hostile/malformed rules).
//! The cap counts NESTING only, so flat conditions with many siblings still parse.

use argon_matrix::{import_yara, parse_ruleset, RuleSet};

fn rule_json(cond: &str) -> String {
    format!(
        r#"[{{"id":"r","name":"n","category":"c","severity":50,
            "strings":{{"a":{{"buffer":"*","content":"x"}}}},"condition":"{cond}"}}]"#
    )
}

#[test]
fn deep_parens_rejected() {
    let cond = format!("{}a{}", "(".repeat(5000), ")".repeat(5000));
    let err = parse_ruleset(&rule_json(&cond)).unwrap_err();
    assert!(format!("{err}").contains("nested too deeply"), "{err}");
}

#[test]
fn deep_not_rejected() {
    let mut c = String::from("a");
    for _ in 0..5000 {
        c = format!("not {c}");
    }
    let err = parse_ruleset(&rule_json(&c)).unwrap_err();
    assert!(format!("{err}").contains("nested too deeply"), "{err}");
}

#[test]
fn deep_unary_minus_rejected() {
    let cond = format!("int8(0) == {}1", "-".repeat(5000));
    // engine DSL
    let j = format!(
        r#"[{{"id":"r","name":"n","category":"c","severity":50,"strings":{{}},"condition":"{cond}"}}]"#
    );
    assert!(parse_ruleset(&j).is_err());
    // importer
    assert!(import_yara(&format!("rule r {{ condition: {cond} }}")).is_err());
}

#[test]
fn deep_nested_uintn_rejected() {
    let mut e = String::from("0");
    for _ in 0..5000 {
        e = format!("uint8({e})");
    }
    let j = format!(
        r#"[{{"id":"r","name":"n","category":"c","severity":50,"strings":{{}},"condition":"{e} == 1"}}]"#
    );
    assert!(parse_ruleset(&j).is_err());
}

#[test]
fn flat_many_siblings_still_parse() {
    // 1000 OR'd predicates — flat, not nested → must compile and scan.
    let preds: String = (0..1000)
        .map(|i| format!("\"p{i}\":{{\"buffer\":\"*\",\"content\":\"x{i}\"}}"))
        .collect::<Vec<_>>()
        .join(",");
    let cond: String = (0..1000)
        .map(|i| format!("p{i}"))
        .collect::<Vec<_>>()
        .join(" or ");
    let j = format!(
        r#"[{{"id":"r","name":"n","category":"c","severity":50,"strings":{{{preds}}},"condition":"{cond}"}}]"#
    );
    assert!(RuleSet::compile(parse_ruleset(&j).unwrap()).is_ok());
}

#[test]
fn normal_nesting_still_parses() {
    let cond = format!("{}a{}", "(".repeat(20), ")".repeat(20));
    assert!(parse_ruleset(&rule_json(&cond)).is_ok());
}

#[test]
fn wide_condition_compiles_without_blowup_and_still_detects() {
    // `(a0 or b0) and (a1 or b1) and … ×40` would expand to 2^40 DNF clauses; the
    // clause cap turns that into a recall-safe always-candidate rule. Must compile
    // fast AND still detect (Stage 2 evaluates the full condition).
    let n = 40;
    let preds: String = (0..n)
        .map(|i| {
            format!(
                "\"a{i}\":{{\"buffer\":\"*\",\"content\":\"a{i}#\"}},\"b{i}\":{{\"buffer\":\"*\",\"content\":\"b{i}#\"}}"
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let cond: String = (0..n)
        .map(|i| format!("(a{i} or b{i})"))
        .collect::<Vec<_>>()
        .join(" and ");
    let j = format!(
        r#"[{{"id":"wide","name":"n","category":"c","severity":50,"strings":{{{preds}}},"condition":"{cond}"}}]"#
    );
    let rs = RuleSet::compile(parse_ruleset(&j).unwrap()).unwrap();
    // A doc satisfying one branch of every conjunct → the rule fires (recall kept).
    let doc: String = (0..n).map(|i| format!("a{i}# ")).collect();
    assert_eq!(
        rs.scan(&argon_matrix::Document::from_bytes("f", doc.into_bytes()))
            .len(),
        1
    );
    // Missing one conjunct → does not fire (Stage 2 still enforces the full AND).
    let mut parts: Vec<String> = (1..n).map(|i| format!("a{i}# ")).collect();
    parts.push("nothing-for-0".into());
    assert!(rs
        .scan(&argon_matrix::Document::from_bytes(
            "f",
            parts.concat().into_bytes()
        ))
        .is_empty());
}
