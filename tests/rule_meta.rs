//! Analyst metadata (`meta`) — description/author/references/MITRE/etc. carried on
//! the rule and copied onto each Detection. Generic key→(string|int|bool).

use argon_matrix::{import_yara, parse_ruleset, Document, RuleSet};

fn meta_of(rs: RuleSet, bytes: &[u8]) -> Vec<(String, String)> {
    rs.scan(&Document::from_bytes("f", bytes.to_vec()))[0]
        .meta
        .iter()
        .map(|(k, v)| (k.clone(), format!("{v:?}")))
        .collect()
}

#[test]
fn dsl_meta_on_detection() {
    let j = r#"[{"id":"r","name":"n","category":"c","severity":50,
        "strings":{"a":{"buffer":"*","content":"x"}},"condition":"a",
        "meta":{"description":"d","author":"will","score":70,"is_mal":true}}]"#;
    let rs = RuleSet::compile(parse_ruleset(j).unwrap()).unwrap();
    let m = meta_of(rs, b"x");
    assert!(m.contains(&("description".into(), "Str(\"d\")".into())));
    assert!(m.contains(&("score".into(), "Int(70)".into())));
    assert!(m.contains(&("is_mal".into(), "Bool(true)".into())));
}

#[test]
fn meta_serializes_to_json_and_omitted_when_empty() {
    let with = r#"[{"id":"r","name":"n","category":"c","severity":50,
        "strings":{"a":{"buffer":"*","content":"x"}},"condition":"a","meta":{"k":"v"}}]"#;
    let rs = RuleSet::compile(parse_ruleset(with).unwrap()).unwrap();
    let d = &rs.scan(&Document::from_bytes("f", b"x".to_vec()))[0];
    assert!(serde_json::to_string(d).unwrap().contains("\"k\""));
    // no meta → field omitted from JSON
    let without = r#"[{"id":"r","name":"n","category":"c","severity":50,
        "strings":{"a":{"buffer":"*","content":"x"}},"condition":"a"}]"#;
    let rs2 = RuleSet::compile(parse_ruleset(without).unwrap()).unwrap();
    let d2 = &rs2.scan(&Document::from_bytes("f", b"x".to_vec()))[0];
    assert!(!serde_json::to_string(d2).unwrap().contains("meta"));
}

#[test]
fn yara_meta_section_imported() {
    let y = r#"rule r {
        meta:
            description = "yara meta"
            author = "w"
            mitre = "T1059"
            is_packed = true
            score = 5
        strings: $a = "x"
        condition: $a
    }"#;
    let rs = RuleSet::compile(import_yara(y).unwrap()).unwrap();
    let m = meta_of(rs, b"x");
    assert!(m.contains(&("description".into(), "Str(\"yara meta\")".into())));
    assert!(m.contains(&("mitre".into(), "Str(\"T1059\")".into())));
    assert!(m.contains(&("is_packed".into(), "Bool(true)".into())));
    assert!(m.contains(&("score".into(), "Int(5)".into())));
}
