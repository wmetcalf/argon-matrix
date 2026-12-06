//! Content modifiers: wide (UTF-16LE), ascii+wide, xor (key / range).

use argon_matrix::{parse_ruleset, Document, RuleSet};

fn rs(json: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(json).unwrap()).unwrap()
}

#[test]
fn wide_matches_utf16le_only() {
    // "MZ" wide = 4D 00 5A 00. wide-only (no ascii) must NOT match plain "MZ".
    let r = r#"[{"id":"x:wide","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*","content":"MZ","wide":true}},"condition":"m"}]"#;
    let engine = rs(r);
    assert_eq!(
        engine
            .scan(&Document::from_bytes(
                "f",
                vec![0x4D, 0x00, 0x5A, 0x00, 0x99]
            ))
            .len(),
        1
    );
    assert!(engine
        .scan(&Document::from_bytes("f", b"MZ here".to_vec()))
        .is_empty());
}

#[test]
fn ascii_and_wide_matches_both() {
    let r = r#"[{"id":"x:aw","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*","content":"MZ","wide":true,"ascii":true}},"condition":"m"}]"#;
    let engine = rs(r);
    assert_eq!(
        engine
            .scan(&Document::from_bytes("f", b"MZ".to_vec()))
            .len(),
        1
    );
    assert_eq!(
        engine
            .scan(&Document::from_bytes("f", vec![0x4D, 0x00, 0x5A, 0x00]))
            .len(),
        1
    );
}

#[test]
fn xor_single_key() {
    let enc: Vec<u8> = b"evil".iter().map(|b| b ^ 0xAA).collect();
    let r = r#"[{"id":"x:xor","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*","content":"evil","xor":170}},"condition":"m"}]"#;
    let engine = rs(r);
    let mut buf = vec![0x01, 0x02];
    buf.extend(&enc);
    assert_eq!(engine.scan(&Document::from_bytes("f", buf)).len(), 1);
    // plain "evil" must not match an xor-only rule.
    assert!(engine
        .scan(&Document::from_bytes("f", b"evil".to_vec()))
        .is_empty());
}

#[test]
fn xor_range_includes_key() {
    let enc: Vec<u8> = b"evil".iter().map(|b| b ^ 0x05).collect();
    let r = r#"[{"id":"x:xr","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*","content":"evil","xor":[1,16]}},"condition":"m"}]"#;
    assert_eq!(rs(r).scan(&Document::from_bytes("f", enc)).len(), 1);
}
