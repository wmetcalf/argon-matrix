//! Named integer extractions (Suricata `byte_extract` / `byte_math`): a rule-level
//! `extract` binds `name → int-expr`, evaluated per buffer and reusable as a `Var`
//! in the condition's `uintN`/`for` terms. `byte_extract` is a plain read
//! (`uint32(0)`); `byte_math` is the same with arithmetic (`uint32(0) + 8`).

use argon_matrix::{parse_ruleset, Document, RuleSet};

fn rs(json: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(json).unwrap()).unwrap()
}
fn fires(json: &str, bytes: Vec<u8>) -> bool {
    !rs(json).scan(&Document::from_bytes("f", bytes)).is_empty()
}

#[test]
fn byte_extract_reused_in_comparison() {
    // size = uint32(0); fire iff uint32(4) == size.
    let r = r#"[{"id":"r","name":"n","category":"c","severity":50,"strings":{},
        "extract":{"size":"uint32(0)"},"condition":"uint32(4) == size"}]"#;
    assert!(fires(r, vec![0x10, 0, 0, 0, 0x10, 0, 0, 0])); // 16 == 16
    assert!(!fires(r, vec![0x10, 0, 0, 0, 0x11, 0, 0, 0])); // 16 != 17
}

#[test]
fn byte_math_arithmetic() {
    // end = uint32(0) + 1; fire iff uint32(4) == end.
    let m = r#"[{"id":"r","name":"n","category":"c","severity":50,"strings":{},
        "extract":{"end":"uint32(0) + 1"},"condition":"uint32(4) == end"}]"#;
    assert!(fires(m, vec![0x10, 0, 0, 0, 0x11, 0, 0, 0])); // 16+1 == 17
    assert!(!fires(m, vec![0x10, 0, 0, 0, 0x10, 0, 0, 0])); // 16+1 != 16
}

#[test]
fn extracted_var_as_for_bound() {
    // n = uint8(0); some byte in (1..n) equals 'A'.
    let f = r#"[{"id":"r","name":"n","category":"c","severity":50,"strings":{},
        "extract":{"n":"uint8(0)"},"condition":"for any i in (1..n) : ( uint8(i) == 65 )"}]"#;
    assert!(fires(f, vec![3, 0x00, 0x41, 0x00])); // n=3, byte[2]='A'
    assert!(!fires(f, vec![3, 0x00, 0x00, 0x00])); // none is 'A'
}

#[test]
fn relative_extract_via_match_offset() {
    // size read relative to a content match: $a="LEN" then 1 byte after it.
    let r = r#"[{"id":"r","name":"n","category":"c","severity":50,
        "strings":{"a":{"buffer":"*","content":"LEN"}},
        "extract":{"len":"uint8(@a[1] + 3)"},
        "condition":"a and len == 7"}]"#;
    // "LEN" at 0, byte at offset 3 == 7 → len==7.
    assert!(fires(r, b"LEN\x07rest".to_vec()));
    assert!(!fires(r, b"LEN\x08rest".to_vec()));
}

#[test]
fn out_of_bounds_extract_is_safe() {
    // size reads past the buffer → unresolved var → comparison false (no panic).
    let r = r#"[{"id":"r","name":"n","category":"c","severity":50,"strings":{},
        "extract":{"size":"uint32(100)"},"condition":"uint32(0) == size"}]"#;
    assert!(!fires(r, vec![1, 2, 3, 4]));
}

#[test]
fn undefined_condition_var_rejected() {
    // A bare predicate name compared (`p == 5`) is NOT silently lowered to a
    // never-firing NumCmp(Var) — it's rejected at compile (not an extract/for-var).
    let r = r#"[{"id":"r","name":"n","category":"c","severity":50,
        "strings":{"p":{"buffer":"*","content":"x"}},"condition":"p == 5"}]"#;
    assert!(parse_ruleset(r).is_err());
    // a genuine extract var of the same shape is fine
    let ok = r#"[{"id":"r","name":"n","category":"c","severity":50,"strings":{},
        "extract":{"p":"uint8(0)"},"condition":"p == 5"}]"#;
    assert!(parse_ruleset(ok).is_ok());
}

#[test]
fn extract_with_unknown_predicate_rejected() {
    // an extract referencing an undefined `$a` via @a is a compile-time error.
    let r = r#"[{"id":"r","name":"n","category":"c","severity":50,"strings":{},
        "extract":{"x":"uint8(@a[1])"},"condition":"x == 0"}]"#;
    assert!(parse_ruleset(r).is_err());
}
