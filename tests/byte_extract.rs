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

#[test]
fn computed_predicates_keep_their_buffer_selectors() {
    let for_rule = r#"[{"id":"r","name":"n","category":"c","severity":50,
        "strings":{"a":{"buffer":"title","content":"blue"}},
        "condition":"for any i in (1..1) : (a)"}]"#;
    let offset_rule = r#"[{"id":"r","name":"n","category":"c","severity":50,
        "strings":{"a":{"buffer":"title","content":"blue"}},
        "condition":"uint8(@a[1] + 4) == 33"}]"#;

    for text in [for_rule, offset_rule] {
        let rules = rs(text);
        let wrong_buffer =
            Document::from_json(&serde_json::json!({"title":"red", "other":"blue!"}));
        let right_buffer =
            Document::from_json(&serde_json::json!({"title":"blue!", "other":"red"}));
        assert!(rules.scan(&wrong_buffer).is_empty(), "{text}");
        assert_eq!(rules.scan(&right_buffer).len(), 1, "{text}");
    }
}

#[test]
fn computed_conditions_stay_in_the_matching_record() {
    let for_rule = r#"[{"id":"r","name":"n","category":"c","severity":50,"scope":"items",
        "strings":{"a":{"buffer":"title","content":"red"}},
        "condition":"a and for any i in (0..0) : (uint8(i) == 90)"}]"#;
    let cmp_rule = r#"[{"id":"r","name":"n","category":"c","severity":50,"scope":"items",
        "strings":{"a":{"buffer":"title","content":"red"}},
        "condition":"a and uint8(0) == 90"}]"#;

    for text in [for_rule, cmp_rule] {
        let rules = rs(text);
        let separate =
            Document::from_json(&serde_json::json!({"items":[{"title":"red"},{"title":"Zebra"}]}));
        let together =
            Document::from_json(&serde_json::json!({"items":[{"title":"red","note":"Zebra"}]}));
        assert!(rules.scan(&separate).is_empty(), "{text}");
        assert_eq!(rules.scan(&together).len(), 1, "{text}");
    }
}

#[test]
fn arithmetic_comparisons_accept_variables_filesize_and_literals_on_the_left() {
    for condition in [
        "size + 2 == filesize",
        "filesize - 2 == size",
        "3 + 1 == filesize",
    ] {
        let rule = format!(
            r#"[{{"id":"r","name":"n","category":"c","severity":50,"strings":{{}},
                "extract":{{"size":"uint8(0)"}},"condition":"{condition}"}}]"#
        );
        assert!(fires(&rule, vec![2, 0, 0, 0]), "{condition}");
        assert!(!fires(&rule, vec![2, 0, 0, 0, 0]), "{condition}");
    }
    let literal = r#"[{"id":"r","name":"n","category":"c","severity":50,"strings":{},
        "condition":"3 < filesize"}]"#;
    assert!(fires(literal, vec![0; 4]));
    assert!(!fires(literal, vec![0; 3]));
}

#[test]
fn literal_count_quantifiers_still_match_predicates() {
    let rule = r#"[{"id":"r","name":"n","category":"c","severity":50,
        "strings":{"marker":{"buffer":"*","content":"Marker"}},"condition":"1 of (marker)"}]"#;
    assert!(fires(rule, b"Marker".to_vec()));
    assert!(!fires(rule, b"Other".to_vec()));
}

#[test]
fn counts_on_unselected_buffers_are_undefined() {
    for condition in ["#a + 0 < 2", "for any i in (1..1) : (#a < 2)"] {
        let rule = format!(
            r#"[{{"id":"r","name":"n","category":"c","severity":50,
                "strings":{{"a":{{"buffer":"payload","content":"x"}}}},
                "condition":"{condition}"}}]"#
        );
        let rules = rs(&rule);
        let matching = Document::from_json(&serde_json::json!({"payload":"idle","other":"xxx"}));
        let too_many = Document::from_json(&serde_json::json!({"payload":"xxx","other":"other"}));
        assert_eq!(rules.scan(&matching).len(), 1, "{condition}");
        assert!(rules.scan(&too_many).is_empty(), "{condition}");
        let absent = Document::from_json(&serde_json::json!({"other":"idle"}));
        assert_eq!(rules.scan(&absent).len(), 1, "{condition}");
    }
}

#[test]
fn negation_does_not_turn_an_undefined_count_into_a_match() {
    let rules = rs(r#"[{"id":"r","name":"n","category":"c","severity":50,
        "strings":{"a":{"buffer":"payload","content":"x"}},
        "condition":"for any i in (1..1) : (not (#a < 2))"}]"#);
    let one = Document::from_json(&serde_json::json!({"payload":"x", "other":"xxx"}));
    let three = Document::from_json(&serde_json::json!({"payload":"xxx", "other":"x"}));
    assert!(rules.scan(&one).is_empty());
    assert_eq!(rules.scan(&three).len(), 1);
}

#[test]
fn a_present_capture_is_not_a_missing_selection() {
    for condition in [
        "capture and #captured + 0 == 0",
        "capture and for any i in (1..1) : (#captured == 0)",
    ] {
        let rule = format!(
            r#"[{{"id":"r","name":"n","category":"c","severity":50,
                "strings":{{"capture":{{"buffer":"payload","re":"(?P<part>Alpha)"}},
                            "captured":{{"buffer":"cap:part","content":"Alpha"}}}},
                "condition":"{condition}"}}]"#
        );
        let rules = rs(&rule);
        let doc = Document::from_json(&serde_json::json!({"payload":"Alpha"}));
        assert!(rules.scan(&doc).is_empty(), "{condition}");
    }
}
