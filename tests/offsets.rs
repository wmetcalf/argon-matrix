//! `@a[i]` (match offset), `!a[i]` (match length), and `a at N` (match at an
//! absolute offset) — the YARA offset/length family. All require the string
//! present, so they anchor Stage-1 (recall-complete); out-of-range index ⇒ false.

use argon_matrix::{parse_ruleset, Document, RuleSet};

fn rs(json: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(json).unwrap()).unwrap()
}

fn blob(bytes: &[u8]) -> Document {
    let mut d = Document::from_json(&serde_json::json!({}));
    d.push_bytes_buffer("data".to_string(), bytes.to_vec());
    d
}

fn rule(cond: &str) -> String {
    format!(
        r#"[{{"id":"o","name":"n","category":"c","severity":50,
            "strings":{{"a":{{"buffer":"data","content":"AB"}}}},"condition":"{cond}"}}]"#
    )
}

#[test]
fn match_offset_first_and_indexed() {
    // "xxAByyAB": AB at offsets 2 and 6.
    let doc = blob(b"xxAByyAB");
    assert_eq!(rs(&rule("@a == 2")).scan(&doc).len(), 1, "first match at 2");
    assert_eq!(
        rs(&rule("@a[1] == 2")).scan(&doc).len(),
        1,
        "explicit index 1"
    );
    assert_eq!(
        rs(&rule("@a[2] == 6")).scan(&doc).len(),
        1,
        "second match at 6"
    );
    assert!(
        rs(&rule("@a[2] == 2")).scan(&doc).is_empty(),
        "second match is not at 2"
    );
}

#[test]
fn out_of_range_index_is_false() {
    let doc = blob(b"xxAByyAB"); // only 2 matches
    assert!(
        rs(&rule("@a[3] == 0")).scan(&doc).is_empty(),
        "no third match"
    );
    // a guarded form is the YARA idiom: #a >= 3 and @a[3] ... (here #a==2 so false)
}

#[test]
fn match_length() {
    let r = r#"[{"id":"o","name":"n","category":"c","severity":50,
        "strings":{"a":{"buffer":"data","re":"x+"}},"condition":"!a == 3"}]"#;
    let engine = rs(r);
    assert_eq!(
        engine.scan(&blob(b"..xxx..")).len(),
        1,
        "greedy x+ length 3"
    );
    assert!(engine.scan(&blob(b"..xx..")).is_empty(), "length 2 != 3");
}

#[test]
fn string_at_absolute_offset() {
    let r = r#"[{"id":"o","name":"n","category":"c","severity":50,
        "strings":{"a":{"buffer":"data","content":"MZ"}},"condition":"a at 0"}]"#;
    let engine = rs(r);
    assert_eq!(engine.scan(&blob(b"MZ here")).len(), 1, "MZ at offset 0");
    assert!(engine.scan(&blob(b"xMZ")).is_empty(), "MZ at 1, not 0");
    assert!(engine.scan(&blob(b"nope")).is_empty(), "no MZ at all");
}

// Offset/length/at require the string present → the prefilter anchors on it; an
// absent string yields no detection (recall-complete: a matching doc has the atom).
#[test]
fn offset_terms_anchor_and_are_recall_complete() {
    let doc_present = blob(b"...AB...");
    let doc_absent = blob(b"...xy...");
    assert_eq!(rs(&rule("@a[1] < 100")).scan(&doc_present).len(), 1);
    assert!(rs(&rule("@a[1] < 100")).scan(&doc_absent).is_empty());
}

#[test]
fn combined_with_a_sibling() {
    let r = r#"[{"id":"o","name":"n","category":"c","severity":50,
        "strings":{"magic":{"buffer":"data","content":"ZZ"},"a":{"buffer":"data","content":"AB"}},
        "condition":"magic and @a[1] < 4"}]"#;
    let engine = rs(r);
    assert_eq!(
        engine.scan(&blob(b"ZZAB")).len(),
        1,
        "AB at 2 < 4, magic present"
    );
    assert!(
        engine.scan(&blob(b"ZZxxxxAB")).is_empty(),
        "AB at 6, not < 4"
    );
}

#[test]
fn parser_rejects_bad_index() {
    let bad = parse_ruleset(&rule("@a[0] == 0"));
    let ok = match bad {
        Ok(rules) => RuleSet::compile(rules).is_ok(),
        Err(_) => false,
    };
    assert!(!ok, "[0] is invalid (1-based)");
}

#[test]
fn string_in_byte_range() {
    // AB at offset 2.
    let doc = blob(b"xxAByy");
    assert_eq!(
        rs(&rule("a in (0..3)")).scan(&doc).len(),
        1,
        "2 within [0,3]"
    );
    assert_eq!(
        rs(&rule("a in (2..2)")).scan(&doc).len(),
        1,
        "boundary inclusive"
    );
    assert!(
        rs(&rule("a in (4..10)")).scan(&doc).is_empty(),
        "2 not within [4,10]"
    );
    // absent string → no match (requires-present anchor).
    assert!(rs(&rule("a in (0..100)")).scan(&blob(b"zz")).is_empty());
}

#[test]
fn in_range_rejects_lo_gt_hi() {
    let bad = parse_ruleset(&rule("a in (10..2)"));
    let ok = match bad {
        Ok(rules) => RuleSet::compile(rules).is_ok(),
        Err(_) => false,
    };
    assert!(!ok, "lo>hi rejected");
}

#[test]
fn fancy_match_spans_are_source_byte_spans() {
    use argon_matrix::{Matcher, RegexPref, Value};

    let matcher = Matcher::regex_with("�|é", RegexPref::Fancy, Default::default()).unwrap();
    let bytes = Value::Bytes(b"x\xff\xc3\xa9\xe2\x82!".to_vec());
    assert_eq!(matcher.match_spans(&bytes), vec![(1, 1), (2, 2), (4, 2)]);
    let text = Value::Str("x�é!".to_owned());
    assert_eq!(matcher.match_spans(&text), vec![(1, 3), (4, 2)]);
}

#[test]
fn fancy_match_can_start_before_the_previous_match_end() {
    use argon_matrix::{Matcher, RegexPref, Value};

    let matcher =
        Matcher::regex_with(r"�|(?<=\K�)b", RegexPref::Fancy, Default::default()).unwrap();
    let bytes = Value::Bytes(b"aaaa\xffb".to_vec());
    assert_eq!(matcher.match_spans(&bytes), vec![(4, 1), (4, 2)]);
}
