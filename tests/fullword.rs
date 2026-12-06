//! `fullword` content modifier (YARA) — general-lib G3.

use argon_matrix::{parse_ruleset, Document, Matcher, RuleSet};

fn rs(json: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(json).unwrap()).unwrap()
}

fn fires(engine: &RuleSet, text: &str) -> bool {
    !engine
        .scan(&Document::from_bytes("f", text.as_bytes().to_vec()))
        .is_empty()
}

#[test]
fn fullword_requires_word_boundaries() {
    let r = r#"[{"id":"x:fw","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*","content":"cat","fullword":true}},"condition":"m"}]"#;
    let e = rs(r);
    // bounded by spaces / punctuation / edges → match.
    assert!(fires(&e, "a cat sat"));
    assert!(fires(&e, "cat"));
    assert!(fires(&e, "(cat)"));
    assert!(fires(&e, "the cat."));
    // embedded in a larger word → no match.
    assert!(!fires(&e, "category"));
    assert!(!fires(&e, "bobcat"));
    assert!(!fires(&e, "cat9")); // digit is a word byte
    assert!(!fires(&e, "cat_x")); // underscore is a word byte
}

#[test]
fn fullword_finds_a_later_bounded_occurrence() {
    // first "cat" is inside "scat" (not bounded); the second is a fullword.
    let r = r#"[{"id":"x:fw2","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*","content":"cat","fullword":true}},"condition":"m"}]"#;
    let e = rs(r);
    assert!(fires(&e, "scat cat"));
    // only the embedded occurrence → no match.
    assert!(!fires(&e, "scatter category"));
}

// fullword leaves the prefilter atom intact (still a required substring).
#[test]
fn fullword_keeps_the_atom() {
    let m = Matcher::content_modified(
        b"cat",
        &argon_matrix::ContentMods {
            fullword: true,
            ..Default::default()
        },
    );
    assert_eq!(m.atoms(), vec![b"cat".to_vec()]);
    // a buffer without "cat" at all is never even a candidate.
    let r = r#"[{"id":"x:fw3","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*","content":"cat","fullword":true}},"condition":"m"}]"#;
    assert!(!fires(&rs(r), "no feline here"));
}

// fullword composes with nocase.
#[test]
fn fullword_nocase() {
    let r = r#"[{"id":"x:fwc","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*","content":"cat","fullword":true,"nocase":true}},"condition":"m"}]"#;
    let e = rs(r);
    assert!(fires(&e, "A CAT sat"));
    assert!(!fires(&e, "CATEGORY"));
}
