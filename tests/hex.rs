//! YARA-style hex string patterns — general-lib G2.

use argon_matrix::{parse_ruleset, Document, Matcher, RuleSet};

fn rs(json: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(json).unwrap()).unwrap()
}

fn d(bytes: Vec<u8>) -> Document {
    Document::from_bytes("f", bytes)
}

// Fixed bytes + full wildcard + nibble wildcard + bounded jump, end to end.
#[test]
fn fixed_wildcard_nibble_jump() {
    // 4D 5A ?? 90 [2-4] C3 — "MZ", any, 0x90, then 2..4 bytes, then 0xC3.
    let r = r#"[{"id":"x:hex","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*","hex":"4D 5A ?? 90 [2-4] C3"}},"condition":"m"}]"#;
    let engine = rs(r);
    // MZ <any=0xAA> 90 <3 filler> C3
    assert_eq!(
        engine
            .scan(&d(vec![0x4D, 0x5A, 0xAA, 0x90, 0x11, 0x22, 0x33, 0xC3]))
            .len(),
        1
    );
    // jump too short (only 1 byte between 90 and C3 < min 2) -> no match.
    assert!(engine
        .scan(&d(vec![0x4D, 0x5A, 0xAA, 0x90, 0x11, 0xC3]))
        .is_empty());
}

#[test]
fn nibble_wildcards() {
    // 4? ?5 — high nibble 4 then low nibble 5.
    let r = r#"[{"id":"x:nib","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*","hex":"4? ?5"}},"condition":"m"}]"#;
    let engine = rs(r);
    assert_eq!(engine.scan(&d(vec![0x4A, 0x35])).len(), 1); // 4A ok, 35 ok
    assert!(engine.scan(&d(vec![0x5A, 0x35])).is_empty()); // 5A: high nibble != 4
    assert!(engine.scan(&d(vec![0x4A, 0x36])).is_empty()); // 36: low nibble != 5
}

// The atom is the longest run of >=2 fixed bytes (a buffer lacking it is not even
// a candidate). Here the longest fixed run is "MZ" (4D 5A), not the lone C3.
#[test]
fn atom_is_longest_fixed_run() {
    let m = Matcher::hex("4D 5A ?? 90 [2-4] C3").unwrap();
    assert_eq!(m.atoms(), vec![vec![0x4D, 0x5A]]);
}

// A pattern with no >=2 fixed run is un-anchored (no atom) but still matches via
// the always-eval path.
#[test]
fn no_fixed_run_is_unanchored_but_matches() {
    let m = Matcher::hex("?? 90 ?? C3").unwrap();
    assert!(
        m.atoms().is_empty(),
        "single fixed bytes don't form a >=2 run"
    );

    let r = r#"[{"id":"x:ua","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*","hex":"?? 90 ?? C3"}},"condition":"m"}]"#;
    let engine = rs(r);
    assert_eq!(engine.scan(&d(vec![0x01, 0x90, 0x02, 0xC3])).len(), 1);
    assert!(engine.scan(&d(vec![0x01, 0x91, 0x02, 0xC3])).is_empty());
}

// Hex matches anywhere in the buffer (unanchored substring search).
#[test]
fn matches_at_an_offset() {
    let r = r#"[{"id":"x:off","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*","hex":"DE AD BE EF"}},"condition":"m"}]"#;
    let engine = rs(r);
    assert_eq!(
        engine
            .scan(&d(vec![0x00, 0x11, 0xDE, 0xAD, 0xBE, 0xEF, 0x22]))
            .len(),
        1
    );
}

// Hex also runs over a structured (JSON string) value's bytes.
#[test]
fn hex_over_structured_value() {
    // "GET" = 47 45 54
    let r = r#"[{"id":"x:s","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"method","hex":"47 45 54"}},"condition":"m"}]"#;
    let engine = rs(r);
    let doc = Document::from_json(&serde_json::json!({"method":"GET"}));
    assert_eq!(engine.scan(&doc).len(), 1);
    let doc2 = Document::from_json(&serde_json::json!({"method":"PUT"}));
    assert!(engine.scan(&doc2).is_empty());
}

// Malformed hex is rejected at compile.
#[test]
fn malformed_hex_rejected() {
    assert!(Matcher::hex("ZZ").is_err());
    assert!(Matcher::hex("4D 5").is_err()); // dangling nibble
    assert!(Matcher::hex("[2-4] C3").is_err()); // leading jump
    assert!(Matcher::hex("").is_err());
}

// --- alternation (P3) ---

#[test]
fn alternation_matches_each_branch() {
    let r = r#"[{"id":"x:alt","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*","hex":"4D ( 5A | 5B ) 90"}},"condition":"m"}]"#;
    let engine = rs(r);
    assert_eq!(engine.scan(&d(vec![0x4D, 0x5A, 0x90])).len(), 1);
    assert_eq!(engine.scan(&d(vec![0x4D, 0x5B, 0x90])).len(), 1);
    assert!(engine.scan(&d(vec![0x4D, 0x5C, 0x90])).is_empty());
}

#[test]
fn alternation_multibyte_branches() {
    let r = r#"[{"id":"x:altm","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*","hex":"( 5A 5B | 5C ) 99 98"}},"condition":"m"}]"#;
    let engine = rs(r);
    assert_eq!(engine.scan(&d(vec![0x5A, 0x5B, 0x99, 0x98])).len(), 1);
    assert_eq!(engine.scan(&d(vec![0x5C, 0x99, 0x98])).len(), 1);
    assert!(engine.scan(&d(vec![0x5A, 0x99, 0x98])).is_empty());
}

// The atom is a top-level fixed run only — never bytes inside `(...)`.
#[test]
fn alternation_atom_is_top_level_only() {
    // top-level run "90 91" after the alternation.
    assert_eq!(
        Matcher::hex("( 5A | 5B ) 90 91").unwrap().atoms(),
        vec![vec![0x90, 0x91]]
    );
    // top-level run "41 42" before the alternation.
    assert_eq!(
        Matcher::hex("41 42 ( 5A | 5B )").unwrap().atoms(),
        vec![vec![0x41, 0x42]]
    );
    // single top-level bytes around the alternation → no >=2 run → un-anchored.
    assert!(Matcher::hex("4D ( 5A | 5B ) 90")
        .unwrap()
        .atoms()
        .is_empty());
}

#[test]
fn malformed_alternation_rejected() {
    assert!(Matcher::hex("4D ( 5A | 5B").is_err()); // unbalanced
    assert!(Matcher::hex("4D ( | 5B ) 90").is_err()); // empty branch
    assert!(Matcher::hex("4D ( 5A | ) 90").is_err()); // empty branch
    assert!(Matcher::hex("4D 5A )").is_err()); // stray close
    assert!(Matcher::hex(&format!("{}90{}", "(".repeat(100), ")".repeat(100))).is_err());
    // too deep (> HEX_MAX_DEPTH)
}

// Alternation branches may be full sub-sequences: nested `( | )`, bounded jumps,
// and wildcards inside a branch (real CAPE shellcode rules need this).
#[test]
fn nested_alternation_branches() {
    // ( 64 8b (1d|0d) 30 | 31 c0 ) c3 — outer alt, one branch with a NESTED alt.
    let r = r#"[{"id":"x","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*","hex":"( 64 8b (1d|0d) 30 | 31 c0 ) c3"}},"condition":"m"}]"#;
    let e = rs(r);
    assert_eq!(e.scan(&d(vec![0x64, 0x8b, 0x0d, 0x30, 0xc3])).len(), 1); // nested branch
    assert_eq!(e.scan(&d(vec![0x31, 0xc0, 0xc3])).len(), 1); // other outer branch
    assert!(e.scan(&d(vec![0x64, 0x8b, 0x99, 0x30, 0xc3])).is_empty()); // 0x99 ∉ {1d,0d}

    // Jump + wildcard inside a branch: ( 31 c0 [0-4] 64 | 90 ) c3
    let r2 = r#"[{"id":"y","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*","hex":"( 31 c0 [0-4] 64 | 90 ) c3"}},"condition":"m"}]"#;
    let e2 = rs(r2);
    assert_eq!(
        e2.scan(&d(vec![0x31, 0xc0, 0xaa, 0xbb, 0x64, 0xc3])).len(),
        1
    ); // jump branch
    assert_eq!(e2.scan(&d(vec![0x90, 0xc3])).len(), 1); // simple branch
}
