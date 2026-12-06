//! Integration tests for `wide` on a native-DSL regex predicate.
//!
//! `wide` on a regex was silently dropped before (an under-match bug); it now widens
//! the pattern, routes byte-exact (linear or PCRE2, never fancy), supports `ascii wide`
//! (match either form), and rejects an `engine:"fancy"` + `wide` conflict. YARA-import
//! `wide` parity is covered in `tests/yara_import.rs`.

use argon_matrix::{Document, RuleSet};

/// Interleave a `\x00` after each byte — the UTF-16LE form for ASCII input.
fn wb(s: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(s.len() * 2);
    for &c in s {
        v.push(c);
        v.push(0);
    }
    v
}

fn hits(json: &str, data: &[u8]) -> usize {
    RuleSet::from_json(json)
        .unwrap()
        .scan(&Document::from_bytes("f", data.to_vec()))
        .len()
}

fn rule(re_field: &str) -> String {
    format!(
        r#"[{{"id":"x","name":"n","category":"c","severity":10,
          "strings":{{"a":{{"buffer":"*",{re_field}}}}},"condition":"a"}}]"#
    )
}

#[test]
fn dsl_wide_regex_matches_utf16le_not_ascii() {
    // Regression: `wide` on a regex used to be a no-op (silent under-match).
    let r = rule(r#""re":"MZ[a-z]+","wide":true"#);
    assert_eq!(hits(&r, &wb(b"MZabc")), 1, "must match the UTF-16LE form");
    assert_eq!(hits(&r, b"MZabc"), 0, "must NOT match the ascii form");
}

#[test]
fn dsl_wide_regex_with_lookahead_routes_to_pcre2() {
    // A look-around pattern can't run on linear; with `wide` it must go to PCRE2 (the
    // byte-exact engine), never the &str-based fancy engine.
    let r = rule(r#""re":"foo(?=bar)","wide":true"#);
    assert_eq!(hits(&r, &wb(b"foobar")), 1);
    assert_eq!(hits(&r, b"foobar"), 0);
}

#[test]
fn dsl_wide_regex_with_backref_widens() {
    let r = rule(r#""re":"(\\w)\\1","wide":true"#);
    assert_eq!(hits(&r, &wb(b"aa")), 1);
    assert_eq!(hits(&r, &wb(b"ab")), 0);
    assert_eq!(hits(&r, b"aa"), 0, "ascii form must not match a wide rule");
}

#[test]
fn dsl_ascii_wide_regex_matches_both_forms() {
    let r = rule(r#""re":"evil","wide":true,"ascii":true"#);
    assert_eq!(hits(&r, &wb(b"evil")), 1, "wide form");
    assert_eq!(hits(&r, b"evil"), 1, "ascii form (ascii wide)");
}

#[test]
fn dsl_wide_regex_on_fancy_engine_is_a_conflict() {
    let r = rule(r#""re":"a(?=b)","wide":true,"engine":"fancy""#);
    let e = RuleSet::from_json(&r).unwrap_err().to_string();
    assert!(
        e.contains("fancy") && e.contains("byte-exact"),
        "expected a wide+fancy conflict error, got: {e}"
    );
}

#[test]
fn dsl_wide_regex_rejects_unwidenable_construct() {
    // `\R` parses but can't be soundly widened → the rule is rejected at compile time.
    let r = rule(r#""re":"a\\R","wide":true"#);
    let e = RuleSet::from_json(&r).unwrap_err().to_string();
    assert!(
        e.contains("unsupported"),
        "expected a reject reason, got: {e}"
    );
}

#[test]
fn dsl_nocase_regex_is_case_insensitive() {
    // Regression: `nocase` on a regex used to be dropped. It now wraps `(?i:…)`.
    let r = rule(r#""re":"evil","nocase":true"#);
    assert_eq!(hits(&r, b"EVIL"), 1);
    assert_eq!(hits(&r, b"eViL"), 1);
    // Without nocase it is case-sensitive.
    let cs = rule(r#""re":"evil""#);
    assert_eq!(hits(&cs, b"EVIL"), 0);
}

#[test]
fn dsl_wide_plus_nocase_folds_the_wide_form() {
    let r = rule(r#""re":"MZ","wide":true,"nocase":true"#);
    assert_eq!(hits(&r, &wb(b"mz")), 1, "wide + case-folded");
    assert_eq!(hits(&r, &wb(b"MZ")), 1);
    assert_eq!(hits(&r, b"mz"), 0, "still not the ascii form");
}

#[test]
fn dsl_reflags_apply_to_whole_pattern() {
    // `s` => dot matches newline across the whole pattern.
    let s = rule(r#""re":"a.b","reflags":"s""#);
    assert_eq!(hits(&s, b"a\nb"), 1);
    let no_s = rule(r#""re":"a.b""#);
    assert_eq!(hits(&no_s, b"a\nb"), 0);

    // `im` together: case-insensitive + `^` matches at line starts.
    let im = rule(r#""re":"^evil","reflags":"im""#);
    assert_eq!(hits(&im, b"x\nEVIL"), 1);

    // composes with wide.
    let w = rule(r#""re":"a.b","reflags":"s","wide":true"#);
    assert_eq!(hits(&w, &wb(b"a\nb")), 1);
}

#[test]
fn dsl_reflags_rejects_unknown_flag() {
    let r = rule(r#""re":"x","reflags":"z""#);
    let e = RuleSet::from_json(&r).unwrap_err().to_string();
    assert!(
        e.contains("imsx"),
        "expected a flag-validation error, got: {e}"
    );
}

#[test]
fn dsl_inline_flags_flow_through() {
    // No dedicated field needed: `(?s)`/`(?i)` inline work, even with `wide`.
    let dotall = rule(r#""re":"a(?s:.)b""#);
    assert_eq!(hits(&dotall, b"a\nb"), 1, "(?s) dot matches newline");
    let inline_i_wide = rule(r#""re":"(?i)mz","wide":true"#);
    assert_eq!(hits(&inline_i_wide, &wb(b"MZ")), 1);
}

#[test]
fn dsl_fullword_plus_wide_compiles_and_matches_bounded() {
    // fullword + wide compose: the boundary check runs in wide-byte space. A cleanly
    // bounded wide occurrence matches.
    let r = rule(r#""re":"MZ","wide":true,"fullword":true"#);
    assert_eq!(hits(&r, &wb(b"MZ")), 1);
}

#[test]
fn dsl_content_wide_fullword_respects_wide_stride_boundary() {
    // "MZ" wide fullword must NOT match inside wide "XMZ": the previous wide char ('X',
    // a word byte) is 2 bytes back — a per-byte check would see the inserted \x00 and
    // wrongly pass (the over-match this fix closes).
    let r = rule(r#""content":"MZ","wide":true,"fullword":true"#);
    assert_eq!(
        hits(&r, &wb(b"XMZ")),
        0,
        "wide word neighbor must block fullword"
    );
    assert_eq!(hits(&r, &wb(b"MZ")), 1, "cleanly bounded");
    assert_eq!(hits(&r, &wb(b" MZ ")), 1, "bounded by wide spaces");
    // ascii fullword still works (byte stride).
    let a = rule(r#""content":"MZ","fullword":true"#);
    assert_eq!(hits(&a, b"XMZ"), 0);
    assert_eq!(hits(&a, b" MZ "), 1);
}

#[test]
fn dsl_regex_wide_fullword_respects_wide_stride_boundary() {
    let r = rule(r#""re":"MZ","wide":true,"fullword":true"#);
    assert_eq!(
        hits(&r, &wb(b"XMZ")),
        0,
        "wide word neighbor must block fullword"
    );
    assert_eq!(hits(&r, &wb(b"MZ")), 1);
    assert_eq!(hits(&r, &wb(b" MZ ")), 1);
}
