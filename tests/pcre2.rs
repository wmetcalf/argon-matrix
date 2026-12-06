//! PCRE2 tier — the byte-exact deepest regex engine (a hard dependency).
//! Exercises the forced-`pcre2` engine path (built with JIT, falling back to the
//! interpreter).

use argon_matrix::{parse_ruleset, Config, Document, Pcre2Config, RegexConfig, RuleSet};

#[test]
fn pcre2_match_limit_is_fail_safe() {
    let r = r#"[{ "id":"x:lim","name":"n","category":"c","severity":50,
        "strings":{"p":{"buffer":"*","re":"foo(?=bar)","engine":"pcre2"}},
        "condition":"p" }]"#;
    let doc = Document::from_bytes("f", b"foobar".to_vec());

    // Default limit (1M) — matches normally.
    let rs = RuleSet::compile(parse_ruleset(r).unwrap()).unwrap();
    assert_eq!(rs.scan(&doc).len(), 1);

    // A pathologically tiny match limit makes PCRE2 abort the match → the engine maps
    // the error to NO MATCH (fail-safe), never a hang or a host-visible error. Proves
    // the `(*LIMIT_MATCH=N)` verb is wired and honored. (JIT counts match steps
    // differently, so force the interpreter, which honors LIMIT_MATCH precisely.)
    let cfg = Config {
        regex: RegexConfig {
            pcre2: Pcre2Config {
                jit: false,
                match_limit: Some(1),
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };
    // `from_json_with` builds the matcher under `cfg` (the regex matcher is compiled
    // during parsing, so a plain `compile_with` would keep the default limit).
    let rs2 = RuleSet::from_json_with(r, &cfg).unwrap();
    assert!(
        rs2.scan(&doc).is_empty(),
        "a tiny match_limit must fail safe to no-match"
    );

    // Fallible iteration must also stop on an engine error and record it.
    for condition in ["p", "#p >= 1", "p at 0"] {
        let with_capture = r.replace("foo(?=bar)", "(?P<word>foo)(?=bar)").replace(
            r#""condition":"p""#,
            &format!(r#""condition":"{condition}""#),
        );
        let limited = RuleSet::from_json_with(&with_capture, &cfg).unwrap();
        let (detections, diagnostics) = limited.scan_with_diagnostics(&doc);
        assert!(detections.is_empty(), "{condition}");
        assert!(diagnostics.regex_errors > 0, "{condition}");
    }
}

#[test]
fn forced_pcre2_lookahead() {
    let r = r#"[{ "id":"x:pcre","name":"n","category":"c","severity":50,
        "strings":{"p":{"buffer":"*","re":"foo(?=bar)","engine":"pcre2"}},
        "condition":"p" }]"#;
    let rs = RuleSet::compile(parse_ruleset(r).unwrap()).unwrap();
    assert_eq!(
        rs.scan(&Document::from_bytes("f", b"xx foobar".to_vec()))
            .len(),
        1
    );
    assert!(rs
        .scan(&Document::from_bytes("f", b"xx foobaz".to_vec()))
        .is_empty());
}

#[test]
fn per_pattern_jit_stack_size() {
    // A large per-pattern PCRE2 JIT stack; should compile (JIT) and match.
    let r = r#"[{ "id":"x:pcrejs","name":"n","category":"c","severity":50,
        "strings":{"p":{"buffer":"*","re":"foo(?=bar)","engine":"pcre2","jit_stack_size":1048576}},
        "condition":"p" }]"#;
    let rs = RuleSet::compile(parse_ruleset(r).unwrap()).unwrap();
    assert_eq!(
        rs.scan(&Document::from_bytes("f", b"foobar".to_vec()))
            .len(),
        1
    );
}

#[test]
fn forced_pcre2_backreference() {
    let r = r#"[{ "id":"x:pcre2br","name":"n","category":"c","severity":50,
        "strings":{"p":{"buffer":"*","re":"(\\w+)-\\1","engine":"pcre2"}},
        "condition":"p" }]"#;
    let rs = RuleSet::compile(parse_ruleset(r).unwrap()).unwrap();
    assert_eq!(
        rs.scan(&Document::from_bytes("f", b"ab-ab".to_vec())).len(),
        1
    );
    assert!(rs
        .scan(&Document::from_bytes("f", b"ab-cd".to_vec()))
        .is_empty());
}

#[test]
fn extended_pcre2_preserves_space_in_character_classes() {
    let r = r#"[{"id":"class","name":"n","category":"c","severity":10,
        "strings":{"p":{"buffer":"*","re":"(?x)[a ]tag","engine":"pcre2"}},
        "condition":"p"}]"#;
    let rs = RuleSet::compile(parse_ruleset(r).unwrap()).unwrap();
    assert_eq!(
        rs.scan(&Document::from_bytes("f", b" tag".to_vec())).len(),
        1
    );
}
