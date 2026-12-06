//! The pyre2-style regex dispatch: linear engine first, transparent fallback to
//! the backtracking engine (fancy-regex by default) for lookaround/backreference
//! patterns the linear engine rejects.

use argon_matrix::{parse_ruleset, Document, RuleSet};

fn one_regex_rule(re_json_escaped: &str) -> RuleSet {
    let r = format!(
        r#"[{{ "id":"x:fb","name":"n","category":"c","severity":50,
              "strings": {{ "p": {{ "buffer":"*", "re":"{re_json_escaped}" }} }},
              "condition":"p" }}]"#
    );
    RuleSet::compile(parse_ruleset(&r).unwrap()).unwrap()
}

#[test]
fn lookahead_falls_back_and_matches() {
    // `foo(?=bar)` — lookahead is rejected by the linear engine -> fallback.
    let rs = one_regex_rule("foo(?=bar)");
    assert_eq!(
        rs.scan(&Document::from_bytes("f", b"xx foobar yy".to_vec()))
            .len(),
        1
    );
    assert!(rs
        .scan(&Document::from_bytes("f", b"xx foobaz yy".to_vec()))
        .is_empty());
}

#[test]
fn backreference_falls_back_and_matches() {
    // `(\w+)-\1` — backreferences are rejected by the linear engine -> fallback.
    let rs = one_regex_rule(r"(\\w+)-\\1");
    assert_eq!(
        rs.scan(&Document::from_bytes("f", b"ab-ab".to_vec())).len(),
        1
    );
    assert!(rs
        .scan(&Document::from_bytes("f", b"ab-cd".to_vec()))
        .is_empty());
}

#[test]
fn linear_pattern_still_matches() {
    // Plain pattern stays on the linear engine.
    let rs = one_regex_rule("ev[a-z]+-[0-9]+");
    assert_eq!(
        rs.scan(&Document::from_bytes("f", b"evil-42".to_vec()))
            .len(),
        1
    );
}

#[test]
fn fallback_patterns_still_get_atoms() {
    // A lookahead pattern runs on fancy-regex, but its required literal is still
    // extracted (via over-approximation) to seed the MPM prefilter.
    let m = argon_matrix::Matcher::regex(r"EVILMARKER(?=\d)").unwrap();
    assert_eq!(m.atoms(), vec![b"EVILMARKER".to_vec()]);

    // A lookbehind keeps the matched literal as the prefix atom too.
    let m2 = argon_matrix::Matcher::regex(r"(?<=x)SECRETKEY").unwrap();
    assert_eq!(m2.atoms(), vec![b"SECRETKEY".to_vec()]);

    // A backreference has no usable prefix literal -> empty (always-eval), sound.
    let m3 = argon_matrix::Matcher::regex(r"(\w+)-\1").unwrap();
    assert!(m3.atoms().is_empty());
}

#[test]
fn engine_override_linear_rejects_lookaround() {
    let r = r#"[{ "id":"x","name":"n","category":"c","severity":10,
        "strings":{"p":{"buffer":"*","re":"foo(?=bar)","engine":"linear"}},
        "condition":"p" }]"#;
    assert!(
        parse_ruleset(r).is_err(),
        "linear engine must reject lookahead"
    );
}

#[test]
fn engine_override_fancy_accepts_lookaround() {
    let r = r#"[{ "id":"x","name":"n","category":"c","severity":10,
        "strings":{"p":{"buffer":"*","re":"foo(?=bar)","engine":"fancy"}},
        "condition":"p" }]"#;
    let rs = RuleSet::compile(parse_ruleset(r).unwrap()).unwrap();
    assert_eq!(
        rs.scan(&Document::from_bytes("f", b"foobar".to_vec()))
            .len(),
        1
    );
}

#[test]
fn fancy_hex_escape_matches_a_text_character() {
    let r = r#"[{"id":"fancy-accent","name":"n","category":"c","severity":10,
        "strings":{"p":{"buffer":"*","re":"\\xE9tage","engine":"fancy"}},
        "condition":"p"}]"#;
    let rs = RuleSet::compile(parse_ruleset(r).unwrap()).unwrap();
    let doc = Document::from_json(&serde_json::json!({"label":"premier étage"}));
    assert_eq!(rs.scan(&doc).len(), 1);
}
