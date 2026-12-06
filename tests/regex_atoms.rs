//! Regex atom-extraction: the prefilter narrows candidates by required-prefix
//! literal, and Stage 2 still rejects false candidates.

use argon_matrix::{parse_ruleset, Document, RuleSet};

fn evil_ruleset() -> RuleSet {
    // prefix literal "evil-" is extracted and seeds the MPM.
    let r = r#"
    [{
      "id": "net:evil_host",
      "name": "n", "category": "c", "severity": 50,
      "strings": { "u": { "buffer": "*", "re": "evil-[0-9]{4}\\.com" } },
      "condition": "u"
    }]"#;
    RuleSet::compile(parse_ruleset(r).unwrap()).unwrap()
}

#[test]
fn regex_with_literal_prefix_matches() {
    let d = Document::from_bytes("f", b"visit evil-1234.com now".to_vec());
    assert_eq!(evil_ruleset().scan(&d).len(), 1);
}

#[test]
fn regex_literal_absent_does_not_fire() {
    let d = Document::from_bytes("f", b"visit good-1234.com now".to_vec());
    assert!(evil_ruleset().scan(&d).is_empty());
}

#[test]
fn regex_literal_present_but_full_pattern_fails() {
    // "evil-" present (prefilter candidate) but no 4 digits -> Stage 2 rejects.
    let d = Document::from_bytes("f", b"evil-ab.com".to_vec());
    assert!(evil_ruleset().scan(&d).is_empty());
}

#[test]
fn regex_without_literal_still_matches_via_always_eval() {
    // `\d{3}` has no usable literal -> no atoms -> always-eval -> still correct.
    let r = r#"
    [{
      "id": "x:digits",
      "name": "n", "category": "c", "severity": 10,
      "strings": { "d": { "buffer": "*", "re": "[0-9]{3}" } },
      "condition": "d"
    }]"#;
    let rs = RuleSet::compile(parse_ruleset(r).unwrap()).unwrap();
    assert_eq!(
        rs.scan(&Document::from_bytes("f", b"abc 456 def".to_vec()))
            .len(),
        1
    );
    assert!(rs
        .scan(&Document::from_bytes("f", b"no numbers here".to_vec()))
        .is_empty());
}

#[test]
fn alternation_expands_to_one_atom_per_branch() {
    // An alternation yields a required literal PER BRANCH; all map to the same
    // rule, so it's a candidate if ANY branch literal appears (sound: the regex
    // can only match via one branch, whose literal must be present).
    let mut atoms = argon_matrix::Matcher::regex("(?:alpha|bravo)")
        .unwrap()
        .atoms();
    atoms.sort();
    assert_eq!(atoms, vec![b"alpha".to_vec(), b"bravo".to_vec()]);
}

#[test]
fn alternation_with_one_unprefilterable_branch_is_always_eval() {
    // If ANY branch lacks a usable literal, the whole pattern must be
    // non-prefilterable (else a match via that branch would be wrongly excluded).
    // Short-literal branch:
    assert!(argon_matrix::Matcher::regex("(?:alpha|b)")
        .unwrap()
        .atoms()
        .is_empty());
    // Unbounded branch:
    assert!(argon_matrix::Matcher::regex("(?:alpha|.*)")
        .unwrap()
        .atoms()
        .is_empty());
}

#[test]
fn alternation_matches_correctly_and_prefilters() {
    let r = r#"
    [{
      "id": "x:alt",
      "name": "n", "category": "c", "severity": 10,
      "strings": { "a": { "buffer": "*", "re": "(?:alpha|bravo)" } },
      "condition": "a"
    }]"#;
    let rs = RuleSet::compile(parse_ruleset(r).unwrap()).unwrap();
    assert_eq!(
        rs.scan(&Document::from_bytes("f", b"xx bravo xx".to_vec()))
            .len(),
        1
    );
    assert_eq!(
        rs.scan(&Document::from_bytes("f", b"xx alpha xx".to_vec()))
            .len(),
        1
    );
    assert!(rs
        .scan(&Document::from_bytes("f", b"xx charlie xx".to_vec()))
        .is_empty());
}
