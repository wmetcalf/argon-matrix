//! `[*]` array-index wildcards in `path:` selectors. A `path` with one or more
//! `[*]` tokens selects every leaf whose path matches with ANY concrete index in
//! those slots; the predicate's `quantify` then decides how many of the selected
//! nodes must match. This is what makes a rule keying into a recursive-extraction
//! tree (e.g. RedTusk `extraction.entries[*].qr.codes[*].data`) portable across
//! samples instead of pinned to one document's array layout.

use argon_matrix::{parse_ruleset, Document, RuleSet, Selector};

fn rs(json: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(json).unwrap()).unwrap()
}

/// A RedTusk-shaped extraction tree: three recursively-extracted entries, only the
/// middle one carrying a QR code that decodes to a URL.
fn doc() -> Document {
    Document::from_json(&serde_json::json!({
        "extraction": {
            "entries": [
                {"text": "alpha", "qr": {"codes": []}},
                {"text": "beta",  "qr": {"codes": [{"data": "http://evil.example/login"}]}},
                {"text": "gamma", "qr": {"codes": [{"data": "benign-text"}]}}
            ]
        }
    }))
}

fn rule(name: &str, pred: &str) -> String {
    format!(
        r#"[{{"id":"{name}","name":"n","category":"c","severity":50,
            "strings":{{"p":{pred}}},"condition":"p"}}]"#
    )
}

#[test]
fn wildcard_selects_across_array_slots() {
    // The fragile, layout-pinned form: code lives in entry[1], so entry[0] misses.
    assert_eq!(
        rs(&rule(
            "exact0",
            r#"{"path":"extraction.entries[0].qr.codes[0].data","content":"http"}"#
        ))
        .scan(&doc())
        .len(),
        0,
        "exact index [0] pins to the wrong entry"
    );
    // The portable form: [*] finds the URL wherever it landed.
    assert_eq!(
        rs(&rule(
            "glob",
            r#"{"path":"extraction.entries[*].qr.codes[*].data","content":"http"}"#
        ))
        .scan(&doc())
        .len(),
        1,
        "[*] selects across entries/codes and finds the URL"
    );
}

#[test]
fn wildcard_mixes_with_literal_index() {
    // Wildcard entry, literal code slot [0].
    assert_eq!(
        rs(&rule(
            "mixed",
            r#"{"path":"extraction.entries[*].qr.codes[0].data","content":"http"}"#
        ))
        .scan(&doc())
        .len(),
        1
    );
}

#[test]
fn quantifiers_over_the_wildcard_set() {
    let any = r#"{"path":"extraction.entries[*].text","content":"a"}"#; // alpha,beta?,gamma
    let all = r#"{"path":"extraction.entries[*].text","content":"a","quantify":"all"}"#;
    let none = r#"{"path":"extraction.entries[*].text","content":"zzz","quantify":"none"}"#;
    let two = r#"{"path":"extraction.entries[*].text","content":"a","quantify":"count>=2"}"#;

    // "a" ∈ {alpha, beta, gamma} → any fires.
    assert_eq!(rs(&rule("any", any)).scan(&doc()).len(), 1);
    // every entry text contains "a" → all fires.
    assert_eq!(rs(&rule("all", all)).scan(&doc()).len(), 1);
    // no entry text contains "zzz" → none fires.
    assert_eq!(rs(&rule("none", none)).scan(&doc()).len(), 1);
    // at least 2 contain "a" → count>=2 fires.
    assert_eq!(rs(&rule("two", two)).scan(&doc()).len(), 1);
}

#[test]
fn all_quantifier_fails_when_one_misses() {
    // "be" ∈ beta only → all (of 3) must NOT fire.
    let all_partial = r#"{"path":"extraction.entries[*].text","content":"be","quantify":"all"}"#;
    assert_eq!(rs(&rule("allp", all_partial)).scan(&doc()).len(), 0);
}

#[test]
fn wildcard_free_path_is_still_exact() {
    // No `[*]` → unchanged exact-equality semantics (regression guard).
    let d = doc();
    assert_eq!(
        d.select(&Selector::Path(
            "extraction.entries[1].qr.codes[0].data".into()
        ))
        .len(),
        1
    );
    assert_eq!(
        d.select(&Selector::Path("extraction.entries[1].qr.codes".into()))
            .len(),
        0,
        "a non-leaf / partial path matches no leaf node"
    );
}

#[test]
fn select_counts_match_the_layout() {
    let d = doc();
    // 3 entries, each with a `text` leaf.
    assert_eq!(
        d.select(&Selector::Path("extraction.entries[*].text".into()))
            .len(),
        3
    );
    // Only 2 entries actually carry a code leaf (entry[0].codes is empty).
    assert_eq!(
        d.select(&Selector::Path(
            "extraction.entries[*].qr.codes[*].data".into()
        ))
        .len(),
        2
    );
}
