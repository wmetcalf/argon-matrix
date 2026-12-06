//! A `quantify:"none"` predicate matches when its content is ABSENT, so its atom
//! must never be chosen as a Stage-1 presence anchor — in-process too. This is the
//! in-process counterpart of tests/store_pushdown.rs::quant_none_predicate_is_not_
//! anchored. The latent bug surfaces when `fast_pattern` would pick the none-
//! predicate (its atom is the rarest), seeding the prefilter on a byte string that
//! a TRUE match never contains.

use argon_matrix::{parse_ruleset, Document, RuleSet};

#[test]
fn quant_none_with_rarest_atom_still_fires_in_process() {
    // `a` has a short common atom; `b` (quant none) has the RAREST atom, so the
    // old fast_pattern would have anchored on `b` and dropped the match.
    let rs = RuleSet::compile(
        parse_ruleset(
            r#"[{"id":"qn","name":"n","category":"c","severity":50,
            "strings":{"a":{"buffer":"*","content":"ab"},
                       "b":{"buffer":"*","content":"RAREMARKER_XYZ","quantify":"none"}},
            "condition":"a and b"}]"#,
        )
        .unwrap(),
    )
    .unwrap();

    // "ab" present, "RAREMARKER_XYZ" absent → a matches, none-of-b holds → fires.
    let hit = Document::from_bytes("d", b"ab and nothing rare here".to_vec());
    assert_eq!(rs.scan(&hit).len(), 1, "must fire: a present, b absent");

    // The none-marker present → b fails → no detection (sanity).
    let miss = Document::from_bytes("d", b"ab and RAREMARKER_XYZ".to_vec());
    assert_eq!(
        rs.scan(&miss).len(),
        0,
        "must not fire when the none-marker is present"
    );
}
