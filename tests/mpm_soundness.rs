//! Stage-1 candidacy soundness guardrails — the exact counterexamples that prove
//! a naive `LeftmostFirst + find_iter` fast path would be UNSOUND (it drops a
//! rule whose atom is a duplicate of, contained in, or merely overlapping another
//! atom). argon-matrix uses a `LeftmostFirst` *existence gate* + `Standard`/overlapping
//! *enumeration*, which must flag ALL of these. If any future refactor switches
//! enumeration to non-overlapping leftmost, these fail.

use argon_matrix::{parse_ruleset, Document, RuleSet};

fn rs(json: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(json).unwrap()).unwrap()
}
fn d(b: &[u8]) -> Document {
    Document::from_bytes("f", b.to_vec())
}

// Non-containment overlap: ['ab','bc','cd'] on "abcd". find_iter would yield only
// ab,cd and drop bc; all three rules must fire.
#[test]
fn non_containment_overlap_all_fire() {
    let e = rs(r#"[
        {"id":"ab","name":"n","category":"c","severity":10,"strings":{"m":{"buffer":"*","content":"ab"}},"condition":"m"},
        {"id":"bc","name":"n","category":"c","severity":10,"strings":{"m":{"buffer":"*","content":"bc"}},"condition":"m"},
        {"id":"cd","name":"n","category":"c","severity":10,"strings":{"m":{"buffer":"*","content":"cd"}},"condition":"m"}
    ]"#);
    let hits: Vec<_> = e
        .scan(&d(b"abcd"))
        .iter()
        .map(|x| x.rule_id.clone())
        .collect();
    for id in ["ab", "bc", "cd"] {
        assert!(
            hits.contains(&id.to_string()),
            "rule {id} dropped (hits={hits:?})"
        );
    }
}

// Self-overlap: ['aba','bab'] on "abab" — bab@1 overlaps the consumed aba@0.
#[test]
fn self_overlap_both_fire() {
    let e = rs(r#"[
        {"id":"aba","name":"n","category":"c","severity":10,"strings":{"m":{"buffer":"*","content":"aba"}},"condition":"m"},
        {"id":"bab","name":"n","category":"c","severity":10,"strings":{"m":{"buffer":"*","content":"bab"}},"condition":"m"}
    ]"#);
    let hits: Vec<_> = e
        .scan(&d(b"abab"))
        .iter()
        .map(|x| x.rule_id.clone())
        .collect();
    assert!(
        hits.contains(&"aba".to_string()) && hits.contains(&"bab".to_string()),
        "hits={hits:?}"
    );
}

// Duplicate atom across two rules: both must fire (LeftmostFirst collapses dup
// pattern ids to one — the Standard/overlapping enumerator must report both).
#[test]
fn duplicate_atom_both_fire() {
    let e = rs(r#"[
        {"id":"mz1","name":"n","category":"c","severity":10,"strings":{"m":{"buffer":"*","content":"MZ"}},"condition":"m"},
        {"id":"mz2","name":"n","category":"c","severity":10,"strings":{"m":{"buffer":"*","content":"MZ"}},"condition":"m"}
    ]"#);
    let hits: Vec<_> = e
        .scan(&d(b"...MZ..."))
        .iter()
        .map(|x| x.rule_id.clone())
        .collect();
    assert!(
        hits.contains(&"mz1".to_string()) && hits.contains(&"mz2".to_string()),
        "hits={hits:?}"
    );
}

// Containment: ['ab','abc'] on "abc" — ab is contained in abc; both fire.
#[test]
fn containment_both_fire() {
    let e = rs(r#"[
        {"id":"ab","name":"n","category":"c","severity":10,"strings":{"m":{"buffer":"*","content":"ab"}},"condition":"m"},
        {"id":"abc","name":"n","category":"c","severity":10,"strings":{"m":{"buffer":"*","content":"abc"}},"condition":"m"}
    ]"#);
    let hits: Vec<_> = e
        .scan(&d(b"xabc"))
        .iter()
        .map(|x| x.rule_id.clone())
        .collect();
    assert!(
        hits.contains(&"ab".to_string()) && hits.contains(&"abc".to_string()),
        "hits={hits:?}"
    );
}

// Every MpmStrategy (Full / Gate / Windowed) must produce identical detections on
// each counterexample — the strategy is a perf knob, never a correctness change.
#[test]
fn all_strategies_agree_on_counterexamples() {
    let cases: &[(&str, &[u8], &[&str])] = &[
        (
            r#"[
            {"id":"ab","name":"n","category":"c","severity":10,"strings":{"m":{"buffer":"*","content":"ab"}},"condition":"m"},
            {"id":"bc","name":"n","category":"c","severity":10,"strings":{"m":{"buffer":"*","content":"bc"}},"condition":"m"},
            {"id":"cd","name":"n","category":"c","severity":10,"strings":{"m":{"buffer":"*","content":"cd"}},"condition":"m"}
        ]"#,
            b"abcd",
            &["ab", "bc", "cd"],
        ),
        (
            r#"[
            {"id":"aba","name":"n","category":"c","severity":10,"strings":{"m":{"buffer":"*","content":"aba"}},"condition":"m"},
            {"id":"bab","name":"n","category":"c","severity":10,"strings":{"m":{"buffer":"*","content":"bab"}},"condition":"m"}
        ]"#,
            b"abab",
            &["aba", "bab"],
        ),
        (
            r#"[
            {"id":"mz1","name":"n","category":"c","severity":10,"strings":{"m":{"buffer":"*","content":"MZ"}},"condition":"m"},
            {"id":"mz2","name":"n","category":"c","severity":10,"strings":{"m":{"buffer":"*","content":"MZ"}},"condition":"m"}
        ]"#,
            b"...MZ...",
            &["mz1", "mz2"],
        ),
        (
            r#"[
            {"id":"ab","name":"n","category":"c","severity":10,"strings":{"m":{"buffer":"*","content":"ab"}},"condition":"m"},
            {"id":"abc","name":"n","category":"c","severity":10,"strings":{"m":{"buffer":"*","content":"abc"}},"condition":"m"}
        ]"#,
            b"xabc",
            &["ab", "abc"],
        ),
    ];
    let strategies = [
        argon_matrix::MpmStrategy::Full,
        argon_matrix::MpmStrategy::Gate,
        argon_matrix::MpmStrategy::Windowed,
    ];
    for (json, buf, expected) in cases {
        let rules = parse_ruleset(json).unwrap();
        let mut sets = Vec::new();
        for strat in strategies {
            let cfg = argon_matrix::Config {
                mpm_strategy: strat,
                ..Default::default()
            };
            let e = RuleSet::compile_with(rules.clone(), &cfg).unwrap();
            let mut hits: Vec<String> = e.scan(&d(buf)).iter().map(|x| x.rule_id.clone()).collect();
            hits.sort();
            for id in *expected {
                assert!(
                    hits.contains(&id.to_string()),
                    "{strat:?} dropped {id} (buf={:?} hits={hits:?})",
                    String::from_utf8_lossy(buf)
                );
            }
            sets.push(hits);
        }
        assert!(
            sets.windows(2).all(|w| w[0] == w[1]),
            "strategies disagree: {sets:?}"
        );
    }
}
