//! Field-aware prefilter IR (`Rule::prefilter_ir`) — store-pushdown T1–T3.

use argon_matrix::{parse_ruleset, AnchorLiteral, RulePrefilterIr, Selector};

fn rule(json: &str) -> argon_matrix::Rule {
    parse_ruleset(json).unwrap().pop().unwrap()
}

// All literal anchors across a clause's per-predicate groups.
fn clause_literals(ir: &RulePrefilterIr, clause: usize) -> Vec<&AnchorLiteral> {
    ir.clauses[clause]
        .groups
        .iter()
        .flat_map(|g| g.literals.iter())
        .collect()
}

// The IR keeps the (selector, literal) pairing that prefilter_anchors flattens away.
#[test]
fn preserves_selector_and_bytes() {
    let r = rule(
        r#"[{"id":"x","name":"n","category":"c","severity":50,
        "strings":{"a":{"buffer":"command_line","content":"powershell"},
                   "b":{"buffer":"command_line","content":"-enc"}},
        "condition":"a and b"}]"#,
    );
    let ir = r.prefilter_ir().expect("pushable");
    assert_eq!(ir.clauses.len(), 1);
    // `a and b` → one clause with two groups (one per predicate), AND-ed.
    assert_eq!(ir.clauses[0].groups.len(), 2);
    let lits = clause_literals(&ir, 0);
    assert_eq!(lits.len(), 2);
    assert!(lits
        .iter()
        .all(|l| l.field == Selector::Name("command_line".into())));
    let bytes: Vec<&[u8]> = lits.iter().map(|l| l.bytes.as_slice()).collect();
    assert!(bytes.contains(&b"powershell".as_slice()));
    assert!(bytes.contains(&b"-enc".as_slice()));
}

// A clause whose only anchor is non-literal (nocase content) is un-pushable.
#[test]
fn nocase_only_is_unpushable() {
    let r = rule(
        r#"[{"id":"x","name":"n","category":"c","severity":50,
        "strings":{"a":{"buffer":"*","content":"powershell","nocase":true}},"condition":"a"}]"#,
    );
    assert!(r.prefilter_ir().is_none());
}

// byte_test contributes no atom → un-pushable.
#[test]
fn byte_test_only_is_unpushable() {
    let r = rule(
        r#"[{"id":"x","name":"n","category":"c","severity":50,
        "strings":{"a":{"buffer":"*","byte_test":{"bytes":2,"op":"=","value":"0x4d5a","offset":0}}},
        "condition":"a"}]"#,
    );
    assert!(r.prefilter_ir().is_none());
}

// A hamming predicate pushes as a hash anchor (not a literal).
#[test]
fn hamming_only_pushes_as_hash_anchor() {
    let r = rule(
        r#"[{"id":"x","name":"n","category":"c","severity":50,
        "strings":{"h":{"buffer":"phash","hamming":"f0f0f0f0f0f0f0f0","max_distance":4}},
        "condition":"h"}]"#,
    );
    let ir = r.prefilter_ir().expect("hamming is a hash anchor");
    assert_eq!(ir.clauses.len(), 1);
    assert!(clause_literals(&ir, 0).is_empty());
    let hashes: usize = ir.clauses[0].groups.iter().map(|g| g.hashes.len()).sum();
    assert_eq!(hashes, 1);
}

// A negated predicate must never contribute an anchor (it would drop true matches).
#[test]
fn negation_never_anchors() {
    let r = rule(
        r#"[{"id":"x","name":"n","category":"c","severity":50,
        "strings":{"a":{"buffer":"*","content":"evil"},
                   "b":{"buffer":"*","content":"allowlisted"}},
        "condition":"a and not b"}]"#,
    );
    let ir = r.prefilter_ir().expect("pushable via a");
    let all: Vec<Vec<u8>> = ir
        .clauses
        .iter()
        .flat_map(|c| c.groups.iter())
        .flat_map(|g| g.literals.iter().map(|l| l.bytes.clone()))
        .collect();
    assert!(all.iter().any(|b| b == b"evil"));
    assert!(
        !all.iter().any(|b| b == b"allowlisted"),
        "negated literal must not anchor"
    );
}

// An exists predicate pushes as a presence (exists) anchor.
#[test]
fn exists_pushes_as_exists_anchor() {
    let r = rule(
        r#"[{"id":"x","name":"n","category":"c","severity":50,
        "strings":{"e":{"buffer":"signature","exists":true}},"condition":"e"}]"#,
    );
    let ir = r.prefilter_ir().expect("exists is an anchor");
    let exists: Vec<&Selector> = ir.clauses[0]
        .groups
        .iter()
        .flat_map(|g| g.exists.iter())
        .collect();
    assert_eq!(exists, vec![&Selector::Name("signature".into())]);
}
