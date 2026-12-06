//! TLSH fuzzy-hash predicate end-to-end via the DSL: a `tlsh` rule matches a node
//! whose stored TLSH hash is within `max_distance` of the reference.

use argon_matrix::{tlsh, Document, RuleSet};

fn buf(seed: u8, flip: usize) -> Vec<u8> {
    let mut v: Vec<u8> = (0..2048u32)
        .map(|i| (i as u8).wrapping_mul(37).wrapping_add(seed))
        .collect();
    let n = v.len();
    for i in 0..flip {
        v[(i * 7) % n] ^= 0xa5;
    }
    v
}

fn rule(ref_hex: &str, max: usize) -> String {
    format!(
        r#"[{{"id":"sim","name":"fuzzy lookalike","category":"malware","severity":60,
           "strings":{{"m":{{"buffer":"h","tlsh":"{ref_hex}","max_distance":{max}}}}},
           "condition":"m"}}]"#
    )
}

fn doc(hash_hex: &str) -> Document {
    Document::from_json(&serde_json::json!({ "h": hash_hex }))
}

#[test]
fn tlsh_predicate_matches_near_rejects_far() {
    let reference = tlsh::hash(&buf(0, 0)).expect("reference hash");
    let near = tlsh::hash(&buf(0, 20)).expect("near hash");
    let far = tlsh::hash(&buf(123, 900)).expect("far hash");

    let rs = RuleSet::from_json(&rule(&reference, 60)).unwrap();
    // identical → distance 0 → matches
    assert_eq!(rs.scan(&doc(&reference)).len(), 1);
    // a near-duplicate → within a modest distance → matches
    assert_eq!(rs.scan(&doc(&near)).len(), 1, "near-dup should match");
    // a very different artifact → beyond the threshold → does not match
    let strict = RuleSet::from_json(&rule(&reference, 60)).unwrap();
    assert!(
        strict.scan(&doc(&far)).is_empty(),
        "far artifact must not match"
    );
}

#[test]
fn bad_reference_and_bad_node_handled() {
    // Malformed reference hash → compile error.
    assert!(RuleSet::from_json(&rule("not-a-tlsh", 50)).is_err());
    // A node value that isn't a TLSH hash simply doesn't match (Stage-2 only).
    let reference = tlsh::hash(&buf(0, 0)).unwrap();
    let rs = RuleSet::from_json(&rule(&reference, 50)).unwrap();
    assert!(rs.scan(&doc("garbage")).is_empty());
}
