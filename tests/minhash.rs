//! MinHash set-similarity predicate (the MCRIT-style primitive) end-to-end via the DSL.
//! A rule carries a reference MinHash signature + `min_similarity`; a document node
//! carries a hex signature (produced upstream — here by argon's own shingler); the
//! rule fires when the estimated Jaccard is >= the threshold.

use argon_matrix::{minhash, Document, RuleSet};

fn rule(sig_hex: &str, min_sim: f64) -> String {
    format!(
        r#"[{{"id":"sim","name":"code lookalike","category":"similarity","severity":60,
           "strings":{{"m":{{"buffer":"sig","minhash":"{sig_hex}","min_similarity":{min_sim}}}}},
           "condition":"m"}}]"#
    )
}

fn doc_with_sig(hex: &str) -> Document {
    Document::from_json(&serde_json::json!({ "sig": hex }))
}

#[test]
fn minhash_predicate_matches_similar_rejects_different() {
    let base = b"the quick brown fox jumps over the lazy dog and then runs away very quickly";
    let near = b"the quick brown fox jumps over the lazy dog and then walks away very slowly";
    let far = b"entirely unrelated bytes sharing essentially no ngram shingles at all here!!";

    let reference = minhash::to_hex(&minhash::signature(base, 128, 4));
    let rs = RuleSet::from_json(&rule(&reference, 0.5)).unwrap();

    // exact copy → similarity 1.0 → fires
    assert_eq!(rs.scan(&doc_with_sig(&reference)).len(), 1);
    // near-duplicate → high similarity → fires
    let near_sig = minhash::to_hex(&minhash::signature(near, 128, 4));
    assert_eq!(
        rs.scan(&doc_with_sig(&near_sig)).len(),
        1,
        "near-dup should fire"
    );
    // unrelated → low similarity → does not fire
    let far_sig = minhash::to_hex(&minhash::signature(far, 128, 4));
    assert!(
        rs.scan(&doc_with_sig(&far_sig)).is_empty(),
        "unrelated must not fire"
    );
}

#[test]
fn minhash_threshold_is_honored() {
    let base = b"aaaa bbbb cccc dddd eeee ffff gggg hhhh iiii jjjj kkkk llll mmmm nnnn";
    let near = b"aaaa bbbb cccc dddd eeee ffff gggg hhhh iiii jjjj kkkk llll mmmm XXXX";
    let reference = minhash::to_hex(&minhash::signature(base, 128, 4));
    let near_sig = minhash::to_hex(&minhash::signature(near, 128, 4));

    // a high bar rejects the near-dup; a modest bar accepts it.
    let strict = RuleSet::from_json(&rule(&reference, 0.99)).unwrap();
    let loose = RuleSet::from_json(&rule(&reference, 0.6)).unwrap();
    assert!(
        strict.scan(&doc_with_sig(&near_sig)).is_empty(),
        "0.99 bar rejects the near-dup"
    );
    assert_eq!(
        loose.scan(&doc_with_sig(&near_sig)).len(),
        1,
        "0.6 bar accepts it"
    );
}

#[test]
fn bad_signature_rejected_at_compile_and_scan() {
    // A malformed reference is a compile error.
    assert!(RuleSet::from_json(&rule("nothex", 0.7)).is_err());
    // A node whose value isn't a valid signature simply doesn't match (Stage-2 only).
    let reference = minhash::to_hex(&minhash::signature(b"some content here to hash", 64, 4));
    let rs = RuleSet::from_json(&rule(&reference, 0.5)).unwrap();
    assert!(rs.scan(&doc_with_sig("not a signature")).is_empty());
}
