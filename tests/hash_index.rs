//! Stage-1 perceptual-hash prefilter (BK-tree) — item 3.
//!
//! These exercise the index through `scan()`: multiple references sharing a tree
//! (branching/pruning correctness), distinct shapes landing in separate trees
//! (square sizes + colorhash), and the literal-anchor-preferred mixing rule.

use argon_matrix::{parse_ruleset, Document, RuleSet};

fn rs(json: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(json).unwrap()).unwrap()
}

fn doc_phash(hex: &str) -> Document {
    Document::from_json(&serde_json::json!({ "pages": [ { "phash": hex } ] }))
}

// Two 8x8 references in ONE rule set → they share a single BK-tree. Each must
// fire only for a query near its own reference (the tree must route correctly).
#[test]
fn two_references_same_shape_route_independently() {
    let r = r#"[
      {"id":"a","name":"A","category":"c","severity":50,
       "strings":{"h":{"buffer":"phash","hamming":"f0f0f0f0f0f0f0f0","max_distance":4}},
       "condition":"h"},
      {"id":"b","name":"B","category":"c","severity":50,
       "strings":{"h":{"buffer":"phash","hamming":"0f0f0f0f0f0f0f0f","max_distance":4}},
       "condition":"h"}
    ]"#;
    let engine = rs(r);
    // 1 bit from A's reference, 63 from B's.
    let near_a = engine.scan(&doc_phash("f0f0f0f0f0f0f0f1"));
    assert_eq!(near_a.len(), 1);
    assert_eq!(near_a[0].rule_id, "a");
    // 1 bit from B's reference, 63 from A's.
    let near_b = engine.scan(&doc_phash("0f0f0f0f0f0f0f0e"));
    assert_eq!(near_b.len(), 1);
    assert_eq!(near_b[0].rule_id, "b");
    // Far from both.
    assert!(engine.scan(&doc_phash("aaaaaaaaaaaaaaaa")).is_empty());
}

// Different square sizes (8x8 vs 4x4) are incompatible shapes → separate trees.
// A query of one size must never match a rule of the other size.
#[test]
fn distinct_square_sizes_do_not_cross_match() {
    let r = r#"[
      {"id":"big","name":"B","category":"c","severity":50,
       "strings":{"h":{"buffer":"phash","hamming":"0000000000000000","max_distance":2}},
       "condition":"h"},
      {"id":"small","name":"S","category":"c","severity":50,
       "strings":{"h":{"buffer":"phash","hamming":"0000","max_distance":2}},
       "condition":"h"}
    ]"#;
    let engine = rs(r);
    // 4x4 zero hash → matches only the small rule.
    let small = engine.scan(&doc_phash("0000"));
    assert_eq!(small.len(), 1);
    assert_eq!(small[0].rule_id, "small");
    // 8x8 zero hash → matches only the big rule.
    let big = engine.scan(&doc_phash("0000000000000000"));
    assert_eq!(big.len(), 1);
    assert_eq!(big[0].rule_id, "big");
}

// A colorhash (flat, 14xbinbits) rule lives in its own tree alongside a square
// rule; both fire for their own shapes. binbits=4 → 56 bits → 14 hex chars.
#[test]
fn colorhash_and_square_coexist() {
    let r = r#"[
      {"id":"sq","name":"sq","category":"c","severity":50,
       "strings":{"h":{"buffer":"phash","hamming":"f0f0f0f0f0f0f0f0","max_distance":4}},
       "condition":"h"},
      {"id":"ch","name":"ch","category":"c","severity":50,
       "strings":{"h":{"buffer":"chash","hamming":"00000000000000","max_distance":4,"binbits":4}},
       "condition":"h"}
    ]"#;
    let engine = rs(r);
    // square phash near the square ref.
    let doc_sq = Document::from_json(&serde_json::json!({ "phash": "f0f0f0f0f0f0f0f1" }));
    let hits = engine.scan(&doc_sq);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].rule_id, "sq");
    // colorhash near the colorhash ref (1 bit).
    let doc_ch = Document::from_json(&serde_json::json!({ "chash": "00000000000001" }));
    let hits = engine.scan(&doc_ch);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].rule_id, "ch");
    // colorhash far from the ref → no match.
    let doc_far = Document::from_json(&serde_json::json!({ "chash": "ffffffffffffff" }));
    assert!(engine.scan(&doc_far).is_empty());
}

// hamming AND a literal: the literal is the (tighter) anchor, the hamming
// confirms. A near image with the WRONG label must NOT fire.
#[test]
fn hamming_with_literal_anchor() {
    let r = r#"[{
      "id":"branded","name":"branded","category":"c","severity":80,
      "strings":{
        "img":{"buffer":"phash","hamming":"f0f0f0f0f0f0f0f0","max_distance":4},
        "label":{"buffer":"ocr","content":"ACME BANK"}
      },
      "condition":"img and label"
    }]"#;
    let engine = rs(r);
    // near image + matching label → fire.
    let hit = Document::from_json(&serde_json::json!({
        "phash": "f0f0f0f0f0f0f0f1", "ocr": "Welcome to ACME BANK login"
    }));
    assert_eq!(engine.scan(&hit).len(), 1);
    // near image but no label → no fire.
    let no_label = Document::from_json(&serde_json::json!({
        "phash": "f0f0f0f0f0f0f0f1", "ocr": "some other site"
    }));
    assert!(engine.scan(&no_label).is_empty());
    // label but far image → no fire.
    let far_img = Document::from_json(&serde_json::json!({
        "phash": "0f0f0f0f0f0f0f0f", "ocr": "ACME BANK"
    }));
    assert!(engine.scan(&far_img).is_empty());
}
