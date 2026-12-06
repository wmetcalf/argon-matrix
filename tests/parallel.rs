//! `scan_many` (rayon) parallel bulk scanning — requires `--features parallel`.
#![cfg(feature = "parallel")]

use argon_matrix::{parse_ruleset, Document, RuleSet};

#[test]
fn scan_many_matches_serial_in_order() {
    let rules = r#"[
        {"id":"r:evil","name":"n","category":"c","severity":50,
         "strings":{"s":{"buffer":"*","content":"evil"}},"condition":"s"},
        {"id":"r:mz","name":"n","category":"c","severity":50,
         "strings":{"m":{"buffer":"*","hex":"4D 5A"}},"condition":"m and uint16(0) == 0x5A4D"}
    ]"#;
    let rs = RuleSet::compile(parse_ruleset(rules).unwrap()).unwrap();

    // A mixed corpus, some matching each rule, some clean.
    let docs: Vec<Document> = (0..500)
        .map(|i| match i % 4 {
            0 => Document::from_bytes("f", b"this is evil".to_vec()),
            1 => Document::from_bytes("f", vec![0x4d, 0x5a, 0x90, 0x00]),
            2 => Document::from_bytes("f", b"nothing here".to_vec()),
            _ => Document::from_bytes("f", b"evil MZ but text".to_vec()),
        })
        .collect();

    let parallel = rs.scan_many(&docs);
    assert_eq!(parallel.len(), docs.len());

    // Identical to scanning each serially, in the same order.
    for (i, doc) in docs.iter().enumerate() {
        let serial: Vec<String> = rs.scan(doc).into_iter().map(|d| d.rule_id).collect();
        let par: Vec<String> = parallel[i].iter().map(|d| d.rule_id.clone()).collect();
        assert_eq!(par, serial, "doc {i} parallel != serial");
    }

    // Sanity: the corpus produced real detections.
    let hits: usize = parallel.iter().filter(|d| !d.is_empty()).count();
    assert!(hits > 300, "expected most docs to match, got {hits}");
}
