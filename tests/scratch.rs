//! Reusable scan scratch (`scan_with` / `ScanScratch`) — general-lib G5.
//! The contract: reusing one scratch across a stream of documents yields exactly
//! the detections that fresh-per-document `scan()` would (no state leak).

use argon_matrix::{Detection, Document, RuleSet};

fn keys(v: Vec<Detection>) -> Vec<String> {
    let mut k: Vec<String> = v
        .into_iter()
        .map(|d| format!("{}|{:?}", d.rule_id, d.evidence))
        .collect();
    k.sort();
    k
}

const RULES: &str = r#"[
  {"id":"a","name":"n","category":"c","severity":10,
   "strings":{"m":{"buffer":"*","content":"evil"}},"condition":"m"},
  {"id":"b","name":"n","category":"c","severity":10,
   "strings":{"m":{"buffer":"*","content":"malware"}},"condition":"m"},
  {"id":"c","name":"n","category":"c","severity":10,
   "strings":{"m":{"buffer":"*","content":"phish"}},"condition":"m"}
]"#;

#[test]
fn scan_with_matches_scan_across_a_stream() {
    let rs = RuleSet::compile(argon_matrix::parse_ruleset(RULES).unwrap()).unwrap();
    let docs = [
        "this is evil",       // a
        "malware here",       // b
        "nothing to see",     // none (would leak if scratch not cleared)
        "evil malware phish", // a,b,c
        "benign again",       // none
    ];
    let mut scratch = rs.scratch();
    for text in docs {
        let doc = Document::from_bytes("f", text.as_bytes().to_vec());
        let fresh = keys(rs.scan(&doc));
        let reused = keys(rs.scan_with(&doc, &mut scratch));
        assert_eq!(fresh, reused, "mismatch on {text:?}");
    }
}

// Same equivalence with many rules (exercises the bitset resize/clear at scale).
#[test]
fn scan_with_equivalence_many_rules() {
    let mut rules = String::from("[");
    for i in 0..200 {
        if i > 0 {
            rules.push(',');
        }
        rules.push_str(&format!(
            r#"{{"id":"r{i}","name":"n","category":"c","severity":10,"strings":{{"m":{{"buffer":"*","content":"sig{i:03}!"}}}},"condition":"m"}}"#
        ));
    }
    rules.push(']');
    let rs = RuleSet::from_json(&rules).unwrap();
    let mut scratch = rs.scratch();
    for i in [5, 199, 0, 123, 7] {
        let doc = Document::from_bytes("f", format!("x sig{i:03}! y").into_bytes());
        assert_eq!(keys(rs.scan(&doc)), keys(rs.scan_with(&doc, &mut scratch)));
    }
    // a doc that hits nothing, right after hits — proves no candidacy leak.
    let none = Document::from_bytes("f", b"completely benign".to_vec());
    assert!(rs.scan_with(&none, &mut scratch).is_empty());
}
