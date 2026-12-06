//! Built-in per-rule performance profiling (`scan_profiled` / `Profile`).

use argon_matrix::{parse_ruleset, Document, RuleSet};

fn d(b: &[u8]) -> Document {
    Document::from_bytes("f", b.to_vec())
}

// Per-rule candidate/detection counters accumulate across a corpus, and rows()
// sorts slowest-first.
#[test]
fn profile_counts_candidates_and_detections() {
    let rs = RuleSet::compile(
        parse_ruleset(
            r#"[
        {"id":"hot","name":"n","category":"c","severity":10,
         "strings":{"m":{"buffer":"*","content":"common"}},"condition":"m"},
        {"id":"cold","name":"n","category":"c","severity":10,
         "strings":{"m":{"buffer":"*","content":"zzz_rare_zzz"}},"condition":"m"}
    ]"#,
        )
        .unwrap(),
    )
    .unwrap();

    let mut prof = rs.profile();
    let mut scratch = rs.scratch();
    for doc in ["common a", "common b", "common c", "zzz_rare_zzz here"] {
        rs.scan_profiled(&d(doc.as_bytes()), &mut scratch, &mut prof);
    }

    let rows = prof.rows(&rs);
    let hot = rows.iter().find(|r| r.rule_id == "hot").unwrap();
    let cold = rows.iter().find(|r| r.rule_id == "cold").unwrap();
    // "hot" was a Stage-1 candidate on the 3 docs containing its atom; "cold" on 1.
    assert_eq!(hot.candidates, 3);
    assert_eq!(hot.detections, 3);
    assert_eq!(cold.candidates, 1);
    assert_eq!(cold.detections, 1);
    // rows() is sorted by cumulative Stage-2 time, slowest first.
    assert!(rows.windows(2).all(|w| w[0].eval_nanos >= w[1].eval_nanos));
}

// Profiled scanning returns exactly the same detections as the plain path.
#[test]
fn profiled_scan_matches_plain() {
    let rs = RuleSet::compile(
        parse_ruleset(
            r#"[{"id":"x","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*","content":"evil"}},"condition":"m"}]"#,
        )
        .unwrap(),
    )
    .unwrap();
    let doc = d(b"this is evil content");
    let plain = rs.scan(&doc);
    let mut prof = rs.profile();
    let mut scratch = rs.scratch();
    let profiled = rs.scan_profiled(&doc, &mut scratch, &mut prof);
    assert_eq!(plain, profiled);
    assert_eq!(
        prof.rows(&rs)
            .iter()
            .find(|r| r.rule_id == "x")
            .unwrap()
            .detections,
        1
    );
}
