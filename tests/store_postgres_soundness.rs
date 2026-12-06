//! Postgres-pushdown soundness regressions — store-pushdown T8.
//! (A1 negation→no-term and A3 base64→encoded are covered in store_postgres_emit.rs.)
#![cfg(feature = "store")]

use argon_matrix::{
    parse_ruleset, Detection, Document, FieldMapping, MemoryCorpusBackend, PostgresEmitter, Rule,
    RuleSet, StoreScanner,
};

fn rule(json: &str) -> Rule {
    parse_ruleset(json).unwrap().pop().unwrap()
}

fn keys(v: Vec<Detection>) -> Vec<String> {
    let mut ks: Vec<String> = v
        .into_iter()
        .map(|d| format!("{}|{:?}", d.rule_id, d.evidence))
        .collect();
    ks.sort();
    ks
}

const SAME_GROUP: &str = r#"[{
  "id":"sg","name":"n","category":"c","severity":80,
  "strings":{"o":{"buffer":"ocr","content":"verify"},"k":{"buffer":"kind","content":"login"}},
  "same":[{"as":"e","container":"entries","of":["o","k"]}],
  "condition":"e"
}]"#;

// A4 (emitter): a same-group rule pushes only the bound members' INDEPENDENT
// presence terms (AND-ed, since both members are required) — no cross-instance /
// co-occurrence constraint lives in SQL (that stays a Stage-2 check).
#[test]
fn same_group_emits_independent_presence_only() {
    let mapping = FieldMapping::identity("doc_text")
        .map_name("ocr", ["ocr"])
        .map_name("kind", ["kind"]);
    let e = PostgresEmitter::new(mapping);
    let w = e
        .where_clause(&rule(SAME_GROUP).prefilter_ir().unwrap())
        .unwrap();
    assert_eq!(
        w,
        r#"(jsonb_path_exists(doc, '$."ocr" ? (@ like_regex "verify")') AND jsonb_path_exists(doc, '$."kind" ? (@ like_regex "login")'))"#
    );
    // nothing about the container / co-occurrence is expressed in the query.
    assert!(!w.contains("entries"));
}

// A4 (end-to-end): the store over-selects a cross-instance doc, but Stage 2's
// same-object binding rejects it — equal to a full scan (same-object is Stage-2
// only; the store never enforces co-occurrence).
#[test]
fn same_group_cross_instance_rejected_end_to_end() {
    let corpus = vec![
        // members in DIFFERENT entries — over-selected, must NOT detect.
        (
            "cross".to_string(),
            Document::from_json(&serde_json::json!(
                {"entries":[{"ocr":"please verify"},{"kind":"login"}]})),
        ),
        // members in ONE entry — must detect.
        (
            "same".to_string(),
            Document::from_json(&serde_json::json!(
                {"entries":[{"ocr":"please verify","kind":"login"}]})),
        ),
        (
            "none".to_string(),
            Document::from_json(&serde_json::json!({"entries":[{"ocr":"nothing"}]})),
        ),
    ];
    let mut backend = MemoryCorpusBackend::new();
    for (id, d) in &corpus {
        backend.insert(id.clone(), d.clone());
    }
    let store = StoreScanner::new(RuleSet::compile(parse_ruleset(SAME_GROUP).unwrap()).unwrap());
    let got = store.scan(&backend);

    // exactly one detection, on the same-instance doc.
    assert_eq!(
        got.len(),
        1,
        "only the same-instance doc should fire, got {got:?}"
    );
    assert!(got[0].evidence.iter().any(|p| p.contains("entries[0]")));

    // parity with a full in-memory scan.
    let rs2 = RuleSet::compile(parse_ruleset(SAME_GROUP).unwrap()).unwrap();
    let full: Vec<Detection> = corpus.iter().flat_map(|(_, d)| rs2.scan(d)).collect();
    assert_eq!(keys(got), keys(full));
}

// A8: only `Matcher::atoms()` literals are pushed — the emitter never invents one.
// A regex whose "evil" is not a required prefix yields no atom (and "\d{3}" none),
// so such rules are un-pushable rather than narrowed on a fabricated literal.
#[test]
fn regex_without_required_literal_is_unpushable() {
    // "evil" is buried behind .* — not a required prefix → no atom.
    assert!(
        rule(
            r#"[{"id":"x","name":"n","category":"c","severity":50,
            "strings":{"m":{"buffer":"*","re":".*evil.*"}},"condition":"m"}]"#
        )
        .prefilter_ir()
        .is_none(),
        "inner (non-prefix) literal must NOT be invented as an anchor"
    );
    // a purely structural pattern has no literal at all.
    assert!(rule(
        r#"[{"id":"x","name":"n","category":"c","severity":50,
            "strings":{"m":{"buffer":"*","re":"\\d{3}"}},"condition":"m"}]"#
    )
    .prefilter_ir()
    .is_none());
}

// A8: a regex with a genuine required prefix pushes exactly that literal.
#[test]
fn regex_pushes_only_its_required_literal() {
    let e = PostgresEmitter::new(FieldMapping::identity("doc_text"));
    let ir = rule(
        r#"[{"id":"x","name":"n","category":"c","severity":50,
        "strings":{"m":{"buffer":"*","re":"evil.*"}},"condition":"m"}]"#,
    )
    .prefilter_ir()
    .expect("evil.* has the required prefix 'evil'");
    let w = e.where_clause(&ir).unwrap();
    assert_eq!(w, "doc_text ILIKE '%evil%'");
}
