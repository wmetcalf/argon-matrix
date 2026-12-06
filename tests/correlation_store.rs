//! Pluggable correlation store + completeness barrier — item 14.

use argon_matrix::{CorrelationStore, Correlator, Detection, Document, MemoryStore, RuleSet};

// Base rules that fire one detection per engine doc, and a correlation rule that
// requires BOTH engines' findings to be present for the subject.
fn base_rules() -> RuleSet {
    RuleSet::from_json(
        r#"[
        {"id":"rt:macro","name":"n","category":"office","severity":60,
         "strings":{"m":{"buffer":"*","content":"macro"}},"condition":"m"},
        {"id":"cs:qr","name":"n","category":"visual","severity":55,
         "strings":{"m":{"buffer":"*","content":"qrcode"}},"condition":"m"}
    ]"#,
    )
    .unwrap()
}

// Correlation rule over the findings document: fires when both engine findings
// are present (matched by their rule ids).
fn corr_rules() -> RuleSet {
    RuleSet::from_json(
        r#"[{"id":"corr:macro_and_qr","name":"doc lure + visual","category":"phishing",
        "severity":90,
        "strings":{"a":{"buffer":"rule","content":"rt:macro"},
                   "b":{"buffer":"rule","content":"cs:qr"}},
        "condition":"a and b"}]"#,
    )
    .unwrap()
}

fn redtusk() -> Vec<Detection> {
    base_rules().scan(&Document::from_bytes("f", b"contains macro".to_vec()))
}
fn clippyshot() -> Vec<Detection> {
    base_rules().scan(&Document::from_bytes("f", b"contains qrcode".to_vec()))
}

#[test]
fn store_round_trip_via_trait() {
    let mut store = MemoryStore::default();
    assert!(store.subjects().is_empty());
    store.append("sha256:aa", redtusk());
    store.append("sha256:aa", clippyshot());
    assert_eq!(store.get("sha256:aa").len(), 2);
    assert_eq!(store.subjects(), vec!["sha256:aa"]);
    assert!(store.get("unknown").is_empty());
}

#[test]
fn completeness_barrier_holds_until_all_report() {
    let subject = "sha256:bb";
    let mut c = Correlator::new();
    c.expect(subject, ["redtusk", "clippyshot"]);

    // only one engine has reported -> incomplete, barrier holds.
    c.ingest(subject, "redtusk", redtusk());
    assert!(!c.is_complete(subject));
    assert_eq!(c.missing(subject), vec!["clippyshot"]);
    assert!(
        c.correlate_complete(&corr_rules()).is_empty(),
        "barrier must hold a partial subject back"
    );

    // second engine reports -> complete, barrier releases and correlation fires.
    c.ingest(subject, "clippyshot", clippyshot());
    assert!(c.is_complete(subject));
    assert!(c.missing(subject).is_empty());
    let hits = c.correlate_complete(&corr_rules());
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].rule_id, "corr:macro_and_qr");
    assert_eq!(hits[0].subject.as_deref(), Some(subject));
}

#[test]
fn no_expectation_means_no_barrier() {
    // A subject with no declared expectations is always complete (back-compat).
    let subject = "sha256:cc";
    let mut c = Correlator::new();
    c.ingest(subject, "redtusk", redtusk());
    c.ingest(subject, "clippyshot", clippyshot());
    assert!(c.is_complete(subject));
    assert_eq!(c.correlate_complete(&corr_rules()).len(), 1);
    // and plain correlate() ignores the barrier entirely (unchanged behavior).
    assert_eq!(c.correlate(subject, &corr_rules()).len(), 1);
}

#[test]
fn works_over_a_boxed_dyn_store() {
    // The store can be selected at runtime via Box<dyn CorrelationStore>.
    let subject = "sha256:dd";
    let store: Box<dyn CorrelationStore> = Box::new(MemoryStore::default());
    let mut c = Correlator::with_store(store);
    c.ingest(subject, "redtusk", redtusk());
    c.ingest(subject, "clippyshot", clippyshot());
    assert_eq!(c.findings(subject).len(), 2);
    assert_eq!(c.correlate(subject, &corr_rules()).len(), 1);
}
