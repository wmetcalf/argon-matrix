//! Live OpenSearch `CorpusBackend` integration — punch-list P6.
//!
//! Runs only when `ARGON_MATRIX_OS_URL` points at a reachable OpenSearch/Elasticsearch
//! cluster holding an Arkime `arkime_sessions3-*` index (e.g. an SSH tunnel to a
//! sensor); otherwise it skips. Arkime session records are JSON documents, so —
//! like the Mongo backend — the full store-pushdown thesis applies: the emitted
//! `wildcard` query narrows the corpus, returns only real matches, and the store
//! path produces the detections an in-memory scan over the same docs would.
//!
//! The needle (`ldap`, a `protocol` value) is chosen so the complete match set is
//! below OpenSearch's default 10k `max_result_window`, i.e. a single `_search`
//! returns *all* candidates (no pagination needed for a recall-complete set).
//!
//! `ARGON_MATRIX_OS_INDEX` overrides the index (default `arkime_sessions3-*`). Against an
//! Arkime cluster prefer a single concrete index — Arkime's resource-usage plugin
//! emits a header *per shard*, and a many-shard index pattern can exceed the HTTP
//! client's response-header limit (a deployment quirk, not a backend issue).
#![cfg(feature = "os-live")]

use std::collections::BTreeSet;

use argon_matrix::{
    parse_ruleset, CorpusBackend, FieldKind, FieldMapping, OpenSearchBackend, RuleSet,
};

const RULE: &str = r#"[{"id":"r:ldap","name":"ldap-proto","category":"net","severity":50,
    "strings":{"m":{"buffer":"protocol","content":"ldap"}},"condition":"m"}]"#;

fn ruleset() -> RuleSet {
    RuleSet::compile(parse_ruleset(RULE).unwrap()).unwrap()
}

fn backend() -> Option<OpenSearchBackend> {
    let base = std::env::var("ARGON_MATRIX_OS_URL").ok()?;
    let index =
        std::env::var("ARGON_MATRIX_OS_INDEX").unwrap_or_else(|_| "arkime_sessions3-*".to_string());
    let mapping = FieldMapping::identity("__none__")
        .map_name("protocol", ["protocol"])
        .set_kind("protocol", FieldKind::Keyword);
    Some(OpenSearchBackend::new(base, index, mapping).with_size(10_000))
}

#[test]
fn os_live_pushdown_is_recall_complete_and_consistent() {
    let Some(backend) = backend() else {
        eprintln!("ARGON_MATRIX_OS_URL unset — skipping live opensearch test");
        return;
    };

    let rs = ruleset();
    let ir = rs.rules()[0].prefilter_ir().expect("rule is pushable");

    // Stage-1 candidate ids from the emitted `wildcard` query (complete: < 10k).
    let cand: BTreeSet<String> = backend.candidates(&[&ir]).into_iter().collect();
    assert!(!cand.is_empty(), "expected candidates for the protocol");

    // Precision + conversion: a sample of candidates, fetched and scanned in
    // memory, all confirm — the wildcard returned real matches and the
    // `_source` → argon-matrix `Document` conversion feeds Stage 2 correctly.
    let sample: Vec<String> = cand.iter().take(300).cloned().collect();
    let sample_docs = backend.fetch(&sample);
    assert_eq!(
        sample_docs.len(),
        sample.len(),
        "fetched fewer docs than ids"
    );
    assert!(
        sample_docs.iter().all(|(_, d)| !rs.scan(d).is_empty()),
        "a candidate did not confirm in Stage 2"
    );

    // Recall on a bounded slice: brute-force scan some documents in memory; every
    // true match must be in the (complete) candidate set. `protocol` is the same
    // field both views read, so this is apples-to-apples.
    let slice: Vec<String> = backend.all_ids().into_iter().take(2000).collect();
    let truth: BTreeSet<String> = backend
        .fetch(&slice)
        .iter()
        .filter(|(_, d)| !rs.scan(d).is_empty())
        .map(|(id, _)| id.clone())
        .collect();
    assert!(
        truth.is_subset(&cand),
        "store candidates dropped a real match (recall violation)"
    );
}
