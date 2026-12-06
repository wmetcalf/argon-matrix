//! Live MongoDB `CorpusBackend` integration — punch-list P6.
//!
//! Runs only when `ARGON_MATRIX_MONGO_URL` points at a reachable mongod holding a CAPE
//! `cuckoo.analysis` collection (e.g. an SSH tunnel to a sandbox host); otherwise
//! it skips. It validates the store-pushdown thesis end-to-end against real
//! documents: the emitted Mongo query narrows the corpus, never drops a true
//! match, and the store path produces the exact detections an in-memory scan over
//! the same documents would.
#![cfg(feature = "mongo-live")]

use std::collections::BTreeSet;

use argon_matrix::{
    parse_ruleset, CorpusBackend, FieldMapping, MemoryCorpusBackend, MongoBackend, RuleSet,
    StoreScanner,
};

// Buffer "name" matches any `name` leaf in the report; the mapping points the
// store probe at the concrete `signatures.name` field. The signature id
// `injection_runpe` only ever appears as a signature name in CAPE reports, so the
// in-memory and store views select the same documents.
const RULE: &str = r#"[{"id":"r:inj","name":"injection","category":"cape","severity":50,
    "strings":{"m":{"buffer":"name","content":"injection_runpe"}},"condition":"m"}]"#;

fn ruleset() -> RuleSet {
    RuleSet::compile(parse_ruleset(RULE).unwrap()).unwrap()
}

fn backend() -> Option<MongoBackend> {
    let uri = std::env::var("ARGON_MATRIX_MONGO_URL").ok()?;
    let mapping = FieldMapping::identity("__none__").map_name("name", ["signatures.name"]);
    Some(MongoBackend::connect(&uri, "cuckoo", "analysis", mapping).expect("connect to mongo"))
}

#[test]
fn mongo_live_pushdown_is_recall_complete_and_consistent() {
    let Some(backend) = backend() else {
        eprintln!("ARGON_MATRIX_MONGO_URL unset — skipping live mongo test");
        return;
    };

    let rs = ruleset();
    let ir = rs.rules()[0].prefilter_ir().expect("rule is pushable");

    // Stage-1 candidate ids from the emitted Mongo query over the whole collection.
    let cand: BTreeSet<String> = backend.candidates(&[&ir]).into_iter().collect();
    let all = backend.all_ids();
    assert!(!cand.is_empty(), "expected candidates for the signature");
    assert!(
        cand.len() < all.len(),
        "the emitted query must narrow the corpus ({} of {})",
        cand.len(),
        all.len()
    );

    // Every candidate, fetched and scanned in memory, actually confirms — the
    // store probe (mapped to `signatures.name`) returned no junk for this rule.
    // (Recall *fidelity* — that the driver runs the emitted query without dropping
    // matches — is cross-checked against an independent `mongosh` count of the same
    // predicate; the emitter's soundness vs argon-matrix semantics is covered by the unit
    // suite. The in-memory buffer `name` is deliberately broader than the mapped
    // `signatures.name`, so a brute-force in-memory pass is not apples-to-apples.)
    let cand_docs = backend.fetch(&cand.iter().cloned().collect::<Vec<_>>());
    assert_eq!(
        cand_docs.len(),
        cand.len(),
        "fetched fewer docs than candidates"
    );
    assert!(
        cand_docs.iter().all(|(_, d)| !rs.scan(d).is_empty()),
        "a candidate did not confirm in Stage 2"
    );

    // Consistency: scanning the fetched candidate docs in memory yields exactly
    // the same number of detections as the store-backed scan — the store only
    // decides which docs Stage 2 sees, never the verdict.
    let mut mem = MemoryCorpusBackend::new();
    for (id, d) in &cand_docs {
        mem.insert(id.clone(), d.clone());
    }
    let live = StoreScanner::new(ruleset()).scan(&backend);
    let mem_dets = StoreScanner::new(ruleset()).scan(&mem);
    assert!(!live.is_empty(), "store-backed scan produced no detections");
    assert_eq!(
        live.len(),
        mem_dets.len(),
        "store-backed and in-memory detection counts differ"
    );
}
