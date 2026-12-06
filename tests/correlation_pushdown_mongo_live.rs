//! Live cross-collection correlation pushdown against a real MongoDB. The pruned
//! path (`$setWindowFields`/`$group` candidacy → fetch candidate keys' events →
//! normalize + ts-merge → engine confirm) must produce detections IDENTICAL to a
//! full in-process stream over the same normalized events.
//!
//! Opt-in — point at a reachable mongod (e.g. a local Docker `mongo`):
//!   ARGON_MATRIX_MONGO_URL=mongodb://localhost:27019 \
//!     cargo test --features mongo-live --test correlation_pushdown_mongo_live
//! Skips silently if unset.
#![cfg(feature = "mongo-live")]

use argon_matrix::{
    parse_ruleset, CorrelationBackend, Detection, FieldMapping, MemoryState,
    MongoCorrelationBackend, RuleSet,
};
use mongodb::bson::{doc, Document as BsonDoc};
use mongodb::sync::Client;

const DB: &str = "argon_corr_test";

// Silent producer over the `analysis` source flags a task (cape-yara-style hit);
// the consumer over the `calls` source fires when an API matches AND the task was
// flagged. Join key named `info.id` in analysis, `task_id` in calls → normalized.
const XRULE: &str = r#"[
  {"id":"flag","name":"flag","category":"c","severity":10,"silent":true,
   "strings":{"m":{"buffer":"yara","content":"hit"}},
   "condition":"m","key":[{"buffer":"__corr_key"}],"ts":{"buffer":"__corr_ts"},
   "state":{"set":["flagged"]}},
  {"id":"beh","name":"beh","category":"c","severity":80,
   "strings":{"m":{"buffer":"api","content":"VirtualAlloc"}},
   "condition":"m and isset(flagged)","key":[{"buffer":"__corr_key"}],"ts":{"buffer":"__corr_ts"}}
]"#;

fn detkey(d: &Detection) -> (String, Vec<String>) {
    (d.rule_id.clone(), d.evidence.clone())
}

#[test]
fn mongo_cross_collection_pushdown_equivalent() {
    let Ok(url) = std::env::var("ARGON_MATRIX_MONGO_URL") else {
        eprintln!("ARGON_MATRIX_MONGO_URL unset — skipping live mongo net");
        return;
    };
    let client = Client::with_uri_str(&url).unwrap();
    let database = client.database(DB);
    let analysis = database.collection::<BsonDoc>("analysis");
    let calls = database.collection::<BsonDoc>("calls");
    analysis.drop().run().ok();
    calls.drop().run().ok();
    analysis
        .insert_many(vec![
            doc! {"info": {"id": 1}, "ts": 10, "yara": "hit"}, // task 1 flagged
            doc! {"info": {"id": 2}, "ts": 11, "clean": true}, // task 2 not flagged
        ])
        .run()
        .unwrap();
    calls
        .insert_many(vec![
            doc! {"task_id": 1, "ts": 20, "api": "VirtualAlloc"}, // task 1 → fires
            doc! {"task_id": 2, "ts": 21, "api": "VirtualAlloc"}, // task 2 not flagged → no fire
            doc! {"task_id": 3, "ts": 22, "api": "ReadFile"},     // irrelevant
        ])
        .run()
        .unwrap();

    let mapping = FieldMapping::identity("doc_text")
        .map_name("yara", ["yara"])
        .map_name("api", ["api"]);
    let backend = MongoCorrelationBackend::connect(
        &url,
        DB,
        &[("analysis", "info.id", "ts"), ("calls", "task_id", "ts")],
        mapping,
        "__corr_key",
        "__corr_ts",
    )
    .unwrap();
    let engine = RuleSet::compile(parse_ruleset(XRULE).unwrap()).unwrap();

    // Ground truth: full normalized stream, no pruning.
    let mut full_store = MemoryState::new();
    let mut full_stream = backend.stream(None).unwrap();
    let full = engine.scan_stream(&mut full_stream, &mut full_store);

    // Pushdown: in-store candidacy → only candidate keys' events.
    let mut push_store = MemoryState::new();
    let pushed = engine
        .scan_stream_pushdown(&backend, &mut push_store)
        .unwrap();

    assert_eq!(full.len(), 1, "exactly task 1 fires");
    assert_eq!(full[0].rule_id, "beh");

    let mut a: Vec<_> = full.iter().map(detkey).collect();
    let mut b: Vec<_> = pushed.iter().map(detkey).collect();
    a.sort();
    b.sort();
    assert_eq!(a, b, "live mongo pushdown changed the verdict");

    analysis.drop().run().ok();
    calls.drop().run().ok();
}
