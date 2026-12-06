//! Live correlation pushdown against OpenSearch/Elasticsearch — cross-collection,
//! key-presence candidacy via a paginated `composite` aggregation, stream via
//! `search_after`. Pruned path must equal a full in-process stream.
//!
//! Opt-in:
//!   ARGON_MATRIX_OS_TEST=http://localhost:9201 \
//!     cargo test --features os-live --test correlation_pushdown_os_live
//! Skips silently if unset.
#![cfg(feature = "os-live")]

use argon_matrix::{
    parse_ruleset, CorrelationBackend, Detection, FieldKind, FieldMapping, MemoryState,
    OpenSearchCorrelationBackend, RuleSet,
};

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

fn recreate(base: &str, index: &str, docs: &[serde_json::Value]) {
    let c = reqwest::blocking::Client::new();
    c.delete(format!("{base}/{index}")).send().ok();
    // Explicit mapping: keyword for the substring-matched fields so the emitter's
    // exact/wildcard term query matches; long for join/ts so they're aggregatable.
    c.put(format!("{base}/{index}"))
        .json(&serde_json::json!({
            "mappings": {"properties": {
                "yara": {"type": "keyword"},
                "api": {"type": "keyword"},
                "event": {"type": "keyword"},
                "user": {"type": "keyword"},
                "ts": {"type": "long"},
                "task_id": {"type": "long"},
                "task_ids": {"type": "long"},
                "info": {"properties": {"id": {"type": "long"}}}
            }}
        }))
        .send()
        .expect("create index");
    for d in docs {
        c.post(format!("{base}/{index}/_doc?refresh=true"))
            .json(d)
            .send()
            .expect("index doc");
    }
}

#[test]
fn opensearch_cross_collection_pushdown_equivalent() {
    let Ok(base) = std::env::var("ARGON_MATRIX_OS_TEST") else {
        eprintln!("ARGON_MATRIX_OS_TEST unset — skipping opensearch correlation net");
        return;
    };
    recreate(
        &base,
        "an_os",
        &[
            serde_json::json!({"info":{"id":1}, "ts":10, "yara":"hit"}),
            serde_json::json!({"info":{"id":2}, "ts":11, "yara":"clean"}),
        ],
    );
    recreate(
        &base,
        "ca_os",
        &[
            serde_json::json!({"task_id":1, "ts":20, "api":"VirtualAlloc"}),
            serde_json::json!({"task_id":2, "ts":21, "api":"VirtualAlloc"}),
            serde_json::json!({"task_id":3, "ts":22, "api":"ReadFile"}),
        ],
    );

    let mapping = FieldMapping::identity("doc_text")
        .map_name("yara", ["yara"])
        .map_name("api", ["api"])
        .set_kind("api", FieldKind::Keyword)
        .set_kind("yara", FieldKind::Keyword);
    let backend = OpenSearchCorrelationBackend::new(
        &base,
        &[("an_os", "info.id", "ts"), ("ca_os", "task_id", "ts")],
        mapping,
        "__corr_key",
        "__corr_ts",
    );
    let engine = RuleSet::compile(parse_ruleset(XRULE).unwrap()).unwrap();

    let mut full_store = MemoryState::new();
    let mut full_stream = backend.stream(None).unwrap();
    let full = engine.scan_stream(&mut full_stream, &mut full_store);

    let mut push_store = MemoryState::new();
    let pushed = engine
        .scan_stream_pushdown(&backend, &mut push_store)
        .unwrap();

    assert_eq!(full.len(), 1, "task 1 fires (flagged + behavior)");
    assert_eq!(full[0].rule_id, "beh");
    let mut a: Vec<_> = full.iter().map(detkey).collect();
    let mut b: Vec<_> = pushed.iter().map(detkey).collect();
    a.sort();
    b.sort();
    assert_eq!(a, b, "opensearch pushdown changed the verdict");

    let c = reqwest::blocking::Client::new();
    c.delete(format!("{base}/an_os")).send().ok();
    c.delete(format!("{base}/ca_os")).send().ok();
}

// The consumer's join key is an ARRAY (`task_ids:[1,3]`). OpenSearch fans this out
// inherently: a multivalued field buckets per element in the composite agg
// (candidacy) and a `terms` query matches a doc when ANY element is a candidate
// (stream). No backend code change — this net pins that behavior.
#[test]
fn opensearch_array_join_key_fanout() {
    let Ok(base) = std::env::var("ARGON_MATRIX_OS_TEST") else {
        eprintln!("ARGON_MATRIX_OS_TEST unset — skipping opensearch array fan-out net");
        return;
    };
    recreate(
        &base,
        "an_osa",
        &[
            serde_json::json!({"info":{"id":1}, "ts":10, "yara":"hit"}),
            serde_json::json!({"info":{"id":2}, "ts":11, "yara":"clean"}),
        ],
    );
    recreate(
        &base,
        "ca_osa",
        &[
            serde_json::json!({"task_ids":[1,3], "ts":20, "api":"VirtualAlloc"}),
            serde_json::json!({"task_ids":[3],   "ts":21, "api":"VirtualAlloc"}),
            serde_json::json!({"task_ids":[2],   "ts":22, "api":"VirtualAlloc"}),
        ],
    );

    let mapping = FieldMapping::identity("doc_text")
        .map_name("yara", ["yara"])
        .map_name("api", ["api"])
        .set_kind("api", FieldKind::Keyword)
        .set_kind("yara", FieldKind::Keyword);
    let backend = OpenSearchCorrelationBackend::new(
        &base,
        &[("an_osa", "info.id", "ts"), ("ca_osa", "task_ids", "ts")],
        mapping,
        "__corr_key",
        "__corr_ts",
    );
    let engine = RuleSet::compile(parse_ruleset(XRULE).unwrap()).unwrap();

    let mut full_store = MemoryState::new();
    let mut full_stream = backend.stream(None).unwrap();
    let full = engine.scan_stream(&mut full_stream, &mut full_store);

    let mut push_store = MemoryState::new();
    let pushed = engine
        .scan_stream_pushdown(&backend, &mut push_store)
        .unwrap();

    assert_eq!(
        full.len(),
        1,
        "only the [1,3] event correlates under flagged key 1"
    );
    assert_eq!(full[0].rule_id, "beh");
    let mut a: Vec<_> = full.iter().map(detkey).collect();
    let mut b: Vec<_> = pushed.iter().map(detkey).collect();
    a.sort();
    b.sort();
    assert_eq!(
        a, b,
        "opensearch array fan-out pushdown changed the verdict"
    );

    let c = reqwest::blocking::Client::new();
    c.delete(format!("{base}/an_osa")).send().ok();
    c.delete(format!("{base}/ca_osa")).send().ok();
}

// OpenSearch provides the matching keys; the engine confirms the count and
// window over the replayed events. Pruned and full-stream detections agree.
const COUNT_RULES: &str = r#"[
  {"id":"fail","name":"f","category":"c","severity":10,"silent":true,
   "strings":{"m":{"buffer":"event","content":"fail"}},
   "condition":"m","key":[{"buffer":"user"}],"ts":{"buffer":"ts"},"state":{"set":["bad"]}},
  {"id":"brute","name":"b","category":"c","severity":80,
   "strings":{"m":{"buffer":"event","content":"fail"}},
   "condition":"m and count(bad, 100) >= 3","key":[{"buffer":"user"}],"ts":{"buffer":"ts"}}
]"#;

#[test]
fn opensearch_presence_pushdown_preserves_window_count() {
    let Ok(base) = std::env::var("ARGON_MATRIX_OS_TEST") else {
        eprintln!("ARGON_MATRIX_OS_TEST unset — skipping opensearch window-count parity");
        return;
    };
    recreate(
        &base,
        "bf_os",
        &[
            serde_json::json!({"user":"alice", "event":"fail", "ts":1}),
            serde_json::json!({"user":"alice", "event":"fail", "ts":2}),
            serde_json::json!({"user":"alice", "event":"fail", "ts":3}),
            serde_json::json!({"user":"bob",   "event":"fail", "ts":4}),
            serde_json::json!({"user":"bob",   "event":"fail", "ts":5}),
            serde_json::json!({"user":"carol", "event":"ok",   "ts":6}),
        ],
    );

    let mapping = FieldMapping::identity("doc_text")
        .map_name("event", ["event"])
        .set_kind("event", FieldKind::Keyword);
    let backend = OpenSearchCorrelationBackend::new(
        &base,
        &[("bf_os", "user", "ts")],
        mapping,
        "__corr_key",
        "__corr_ts",
    );
    let engine = RuleSet::compile(parse_ruleset(COUNT_RULES).unwrap()).unwrap();

    let mut full_store = MemoryState::new();
    let mut full_stream = backend.stream(None).unwrap();
    let full = engine.scan_stream(&mut full_stream, &mut full_store);

    let mut push_store = MemoryState::new();
    let pushed = engine
        .scan_stream_pushdown(&backend, &mut push_store)
        .unwrap();

    assert_eq!(full.len(), 1, "alice (3 fails) trips; bob (2) does not");
    assert_eq!(full[0].rule_id, "brute");
    let mut a: Vec<_> = full.iter().map(detkey).collect();
    let mut b: Vec<_> = pushed.iter().map(detkey).collect();
    a.sort();
    b.sort();
    assert_eq!(
        a, b,
        "opensearch presence pushdown changed the window-count verdict"
    );

    let c = reqwest::blocking::Client::new();
    c.delete(format!("{base}/bf_os")).send().ok();
}
