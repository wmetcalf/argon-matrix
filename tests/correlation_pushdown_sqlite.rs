//! Correlation pushdown over embedded SQLite (in-memory) — cross-collection, no
//! external service. The pruned path (window-function / GROUP BY candidacy → fetch
//! candidate keys' events → normalize + ts-merge → engine confirm) must equal a full
//! in-process stream.
#![cfg(feature = "sqlite-live")]

use argon_matrix::{
    parse_ruleset, CorrelationBackend, Detection, FieldMapping, MemoryState, RuleSet,
    SqliteCorrelationBackend,
};
use rusqlite::Connection;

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

fn load(conn: &Connection, table: &str, docs: &[serde_json::Value]) {
    conn.execute_batch(&format!("CREATE TABLE {table} (doc TEXT)"))
        .unwrap();
    for d in docs {
        conn.execute(
            &format!("INSERT INTO {table}(doc) VALUES (?1)"),
            [d.to_string()],
        )
        .unwrap();
    }
}

#[test]
fn sqlite_cross_collection_pushdown_equivalent() {
    let conn = Connection::open_in_memory().unwrap();
    load(
        &conn,
        "an_sq",
        &[
            serde_json::json!({"info":{"id":1}, "ts":10, "yara":"hit"}),
            serde_json::json!({"info":{"id":2}, "ts":11, "clean":true}),
        ],
    );
    load(
        &conn,
        "ca_sq",
        &[
            serde_json::json!({"task_id":1, "ts":20, "api":"VirtualAlloc"}),
            serde_json::json!({"task_id":2, "ts":21, "api":"VirtualAlloc"}),
            serde_json::json!({"task_id":3, "ts":22, "api":"ReadFile"}),
        ],
    );

    let mapping = FieldMapping::identity("doc_text")
        .map_name("yara", ["yara"])
        .map_name("api", ["api"]);
    let backend = SqliteCorrelationBackend::from_connection(
        conn,
        &[("an_sq", "info.id", "ts"), ("ca_sq", "task_id", "ts")],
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
    assert_eq!(a, b, "sqlite pushdown changed the verdict");
}

// The consumer's join key is an ARRAY (`task_ids:[1,3]`): the event must correlate
// under EACH element. Proves SQLite candidacy + stream fan out array keys (json_each)
// to match the engine's normalize_event fan-out (the full-stream ground truth).
#[test]
fn sqlite_array_join_key_fanout() {
    let conn = Connection::open_in_memory().unwrap();
    load(
        &conn,
        "an_sq",
        &[
            serde_json::json!({"info":{"id":1}, "ts":10, "yara":"hit"}),
            serde_json::json!({"info":{"id":2}, "ts":11, "clean":true}),
        ],
    );
    load(
        &conn,
        "ca_sq",
        &[
            serde_json::json!({"task_ids":[1,3], "ts":20, "api":"VirtualAlloc"}),
            serde_json::json!({"task_ids":[3],   "ts":21, "api":"VirtualAlloc"}),
            serde_json::json!({"task_ids":[2],   "ts":22, "api":"VirtualAlloc"}),
        ],
    );

    let mapping = FieldMapping::identity("doc_text")
        .map_name("yara", ["yara"])
        .map_name("api", ["api"]);
    let backend = SqliteCorrelationBackend::from_connection(
        conn,
        &[("an_sq", "info.id", "ts"), ("ca_sq", "task_ids", "ts")],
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
    assert_eq!(a, b, "sqlite array fan-out pushdown changed the verdict");
}

#[test]
fn sqlite_null_field_is_present_for_candidate_keys() {
    let conn = Connection::open_in_memory().unwrap();
    load(
        &conn,
        "events",
        &[
            serde_json::json!({"host":"present", "ts":1, "value":null}),
            serde_json::json!({"host":"absent", "ts":2}),
        ],
    );
    let backend = SqliteCorrelationBackend::from_connection(
        conn,
        &[("events", "host", "ts")],
        FieldMapping::identity("doc_text").map_name("value", ["value"]),
        "__corr_key",
        "__corr_ts",
    );
    let engine = RuleSet::compile(
        parse_ruleset(
            r#"[{"id":"r","name":"r","category":"c","severity":10,
                "strings":{"m":{"buffer":"value","exists":true}},"condition":"m",
                "key":[{"buffer":"__corr_key"}],"ts":{"buffer":"__corr_ts"}}]"#,
        )
        .unwrap(),
    )
    .unwrap();
    let keys = backend.candidate_keys(&engine.correlation_ir()).unwrap();

    let mut replay = backend.stream(Some(&keys)).unwrap();
    let detections = engine
        .try_scan_stream(&mut replay, &mut MemoryState::new())
        .unwrap();
    assert_eq!(detections.len(), 1);
}

#[test]
fn sqlite_correlation_replay_reports_invalid_json() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("CREATE TABLE events (doc TEXT); INSERT INTO events VALUES ('{');")
        .unwrap();
    let backend = SqliteCorrelationBackend::from_connection(
        conn,
        &[("events", "host", "ts")],
        FieldMapping::identity("doc_text"),
        "__corr_key",
        "__corr_ts",
    );
    let engine = RuleSet::compile(parse_ruleset(XRULE).unwrap()).unwrap();
    let error = engine
        .scan_stream_pushdown(&backend, &mut MemoryState::new())
        .unwrap_err();
    assert!(error.contains("events"));
    assert!(error.contains("invalid JSON"));
}
