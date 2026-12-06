//! Declarative topology: build a correlation backend from JSON config (no wiring
//! code) and run it end-to-end. The SQLite path is embedded, so this runs with no
//! external service.
#![cfg(feature = "sqlite-live")]

use argon_matrix::{build_correlation_backend, parse_ruleset, MemoryState, RuleSet};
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

fn tmp_db() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("argon_topo_{}.db", std::process::id()))
}

fn seed(path: &std::path::Path) {
    let c = Connection::open(path).unwrap();
    for (t, rows) in [
        (
            "an_sq",
            vec![serde_json::json!({"info":{"id":1}, "ts":10, "yara":"hit"})],
        ),
        (
            "ca_sq",
            vec![
                serde_json::json!({"task_id":1, "ts":20, "api":"VirtualAlloc"}),
                serde_json::json!({"task_id":2, "ts":21, "api":"VirtualAlloc"}),
            ],
        ),
    ] {
        c.execute_batch(&format!("CREATE TABLE {t} (doc TEXT)"))
            .unwrap();
        for d in rows {
            c.execute(
                &format!("INSERT INTO {t}(doc) VALUES (?1)"),
                [d.to_string()],
            )
            .unwrap();
        }
    }
}

#[test]
fn topology_json_builds_and_runs() {
    let db = tmp_db();
    let _ = std::fs::remove_file(&db);
    seed(&db);

    // The entire wiring as a JSON document — no Rust per deployment.
    let topology = serde_json::json!({
        "key_field": "__corr_key",
        "ts_field": "__corr_ts",
        "stores": [{
            "type": "sqlite",
            "path": db.to_str().unwrap(),
            "sources": [
                {"table": "an_sq", "join": "info.id", "ts": "ts"},
                {"table": "ca_sq", "join": "task_id", "ts": "ts"}
            ],
            "mapping": {"yara": ["yara"], "api": ["api"]}
        }]
    })
    .to_string();

    let backend = build_correlation_backend(&topology).expect("build backend from topology");
    let engine = RuleSet::compile(parse_ruleset(XRULE).unwrap()).unwrap();
    let mut state = MemoryState::new();
    let dets = engine.scan_stream_pushdown(&backend, &mut state).unwrap();

    assert_eq!(dets.len(), 1, "task 1 fires via the JSON-defined backend");
    assert_eq!(dets[0].rule_id, "beh");

    let _ = std::fs::remove_file(&db);
}

#[test]
fn topology_errors_are_clean() {
    // `Box<dyn CorrelationBackend>` isn't Debug, so extract the Err by hand.
    let err_of = |json: &str| match build_correlation_backend(json) {
        Err(e) => e,
        Ok(_) => panic!("expected an error"),
    };

    // Unknown store type → error, not panic.
    let err =
        err_of(r#"{"key_field":"k","ts_field":"t","stores":[{"type":"redis","sources":[]}]}"#);
    assert!(err.contains("unknown store type"), "{err}");

    // env: connection with the var unset → clean error.
    let err = err_of(
        r#"{"key_field":"k","ts_field":"t","stores":[
            {"type":"sqlite","path":"env:ARGON_NO_SUCH_VAR_XYZ","sources":[]}]}"#,
    );
    assert!(err.contains("env var") && err.contains("not set"), "{err}");

    // No stores → error.
    let empty = r#"{"key_field":"k","ts_field":"t","stores":[]}"#;
    assert!(build_correlation_backend(empty).is_err());
}
