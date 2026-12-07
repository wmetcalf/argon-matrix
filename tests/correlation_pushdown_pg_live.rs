//! Live correlation pushdown against PostgreSQL — and a cross-STORE rule spanning
//! a Mongo collection + a Postgres table joined by a shared key. The pruned path
//! (in-store candidacy → fetch candidate keys' events → normalize + ts-merge →
//! engine confirm) must equal a full in-process stream.
//!
//! Opt-in:
//!   ARGON_MATRIX_PG_TEST="host=localhost port=5434 user=argon password=pw dbname=corr" \
//!   ARGON_MATRIX_MONGO_URL=mongodb://localhost:27019 \
//!     cargo test --features "pg-live,mongo-live" --test correlation_pushdown_pg_live
//! The PG-only test skips without the PG var; the cross-store test needs both.
#![cfg(feature = "pg-live")]

use argon_matrix::{
    parse_ruleset, CorrelationBackend, Detection, FieldMapping, MemoryState,
    PostgresCorrelationBackend, RuleSet,
};
use postgres::{Client, NoTls};

// Silent producer over an analysis source flags a task; consumer over a calls source
// fires when an API matches AND the task was flagged. Join key `info.id` vs `task_id`.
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

fn mapping() -> FieldMapping {
    FieldMapping::identity("doc_text")
        .map_name("yara", ["yara"])
        .map_name("api", ["api"])
}

/// Create a `doc jsonb`/`doc_text text` table and load `rows` (json, text).
fn load_table(client: &mut Client, table: &str, rows: &[serde_json::Value]) {
    client
        .batch_execute(&format!(
            "DROP TABLE IF EXISTS {table}; \
             CREATE TABLE {table} (id serial primary key, doc jsonb, doc_text text)"
        ))
        .unwrap();
    for doc in rows {
        client
            .execute(
                &format!("INSERT INTO {table}(doc, doc_text) VALUES ($1, $2)"),
                &[doc, &doc.to_string()],
            )
            .unwrap();
    }
}

#[test]
fn pg_cross_collection_pushdown_equivalent() {
    let Ok(conn) = std::env::var("ARGON_MATRIX_PG_TEST") else {
        eprintln!("ARGON_MATRIX_PG_TEST unset — skipping pg correlation net");
        return;
    };
    let mut client = Client::connect(&conn, NoTls).unwrap();
    load_table(
        &mut client,
        "an_pg",
        &[
            serde_json::json!({"info":{"id":1}, "ts":10, "yara":"hit"}),
            serde_json::json!({"info":{"id":2}, "ts":11, "clean":true}),
        ],
    );
    load_table(
        &mut client,
        "ca_pg",
        &[
            serde_json::json!({"task_id":1, "ts":20, "api":"VirtualAlloc"}),
            serde_json::json!({"task_id":2, "ts":21, "api":"VirtualAlloc"}),
            serde_json::json!({"task_id":3, "ts":22, "api":"ReadFile"}),
        ],
    );

    let backend = PostgresCorrelationBackend::connect(
        &conn,
        &[("an_pg", "info.id", "ts"), ("ca_pg", "task_id", "ts")],
        mapping(),
        "__corr_key",
        "__corr_ts",
    )
    .unwrap();
    let engine = RuleSet::compile(parse_ruleset(XRULE).unwrap()).unwrap();

    let mut full_store = MemoryState::new();
    let mut full_stream = backend.stream(None).unwrap();
    let full = engine.scan_stream(&mut full_stream, &mut full_store);

    let mut push_store = MemoryState::new();
    let pushed = engine
        .scan_stream_pushdown(&backend, &mut push_store)
        .unwrap();

    assert_eq!(full.len(), 1, "task 1 fires");
    assert_eq!(full[0].rule_id, "beh");
    let mut a: Vec<_> = full.iter().map(detkey).collect();
    let mut b: Vec<_> = pushed.iter().map(detkey).collect();
    a.sort();
    b.sort();
    assert_eq!(a, b, "pg pushdown changed the verdict");

    client
        .batch_execute("DROP TABLE an_pg; DROP TABLE ca_pg")
        .ok();
}

// The consumer's join key is an ARRAY (`task_ids:[1,3]`): the event must correlate
// under EACH element. Proves PG candidacy + stream fan out array keys, matching the
// engine's `normalize_event` fan-out (the full-stream ground truth).
#[test]
fn pg_array_join_key_fanout() {
    let Ok(conn) = std::env::var("ARGON_MATRIX_PG_TEST") else {
        eprintln!("ARGON_MATRIX_PG_TEST unset — skipping pg array fan-out net");
        return;
    };
    let mut client = Client::connect(&conn, NoTls).unwrap();
    // Producer flags task 1 (scalar key). Task 2 is clean; 3 never flagged.
    load_table(
        &mut client,
        "an_arr",
        &[
            serde_json::json!({"info":{"id":1}, "ts":10, "yara":"hit"}),
            serde_json::json!({"info":{"id":2}, "ts":11, "clean":true}),
        ],
    );
    // Consumer join key is an ARRAY. The [1,3] event correlates under key 1 (flagged)
    // and key 3 (not) → fires via key 1. [3] and [2] never see a flag → no fire.
    load_table(
        &mut client,
        "ca_arr",
        &[
            serde_json::json!({"task_ids":[1,3], "ts":20, "api":"VirtualAlloc"}),
            serde_json::json!({"task_ids":[3],   "ts":21, "api":"VirtualAlloc"}),
            serde_json::json!({"task_ids":[2],   "ts":22, "api":"VirtualAlloc"}),
        ],
    );

    let backend = PostgresCorrelationBackend::connect(
        &conn,
        &[("an_arr", "info.id", "ts"), ("ca_arr", "task_ids", "ts")],
        mapping(),
        "__corr_key",
        "__corr_ts",
    )
    .unwrap();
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
    assert_eq!(a, b, "pg array fan-out pushdown changed the verdict");

    client
        .batch_execute("DROP TABLE an_arr; DROP TABLE ca_arr")
        .ok();
}

// Cross-STORE window-count with a SPLIT producer: count(bad,100)>=3 where the
// producer's events for a key are split across PostgreSQL AND SQLite (2 + 2 = 4).
// Per-store thresholding would drop the key (2 < 3 in each); the composite MUST
// merge per-store counts (sum to 4 >= 3) → alice fires. bob (1+1=2) does not.
#[cfg(feature = "sqlite-live")]
#[test]
fn cross_store_window_count_split_producer() {
    use argon_matrix::{CompositeCorrelationBackend, SqliteCorrelationBackend};
    use rusqlite::Connection;

    let Ok(conn) = std::env::var("ARGON_MATRIX_PG_TEST") else {
        eprintln!("ARGON_MATRIX_PG_TEST unset — skipping cross-store window-count net");
        return;
    };

    const COUNT_RULES: &str = r#"[
      {"id":"fail","name":"f","category":"c","severity":10,"silent":true,
       "strings":{"m":{"buffer":"event","content":"fail"}},
       "condition":"m","key":[{"buffer":"user"}],"ts":{"buffer":"ts"},"state":{"set":["bad"]}},
      {"id":"brute","name":"b","category":"c","severity":80,
       "strings":{"m":{"buffer":"event","content":"fail"}},
       "condition":"m and count(bad, 100) >= 3","key":[{"buffer":"user"}],"ts":{"buffer":"ts"}}
    ]"#;
    let cmap = || FieldMapping::identity("doc_text").map_name("event", ["event"]);

    // Producer events SPLIT: alice 2 in PG + 2 in SQLite (=4); bob 1 + 1 (=2).
    let mut pgc = Client::connect(&conn, NoTls).unwrap();
    load_table(
        &mut pgc,
        "ev_pg",
        &[
            serde_json::json!({"user":"alice", "event":"fail", "ts":1}),
            serde_json::json!({"user":"alice", "event":"fail", "ts":2}),
            serde_json::json!({"user":"bob",   "event":"fail", "ts":3}),
        ],
    );
    let sq = Connection::open_in_memory().unwrap();
    sq.execute_batch("CREATE TABLE ev_sq (doc TEXT)").unwrap();
    for d in [
        serde_json::json!({"user":"alice", "event":"fail", "ts":4}),
        serde_json::json!({"user":"alice", "event":"fail", "ts":5}),
        serde_json::json!({"user":"bob",   "event":"fail", "ts":6}),
    ] {
        sq.execute("INSERT INTO ev_sq(doc) VALUES (?1)", [d.to_string()])
            .unwrap();
    }

    let pg_b = PostgresCorrelationBackend::connect(
        &conn,
        &[("ev_pg", "user", "ts")],
        cmap(),
        "__corr_key",
        "__corr_ts",
    )
    .unwrap();
    let sq_b = SqliteCorrelationBackend::from_connection(
        sq,
        &[("ev_sq", "user", "ts")],
        cmap(),
        "__corr_key",
        "__corr_ts",
    );
    let composite =
        CompositeCorrelationBackend::new(vec![Box::new(pg_b), Box::new(sq_b)], "__corr_ts");
    let engine = RuleSet::compile(parse_ruleset(COUNT_RULES).unwrap()).unwrap();

    let mut full_store = MemoryState::new();
    let mut full_stream = CorrelationBackend::stream(&composite, None).unwrap();
    let full = engine.scan_stream(&mut full_stream, &mut full_store);

    let mut push_store = MemoryState::new();
    let pushed = engine
        .scan_stream_pushdown(&composite, &mut push_store)
        .unwrap();

    // alice (2+2=4 fails) trips brute; bob (1+1=2) never does. The pruned path must
    // equal the full stream — and be NON-EMPTY: per-store thresholding (the bug this
    // guards) would drop alice (2<3 in each store) → empty pushed vs non-empty full.
    assert!(
        !full.is_empty(),
        "alice should trip brute across the two stores"
    );
    assert!(
        full.iter().all(|d| d.rule_id == "brute"),
        "only brute emits"
    );
    let mut a: Vec<_> = full.iter().map(detkey).collect();
    let mut b: Vec<_> = pushed.iter().map(detkey).collect();
    a.sort();
    b.sort();
    assert_eq!(a, b, "cross-store window-count merge changed the verdict");

    pgc.batch_execute("DROP TABLE ev_pg").ok();
}

#[cfg(feature = "mongo-live")]
#[test]
fn cross_store_mongo_plus_postgres() {
    use argon_matrix::{CompositeCorrelationBackend, MongoCorrelationBackend};
    use mongodb::bson::{doc, Document as BsonDoc};
    use mongodb::sync::Client as MongoClient;

    let (Ok(pg), Ok(murl)) = (
        std::env::var("ARGON_MATRIX_PG_TEST"),
        std::env::var("ARGON_MATRIX_MONGO_URL"),
    ) else {
        eprintln!("need both ARGON_MATRIX_PG_TEST and ARGON_MATRIX_MONGO_URL — skipping");
        return;
    };

    // Producer (analysis) in Mongo; consumer (calls) in Postgres — ONE rule.
    let mc = MongoClient::with_uri_str(&murl).unwrap();
    let adb = mc.database("argon_xstore");
    let analysis = adb.collection::<BsonDoc>("analysis");
    analysis.drop().run().ok();
    analysis
        .insert_many(vec![
            doc! {"info": {"id": 1}, "ts": 10, "yara": "hit"},
            doc! {"info": {"id": 2}, "ts": 11, "clean": true},
        ])
        .run()
        .unwrap();

    let mut pgc = Client::connect(&pg, NoTls).unwrap();
    load_table(
        &mut pgc,
        "ca_xstore",
        &[
            serde_json::json!({"task_id":1, "ts":20, "api":"VirtualAlloc"}),
            serde_json::json!({"task_id":2, "ts":21, "api":"VirtualAlloc"}),
        ],
    );

    let mongo_b = MongoCorrelationBackend::connect(
        &murl,
        "argon_xstore",
        &[("analysis", "info.id", "ts")],
        mapping(),
        "__corr_key",
        "__corr_ts",
    )
    .unwrap();
    let pg_b = PostgresCorrelationBackend::connect(
        &pg,
        &[("ca_xstore", "task_id", "ts")],
        mapping(),
        "__corr_key",
        "__corr_ts",
    )
    .unwrap();
    let composite =
        CompositeCorrelationBackend::new(vec![Box::new(mongo_b), Box::new(pg_b)], "__corr_ts");

    let engine = RuleSet::compile(parse_ruleset(XRULE).unwrap()).unwrap();

    let mut full_store = MemoryState::new();
    let mut full_stream = CorrelationBackend::stream(&composite, None).unwrap();
    let full = engine.scan_stream(&mut full_stream, &mut full_store);

    let mut push_store = MemoryState::new();
    let pushed = engine
        .scan_stream_pushdown(&composite, &mut push_store)
        .unwrap();

    assert_eq!(
        full.len(),
        1,
        "task 1: flagged in Mongo, behavior in Postgres"
    );
    assert_eq!(full[0].rule_id, "beh");
    let mut a: Vec<_> = full.iter().map(detkey).collect();
    let mut b: Vec<_> = pushed.iter().map(detkey).collect();
    a.sort();
    b.sort();
    assert_eq!(a, b, "cross-store Mongo+PG pushdown changed the verdict");

    analysis.drop().run().ok();
    pgc.batch_execute("DROP TABLE ca_xstore").ok();
}

#[test]
fn pg_correlation_replay_reports_row_decode_failure() {
    let Ok(conn) = std::env::var("ARGON_MATRIX_PG_TEST") else {
        return;
    };
    let mut client = postgres::Client::connect(&conn, postgres::NoTls).unwrap();
    client
        .batch_execute(
            "DROP TABLE IF EXISTS argon_matrix_corr_bad_row;
             CREATE TABLE argon_matrix_corr_bad_row (doc jsonb);
             INSERT INTO argon_matrix_corr_bad_row VALUES (NULL);",
        )
        .unwrap();
    let backend = PostgresCorrelationBackend::connect(
        &conn,
        &[("argon_matrix_corr_bad_row", "host", "ts")],
        FieldMapping::identity("doc_text"),
        "__corr_key",
        "__corr_ts",
    )
    .unwrap();

    let error = match backend.stream(None) {
        Ok(_) => panic!("correlation replay accepted an unreadable row"),
        Err(error) => error,
    };
    assert!(error.contains("argon_matrix_corr_bad_row"));
}
