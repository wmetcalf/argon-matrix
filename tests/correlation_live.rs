//! Live EventStream backends: the store does `ORDER BY ts`, the engine correlates.
//! Each test inserts a brute-force scenario whose events are stored OUT of ts order
//! and proves the backend delivers them ordered (so the windowed count trips).
//!
//! Opt-in (skips silently if unset):
//!   ARGON_MATRIX_PG_TEST='host=localhost port=5433 user=argon password=argon dbname=argon' \
//!     cargo test --features pg-live  --test correlation_live
//!   ARGON_MATRIX_MONGO_URL='mongodb://localhost:27018' \
//!     cargo test --features mongo-live --test correlation_live
#![cfg(any(feature = "pg-live", feature = "mongo-live"))]

use argon_matrix::{parse_ruleset, MemoryState, RuleSet};

const BRUTE: &str = r#"[
  {"id":"rec","name":"r","category":"c","severity":10,
   "key":[{"path":"user"}],"ts":{"path":"t"},
   "strings":{"a":{"buffer":"evt","content":"fail"}},
   "condition":"a","state":{"set":"f"}},
  {"id":"bf","name":"b","category":"c","severity":80,
   "key":[{"path":"user"}],"ts":{"path":"t"},
   "strings":{"a":{"buffer":"evt","content":"fail"}},
   "condition":"a and count(f, 60) >= 3"}
]"#;

fn rules() -> RuleSet {
    RuleSet::compile(parse_ruleset(BRUTE).unwrap()).unwrap()
}

// Three fails for "bob" at t=100,120,140 (within a 60-window of the 3rd) plus one
// stray for "eve" — stored shuffled so only a real ORDER BY ts trips brute force.
fn events() -> Vec<(i64, serde_json::Value)> {
    vec![
        (
            140,
            serde_json::json!({ "user": "bob", "t": 140, "evt": "login_fail" }),
        ),
        (
            100,
            serde_json::json!({ "user": "bob", "t": 100, "evt": "login_fail" }),
        ),
        (
            50,
            serde_json::json!({ "user": "eve", "t": 50, "evt": "login_fail" }),
        ),
        (
            120,
            serde_json::json!({ "user": "bob", "t": 120, "evt": "login_fail" }),
        ),
    ]
}

#[cfg(feature = "pg-live")]
#[test]
fn pg_event_stream_orders_and_correlates() {
    use argon_matrix::PostgresEventStream;
    use postgres::{Client, NoTls};
    let Ok(conn) = std::env::var("ARGON_MATRIX_PG_TEST") else {
        eprintln!("ARGON_MATRIX_PG_TEST unset — skipping live pg event-stream test");
        return;
    };
    let mut client = Client::connect(&conn, NoTls).expect("connect pg");
    client
        .batch_execute(
            "drop table if exists events_corr; \
             create table events_corr(id serial primary key, ts bigint, doc jsonb);",
        )
        .unwrap();
    for (ts, v) in events() {
        client
            .execute(
                "insert into events_corr(ts, doc) values ($1, $2::text::jsonb)",
                &[&ts, &serde_json::to_string(&v).unwrap()],
            )
            .unwrap();
    }
    drop(client);

    let engine = rules();
    // batch_size(2) forces multiple FETCHes over the 4-row cursor — exercises the
    // server-side WITH HOLD cursor batching, not just a single grab.
    let mut stream = PostgresEventStream::connect(&conn, "events_corr", "doc", "ts")
        .expect("event stream")
        .batch_size(2);
    let mut store = MemoryState::new();
    let hits = engine.try_scan_stream(&mut stream, &mut store).unwrap();
    assert!(
        hits.iter().any(|d| d.rule_id == "bf"),
        "PG ORDER BY ts must deliver bob's fails in order so the 3rd trips brute force: {:?}",
        hits.iter().map(|d| &d.rule_id).collect::<Vec<_>>()
    );

    // A second stream after the first is dropped works (sequential streams; each
    // owns its connection and CLOSEs its cursor on drop).
    let mut s2 =
        PostgresEventStream::connect(&conn, "events_corr", "doc", "ts").expect("reconnect");
    let mut store2 = MemoryState::new();
    let again = engine.try_scan_stream(&mut s2, &mut store2).unwrap();
    assert!(
        again.iter().any(|d| d.rule_id == "bf"),
        "reusable after drop"
    );
}

#[cfg(feature = "mongo-live")]
#[test]
fn mongo_event_stream_orders_and_correlates() {
    use argon_matrix::MongoEventStream;
    use mongodb::bson::Document as BsonDoc;
    use mongodb::sync::Client;
    let Ok(uri) = std::env::var("ARGON_MATRIX_MONGO_URL") else {
        eprintln!("ARGON_MATRIX_MONGO_URL unset — skipping live mongo event-stream test");
        return;
    };
    let client = Client::with_uri_str(&uri).expect("connect mongo");
    let coll = client
        .database("argon_corr_test")
        .collection::<BsonDoc>("events");
    coll.drop().run().ok();
    let docs: Vec<BsonDoc> = events()
        .into_iter()
        .map(|(_, v)| mongodb::bson::to_document(&v).unwrap())
        .collect();
    coll.insert_many(docs).run().expect("insert events");

    let engine = rules();
    let mut stream =
        MongoEventStream::connect(&uri, "argon_corr_test", "events", "t", None).expect("stream");
    let mut store = MemoryState::new();
    let hits = engine.scan_stream(&mut stream, &mut store);
    coll.drop().run().ok();
    assert!(
        hits.iter().any(|d| d.rule_id == "bf"),
        "Mongo sort by ts must deliver bob's fails in order so the 3rd trips brute force: {:?}",
        hits.iter().map(|d| &d.rule_id).collect::<Vec<_>>()
    );
}

#[cfg(feature = "pg-live")]
#[test]
fn pg_cursor_failure_reaches_checked_scan() {
    use argon_matrix::{EventStream, PostgresEventStream, Selector, Value};
    use postgres::{Client, NoTls};

    let Ok(conn) = std::env::var("ARGON_MATRIX_PG_TEST") else {
        return;
    };
    let mut client = Client::connect(&conn, NoTls).unwrap();
    let mut stream = PostgresEventStream::connect(
        &conn,
        "(SELECT ts, jsonb_build_object('backend_pid', pg_backend_pid()) AS doc FROM generate_series(1, 2) AS ts) AS fixture",
        "doc",
        "ts",
    )
    .unwrap()
    .batch_size(1);
    let event = stream.try_next_event().unwrap().unwrap();
    let selected = event.select(&Selector::Name("backend_pid".into()));
    let Value::Int(pid) = &selected[0].value else {
        panic!("expected numeric backend ID");
    };
    let pid = i32::try_from(*pid).unwrap();
    let stopped: bool = client
        .query_one("SELECT pg_terminate_backend($1, 5000)", &[&pid])
        .unwrap()
        .get(0);
    assert!(stopped);
    let mut state = MemoryState::new();
    assert!(rules().try_scan_stream(&mut stream, &mut state).is_err());
}
