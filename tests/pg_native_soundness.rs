//! THE NATIVE NET: drive the `pg_argon_matrix` extension through
//! `PostgresNativeBackend` against a live database and prove the native
//! methodology is recall-IDENTICAL to a full in-process scan — `am_scan` runs the
//! real engine inside PostgreSQL, so the detection set it returns must equal what
//! `RuleSet::scan` produces over the same documents (the native path is
//! authoritative, not an over-approximation).
//!
//! Requires the `pg_argon_matrix` extension installed in the target cluster
//! (`cargo pgrx install`), which is why this runs in the project's Docker image
//! rather than the host. Opt-in:
//!   ARGON_MATRIX_PG_NATIVE_TEST='host=/var/run/postgresql user=dev dbname=postgres' \
//!     cargo test --features pg-live --test pg_native_soundness
//! Skips silently if unset.
#![cfg(feature = "pg-live")]

use argon_matrix::{
    parse_ruleset, Detection, Document, Methodology, PostgresNativeBackend, RuleSet, StoreScanner,
};
use postgres::{Client, NoTls};

fn conn() -> Option<String> {
    std::env::var("ARGON_MATRIX_PG_NATIVE_TEST").ok()
}

fn keys(v: Vec<Detection>) -> Vec<String> {
    let mut ks: Vec<String> = v
        .into_iter()
        .map(|d| format!("{}|{:?}|{:?}", d.rule_id, d.subject, d.evidence))
        .collect();
    ks.sort();
    ks
}

fn load(client: &mut Client, table: &str, docs: &[(&str, serde_json::Value)]) {
    // The `pg_argon_matrix` extension is a DB-global precondition (the Docker
    // harness runs `CREATE EXTENSION` once); creating it per-test would race across
    // the parallel test threads. Per-test tables keep the tests independent.
    client
        .batch_execute(&format!(
            "drop table if exists {table}; \
             create table {table}(id text primary key, doc jsonb);",
        ))
        .unwrap();
    for (id, v) in docs {
        client
            .execute(
                &format!("insert into {table}(id, doc) values ($1, $2::text::jsonb)"),
                &[id, &serde_json::to_string(v).unwrap()],
            )
            .unwrap();
    }
}

/// Assert the native (in-DB) detection set equals a full in-process scan over the
/// same docs. Returns the native detections for extra asserts.
fn native_equals_full(
    conn: &str,
    table: &str,
    rules_json: &str,
    docs: &[(&str, serde_json::Value)],
) -> Vec<Detection> {
    let mut client = Client::connect(conn, NoTls).expect("connect pg");
    load(&mut client, table, docs);
    drop(client);

    let rs = RuleSet::compile(parse_ruleset(rules_json).unwrap()).unwrap();
    let scanner = StoreScanner::new(rs);
    let backend =
        PostgresNativeBackend::connect(conn, table, "id", "doc", rules_json).expect("backend");

    // The native methodology must actually be available (the extension answered).
    let native = scanner
        .native_detections(&backend)
        .expect("am_scan native methodology");

    // Full in-process scan over the same JSON docs.
    let rs2 = RuleSet::compile(parse_ruleset(rules_json).unwrap()).unwrap();
    let full: Vec<Detection> = docs
        .iter()
        .flat_map(|(_, v)| rs2.scan(&Document::from_json(v)))
        .collect();

    assert_eq!(
        keys(native.clone()),
        keys(full),
        "native (in-DB am_scan) must equal a full in-process scan"
    );
    // Methodology::Native via the dispatch yields the same set.
    assert_eq!(
        keys(scanner.scan_with(&backend, Methodology::Native)),
        keys(native.clone())
    );
    native
}

// Content / regex / equality / numeric range / negation — over scalars AND arrays,
// including an array-of-objects (the case the generic PG emitter needed jsonpath
// for; the native engine flattens it identically in-DB, so it "just works").
const RULES: &str = r#"[
  {"id":"c:evil","name":"n","category":"c","severity":50,
   "strings":{"m":{"buffer":"*","content":"evil"}},"condition":"m"},
  {"id":"n:ext","name":"n","category":"c","severity":50,
   "strings":{"m":{"buffer":"*","content":"evil"},"allow":{"buffer":"*","content":"allowlisted"}},
   "condition":"m and not allow"},
  {"id":"r:url","name":"n","category":"c","severity":30,
   "strings":{"u":{"buffer":"*","re":"https?://[a-z.]+"}},"condition":"u"},
  {"id":"eq:proto","name":"n","category":"c","severity":50,
   "strings":{"m":{"buffer":"name","eq":"rdp"}},"condition":"m"},
  {"id":"rng:size","name":"n","category":"c","severity":50,
   "strings":{"m":{"buffer":"size","gt":1000}},"condition":"m"}
]"#;

#[test]
fn native_scan_equals_full_scan() {
    let Some(c) = conn() else { return };
    let dets = native_equals_full(
        &c,
        "am_native_mixed",
        RULES,
        &[
            ("d1", serde_json::json!({"body": "this is evil"})),
            (
                "d2",
                serde_json::json!({"body": "evil but allowlisted here"}),
            ),
            (
                "d3",
                serde_json::json!({"body": "go to http://bad.test now"}),
            ),
            // equality through an array-of-objects (the adversarial emitter case):
            (
                "d4",
                serde_json::json!({"sigs": [{"name": "tcp"}, {"name": "rdp"}]}),
            ),
            ("d5", serde_json::json!({"size": 2000})),
            ("d6", serde_json::json!({"body": "nothing of interest"})),
        ],
    );
    // sanity: the negation actually held in-DB (d2 fires c:evil but NOT n:ext).
    let n_ext = dets.iter().filter(|d| d.rule_id == "n:ext").count();
    assert_eq!(n_ext, 1, "n:ext fires only on d1, not allowlisted d2");
    assert!(
        dets.iter().any(|d| d.rule_id == "eq:proto"),
        "eq through array-of-objects"
    );
    assert!(dets.iter().any(|d| d.rule_id == "rng:size"));
}

#[test]
fn native_empty_corpus_and_no_match() {
    let Some(c) = conn() else { return };
    let dets = native_equals_full(
        &c,
        "am_native_nomatch",
        RULES,
        &[("d1", serde_json::json!({"body": "benign"}))],
    );
    assert!(dets.is_empty(), "no rule should fire");
}
