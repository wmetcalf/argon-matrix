//! Native SQLite backend: the **native methodology** runs the unchanged engine
//! INSIDE SQLite (a UDF as the `WHERE` predicate), the **generic methodology**
//! pulls rows and confirms centrally. The load-bearing property is the same as
//! every other backend: both are recall-identical to a full in-process scan over
//! the same rows. Embedded SQLite (`bundled`) — no server, no file (`:memory:`).
#![cfg(feature = "sqlite-live")]

use argon_matrix::{
    parse_ruleset, Detection, Document, Methodology, RuleSet, SqliteBackend, StoreScanner,
};
use serde_json::{json, Value};

fn ruleset(json: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(json).unwrap()).unwrap()
}

// Order-independent comparison key per detection.
fn keys(v: Vec<Detection>) -> Vec<String> {
    let mut ks: Vec<String> = v
        .into_iter()
        .map(|d| format!("{}|{:?}|{:?}", d.rule_id, d.subject, d.evidence))
        .collect();
    ks.sort();
    ks
}

fn corpus() -> Vec<(&'static str, Value)> {
    vec![
        ("d1", json!({"body": "this is evil"})),
        ("d2", json!({"body": "go to http://bad.test now"})),
        ("d3", json!({"body": "evil but allowlisted here"})),
        ("d4", json!({"body": "please run POWERSHELL"})),
        ("d5", json!({"protocol": "rdp", "size": 2000})),
        ("d6", json!({"protocol": "tcp", "size": 500})),
        ("d7", json!({"pages": [{"phash": "f0f0f0f0f0f0f0f1"}]})),
        ("d8", json!({"body": "nothing of interest here"})),
    ]
}

// Mix of pushable (content/regex/eq/range/hamming) and un-pushable (nocase). The
// native path runs the real engine regardless of pushability, so it must equal a
// full scan; the generic path full-windows for the un-pushable rule and likewise
// equals a full scan.
const RULES: &str = r#"[
  {"id":"c:evil","name":"n","category":"c","severity":50,
   "strings":{"m":{"buffer":"*","content":"evil"}},"condition":"m"},
  {"id":"n:ext","name":"n","category":"c","severity":50,
   "strings":{"m":{"buffer":"*","content":"evil"},"allow":{"buffer":"*","content":"allowlisted"}},
   "condition":"m and not allow"},
  {"id":"r:url","name":"n","category":"c","severity":30,
   "strings":{"u":{"buffer":"*","re":"https?://[a-z.]+"}},"condition":"u"},
  {"id":"eq:proto","name":"n","category":"c","severity":50,
   "strings":{"m":{"buffer":"protocol","eq":"rdp"}},"condition":"m"},
  {"id":"rng:size","name":"n","category":"c","severity":50,
   "strings":{"m":{"buffer":"size","gt":1000}},"condition":"m"},
  {"id":"h:img","name":"n","category":"c","severity":70,
   "strings":{"h":{"buffer":"phash","hamming":"f0f0f0f0f0f0f0f0","max_distance":4}},"condition":"h"},
  {"id":"i:nocase","name":"n","category":"c","severity":40,
   "strings":{"m":{"buffer":"*","content":"powershell","nocase":true}},"condition":"m"}
]"#;

fn full_scan(rs: &RuleSet) -> Vec<String> {
    keys(
        corpus()
            .iter()
            .flat_map(|(_, v)| rs.scan(&Document::from_json(v)))
            .collect(),
    )
}

// Build an in-memory SQLite corpus served by SqliteBackend (the same connection
// both populates and serves it, so `:memory:` is shared — no file touched).
fn backend() -> SqliteBackend {
    let b = SqliteBackend::open(":memory:", "corpus", "id", "doc").unwrap();
    b.create_table().unwrap();
    for (id, doc) in corpus() {
        b.insert(id, &doc).unwrap();
    }
    b
}

#[test]
fn native_scan_equals_full_scan() {
    let store = StoreScanner::new(ruleset(RULES));
    let backend = backend();

    // The native methodology is actually available (runs in-DB), not a fallback.
    let native = store
        .native_detections(&backend)
        .expect("SqliteBackend provides a native methodology");
    let expected = full_scan(&ruleset(RULES));
    assert_eq!(
        keys(native),
        expected,
        "native (in-DB) scan must equal full scan"
    );

    // And Methodology::Native via the dispatch yields the same.
    assert_eq!(
        keys(store.scan_with(&backend, Methodology::Native)),
        expected
    );
}

#[test]
fn generic_scan_equals_full_scan() {
    let store = StoreScanner::new(ruleset(RULES));
    assert_eq!(
        keys(store.scan_with(&backend(), Methodology::Generic)),
        full_scan(&ruleset(RULES)),
        "generic (fetch + Stage-2) scan must equal full scan"
    );
}

#[test]
fn auto_matches_native_and_generic() {
    let store = StoreScanner::new(ruleset(RULES));
    let backend = backend();
    let expected = full_scan(&ruleset(RULES));
    // Auto prefers native, but the result is the one true answer regardless.
    assert_eq!(keys(store.scan(&backend)), expected);
    assert_eq!(keys(store.scan_with(&backend, Methodology::Auto)), expected);
}

#[test]
fn negation_holds_in_native_path() {
    // d3 ("evil but allowlisted") matches c:evil but NOT n:ext (allowlisted).
    let store = StoreScanner::new(ruleset(RULES));
    let dets = store.scan_with(&backend(), Methodology::Native);
    assert!(
        dets.iter().any(|d| d.rule_id == "c:evil"),
        "c:evil should fire"
    );
    // n:ext fires on d1 (evil, no allowlist) but the in-DB engine still rejects d3.
    assert!(dets.iter().any(|d| d.rule_id == "n:ext"));
    let n_ext_count = dets.iter().filter(|d| d.rule_id == "n:ext").count();
    assert_eq!(
        n_ext_count, 1,
        "n:ext must fire only on d1, not the allowlisted d3"
    );
}

// Guards the recall fix: the native path must NOT cap its result. Every one of N
// matching rows must yield a detection (a re-introduced LIMIT < N would drop some).
#[test]
fn native_does_not_truncate_large_corpus() {
    const N: usize = 500;
    let one_rule = r#"[{"id":"c:evil","name":"n","category":"c","severity":50,
        "strings":{"m":{"buffer":"*","content":"evil"}},"condition":"m"}]"#;
    let b = SqliteBackend::open(":memory:", "corpus", "id", "doc").unwrap();
    b.create_table().unwrap();
    for i in 0..N {
        b.insert(&format!("d{i}"), &json!({"body": "this is evil"}))
            .unwrap();
    }
    let store = StoreScanner::new(ruleset(one_rule));
    let native = store.native_detections(&b).expect("native");
    assert_eq!(
        native.len(),
        N,
        "native must return all {N} matches, uncapped"
    );
    // Generic (candidates = all_ids full window) must also return all N.
    assert_eq!(store.scan_with(&b, Methodology::Generic).len(), N);
}

#[test]
fn generic_fetch_exceeds_sqlite_variable_limit() {
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    conn.execute_batch(
        r#"CREATE TABLE corpus (id TEXT PRIMARY KEY, doc TEXT);
           WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<33000)
           INSERT INTO corpus SELECT CAST(n AS TEXT),
               CASE WHEN n=33000 THEN '{"body":"evil"}' ELSE '{"body":"clean"}' END
           FROM ids;"#,
    )
    .unwrap();
    let backend = SqliteBackend::from_connection(conn, "corpus", "id", "doc");
    let scanner = StoreScanner::new(ruleset(RULES));
    let detections = scanner.scan_with(&backend, Methodology::Generic);
    assert_eq!(detections.len(), 2);
    assert!(detections.iter().any(|d| d.rule_id == "c:evil"));
}

#[test]
fn checked_sqlite_scans_agree_with_full_scan() {
    let rules = ruleset(RULES);
    let backend = backend();
    for method in [Methodology::Generic, Methodology::Native, Methodology::Auto] {
        assert_eq!(
            keys(backend.scan_checked(&rules, method).unwrap()),
            full_scan(&rules)
        );
    }
}

#[test]
fn checked_sqlite_scans_report_invalid_json() {
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    conn.execute_batch(
        r#"CREATE TABLE corpus (id TEXT PRIMARY KEY, doc TEXT);
           INSERT INTO corpus VALUES ('valid', '{"body":"evil"}'), ('broken', '{');"#,
    )
    .unwrap();
    let backend = SqliteBackend::from_connection(conn, "corpus", "id", "doc");
    let rules = ruleset(RULES);

    for method in [Methodology::Generic, Methodology::Native, Methodology::Auto] {
        let error = backend.scan_checked(&rules, method).unwrap_err();
        assert!(error.to_string().contains("broken"));
        assert!(error.to_string().contains("invalid JSON"));
    }

    let scanner = StoreScanner::new(rules);
    assert_eq!(scanner.scan_with(&backend, Methodology::Generic).len(), 2);
    assert_eq!(scanner.scan_with(&backend, Methodology::Native).len(), 2);
}

#[test]
fn checked_sqlite_scans_report_null_ids_even_on_nonmatching_rows() {
    for body in ["clean", "evil"] {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE corpus (id TEXT PRIMARY KEY, doc TEXT)")
            .unwrap();
        let doc = json!({"body": body});
        conn.execute("INSERT INTO corpus VALUES (NULL, ?1)", [doc.to_string()])
            .unwrap();
        let backend = SqliteBackend::from_connection(conn, "corpus", "id", "doc");
        let rules = ruleset(RULES);
        for method in [Methodology::Generic, Methodology::Native, Methodology::Auto] {
            let error = backend.scan_checked(&rules, method).unwrap_err();
            assert!(error.contains("id"), "{error}");
        }

        let expected = keys(rules.scan(&Document::from_json(&doc)));
        let scanner = StoreScanner::new(rules);
        assert_eq!(keys(scanner.native_detections(&backend).unwrap()), expected);
    }
}
