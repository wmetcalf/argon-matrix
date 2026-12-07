//! THE NET: run the REAL Postgres emitter queries against a live database and prove
//! recall-completeness — every doc a full in-process scan matches MUST survive the
//! store's candidate query. This is what the in-memory golden cannot do (it tests an
//! idealized depth-agnostic reference, not the actual SQL). Covers the array /
//! nesting / multi-predicate cases the adversarial review surfaced.
//!
//! Opt-in: set `ARGON_MATRIX_PG_TEST` to a libpq conn string for a throwaway DB, e.g.
//!   ARGON_MATRIX_PG_TEST='host=/var/run/postgresql user=coz dbname=argon_matrix_test' \
//!     cargo test --features pg-live --test pg_live_soundness
//! Skips silently if unset.
#![cfg(feature = "pg-live")]

use std::collections::HashSet;

use argon_matrix::{
    parse_ruleset, CorpusBackend, Document, FieldMapping, PostgresBackend, RuleSet, Value,
};
use postgres::{Client, NoTls};

fn conn() -> Option<String> {
    std::env::var("ARGON_MATRIX_PG_TEST").ok()
}

/// The emitter's `doc_text` catch-all: every scalar value, flattened, joined.
fn doc_text(v: &serde_json::Value) -> String {
    Document::from_json(v)
        .nodes
        .iter()
        .filter_map(|n| match &n.value {
            Value::Str(s) => Some(s.clone()),
            Value::Int(i) => Some(i.to_string()),
            Value::Float(f) => Some(f.to_string()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn load(client: &mut Client, table: &str, docs: &[(&str, serde_json::Value)]) {
    // A per-test table — these tests run in parallel against one DB.
    client
        .batch_execute(&format!(
            "drop table if exists {table}; \
             create table {table}(id text primary key, doc jsonb, doc_text text);",
        ))
        .unwrap();
    for (id, v) in docs {
        client
            .execute(
                &format!("insert into {table}(id, doc, doc_text) values ($1, $2::text::jsonb, $3)"),
                &[id, &serde_json::to_string(v).unwrap(), &doc_text(v)],
            )
            .unwrap();
    }
}

/// Recall-completeness over the live DB: every doc the full scan detects must be a
/// candidate of the real emitted SQL. Returns the candidate set for extra asserts.
fn recall(
    conn: &str,
    table: &str,
    rules_json: &str,
    mapping: FieldMapping,
    docs: &[(&str, serde_json::Value)],
) -> HashSet<String> {
    let mut client = Client::connect(conn, NoTls).expect("connect pg");
    load(&mut client, table, docs);
    drop(client);

    let rs = RuleSet::compile(parse_ruleset(rules_json).unwrap()).unwrap();
    let backend = PostgresBackend::connect(conn, table, mapping).expect("backend");
    let irs: Vec<_> = rs.rules().iter().filter_map(|r| r.prefilter_ir()).collect();
    let refs: Vec<&_> = irs.iter().collect();
    let cands: HashSet<String> = backend.candidates(&refs).into_iter().collect();

    for (id, v) in docs {
        if !rs.scan(&Document::from_json(v)).is_empty() {
            assert!(
                cands.contains(*id),
                "UNSOUND: full scan matches doc {id} but the live PG candidate query dropped it"
            );
        }
    }
    cands
}

#[test]
fn pg_eq_through_array_of_objects() {
    let Some(c) = conn() else { return };
    // `@>` misses this; jsonpath `== ` (lax) matches the array element.
    let cands = recall(
        &c,
        "argon_matrix_net_eq",
        r#"[{"id":"r","name":"n","category":"c","severity":50,
            "strings":{"m":{"buffer":"name","eq":"rdp"}},"condition":"m"}]"#,
        FieldMapping::identity("doc_text").map_name("name", ["sigs.name"]),
        &[
            ("scalar", serde_json::json!({"sigs":{"name":"rdp"}})),
            (
                "arr_obj",
                serde_json::json!({"sigs":[{"name":"tcp"},{"name":"rdp"}]}),
            ),
            ("miss", serde_json::json!({"sigs":[{"name":"ssh"}]})),
        ],
    );
    assert!(
        !cands.contains("miss"),
        "narrowing still excludes non-matches"
    );
}

#[test]
fn pg_content_substring_through_arrays() {
    let Some(c) = conn() else { return };
    recall(
        &c,
        "argon_matrix_net_content",
        r#"[{"id":"r","name":"n","category":"c","severity":50,
            "strings":{"m":{"buffer":"proto","content":"rdp"}},"condition":"m"}]"#,
        FieldMapping::identity("doc_text").map_name("proto", ["proto"]),
        &[
            ("arr", serde_json::json!({"proto":["tcp","rdp-x"]})),
            ("scalar", serde_json::json!({"proto":"a rdp b"})),
            ("miss", serde_json::json!({"proto":["ssh"]})),
        ],
    );
}

#[test]
fn pg_and_clause_over_array_fields() {
    let Some(c) = conn() else { return };
    // a AND b where both live in arrays — AND-tightened, must still keep the doc.
    recall(
        &c,
        "argon_matrix_net_and",
        r#"[{"id":"r","name":"n","category":"c","severity":50,
            "strings":{"a":{"buffer":"name","eq":"rdp"},"b":{"buffer":"tag","content":"evil"}},
            "condition":"a and b"}]"#,
        FieldMapping::identity("doc_text")
            .map_name("name", ["sigs.name"])
            .map_name("tag", ["tags"]),
        &[(
            "both",
            serde_json::json!({"sigs":[{"name":"rdp"}],"tags":["benign","evil-x"]}),
        )],
    );
}

#[test]
fn pg_keeps_documents_matched_by_indexed_paths() {
    let Some(c) = conn() else { return };
    for (table, predicate) in [
        ("argon_matrix_net_index_exists", r#""exists":true"#),
        ("argon_matrix_net_index_content", r#""content":"rdp""#),
        ("argon_matrix_net_index_eq", r#""eq":"rdp""#),
    ] {
        let rules = format!(
            r#"[{{"id":"r","name":"n","category":"c","severity":50,
            "strings":{{"m":{{"path":"sigs[0].name",{predicate}}}}},"condition":"m"}}]"#,
        );
        recall(
            &c,
            table,
            &rules,
            FieldMapping::identity("doc_text"),
            &[
                ("array", serde_json::json!({"sigs":[{"name":"rdp"}]})),
                ("key", serde_json::json!({"sigs[0]":{"name":"rdp"}})),
            ],
        );
    }
}
