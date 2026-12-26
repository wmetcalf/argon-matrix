//! `pg_argon_matrix` — the argon-matrix detection engine as a native PostgreSQL
//! extension (pgrx). This is the **native methodology** for the store-pushdown
//! layer's Postgres backend (see ADR 001 + `argon_matrix::store::Methodology`):
//! instead of translating a rule into an approximate candidacy query and
//! confirming centrally (the *generic* methodology, `PostgresEmitter`), the
//! unchanged engine runs **inside the PostgreSQL backend process** as SQL
//! functions, so a `WHERE am_match(doc, rules)` predicate returns exactly the
//! rows the engine matches — sound by construction, no document egress.
//!
//! JSONB functions (see also the BSON bytea entry points below):
//!   * `am_match(doc jsonb, rules text) -> bool`  — does any rule fire on `doc`?
//!   * `am_scan(doc jsonb, rules text)  -> jsonb` — the full `Detection[]` array.
//!
//! The compiled `RuleSet` is cached per backend process, keyed by the rules text,
//! so a corpus scan compiles each ruleset once. PostgreSQL backends are
//! single-threaded and parallel workers are separate *processes*, so a
//! `thread_local` cache holding `Rc<RuleSet>` is sufficient and needs no `unsafe`
//! (contrast the SQLite UDF, which borrows a ruleset across an FFI boundary).

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use argon_matrix::{parse_ruleset, Config, Document, RuleSet, ScanDiagnostics, ScanLimits};
use pgrx::prelude::*;

::pgrx::pg_module_magic!(name, version);

/// Scan the original wire bytes without converting BSON to JSONB. Incomplete
/// coverage must not silently remove a row from a WHERE clause.
fn bson_hits(doc: &[u8], rules: &str) -> Vec<argon_matrix::Detection> {
    let doc = Document::from_bson(doc).unwrap_or_else(|e| error!("invalid BSON input: {e}"));
    let (hits, diagnostics) = compiled(rules).scan_with_diagnostics(&doc);
    if diagnostics.any_capped() {
        error!("incomplete BSON scan: {:?}", diagnostics);
    }
    hits
}
#[pg_extern(immutable, parallel_safe)]
fn am_match_bson(doc: &[u8], rules: &str) -> bool {
    !bson_hits(doc, rules).is_empty()
}

/// JSON text preserves escaped NUL in detection evidence (JSONB cannot).
#[pg_extern(immutable, parallel_safe)]
fn am_scan_bson(doc: &[u8], rules: &str) -> String {
    serde_json::to_string(&bson_hits(doc, rules))
        .unwrap_or_else(|_| error!("cannot serialize detections"))
}

/// Bound the per-backend cache so a workload issuing many distinct rule strings
/// can't grow it without limit (memory). On overflow it is flushed (subsequent
/// scans recompile) — the common case is a single ruleset reused across a scan.
const MAX_CACHED_RULESETS: usize = 64;

/// Don't cache an absurdly large rule string: with the entry-count cap alone, 64
/// huge rulesets could still bloat the backend. An over-size ruleset still runs (it
/// just recompiles each call) — bounds cache memory without losing functionality.
const MAX_CACHED_RULES_BYTES: usize = 256 * 1024;

/// Fail-safe scan caps applied to EVERY in-database scan — the extension runs the
/// engine inside the PostgreSQL backend process, so a hostile `doc`/`rules` must not
/// be able to consume unbounded backend CPU/memory. Conservative defaults; a hit is
/// surfaced as a PostgreSQL `WARNING` (see [`warn_if_capped`]).
fn scan_config() -> Config {
    Config {
        limits: ScanLimits {
            max_node_bytes: Some(16 * 1024 * 1024),
            max_derived_nodes: Some(100_000),
            max_for_iterations: Some(1_000_000),
            max_enrich_input_bytes: None, // enrichment is not used by am_match/am_scan
            max_hash_radius: Some(24),    // cap phash BK-tree search (degenerates past ~24/64)
        },
        ..Default::default()
    }
}

/// Emit a PostgreSQL `WARNING` when a matcher error or cap affected coverage.
fn warn_if_capped(d: &ScanDiagnostics) {
    if d.any_capped() {
        warning!("pg_argon_matrix: scan may be incomplete ({:?})", d);
    }
}

thread_local! {
    /// Per-backend-process cache: rules TEXT -> compiled ruleset. Keyed on the full
    /// string (not a hash) so a hash collision can never run the wrong ruleset.
    static RULESET_CACHE: RefCell<HashMap<String, Rc<RuleSet>>> = RefCell::new(HashMap::new());
}

/// Compile (and cache) the ruleset for this backend process. Raises a PostgreSQL
/// ERROR on a malformed/invalid ruleset rather than silently matching nothing.
fn compiled(rules: &str) -> Rc<RuleSet> {
    if let Some(rs) = RULESET_CACHE.with(|c| c.borrow().get(rules).cloned()) {
        return rs;
    }
    let parsed =
        parse_ruleset(rules).unwrap_or_else(|e| error!("pg_argon_matrix: rule parse error: {e}"));
    // Compile with the in-DB fail-safe caps so every scan is bounded.
    let rs = RuleSet::compile_with(parsed, &scan_config())
        .unwrap_or_else(|e| error!("pg_argon_matrix: rule compile error: {e}"));
    let rs = Rc::new(rs);
    // Cache for reuse — but not an over-size ruleset (bounds cache memory beyond the
    // entry count); an uncached ruleset still runs, it just recompiles each call.
    if rules.len() <= MAX_CACHED_RULES_BYTES {
        RULESET_CACHE.with(|c| {
            let mut m = c.borrow_mut();
            if m.len() >= MAX_CACHED_RULESETS {
                m.clear();
            }
            m.insert(rules.to_string(), rs.clone());
        });
    }
    rs
}

/// True if any rule in `rules` fires on `doc`. Use as a `WHERE` predicate to push
/// the authoritative match into PostgreSQL.
#[pg_extern(immutable, parallel_safe)]
fn am_match(doc: pgrx::JsonB, rules: &str) -> bool {
    let rs = compiled(rules);
    let (dets, diag) = rs.scan_with_diagnostics(&Document::from_json(&doc.0));
    warn_if_capped(&diag);
    !dets.is_empty()
}

/// The full `Detection[]` array (as `jsonb`) for `doc` under `rules` — `[]` when
/// nothing fires.
#[pg_extern(immutable, parallel_safe)]
fn am_scan(doc: pgrx::JsonB, rules: &str) -> pgrx::JsonB {
    let rs = compiled(rules);
    let (dets, diag) = rs.scan_with_diagnostics(&Document::from_json(&doc.0));
    warn_if_capped(&diag);
    pgrx::JsonB(serde_json::to_value(&dets).unwrap_or_else(|_| serde_json::json!([])))
}

/// The engine version this extension was built against.
#[pg_extern(immutable, parallel_safe)]
fn am_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(any(test, feature = "pg_test"))]
#[pg_schema]
mod tests {
    use pgrx::prelude::*;

    // A small ruleset reused across the tests.
    const RULES: &str = r#"[
      {"id":"c:evil","name":"n","category":"c","severity":50,
       "strings":{"m":{"buffer":"*","content":"evil"}},"condition":"m"},
      {"id":"n:ext","name":"n","category":"c","severity":50,
       "strings":{"m":{"buffer":"*","content":"evil"},"allow":{"buffer":"*","content":"allowlisted"}},
       "condition":"m and not allow"},
      {"id":"eq:proto","name":"n","category":"c","severity":50,
       "strings":{"m":{"buffer":"protocol","eq":"rdp"}},"condition":"m"}
    ]"#;

    fn rules_sql() -> String {
        // Embed the rules as a SQL string literal.
        format!("$rules${}$rules$", RULES)
    }

    #[pg_test]
    fn bson_embedded_nul() {
        // { "body": "a\0evil" } with a literal embedded NUL before the match.
        let doc = "decode('1600000002626f6479000700000061006576696c0000','hex')";
        let found =
            Spi::get_one::<bool>(&format!("SELECT am_match_bson({doc}, {})", rules_sql())).unwrap();
        assert_eq!(found, Some(true));
        let hits = Spi::get_one::<String>(&format!("SELECT am_scan_bson({doc}, {})", rules_sql()))
            .unwrap()
            .unwrap();
        let json: serde_json::Value = serde_json::from_str(&hits).unwrap();
        assert_eq!(json.as_array().unwrap().len(), 2);
    }

    #[pg_test]
    fn match_basic() {
        let hit = Spi::get_one::<bool>(&format!(
            "SELECT am_match('{{\"body\":\"this is evil\"}}'::jsonb, {})",
            rules_sql()
        ))
        .unwrap();
        assert_eq!(hit, Some(true));

        let miss = Spi::get_one::<bool>(&format!(
            "SELECT am_match('{{\"body\":\"nothing here\"}}'::jsonb, {})",
            rules_sql()
        ))
        .unwrap();
        assert_eq!(miss, Some(false));
    }

    #[pg_test]
    fn negation_holds_in_db() {
        // "evil but allowlisted" matches c:evil but NOT n:ext.
        let scan = Spi::get_one::<pgrx::JsonB>(&format!(
            "SELECT am_scan('{{\"body\":\"evil but allowlisted here\"}}'::jsonb, {})",
            rules_sql()
        ))
        .unwrap()
        .unwrap();
        let ids: Vec<String> = scan
            .0
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["rule_id"].as_str().unwrap().to_string())
            .collect();
        assert!(ids.contains(&"c:evil".to_string()));
        assert!(
            !ids.contains(&"n:ext".to_string()),
            "negation must hold in-DB"
        );
    }

    // The load-bearing property: a `WHERE am_match` scan over a corpus table
    // returns EXACTLY the rows the in-process engine matches.
    #[pg_test]
    fn where_predicate_equals_in_process_scan() {
        Spi::run("CREATE TEMP TABLE corpus (id text primary key, doc jsonb)").unwrap();
        let docs = [
            ("d1", r#"{"body":"this is evil"}"#),
            ("d2", r#"{"body":"evil but allowlisted here"}"#),
            ("d3", r#"{"protocol":"rdp","size":2000}"#),
            ("d4", r#"{"protocol":"tcp"}"#),
            ("d5", r#"{"body":"nothing of interest"}"#),
        ];
        for (id, doc) in docs {
            Spi::run(&format!(
                "INSERT INTO corpus VALUES ('{id}', '{doc}'::jsonb)"
            ))
            .unwrap();
        }

        // In-DB native match set.
        let mut native: Vec<String> = Vec::new();
        Spi::connect(|client| {
            let rows = client
                .select(
                    &format!(
                        "SELECT id FROM corpus WHERE am_match(doc, {}) ORDER BY id",
                        rules_sql()
                    ),
                    None,
                    &[],
                )
                .unwrap();
            for row in rows {
                native.push(row.get_by_name::<String, _>("id").unwrap().unwrap());
            }
        });

        // Independent in-process scan over the same JSON docs.
        let rs =
            argon_matrix::RuleSet::compile(argon_matrix::parse_ruleset(RULES).unwrap()).unwrap();
        let mut in_process: Vec<String> = docs
            .iter()
            .filter(|(_, doc)| {
                let v: serde_json::Value = serde_json::from_str(doc).unwrap();
                !rs.scan(&argon_matrix::Document::from_json(&v)).is_empty()
            })
            .map(|(id, _)| id.to_string())
            .collect();
        in_process.sort();

        assert_eq!(
            native, in_process,
            "native WHERE must equal in-process scan"
        );
        // sanity: d1 (evil) + d3 (rdp) match; d2 only c:evil (still a row), d4/d5 don't.
        assert_eq!(native, vec!["d1", "d2", "d3"]);
    }
}

/// pgrx test harness plumbing.
#[cfg(test)]
pub mod pg_test {
    pub fn setup(_options: Vec<&str>) {}
    pub fn postgresql_conf_options() -> Vec<&'static str> {
        vec![]
    }
}
