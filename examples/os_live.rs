//! Live OpenSearch store-pushdown demo (requires the `os-live` feature).
//!
//! Point it at a reachable OpenSearch/Elasticsearch cluster — e.g. an SSH tunnel
//! `ssh -L 9201:127.0.0.1:9200 user@sensor` — then:
//!
//! ```sh
//! ARGON_MATRIX_OS_URL=http://127.0.0.1:9201 ARGON_MATRIX_OS_INDEX=arkime_sessions3-201214 \
//!   cargo run --example os_live --features os-live
//! ```
//!
//! It compiles a one-predicate rule, lets the [`OpenSearchBackend`] push Stage 1
//! into a native `wildcard` query over `protocol`, and confirms with the engine.
//! Prefer a single concrete index on Arkime (its resource-usage plugin emits a
//! header per shard; a many-shard pattern can exceed the HTTP header limit).
//!
//! The matched protocol is `ARGON_MATRIX_OS_PROTO` (default `ldap`), so the same demo can
//! target whatever the cluster actually holds (e.g. `ARGON_MATRIX_OS_PROTO=rdp`).
//!
//! `ARGON_MATRIX_OS_MODE=eq` switches the rule from a substring `content` match (→ a
//! `wildcard` probe) to an exact `eq` match and declares the field a keyword (→ a
//! `term` index seek), to contrast the two pushdown tiers on the same data.

use std::time::Instant;

use argon_matrix::{
    parse_ruleset, CorpusBackend, FieldKind, FieldMapping, OpenSearchBackend, RuleSet, StoreScanner,
};

fn main() {
    let base = std::env::var("ARGON_MATRIX_OS_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:9200".to_string());
    let index =
        std::env::var("ARGON_MATRIX_OS_INDEX").unwrap_or_else(|_| "arkime_sessions3-*".to_string());
    let proto = std::env::var("ARGON_MATRIX_OS_PROTO").unwrap_or_else(|_| "ldap".to_string());
    let eq_mode = std::env::var("ARGON_MATRIX_OS_MODE").as_deref() == Ok("eq");
    let pred = if eq_mode {
        format!(r#""eq":"{proto}""#)
    } else {
        format!(r#""content":"{proto}""#)
    };
    let rule = format!(
        r#"[{{"id":"r:proto","name":"{proto}-proto","category":"net","severity":50,
        "strings":{{"m":{{"buffer":"protocol",{pred}}}}},"condition":"m"}}]"#
    );
    let mut mapping = FieldMapping::identity("__none__").map_name("protocol", ["protocol"]);
    if eq_mode {
        // arkime's `protocol` is a keyword field → the eq anchor becomes a `term`.
        mapping = mapping.set_kind("protocol", FieldKind::Keyword);
    }
    let backend = OpenSearchBackend::new(base, index, mapping).with_size(10_000);

    let rules = RuleSet::compile(parse_ruleset(&rule).unwrap()).unwrap();
    let ir = rules.rules()[0].prefilter_ir().expect("pushable");

    let t = Instant::now();
    let candidates = backend.candidates(&[&ir]).len();
    let q_ms = t.elapsed().as_secs_f64() * 1e3;

    println!(
        "protocol           : {proto} (mode={})",
        if eq_mode {
            "eq/term"
        } else {
            "content/wildcard"
        }
    );
    println!("Stage-1 candidates : {candidates} (store query {q_ms:.0} ms, capped at with_size)");
    // Stage-2 confirm re-fetches each candidate doc; set ARGON_MATRIX_STAGE1_ONLY to skip it
    // when you only want the pushdown pruning (the fast headline metric).
    if std::env::var("ARGON_MATRIX_STAGE1_ONLY").is_ok() {
        println!("Stage-2 detections : (skipped: ARGON_MATRIX_STAGE1_ONLY)");
    } else {
        let detections = StoreScanner::new(rules).scan(&backend).len();
        println!("Stage-2 detections : {detections}");
    }
}
