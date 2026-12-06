//! Bounded OpenSearch scan demo (requires OpenSearch 2.4+ and the `os-live` feature).
//!
//! ```sh
//! ARGON_MATRIX_OS_URL=http://127.0.0.1:9200 ARGON_MATRIX_OS_INDEX=events-* \
//! ARGON_MATRIX_OS_START_MS=1704067200000 ARGON_MATRIX_OS_END_MS=1704153600000 \
//! ARGON_MATRIX_OS_PIT_TIEBREAKER=event_id \
//!   cargo run --example os_live --features os-live
//! ```
//!
//! The timestamp field defaults to `@timestamp`. Override it with
//! `ARGON_MATRIX_OS_TIMESTAMP_FIELD`. Set `ARGON_MATRIX_OS_PIT_TIEBREAKER` to a
//! sortable keyword field whose values are unique within each index.
//! The protocol to match defaults to `ldap` and can be set with `ARGON_MATRIX_OS_PROTO`.
//! Set `ARGON_MATRIX_OS_MODE=eq` for equality matching. When `protocol` is indexed
//! as a faithful whole-value keyword, enable prefiltering with
//! `ARGON_MATRIX_OS_PROTOCOL_KEYWORD=1`.

use std::io;

use argon_matrix::{FieldKind, FieldMapping, OpenSearchBackend, RuleSet};
use serde_json::json;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let start = epoch_millis("ARGON_MATRIX_OS_START_MS")?;
    let end = epoch_millis("ARGON_MATRIX_OS_END_MS")?;
    let base =
        std::env::var("ARGON_MATRIX_OS_URL").unwrap_or_else(|_| "http://127.0.0.1:9200".into());
    let index = std::env::var("ARGON_MATRIX_OS_INDEX").unwrap_or_else(|_| "events-*".into());
    let timestamp =
        std::env::var("ARGON_MATRIX_OS_TIMESTAMP_FIELD").unwrap_or_else(|_| "@timestamp".into());
    let proto = std::env::var("ARGON_MATRIX_OS_PROTO").unwrap_or_else(|_| "ldap".into());
    let operator = if std::env::var("ARGON_MATRIX_OS_MODE").as_deref() == Ok("eq") {
        "eq"
    } else {
        "content"
    };
    let rules = RuleSet::from_json(
        &json!([{
            "id":"r:proto", "name":"Protocol match", "category":"net", "severity":50,
            "strings":{"m":{"buffer":"protocol", operator:proto}}, "condition":"m"
        }])
        .to_string(),
    )?;

    let mut mapping = FieldMapping::identity("__none__").map_name("protocol", ["protocol"]);
    if std::env::var("ARGON_MATRIX_OS_PROTOCOL_KEYWORD").as_deref() == Ok("1") {
        mapping = mapping.set_kind("protocol", FieldKind::Keyword);
    }
    let tiebreaker = std::env::var("ARGON_MATRIX_OS_PIT_TIEBREAKER").map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "set ARGON_MATRIX_OS_PIT_TIEBREAKER to a unique sortable keyword field",
        )
    })?;
    let backend = OpenSearchBackend::new(base, index, mapping).with_pit_tiebreaker(tiebreaker);
    let detections = backend.scan_bounded(&rules, &timestamp, start..end)?;
    println!("Complete bounded scan: {} detections", detections.len());
    Ok(())
}

fn epoch_millis(name: &str) -> Result<i64, io::Error> {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("set {name} to epoch milliseconds"),
            )
        })
}
