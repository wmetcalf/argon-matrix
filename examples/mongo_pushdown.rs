//! Live store-pushdown demo against a CAPE MongoDB report collection.
//!
//! Prints the argon-matrix-emitted Mongo *candidate* filter (run it server-side to fetch
//! candidates), then reads candidate docs as NDJSON on stdin and does the exact
//! Stage-2 confirmation — emitting one `MATCH id=<n>` line per real detection.
//! The docs are expected projected to `{info:{id}, signature:[<names>]}` so the
//! `signature` buffer lines up with the rule below.
//!
//! Run: `cargo run --features store --example mongo_pushdown`

use std::io::{self, BufRead};

use argon_matrix::{parse_ruleset, Document, FieldMapping, MongoEmitter, RuleSet};

const RULES: &str = r#"[{
  "id":"inject_and_beacon",
  "name":"RWX process injection with an HTTP beacon",
  "category":"behavior","severity":80,"confidence":0.9,
  "strings":{
    "inj":{"buffer":"signature","content":"injection_rwx"},
    "net":{"buffer":"signature","content":"network_http"}
  },
  "condition":"inj and net"
}]"#;

fn main() {
    let rules = parse_ruleset(RULES).expect("rules parse");

    // Map the argon-matrix `signature` buffer to CAPE's array field for the store query.
    let mapping = FieldMapping::identity("__any__").map_name("signature", ["signatures.name"]);
    let emitter = MongoEmitter::new(mapping);
    for r in &rules {
        if let Some(ir) = r.prefilter_ir() {
            if let Some(f) = emitter.filter(&ir) {
                eprintln!("CANDIDATE_FILTER {}", serde_json::to_string(&f).unwrap());
            }
        }
    }

    let rs = RuleSet::compile(rules).expect("compile");
    let mut scanned = 0u64;
    let mut matched = 0u64;
    for line in io::stdin().lock().lines() {
        let line = line.unwrap_or_default();
        if line.trim().is_empty() {
            continue;
        }
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else {
            continue;
        };
        scanned += 1;
        let doc = Document::from_json(&v);
        if !rs.scan(&doc).is_empty() {
            matched += 1;
            let id = v
                .get("info")
                .and_then(|i| i.get("id"))
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            println!("MATCH id={id}");
        }
    }
    eprintln!("ARGON_MATRIX_CONFIRM scanned={scanned} matched={matched}");
}
