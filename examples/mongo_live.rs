//! Live MongoDB store-pushdown demo (requires the `mongo-live` feature).
//!
//! Point it at a reachable mongod holding a CAPE `cuckoo.analysis` collection —
//! e.g. an SSH tunnel: `ssh -L 27018:127.0.0.1:27017 user@sandbox` — then:
//!
//! ```sh
//! ARGON_MATRIX_MONGO_URL=mongodb://localhost:27018/?directConnection=true \
//!   cargo run --example mongo_live --features mongo-live
//! ```
//!
//! It compiles a one-predicate rule, lets the [`MongoBackend`] push Stage 1 into a
//! native `find` over `signatures.name`, and confirms with the full engine.
//!
//! The matched signature is `ARGON_MATRIX_SIG` (default `injection_runpe`), so the same
//! demo can target whatever the corpus holds (e.g. `ARGON_MATRIX_SIG=network_http`).

use std::time::Instant;

use argon_matrix::{
    parse_ruleset, CorpusBackend, FieldMapping, MongoBackend, RuleSet, StoreScanner,
};

fn main() {
    let uri = std::env::var("ARGON_MATRIX_MONGO_URL")
        .unwrap_or_else(|_| "mongodb://localhost:27017".to_string());
    let sig = std::env::var("ARGON_MATRIX_SIG").unwrap_or_else(|_| "injection_runpe".to_string());
    let rule = format!(
        r#"[{{"id":"r:sig","name":"{sig}","category":"cape","severity":50,
        "strings":{{"m":{{"buffer":"name","content":"{sig}"}}}},"condition":"m"}}]"#
    );
    let mapping = FieldMapping::identity("__none__").map_name("name", ["signatures.name"]);
    let backend =
        MongoBackend::connect(&uri, "cuckoo", "analysis", mapping).expect("connect to mongo");

    let rules = RuleSet::compile(parse_ruleset(&rule).unwrap()).unwrap();
    let ir = rules.rules()[0].prefilter_ir().expect("pushable");

    let total = backend.all_ids().len();
    let t = Instant::now();
    let candidates = backend.candidates(&[&ir]).len();
    let q_ms = t.elapsed().as_secs_f64() * 1e3;

    println!("signature          : {sig}");
    println!("Stage-1 candidates : {candidates} / {total} documents (store query {q_ms:.0} ms)");
    // Stage-2 confirm re-fetches each candidate's full doc; set ARGON_MATRIX_STAGE1_ONLY to
    // skip it when you only want the pushdown pruning (the fast headline metric).
    if std::env::var("ARGON_MATRIX_STAGE1_ONLY").is_ok() {
        println!("Stage-2 detections : (skipped: ARGON_MATRIX_STAGE1_ONLY)");
    } else {
        let detections = StoreScanner::new(rules).scan(&backend).len();
        println!("Stage-2 detections : {detections}");
    }
}
