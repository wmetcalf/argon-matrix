//! Infer a data contract from JSON / NDJSON file(s) and print the field catalog —
//! the discovery aid for rule authors. The fields it lists are exactly the
//! selectors a rule can write (it flattens through the matcher's own walker).
//!
//! Usage:
//!   cargo run --example contract_infer -- report.json
//!   cargo run --example contract_infer -- reports.ndjson more/*.json
//!
//! Each file is parsed as a whole JSON document/array, or (failing that) as NDJSON
//! (one document per line). Point it at exported CAPE reports, RedTusk rmeta, etc.

use std::fs;

use argon_matrix::contract::Contract;
use serde_json::Value;

fn main() {
    let paths: Vec<String> = std::env::args().skip(1).collect();
    if paths.is_empty() {
        eprintln!("usage: contract_infer <file.json|file.ndjson> ...");
        std::process::exit(2);
    }

    let mut docs: Vec<Value> = Vec::new();
    for p in &paths {
        let text = match fs::read_to_string(p) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("read {p}: {e}");
                std::process::exit(1);
            }
        };
        // Whole-file JSON (a single object or an array of docs) first; else NDJSON.
        if let Ok(v) = serde_json::from_str::<Value>(&text) {
            match v {
                Value::Array(arr) => docs.extend(arr),
                other => docs.push(other),
            }
        } else {
            for (n, line) in text.lines().enumerate() {
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                match serde_json::from_str::<Value>(line) {
                    Ok(v) => docs.push(v),
                    Err(e) => {
                        eprintln!("parse {p}:{}: {e}", n + 1);
                        std::process::exit(1);
                    }
                }
            }
        }
    }

    if docs.is_empty() {
        eprintln!("no documents parsed");
        std::process::exit(1);
    }
    print!("{}", Contract::infer_json(docs.iter()).render_markdown());
}
