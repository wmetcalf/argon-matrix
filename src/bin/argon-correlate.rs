//! `argon-correlate` — run a cross-store correlation entirely from JSON.
//!
//! Usage:
//!   argon-correlate <rules.json> <topology.json>
//!
//! `<rules.json>` is the JSON DSL ruleset (the detection content); `<topology.json>`
//! is the declarative wiring (which stores feed the engine + each source's join key /
//! timestamp — see `schemas/topology.schema.json`). The topology's connection strings
//! may be `env:VAR`. Detections are printed as pretty JSON.
//!
//! No per-deployment code: this generic binary loads the two documents, builds the
//! backend(s) (cross-store when the topology lists 2+), and runs the pushdown. Build
//! it with the store features your topologies use, e.g.
//!   cargo build --bin argon-correlate --features "mongo-live,pg-live,sqlite-live"

use std::process::ExitCode;

#[cfg(any(
    feature = "mongo-live",
    feature = "pg-live",
    feature = "os-live",
    feature = "sqlite-live"
))]
fn main() -> ExitCode {
    use argon_matrix::{build_correlation_backend, parse_ruleset, MemoryState, RuleSet};

    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: {} <rules.json> <topology.json>", args[0]);
        return ExitCode::from(2);
    }
    let read = |p: &str| std::fs::read_to_string(p);

    let rules = match read(&args[1]).map_err(|e| e.to_string()).and_then(|s| {
        parse_ruleset(&s)
            .map_err(|e| format!("{e:?}"))
            .and_then(|r| RuleSet::compile(r).map_err(|e| format!("{e:?}")))
    }) {
        Ok(rs) => rs,
        Err(e) => {
            eprintln!("rules ({}): {e}", args[1]);
            return ExitCode::from(1);
        }
    };

    let topology = match read(&args[2]) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("topology ({}): {e}", args[2]);
            return ExitCode::from(1);
        }
    };
    let backend = match build_correlation_backend(&topology) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("topology: {e}");
            return ExitCode::from(1);
        }
    };

    let mut state = MemoryState::new();
    let detections = match rules.scan_stream_pushdown(&backend, &mut state) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("scan: {e}");
            return ExitCode::from(1);
        }
    };
    match serde_json::to_string_pretty(&detections) {
        Ok(s) => {
            println!("{s}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("serialize: {e}");
            ExitCode::from(1)
        }
    }
}

#[cfg(not(any(
    feature = "mongo-live",
    feature = "pg-live",
    feature = "os-live",
    feature = "sqlite-live"
)))]
fn main() -> ExitCode {
    eprintln!(
        "argon-correlate needs a live-store feature — rebuild with one of \
         mongo-live / pg-live / os-live / sqlite-live"
    );
    ExitCode::from(2)
}
