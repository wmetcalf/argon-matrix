//! Structured-JSON scan throughput: read NDJSON documents on stdin, build a
//! [`Document::from_json`] for each, and scan with a selectable MPM strategy.
//!
//! This is the structured-modality analog of `scan_files`: instead of one large
//! raw-byte buffer per input, each document flattens to many small addressable
//! node buffers (the CAPE-report / ClippyShot-RedTusk model), so it exercises the
//! Stage-1 strategies (`gate`/`windowed`/`full`) on a very different profile —
//! thousands of tiny buffers rather than one big one.
//!
//! Usage:
//!   scan_json_docs <rules.json|rules.yar> [--strategy=full|gate|windowed]
//!                  [--backend=aho|vectorscan]  < docs.ndjson
//!
//! Feed it CAPE reports straight from Mongo, e.g. on the box:
//!   mongoexport --db cuckoo --collection analysis --limit 500 \
//!     | scan_json_docs rules.json --strategy=windowed

use std::io::{self, Read};
use std::time::Instant;

use argon_matrix::{import_yara, parse_ruleset, Config, Document, RuleSet};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!(
            "usage: {} <rules.json|rules.yar> [--strategy=full|gate|windowed] [--backend=aho|vectorscan]  < docs.ndjson",
            args[0]
        );
        std::process::exit(2);
    }
    let flags = &args[2..];
    let strategy = match flags.iter().find_map(|s| s.strip_prefix("--strategy=")) {
        Some("full") => argon_matrix::MpmStrategy::Full,
        Some("gate") => argon_matrix::MpmStrategy::Gate,
        Some("windowed") => argon_matrix::MpmStrategy::Windowed,
        Some(o) => panic!("unknown --strategy={o} (use full|gate|windowed)"),
        None => argon_matrix::MpmStrategy::default(),
    };
    let backend = match flags.iter().find_map(|s| s.strip_prefix("--backend=")) {
        Some("vectorscan") => argon_matrix::MpmBackend::Vectorscan,
        Some("aho") | None => argon_matrix::MpmBackend::AhoCorasick,
        Some(o) => panic!("unknown --backend={o} (use aho|vectorscan)"),
    };

    let rules_src = std::fs::read_to_string(&args[1]).expect("read rules");
    let rules = if args[1].ends_with(".yar") || args[1].ends_with(".yara") {
        import_yara(&rules_src).expect("import yara")
    } else {
        parse_ruleset(&rules_src).expect("parse rules")
    };
    let cfg = Config {
        mpm: backend,
        mpm_strategy: strategy,
        ..Config::default()
    };
    let rs = RuleSet::compile_with(rules, &cfg).expect("compile");

    // Read + parse all docs first so the timer covers only Document build + scan
    // (not stdin I/O or JSON parsing), matching scan_files' "scan loop only" timing.
    let mut input = String::new();
    io::stdin().read_to_string(&mut input).expect("read stdin");
    let bytes = input.len() as u64;
    let docs: Vec<serde_json::Value> = input
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    eprintln!("(backend={backend:?} strategy={strategy:?})");

    let mut scratch = rs.scratch();
    let mut matched = 0u64;
    let t = Instant::now();
    for v in &docs {
        let doc = Document::from_json(v);
        if !rs.scan_with(&doc, &mut scratch).is_empty() {
            matched += 1;
        }
    }
    let el = t.elapsed().as_secs_f64();
    eprintln!(
        "argon-matrix-json: {} docs / {:.1} MB in {el:.3}s -> {matched} matched | {:.0} docs/s, {:.1} MB/s",
        docs.len(),
        bytes as f64 / 1e6,
        docs.len() as f64 / el,
        bytes as f64 / 1e6 / el,
    );
}
