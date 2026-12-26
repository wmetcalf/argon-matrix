//! Throughput harness: compile a ruleset once, scan every file in a directory
//! in-process (raw bytes), and report timing — for comparing against other
//! scanners (e.g. `time yara -r rules.yar dir`).
//!
//! Usage: `scan_files <rules.json|rules.yar> <dir> [--profile] [--grouped-regex-prefilter]`
//! With `--profile`, also print per-rule profiling (slowest rules first) using
//! the built-in [`RuleSet::scan_profiled`].

use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use argon_matrix::{Document, RuleSet};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!(
            "usage: {} <rules.json|rules.yar> <dir> [--profile] [--cutoff=N] [--backend=aho|vectorscan] [--strategy=full|gate|windowed] [--no-gate] [--grouped-regex-prefilter]",
            args[0]
        );
        std::process::exit(2);
    }
    let flags = &args[3..];
    let profile_on = flags.iter().any(|s| s == "--profile");
    let grouped_regex_prefilter = flags.iter().any(|s| s == "--grouped-regex-prefilter");
    // `--no-gate` is a back-compat alias for `--strategy=full`.
    let strategy = match flags.iter().find_map(|s| s.strip_prefix("--strategy=")) {
        Some("full") => argon_matrix::MpmStrategy::Full,
        Some("gate") => argon_matrix::MpmStrategy::Gate,
        Some("windowed") => argon_matrix::MpmStrategy::Windowed,
        Some(o) => panic!("unknown --strategy={o} (use full|gate|windowed)"),
        None if flags.iter().any(|s| s == "--no-gate") => argon_matrix::MpmStrategy::Full,
        None => argon_matrix::MpmStrategy::default(),
    };
    let cutoff = flags
        .iter()
        .find_map(|s| s.strip_prefix("--cutoff="))
        .map(|n| n.parse::<usize>().expect("--cutoff=N expects an integer"));
    let backend = match flags.iter().find_map(|s| s.strip_prefix("--backend=")) {
        Some("vectorscan") => argon_matrix::MpmBackend::Vectorscan,
        Some("aho") | None => argon_matrix::MpmBackend::AhoCorasick,
        Some(o) => panic!("unknown --backend={o} (use aho|vectorscan)"),
    };

    let rules_src = fs::read_to_string(&args[1]).expect("read rules");
    let started = Instant::now();
    let cfg = argon_matrix::Config {
        mpm: backend,
        mpm_atom_max_len: cutoff,
        mpm_strategy: strategy,
        ..argon_matrix::Config::default()
    };
    let rs = if args[1].ends_with(".yar") || args[1].ends_with(".yara") {
        if grouped_regex_prefilter {
            RuleSet::from_yara_grouped(&rules_src, &cfg)
        } else {
            RuleSet::from_yara_with(&rules_src, &cfg)
        }
        .expect("import yara")
    } else {
        if grouped_regex_prefilter {
            RuleSet::from_json_grouped(&rules_src, &cfg)
        } else {
            RuleSet::from_json_with(&rules_src, &cfg)
        }
        .expect("compile")
    };
    eprintln!(
        "(backend={backend:?} strategy={strategy:?} cutoff={cutoff:?} grouped_regex_prefilter={grouped_regex_prefilter} compile={:.3}s)",
        started.elapsed().as_secs_f64()
    );

    let files: Vec<PathBuf> = fs::read_dir(&args[2])
        .expect("read dir")
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_file())
        .collect();

    let mut scanned = 0u64;
    let mut bytes = 0u64;
    let mut matched = 0u64;
    // Reuse one ScanScratch across all files — avoids re-allocating the per-scan
    // candidacy bitset for every document.
    let mut scratch = rs.scratch();
    let mut profile = rs.profile();
    let t = Instant::now();
    for p in &files {
        if let Ok(b) = fs::read(p) {
            bytes += b.len() as u64;
            scanned += 1;
            let doc = Document::from_bytes("f", b);
            let hit = if profile_on {
                !rs.scan_profiled(&doc, &mut scratch, &mut profile)
                    .is_empty()
            } else {
                !rs.scan_with(&doc, &mut scratch).is_empty()
            };
            if hit {
                matched += 1;
            }
        }
    }
    let el = t.elapsed().as_secs_f64();
    eprintln!(
        "argon-matrix: {scanned} files / {:.1} MB in {el:.3}s -> {matched} matched | {:.0} files/s, {:.1} MB/s",
        bytes as f64 / 1e6,
        scanned as f64 / el,
        bytes as f64 / 1e6 / el,
    );

    if profile_on {
        eprintln!(
            "\n# per-rule profile (slowest first)\n# eval_ms  candidates  detections  rule_id"
        );
        for r in profile.rows(&rs).into_iter().take(20) {
            eprintln!(
                "{:>8.2}  {:>10}  {:>10}  {}",
                r.eval_nanos as f64 / 1e6,
                r.candidates,
                r.detections,
                r.rule_id,
            );
        }
    }
}
