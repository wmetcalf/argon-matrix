//! Throughput bench: argon-matrix vs the on-box `yara` binary over one shared corpus
//! and an equivalent ruleset. Indicative (not a rigorous microbenchmark) — it exists
//! to put a real number on "how fast" and to validate the content hot-path work.
//!
//!   cargo run --release --example bench
//!   cargo run --release --features parallel --example bench   # + scan_many
//!
//! Writes a temp corpus, times argon in-process (single-thread, and scan_many under
//! `--features parallel`), then times `yara rules.yar corpus/` if `yara` is on PATH.

use std::io::Write;
use std::time::Instant;

use argon_matrix::{Document, RuleSet};

// Four rules expressible IDENTICALLY in argon JSON and YARA, so the comparison is
// apples-to-apples: two literals (one nocase), a regex, and a hex/magic gate.
const ARGON_RULES: &str = r#"[
  {"id":"evil","name":"n","category":"c","severity":50,
   "strings":{"s":{"buffer":"*","content":"evil"}},"condition":"s"},
  {"id":"api","name":"n","category":"c","severity":50,
   "strings":{"s":{"buffer":"*","content":"VirtualAlloc","nocase":true}},"condition":"s"},
  {"id":"url","name":"n","category":"c","severity":50,
   "strings":{"s":{"buffer":"*","re":"https?://[a-z0-9.]+"}},"condition":"s"},
  {"id":"mz","name":"n","category":"c","severity":50,
   "strings":{"s":{"buffer":"*","hex":"4D 5A"}},"condition":"s and uint16(0) == 0x5A4D"}
]"#;

const YARA_RULES: &str = r#"
rule evil { strings: $s = "evil" condition: $s }
rule api  { strings: $s = "VirtualAlloc" nocase condition: $s }
rule url  { strings: $s = /https?:\/\/[a-z0-9.]+/ condition: $s }
rule mz   { strings: $s = { 4D 5A } condition: $s and uint16(0) == 0x5A4D }
"#;

fn corpus(n: usize, size: usize) -> Vec<Vec<u8>> {
    // Deterministic mix: ~1/3 match a rule, sizes ~`size`. No RNG (reproducible).
    let filler = b"the quick brown fox jumps over the lazy dog 0123456789 ";
    (0..n)
        .map(|i| {
            let mut v = Vec::with_capacity(size + 32);
            while v.len() < size {
                v.extend_from_slice(filler);
            }
            v.truncate(size);
            match i % 3 {
                0 => v.extend_from_slice(b" contains evil marker "),
                1 => v.extend_from_slice(b" visit https://example.com now "),
                _ => {} // clean
            }
            if i % 5 == 0 {
                v[0] = 0x4d;
                v[1] = 0x5a; // MZ
            }
            v
        })
        .collect()
}

fn main() {
    let n = 4000;
    let size = 8 * 1024;
    let bytes_total = (n * size) as f64;
    let mb = bytes_total / (1024.0 * 1024.0);
    let raw = corpus(n, size);
    let docs: Vec<Document> = raw
        .iter()
        .enumerate()
        .map(|(i, b)| Document::from_bytes(format!("f{i}"), b.clone()))
        .collect();

    let rs = RuleSet::from_json(ARGON_RULES).expect("argon rules");

    // warm + single-thread
    let mut hits = 0usize;
    let t = Instant::now();
    for d in &docs {
        hits += rs.scan(d).len();
    }
    let secs = t.elapsed().as_secs_f64();
    println!("corpus: {n} docs x {size} B = {mb:.1} MiB, {hits} detections\n");
    println!(
        "argon  (1 thread) : {:6.0} docs/s  {:7.1} MiB/s  [{:.3}s]",
        n as f64 / secs,
        mb / secs,
        secs
    );

    #[cfg(feature = "parallel")]
    {
        let t = Instant::now();
        let all = rs.scan_many(&docs);
        let secs = t.elapsed().as_secs_f64();
        let h: usize = all.iter().map(|v| v.len()).sum();
        println!(
            "argon  (scan_many): {:6.0} docs/s  {:7.1} MiB/s  [{:.3}s, {h} detections]",
            n as f64 / secs,
            mb / secs,
            secs
        );
    }

    // yara comparison, if available
    match yara_bench(&raw, n, mb) {
        Ok(Some((secs, out))) => println!(
            "yara 4.x (CLI)    : {:6.0} docs/s  {:7.1} MiB/s  [{:.3}s]\n  (yara reported {} rule-hits)",
            n as f64 / secs,
            mb / secs,
            secs,
            out.lines().count()
        ),
        Ok(None) => println!("\n(yara not on PATH — skipping cross-engine comparison)"),
        Err(e) => println!("\n(yara comparison failed: {e})"),
    }
    strategy_ab();

    println!(
        "\nnote: yara's time includes process start + file I/O over {n} files; argon runs \n\
         in-process over in-memory buffers. Indicative, not a controlled microbenchmark."
    );
}

/// A/B the three sound MPM strategies (Full / Gate / Windowed). They differ only in
/// how the un-prefiltered `Standard` overlapping enumerator is fed, so the gap shows
/// on the workload that stresses it: MANY atoms + LARGE buffers with SPARSE hits
/// (Full/Gate run whole-buffer overlapping on an admitted buffer; Windowed runs it
/// only in small windows around SIMD-found candidate positions).
fn strategy_ab() {
    use argon_matrix::{Config, MpmStrategy};

    let n_atoms = 120;
    let rules = format!(
        "[{}]",
        (0..n_atoms)
            .map(|i| format!(
                r#"{{"id":"r{i}","name":"n","category":"c","severity":10,"strings":{{"s":{{"buffer":"*","content":"MARKER_{i:04}"}}}},"condition":"s"}}"#
            ))
            .collect::<Vec<_>>()
            .join(",")
    );

    let n = 1500;
    let size = 128 * 1024;
    let mb = (n * size) as f64 / (1024.0 * 1024.0);
    let filler = b"lorem ipsum dolor sit amet consectetur adipiscing 0123456789 ";
    let docs: Vec<Document> = (0..n)
        .map(|i| {
            let mut v = Vec::with_capacity(size + 64);
            while v.len() < size {
                v.extend_from_slice(filler);
            }
            v.truncate(size);
            v.extend_from_slice(format!("MARKER_{:04}", i % n_atoms).as_bytes()); // one sparse hit
            Document::from_bytes("f", v)
        })
        .collect();

    println!(
        "\nMPM strategy A/B: {n_atoms} atoms, {n} x {} KiB buffers ({mb:.0} MiB), sparse hits",
        size / 1024
    );
    for strat in [MpmStrategy::Full, MpmStrategy::Gate, MpmStrategy::Windowed] {
        let cfg = Config {
            mpm_strategy: strat,
            ..Default::default()
        };
        let rs = RuleSet::from_json_with(&rules, &cfg).unwrap();
        let _ = rs.scan(&docs[0]); // warm
        let t = Instant::now();
        let mut hits = 0usize;
        for d in &docs {
            hits += rs.scan(d).len();
        }
        let secs = t.elapsed().as_secs_f64();
        println!(
            "  {:9}: {:7.1} MiB/s  [{:.3}s, {hits} dets]",
            format!("{strat:?}"),
            mb / secs,
            secs
        );
    }
}

fn yara_bench(raw: &[Vec<u8>], n: usize, _mb: f64) -> std::io::Result<Option<(f64, String)>> {
    use std::process::Command;
    if Command::new("yara").arg("--version").output().is_err() {
        return Ok(None);
    }
    let dir = std::env::temp_dir().join(format!("argon_bench_{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let rules = dir.join("rules.yar");
    std::fs::File::create(&rules)?.write_all(YARA_RULES.as_bytes())?;
    for (i, b) in raw.iter().enumerate().take(n) {
        std::fs::File::create(dir.join(format!("f{i}.bin")))?.write_all(b)?;
    }
    let t = Instant::now();
    let out = Command::new("yara")
        .arg("-r")
        .arg(&rules)
        .arg(&dir)
        .output()?;
    let secs = t.elapsed().as_secs_f64();
    let _ = std::fs::remove_dir_all(&dir);
    Ok(Some((
        secs,
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )))
}
