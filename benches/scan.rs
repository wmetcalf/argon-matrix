//! Criterion benchmarks for argon-matrix: ruleset compile cost and scan throughput.
//!
//! Run with `cargo bench`. The MPM backend is a compile-time choice, so compare
//! backends across two runs:
//!
//!     cargo bench                       # aho-corasick (default)
//!     cargo bench --features vectorscan # vectorscan
//!
//! The active backend is encoded into the `scan_bytes` benchmark ids.

use std::hint::black_box;

use argon_matrix::{Document, RuleSet};
use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};

const RULES: &str = r#"[
  {"id":"c:evil","name":"malware lexicon","category":"c","severity":50,
   "strings":{"a":{"buffer":"*","content":"evil"},"b":{"buffer":"*","content":"malware"},
              "c":{"buffer":"*","content":"backdoor"}},
   "condition":"a or b or c"},
  {"id":"r:url","name":"url","category":"c","severity":30,
   "strings":{"u":{"buffer":"*","re":"https?://[a-z0-9.\\-]+"}},"condition":"u"},
  {"id":"k:chain","name":"ordered","category":"c","severity":40,
   "strings":{"ch":{"buffer":"*","chain":[{"content":"http://"},{"content":"/path","distance":0,"within":64}]}},
   "condition":"ch"},
  {"id":"s:big","name":"large field","category":"c","severity":40,
   "strings":{"sz":{"buffer":"size","gt":1000}},"condition":"sz"}
]"#;

const fn backend() -> &'static str {
    #[cfg(feature = "vectorscan")]
    {
        "vectorscan"
    }
    #[cfg(not(feature = "vectorscan"))]
    {
        "aho-corasick"
    }
}

/// A synthetic haystack of `n` bytes with a single hit near the end (so the
/// prefilter has to scan the whole buffer before confirming).
fn big_buffer(n: usize) -> Vec<u8> {
    let unit =
        b"the quick brown fox jumps over http://example.com/path lorem ipsum dolor sit amet ";
    let mut v = Vec::with_capacity(n + 8);
    while v.len() < n {
        v.extend_from_slice(unit);
    }
    v.truncate(n);
    v.extend_from_slice(b" evil ");
    v
}

fn bench_compile(c: &mut Criterion) {
    c.bench_function("compile_ruleset", |b| {
        b.iter(|| RuleSet::from_json(black_box(RULES)).unwrap());
    });
}

fn bench_scan_bytes(c: &mut Criterion) {
    let rs = RuleSet::from_json(RULES).unwrap();
    let mut g = c.benchmark_group("scan_bytes");
    for &size in &[64 * 1024usize, 1024 * 1024] {
        let doc = Document::from_bytes("f", big_buffer(size));
        g.throughput(Throughput::Bytes(size as u64));
        g.bench_with_input(BenchmarkId::new(backend(), size), &doc, |b, doc| {
            b.iter(|| black_box(rs.scan(black_box(doc))));
        });
    }
    g.finish();
}

fn bench_scan_json(c: &mut Criterion) {
    let rs = RuleSet::from_json(RULES).unwrap();
    let entries: Vec<_> = (0..1000)
        .map(|i| serde_json::json!({ "ocr": format!("entry {i} benign text"), "size": i }))
        .collect();
    let doc = Document::from_json(&serde_json::json!({ "entries": entries }));
    c.bench_function("scan_json_1000_entries", |b| {
        b.iter(|| black_box(rs.scan(black_box(&doc))));
    });
}

/// Many rules, many candidates — exercises Stage-1 candidacy marking and the
/// per-candidate Stage-2 path (where per-scan allocations show up at scale).
fn bench_many_rules(c: &mut Criterion) {
    let mut rules = String::from("[");
    for i in 0..256 {
        if i > 0 {
            rules.push(',');
        }
        rules.push_str(&format!(
            r#"{{"id":"r{i}","name":"n","category":"c","severity":10,"strings":{{"m":{{"buffer":"*","content":"tok{i:03}xyz"}}}},"condition":"m"}}"#
        ));
    }
    rules.push(']');
    let rs = RuleSet::from_json(&rules).unwrap();
    // A document carrying the even-numbered tokens → ~128 candidates fire.
    let mut body = String::new();
    for i in (0..256).step_by(2) {
        body.push_str(&format!("tok{i:03}xyz "));
    }
    let doc = Document::from_bytes("f", body.into_bytes());
    c.bench_function("scan_256_rules_128_hits", |b| {
        b.iter(|| black_box(rs.scan(black_box(&doc))));
    });
}

/// Scan many small documents reusing one `ScanScratch` (amortized candidacy
/// allocation) — the high-throughput path.
fn bench_scan_many_docs(c: &mut Criterion) {
    let mut rules = String::from("[");
    for i in 0..256 {
        if i > 0 {
            rules.push(',');
        }
        rules.push_str(&format!(
            r#"{{"id":"r{i}","name":"n","category":"c","severity":10,"strings":{{"m":{{"buffer":"*","content":"tok{i:03}xyz"}}}},"condition":"m"}}"#
        ));
    }
    rules.push(']');
    let rs = RuleSet::from_json(&rules).unwrap();
    let docs: Vec<Document> = (0..1000)
        .map(|i| Document::from_bytes("d", format!("noise tok{:03}xyz tail", i % 256).into_bytes()))
        .collect();
    c.bench_function("scan_1000_docs_reuse_scratch", |b| {
        b.iter(|| {
            let mut scratch = rs.scratch();
            let mut hits = 0usize;
            for d in &docs {
                hits += rs.scan_with(black_box(d), &mut scratch).len();
            }
            black_box(hits)
        });
    });
}

criterion_group!(
    benches,
    bench_compile,
    bench_scan_bytes,
    bench_scan_json,
    bench_many_rules,
    bench_scan_many_docs
);
criterion_main!(benches);
