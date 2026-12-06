//! Streaming scan (`scan_reader`) — scan a large byte stream in overlapping windows
//! without loading it all, returning the rule ids that fired anywhere.

use std::io::Cursor;

use argon_matrix::{parse_ruleset, RuleSet};

fn engine() -> RuleSet {
    let r = r#"[
      {"id":"mz","name":"pe","category":"c","severity":40,
       "strings":{"m":{"buffer":"*","hex":"4D 5A"}},"condition":"m"},
      {"id":"evil","name":"evil","category":"c","severity":50,
       "strings":{"e":{"buffer":"*","content":"EVILMARKER"}},"condition":"e"}
    ]"#;
    RuleSet::compile(parse_ruleset(r).unwrap()).unwrap()
}

// Build a `size`-byte buffer of filler with `needle` planted at `at`.
fn planted(size: usize, at: usize, needle: &[u8]) -> Vec<u8> {
    let mut v = vec![b'.'; size];
    v[at..at + needle.len()].copy_from_slice(needle);
    v
}

#[test]
fn fires_on_a_match_within_a_chunk() {
    let data = planted(10_000, 5000, b"EVILMARKER");
    let fired = engine()
        .scan_reader("f", Cursor::new(data), 4096, 64)
        .unwrap();
    assert!(fired.contains("evil"));
}

#[test]
fn overlap_catches_a_match_straddling_a_chunk_boundary() {
    // Plant "EVILMARKER" (10 bytes) so it straddles the 4096 boundary (starts at 4090).
    let data = planted(10_000, 4090, b"EVILMARKER");
    // overlap 64 >= match length 10 → the boundary-spanning match is caught.
    let fired = engine()
        .scan_reader("f", Cursor::new(data), 4096, 64)
        .unwrap();
    assert!(
        fired.contains("evil"),
        "overlap must catch the straddling match"
    );
}

#[test]
fn clean_stream_fires_nothing() {
    let data = vec![b'x'; 20_000];
    let fired = engine()
        .scan_reader("f", Cursor::new(data), 8192, 32)
        .unwrap();
    assert!(fired.is_empty());
}

#[test]
fn matches_across_many_small_chunks() {
    let mut data = planted(3000, 100, b"EVILMARKER");
    data[0] = 0x4d;
    data[1] = 0x5a; // MZ at the very start
    let fired = engine()
        .scan_reader("f", Cursor::new(data), 256, 32)
        .unwrap();
    assert!(fired.contains("mz"));
    assert!(fired.contains("evil"));
}
