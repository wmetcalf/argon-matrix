//! Streaming scan (`scan_reader`) — scan a large byte stream in overlapping windows
//! without loading it all, returning the rule ids that fired anywhere.

use std::io::Cursor;

use argon_matrix::{parse_ruleset, Config, RuleSet, ScanLimits};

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

#[test]
fn whole_word_checks_use_the_real_stream_boundaries() {
    let rules = RuleSet::from_json(
        r#"[{"id":"word","name":"Word","category":"test","severity":10,
             "strings":{"m":{"buffer":"*","content":"cat","fullword":true}},
             "condition":"m"}]"#,
    )
    .unwrap();

    for input in [b"catalog".as_slice(), b"scat rest", b"cat"] {
        let expected = rules
            .scan(&argon_matrix::Document::from_bytes("f", input.to_vec()))
            .into_iter()
            .map(|detection| detection.rule_id)
            .collect();
        assert_eq!(rules.scan_reader("f", input, 3, 2).unwrap(), expected);
    }
}

#[test]
fn regex_assertions_use_the_real_stream_boundaries() {
    let rules = RuleSet::from_json(
        r#"[{"id":"start","name":"Start","category":"test","severity":10,
             "strings":{"m":{"buffer":"*","re":"^ready","engine":"linear"}},
             "condition":"m"}]"#,
    )
    .unwrap();

    assert!(rules
        .scan_reader("f", b"laterready".as_slice(), 5, 0)
        .unwrap()
        .is_empty());
    assert!(rules
        .scan_reader("f", b"ready later".as_slice(), 2, 0)
        .unwrap()
        .contains("start"));
}

#[test]
fn whole_input_scan_reports_a_configured_size_limit() {
    let config = Config {
        limits: ScanLimits {
            max_node_bytes: Some(3),
            ..ScanLimits::default()
        },
        ..Config::default()
    };
    let rules = RuleSet::from_json_with(
        r#"[{"id":"word","name":"Word","category":"test","severity":10,
             "strings":{"m":{"buffer":"*","content":"cat","fullword":true}},
             "condition":"m"}]"#,
        &config,
    )
    .unwrap();

    assert!(rules
        .scan_reader("f", b"cat".as_slice(), 2, 1)
        .unwrap()
        .contains("word"));
    assert_eq!(
        rules
            .scan_reader("f", b"cat ".as_slice(), 2, 1)
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::InvalidData
    );
}

#[test]
fn oversized_matching_window_reports_an_error() {
    let rules = RuleSet::compile_with(
        parse_ruleset(
            r#"[{"id":"word","name":"n","category":"c","severity":50,
               "strings":{"a":{"buffer":"*","content":"cat"}},"condition":"a"}]"#,
        )
        .unwrap(),
        &argon_matrix::Config {
            limits: argon_matrix::ScanLimits {
                max_node_bytes: Some(4),
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .unwrap();
    assert!(rules
        .scan_reader("f", b"cat".as_slice(), 8, 2)
        .unwrap()
        .contains("word"));
    assert_eq!(
        rules
            .scan_reader("f", b"dog cat".as_slice(), 4, 2)
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::InvalidData
    );
}
