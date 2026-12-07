//! Fail-safe scan caps are configurable (ScanLimits) and VISIBLE
//! (ScanDiagnostics via scan_with_diagnostics) — a capped scan reads as incomplete,
//! not as clean coverage. Covers the DoS-hardening findings #3 (oversized node not
//! scanned at Stage 1), #13 (for-range clamped), and the flatten depth cap.

use argon_matrix::{parse_ruleset, Config, Document, RuleSet, ScanLimits};

fn compile(j: &str, limits: ScanLimits) -> RuleSet {
    let config = Config {
        limits,
        ..Default::default()
    };
    RuleSet::compile_with(parse_ruleset(j).unwrap(), &config).unwrap()
}

#[test]
fn oversized_node_skipped_and_counted() {
    // The ONLY node carrying the needle is over max_node_bytes → not scanned (Stage 1
    // prefilter included) → no detection, and the skip is surfaced.
    let rules = r#"[{"id":"r","name":"n","category":"c","severity":50,
        "strings":{"s":{"buffer":"*","content":"SECRET"}},"condition":"s"}]"#;
    let limits = ScanLimits {
        max_node_bytes: Some(8),
        ..Default::default()
    };
    let e = compile(rules, limits);
    // 100-byte node (> 8) containing SECRET.
    let mut buf = vec![b'.'; 100];
    buf[40..46].copy_from_slice(b"SECRET");
    let (dets, diag) = e.scan_with_diagnostics(&Document::from_bytes("f", buf));
    assert!(
        dets.is_empty(),
        "oversized node must not match (Stage 1 + 2 skip)"
    );
    assert_eq!(diag.nodes_over_max_bytes, 1, "the skip is surfaced");

    // Within the cap it matches and nothing is flagged.
    let e2 = compile(
        rules,
        ScanLimits {
            max_node_bytes: Some(1024),
            ..Default::default()
        },
    );
    let mut small = vec![b'.'; 20];
    small[0..6].copy_from_slice(b"SECRET");
    let (dets2, diag2) = e2.scan_with_diagnostics(&Document::from_bytes("f", small));
    assert_eq!(dets2.len(), 1);
    assert_eq!(diag2.nodes_over_max_bytes, 0);
}

#[test]
fn for_range_clamped_and_counted() {
    // `for any i in (0..1000): uint8(i) == 'X'`; the 'X' is at offset 500. With a cap
    // of 10 the loop is clamped to the first 10 offsets → miss, and the clamp shows up.
    let rules = r#"[{"id":"r","name":"n","category":"c","severity":50,
        "strings":{},"condition":"for any i in (0..1000) : ( uint8(i) == 88 )"}]"#;
    let mut buf = vec![b'.'; 600];
    buf[500] = b'X'; // 88
    let doc = Document::from_bytes("f", buf);

    let capped = compile(
        rules,
        ScanLimits {
            max_for_iterations: Some(10),
            ..Default::default()
        },
    );
    let (dets, diag) = capped.scan_with_diagnostics(&doc);
    assert!(dets.is_empty(), "clamped loop never reaches offset 500");
    assert_eq!(diag.for_iterations_clamped, 1, "the clamp is surfaced");

    // Uncapped, the loop reaches offset 500 and matches; no clamp recorded.
    let uncapped = compile(rules, ScanLimits::default());
    let (dets2, diag2) = uncapped.scan_with_diagnostics(&doc);
    assert_eq!(dets2.len(), 1);
    assert_eq!(diag2.for_iterations_clamped, 0);
}

#[test]
fn clamped_for_all_does_not_false_positive() {
    // `for all i in (0..1000): uint8(i) == '.'` — the FIRST 10 bytes are '.', the rest
    // are not. With a cap of 10 the loop only verifies the matching prefix; reporting
    // `all` satisfied there would be a FALSE POSITIVE (a fired detection that's wrong).
    // A clamped `all` must NOT fire, and the clamp is surfaced.
    let rules = r#"[{"id":"r","name":"n","category":"c","severity":50,
        "strings":{},"condition":"for all i in (0..1000) : ( uint8(i) == 46 )"}]"#;
    let mut buf = vec![b'X'; 600];
    buf[..10].fill(b'.'); // only the first 10 satisfy the body
    let doc = Document::from_bytes("f", buf);

    let capped = compile(
        rules,
        ScanLimits {
            max_for_iterations: Some(10),
            ..Default::default()
        },
    );
    let (dets, diag) = capped.scan_with_diagnostics(&doc);
    assert!(
        dets.is_empty(),
        "a clamped `for all` must not fire (the unverified tail is unknown)"
    );
    assert_eq!(diag.for_iterations_clamped, 1, "the clamp is surfaced");

    // Sanity: uncapped, the same rule correctly does NOT fire (byte 10 != '.').
    let uncapped = compile(rules, ScanLimits::default());
    assert!(uncapped.scan(&doc).is_empty());
}

#[test]
fn hash_radius_clamped_surfaced_and_drops_distant_match() {
    // A phash rule willing to match within Hamming 30; the doc phash is 16 bits away.
    let rules = r#"[{"id":"r","name":"n","category":"c","severity":50,
        "strings":{"h":{"buffer":"phash","hamming":"f0f0f0f0f0f0f0f0","max_distance":30}},
        "condition":"h"}]"#;
    // 0f0f… flips the first two bytes (8 bits each) → 16 bits from the reference.
    let doc = Document::from_json(&serde_json::json!({"phash": "0f0ff0f0f0f0f0f0"}));

    // Uncapped: 16 <= 30 → matches, nothing flagged.
    let e = compile(rules, ScanLimits::default());
    let (dets, diag) = e.scan_with_diagnostics(&doc);
    assert_eq!(dets.len(), 1);
    assert_eq!(diag.hash_radius_clamped, 0);

    // Capped at 8: the 16-bit match is beyond the cap → dropped, and the clamp shows up.
    let capped = compile(
        rules,
        ScanLimits {
            max_hash_radius: Some(8),
            ..Default::default()
        },
    );
    let (dets2, diag2) = capped.scan_with_diagnostics(&doc);
    assert!(
        dets2.is_empty(),
        "a match beyond the radius cap must be dropped"
    );
    assert_eq!(diag2.hash_radius_clamped, 1, "the clamp is surfaced");
}

#[test]
fn flatten_truncation_surfaced_in_scan() {
    // A document deeper than the build-time flatten cap reports its truncation count
    // through the same scan diagnostics.
    let mut v = serde_json::json!({"v": 1});
    for _ in 0..50 {
        v = serde_json::json!({ "a": v });
    }
    let doc = Document::from_tree_with_max_depth(&v, 5);
    let rules = r#"[{"id":"r","name":"n","category":"c","severity":50,
        "strings":{"s":{"buffer":"*","content":"zzz"}},"condition":"s"}]"#;
    let e = compile(rules, ScanLimits::default());
    let (_dets, diag) = e.scan_with_diagnostics(&doc);
    assert!(
        diag.flatten_truncations > 0,
        "flatten truncation surfaced via scan"
    );
}

/// A document nested far past the flatten cap with the matching leaf at the bottom: the
/// plain `scan` answers "no match" (the walk stopped at the cap), so the checked scan
/// must REFUSE to read that as clean — an explicit incomplete status carrying the cut
/// count and whatever the scanned part did match. Runs on a big stack: building and
/// dropping a 5000-deep `serde_json::Value` recurses.
#[test]
fn a_5000_deep_document_is_incomplete_never_a_silent_miss() {
    std::thread::Builder::new()
        .stack_size(64 * 1024 * 1024)
        .spawn(|| {
            let rules = r#"[{"id":"r","name":"n","category":"c","severity":50,
                "strings":{"u":{"buffer":"url","content":"evil.example"}},"condition":"u"}]"#;
            let rs = RuleSet::from_json(rules).unwrap();
            let mut v = serde_json::json!({"url": "http://evil.example"});
            for _ in 0..5000 {
                v = serde_json::Value::Object(serde_json::Map::from_iter([("n".into(), v)]));
            }
            let doc = Document::from_json(&v);
            assert!(doc.flatten_truncations() > 0);
            let err = rs
                .scan_checked(&doc)
                .expect_err("a truncated document must not scan as complete");
            assert!(err.flatten_truncations > 0);
            assert!(err.detections.is_empty());
            assert!(err.to_string().contains("incomplete"), "{err}");

            // The same leaf within the cap is an ordinary, complete match.
            let shallow = serde_json::json!({"a": {"b": {"url": "http://evil.example"}}});
            let dets = rs.scan_checked(&Document::from_json(&shallow)).unwrap();
            assert_eq!(dets.len(), 1);
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn truncated_rule_matches_are_provisional() {
    let rs = RuleSet::from_json(
        r#"[{"id":"r","name":"n","category":"c","severity":50,
        "strings":{"m":{"buffer":"title","content":"Review"},
                   "skip":{"buffer":"status","content":"Skip"}},
        "condition":"m and not skip"}]"#,
    )
    .unwrap();
    let input = serde_json::json!({"title": "Review", "details": {"status": "Skip"}});
    let partial = Document::from_tree_with_max_depth(&input, 1);
    let incomplete = rs.scan_checked(&partial).unwrap_err();
    assert_eq!(incomplete.flatten_truncations, 1);
    assert_eq!(incomplete.detections[0].rule_id, "r");

    let complete = Document::from_json(&input);
    assert!(rs.scan_checked(&complete).unwrap().is_empty());
}
