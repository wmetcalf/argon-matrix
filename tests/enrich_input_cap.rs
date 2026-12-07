//! #6: an enrichment callout whose resolved input exceeds max_enrich_input_bytes is
//! NOT emitted (so the host never materializes a possibly-OOM-sized input), and the
//! skip is surfaced via ScanOutcome::enrich_inputs_skipped.

use argon_matrix::{parse_ruleset, Config, Document, RuleSet, ScanLimits};

const RULES: &str = r#"[{"id":"r","name":"n","category":"c","severity":50,
    "strings":{"gate":{"buffer":"*","content":"MZ"}},"condition":"gate",
    "enrich":{"when":"gate","tool":"pe","input":"*","as":"pe","contract":"json"}}]"#;

fn compile(max_enrich: Option<usize>) -> RuleSet {
    let config = Config {
        limits: ScanLimits {
            max_enrich_input_bytes: max_enrich,
            ..Default::default()
        },
        ..Default::default()
    };
    RuleSet::compile_with(parse_ruleset(RULES).unwrap(), &config).unwrap()
}

#[test]
fn oversized_enrich_input_is_skipped_and_surfaced() {
    // Primary buffer (the `*` input) is 66 bytes, contains MZ. The gate fires, but
    // the input exceeds a 16-byte cap → the callout is dropped, visibly.
    let mut buf = b"MZ".to_vec();
    buf.extend_from_slice(&[0x90u8; 64]);
    let outcome = compile(Some(16)).scan_enriched(&Document::from_bytes("f", buf));
    assert!(
        outcome.enrichments.is_empty(),
        "over-cap input → no callout emitted"
    );
    assert_eq!(outcome.enrich_inputs_skipped, 1, "the skip is surfaced");
}

#[test]
fn within_cap_emits_callout() {
    let mut buf = b"MZ".to_vec();
    buf.extend_from_slice(&[0x90u8; 8]);
    let outcome = compile(Some(4096)).scan_enriched(&Document::from_bytes("f", buf));
    assert_eq!(outcome.enrichments.len(), 1);
    assert_eq!(outcome.enrich_inputs_skipped, 0);
}

#[test]
fn oversized_context_and_tool_inputs_are_skipped() {
    let rules = r#"[{"id":"r","name":"n","category":"c","severity":50,
        "strings":{"gate":{"buffer":"primary","content":"go"}},"condition":"gate",
        "enrich":{"when":"gate","tool":"review","input":"primary","as":"result",
          "context":[{"label":"context","input":"context"}],
          "tools":[{"name":"lookup","description":"Look up details",
              "parameters":{"type":"object"},"run":{"tool":"lookup","input":"bound"}}]}}]"#;
    let config = Config {
        limits: ScanLimits {
            max_enrich_input_bytes: Some(8),
            ..Default::default()
        },
        ..Default::default()
    };
    let rs = RuleSet::compile_with(parse_ruleset(rules).unwrap(), &config).unwrap();
    for (context, bound) in [("large context", "ok"), ("ok", "large bound input")] {
        let doc = Document::from_json(&serde_json::json!({
            "primary":"go","context":context,"bound":bound
        }));
        let outcome = rs.scan_enriched(&doc);
        assert!(outcome.enrichments.is_empty());
        assert_eq!(outcome.enrich_inputs_skipped, 1);
    }
}

#[test]
fn a_file_with_an_unavailable_size_suppresses_a_capped_request() {
    let mut doc = Document::from_bytes("payload", b"MZ".to_vec());
    let file = std::env::temp_dir().join(format!("argon-input-cap-{}", std::process::id()));
    std::fs::write(&file, b"sample").unwrap();
    doc.push_file_buffer("artifact", &file).unwrap();
    std::fs::remove_file(&file).unwrap();

    let rules = RuleSet::compile_with(
        parse_ruleset(&RULES.replace(r#""input":"*""#, r#""input":"artifact""#)).unwrap(),
        &Config {
            limits: ScanLimits {
                max_enrich_input_bytes: Some(16),
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .unwrap();
    let outcome = rules.scan_enriched(&doc);
    assert!(outcome.enrichments.is_empty());
    assert_eq!(outcome.enrich_inputs_skipped, 1);
}
