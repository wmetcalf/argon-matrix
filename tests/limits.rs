//! Fail-safe scan resource caps (`ScanLimits`) — general-lib G4.

use argon_matrix::{Config, Document, RuleSet, ScanLimits};

fn engine(json: &str, limits: ScanLimits) -> RuleSet {
    RuleSet::from_json_with(
        json,
        &Config {
            limits,
            ..Default::default()
        },
    )
    .unwrap()
}

const RULE: &str = r#"[{"id":"x","name":"n","category":"c","severity":10,
    "strings":{"m":{"buffer":"*","content":"malware"}},"condition":"m"}]"#;

#[test]
fn max_node_bytes_skips_oversized_values() {
    let limited = engine(
        RULE,
        ScanLimits {
            max_node_bytes: Some(16),
            ..Default::default()
        },
    );
    // small node (<= cap) containing the literal → matches.
    assert_eq!(
        limited
            .scan(&Document::from_bytes("f", b"malware".to_vec()))
            .len(),
        1
    );
    // oversized node (> cap) → skipped, no detection (fail-safe).
    let mut big = b"malware".to_vec();
    big.extend(std::iter::repeat_n(b'x', 100));
    assert!(limited.scan(&Document::from_bytes("f", big)).is_empty());
}

#[test]
fn default_limits_scan_everything() {
    let unlimited = engine(RULE, ScanLimits::default());
    let mut big = b"malware".to_vec();
    big.extend(std::iter::repeat_n(b'x', 100_000));
    // with no cap, a large buffer is still fully matched (behavior unchanged).
    assert_eq!(unlimited.scan(&Document::from_bytes("f", big)).len(), 1);
}

const CAPTURE_RULE: &str = r#"[{"id":"c","name":"n","category":"c","severity":10,
    "strings":{
        "prod":{"buffer":"text","re":"(?P<w>\\w+)"},
        "cons":{"buffer":"cap:w","content":"secret"}
    },
    "condition":"prod and cons"}]"#;

#[test]
fn max_derived_nodes_caps_capture_explosion() {
    // "secret" is the 3rd captured word.
    let doc = Document::from_json(&serde_json::json!({"text":"alpha beta secret gamma"}));

    // No cap → the 'secret' capture is produced and the consumer fires.
    assert_eq!(
        engine(CAPTURE_RULE, ScanLimits::default()).scan(&doc).len(),
        1
    );

    // Cap of 1 derived node → only the first capture ("alpha") survives, so the
    // consumer can't see "secret" → no detection (fail-safe, not a hang).
    let capped = engine(
        CAPTURE_RULE,
        ScanLimits {
            max_derived_nodes: Some(1),
            ..Default::default()
        },
    );
    let (detections, diagnostics) = capped.scan_with_diagnostics(&doc);
    assert!(detections.is_empty());
    assert!(
        diagnostics.any_capped(),
        "omitted captures must mark the scan incomplete"
    );
    assert_eq!(diagnostics.derived_nodes_omitted, 3);
}

#[test]
fn diagnostics_count_projected_captures_that_exceed_max_node_bytes() {
    let rules = r#"[{"id":"projection","name":"n","category":"c","severity":10,
        "strings":{"p":{"path":"text","re":"(?P<word>.)","engine":"fancy"},
                   "m":{"buffer":"cap:word","content":"�"}},"condition":"p and m"}]"#;
    let doc = Document::from_bytes("text", vec![0xff]);
    assert_eq!(engine(rules, ScanLimits::default()).scan(&doc).len(), 1);
    let limited = engine(
        rules,
        ScanLimits {
            max_node_bytes: Some(1),
            ..ScanLimits::default()
        },
    );
    let (detections, diagnostics) = limited.scan_with_diagnostics(&doc);
    assert!(detections.is_empty());
    assert_eq!(diagnostics.nodes_over_max_bytes, 0);
    assert_eq!(diagnostics.derived_nodes_omitted, 1);
}
