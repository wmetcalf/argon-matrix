//! Vectorscan MPM backend — only compiled/run with `--features vectorscan`
//! (needs cmake/ragel/libboost-dev). Verifies it produces the same Detections
//! as the default Aho-Corasick backend.
#![cfg(feature = "vectorscan")]

use argon_matrix::{Config, Document, MpmBackend, RuleSet};

const RULES: &str = r#"
[
  { "id":"phish:cred", "name":"n", "category":"c", "severity":60,
    "strings": { "v": {"buffer":"ocr","content":"verify your account"},
                 "p": {"buffer":"ocr","content":"password"} },
    "condition":"v and p" },
  { "id":"net:url", "name":"n", "category":"c", "severity":70,
    "strings": { "u": {"buffer":"qr","re":"https?://[a-z.]+"} },
    "condition":"u" }
]
"#;

fn doc() -> Document {
    Document::from_json(&serde_json::json!({
        "ocr": "please verify your account and enter your password",
        "qr": ["http://evil.example"]
    }))
}

fn fired(cfg: &Config) -> Vec<String> {
    let rs = RuleSet::from_json_with(RULES, cfg).unwrap();
    let mut ids: Vec<String> = rs.scan(&doc()).into_iter().map(|d| d.rule_id).collect();
    ids.sort();
    ids
}

#[test]
fn vectorscan_matches_same_as_aho_corasick() {
    let aho = fired(&Config::default());
    let vs = fired(&Config {
        mpm: MpmBackend::Vectorscan,
        ..Config::default()
    });
    assert_eq!(aho, vec!["net:url".to_string(), "phish:cred".to_string()]);
    assert_eq!(vs, aho, "vectorscan must produce identical detections");
}

#[test]
fn vectorscan_excludes_non_candidates() {
    let cfg = Config {
        mpm: MpmBackend::Vectorscan,
        ..Config::default()
    };
    let rs = RuleSet::from_json_with(RULES, &cfg).unwrap();
    let clean = Document::from_json(&serde_json::json!({ "ocr": "totally benign", "qr": [] }));
    assert!(rs.scan(&clean).is_empty());
}
