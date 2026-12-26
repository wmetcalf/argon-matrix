//! Engine configuration: stage-backend toggles + per-engine knobs.

use argon_matrix::{parse_ruleset_with, Config, MpmBackend, RegexPref, RuleSet};

const SIMPLE: &str = r#"[{ "id":"x","name":"n","category":"c","severity":10,
    "strings":{"a":{"buffer":"*","content":"malware"}}, "condition":"a" }]"#;

#[test]
fn from_json_with_default_config() {
    let rs = RuleSet::from_json(SIMPLE).unwrap();
    assert_eq!(rs.len(), 1);
}

#[cfg(not(feature = "vectorscan"))]
#[test]
fn selecting_vectorscan_backend_errors_without_feature() {
    let cfg = Config {
        mpm: MpmBackend::Vectorscan,
        ..Config::default()
    };
    let err = RuleSet::from_json_with(SIMPLE, &cfg).unwrap_err();
    assert!(err.to_string().contains("vectorscan"), "got: {err}");
}

#[cfg(not(feature = "vectorscan"))]
#[test]
fn selecting_grouped_regex_prefilter_errors_without_vectorscan() {
    let config = Config {
        grouped_regex_prefilter: true,
        ..Config::default()
    };
    let err = RuleSet::from_json_with(SIMPLE, &config).unwrap_err();
    assert!(err.to_string().contains("vectorscan"), "got: {err}");
}

#[cfg(feature = "vectorscan")]
#[test]
fn selecting_vectorscan_backend_works_with_feature() {
    let cfg = Config {
        mpm: MpmBackend::Vectorscan,
        ..Config::default()
    };
    let rs = RuleSet::from_json_with(SIMPLE, &cfg).unwrap();
    assert_eq!(rs.len(), 1);
}

#[test]
fn global_default_engine_linear_rejects_lookaround() {
    // No per-rule `engine`, so the global default applies; Linear rejects the
    // lookaround pattern at compile time.
    let mut cfg = Config::default();
    cfg.regex.default_pref = RegexPref::Linear;
    let r = r#"[{ "id":"x","name":"n","category":"c","severity":10,
        "strings":{"a":{"buffer":"*","re":"foo(?=bar)"}}, "condition":"a" }]"#;
    assert!(parse_ruleset_with(r, &cfg).is_err());
}

#[test]
fn global_default_engine_fancy_accepts_lookaround() {
    let mut cfg = Config::default();
    cfg.regex.default_pref = RegexPref::Fancy;
    let r = r#"[{ "id":"x","name":"n","category":"c","severity":10,
        "strings":{"a":{"buffer":"*","re":"foo(?=bar)"}}, "condition":"a" }]"#;
    let rs = RuleSet::from_json_with(r, &cfg).unwrap();
    assert_eq!(
        rs.scan(&argon_matrix::Document::from_bytes("f", b"foobar".to_vec()))
            .len(),
        1
    );
}
