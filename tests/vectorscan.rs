//! Vectorscan MPM backend — only compiled/run with `--features vectorscan`
//! (needs cmake/ragel/libboost-dev). Verifies it produces the same Detections
//! as the default Aho-Corasick backend.
#![cfg(feature = "vectorscan")]

use argon_matrix::{Config, Document, MpmBackend, RuleSet, ScanScratch};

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

#[test]
fn grouped_regex_prefilter_prunes_but_preserves_order_and_evidence() {
    let rules = r#"[
        {"id":"first","name":"first","category":"test","severity":1,
         "strings":{"p":{"buffer":"message","re":"([A-Z]{3})[0-9]{4}"}},
         "condition":"p and #p >= 2"},
        {"id":"second","name":"second","category":"test","severity":1,
         "strings":{"p":{"buffer":"other","re":"[A-Z]{3}[0-9]{4}"}},
         "condition":"p"},
        {"id":"third","name":"third","category":"test","severity":1,
         "strings":{"p":{"buffer":"message","re":"[C-Z]{3}[0-9]{4}"},
                    "q":{"buffer":"kind","content":"override"}},
         "condition":"p or q"}
    ]"#;
    let plain = RuleSet::from_json(rules).unwrap();
    let gated = RuleSet::from_json_grouped(rules, &Config::default()).unwrap();
    let mut profile = gated.profile();
    let mut scratch = ScanScratch::default();
    for doc in [
        Document::from_json(&serde_json::json!({
            "message": "ABC1234 DEF4321",
            "other": "XYZ9876"
        })),
        Document::from_json(&serde_json::json!({
            "message": "ABC1234 DEF4321",
            "other": "quiet",
            "kind": "override"
        })),
        Document::from_json(&serde_json::json!({"message": "quiet", "other": "quiet"})),
    ] {
        let expected = serde_json::to_value(plain.scan(&doc)).unwrap();
        let actual =
            serde_json::to_value(gated.scan_profiled(&doc, &mut scratch, &mut profile)).unwrap();
        assert_eq!(actual, expected);
    }
    let profile = profile.rows(&gated);
    assert_eq!(
        profile
            .iter()
            .find(|p| p.rule_id == "first")
            .unwrap()
            .candidates,
        2
    );
    assert_eq!(
        profile
            .iter()
            .find(|p| p.rule_id == "second")
            .unwrap()
            .candidates,
        1
    );
}

#[test]
fn grouped_regex_prefilter_keeps_rules_with_unsupported_or_absence_branches() {
    let rules = r#"[
        {"id":"or","name":"or","category":"test","severity":1,
         "strings":{"p":{"buffer":"message","re":"[A-Z]{3}[0-9]{4}"},
                    "q":{"buffer":"message","re":"(?<=foo)bar","engine":"fancy"}},
         "condition":"p or q"},
        {"id":"absent","name":"absent","category":"test","severity":1,
         "strings":{"p":{"buffer":"message","re":"[A-Z]{3}[0-9]{4}"},
                    "q":{"buffer":"kind","exists":true}},
         "condition":"q and not p"}
    ]"#;
    let config = Config::default();
    let doc = Document::from_json(&serde_json::json!({"message": "foobar", "kind": "event"}));
    let gated = RuleSet::from_json_grouped(rules, &config).unwrap();
    let ids: Vec<_> = gated.scan(&doc).into_iter().map(|d| d.rule_id).collect();
    assert_eq!(ids, ["or", "absent"]);
}

#[test]
fn grouped_regex_prefilter_leaves_captures_and_offset_checks_to_exact_matching() {
    let rules = r#"[
       {"id":"captured","name":"capture","category":"test","severity":1,
        "strings":{"p":{"buffer":"message","re":"[A-Z]{3}(?P<num>[0-9]{4})"},
                   "n":{"buffer":"cap:num","content":"12"}},
        "condition":"p at 0 and n"},
       {"id":"whole","name":"whole","category":"test","severity":1,
        "strings":{"p":{"buffer":"*","re":"[A-Z]{3}[0-9]{4}","engine":"pcre2"}},
        "condition":"p"}
    ]"#;
    let config = Config::default();
    let plain = RuleSet::from_json(rules).unwrap();
    let gated = RuleSet::from_json_grouped(rules, &config).unwrap();
    let mut profile = gated.profile();
    let mut scratch = gated.scratch();
    for (input, ids) in [
        ("ABC1234", &["captured", "whole"][..]),
        ("xABC1234", &["whole"][..]),
        ("ABC9876", &["whole"][..]),
        ("no candidate", &[][..]),
    ] {
        let mut doc = Document::new();
        doc.push_bytes_buffer("message", input.as_bytes().to_vec());
        let expected = plain.scan(&doc);
        assert_eq!(
            expected
                .iter()
                .map(|d| d.rule_id.as_str())
                .collect::<Vec<_>>(),
            ids
        );
        let actual = gated.scan_profiled(&doc, &mut scratch, &mut profile);
        assert_eq!(
            serde_json::to_value(actual).unwrap(),
            serde_json::to_value(expected).unwrap()
        );
    }
    assert!(profile.rows(&gated).iter().all(|rule| rule.candidates == 3));
}

#[test]
fn grouped_regex_prefilter_respects_external_regex_builder_options() {
    use argon_matrix::matcher::RegexEngine;
    use argon_matrix::{parse_ruleset, Matcher};

    let mut rules = parse_ruleset(
        r#"[{"id":"external","name":"external","category":"test","severity":1,
          "strings":{"p":{"buffer":"*","re":"[A-Z]{3}"}},"condition":"p"}]"#,
    )
    .unwrap();
    let regex = regex::bytes::RegexBuilder::new("[A-Z]{3}")
        .case_insensitive(true)
        .build()
        .unwrap();
    rules[0].predicates[0].matcher = Matcher::Regex {
        engine: RegexEngine::Linear(regex),
        atoms: Vec::new(),
        fullword: false,
        wide: false,
    };
    let doc = Document::from_bytes("message", b"abc".to_vec());
    let expected = RuleSet::compile(rules.clone()).unwrap().scan(&doc);
    let config = Config::default();
    let actual = RuleSet::compile_with(rules, &config).unwrap().scan(&doc);
    assert_eq!(expected.len(), 1);
    assert_eq!(
        serde_json::to_value(actual).unwrap(),
        serde_json::to_value(expected).unwrap()
    );
}

#[test]
fn grouped_regex_prefilter_leaves_ambiguous_pcre_quantifiers_to_pcre2() {
    let rules = r#"[{"id":"braces","name":"braces","category":"test","severity":1,
        "strings":{"p":{"buffer":"*","re":"a{ 2 }","engine":"pcre2"}},
        "condition":"p"}]"#;
    let plain = RuleSet::from_json(rules).unwrap();
    let gated = RuleSet::from_json_grouped(rules, &Config::default()).unwrap();
    // PCRE2 versions differ on whitespace inside quantifiers. Both the
    // literal spelling and the repeated form must follow the linked engine.
    let mut hits = 0;
    for input in ["a{ 2 }", "aa", "miss"] {
        let doc = Document::from_bytes("message", input.as_bytes().to_vec());
        let expected = plain.scan(&doc);
        hits += expected.len();
        assert_eq!(
            serde_json::to_value(gated.scan(&doc)).unwrap(),
            serde_json::to_value(expected).unwrap(),
            "{input}"
        );
    }
    assert_eq!(hits, 1);
}

#[test]
fn yara_source_constructor_can_group_unanchored_regexes() {
    let rules = r#"rule digits { strings: $x = /[A-D][0-9]{5}/ condition: $x }"#;
    let config = Config::default();
    let gated = RuleSet::from_yara_grouped(rules, &config).unwrap();
    let mut scratch = gated.scratch();
    let mut profile = gated.profile();
    let hit = Document::from_bytes("file.data", b"A12345".to_vec());
    let miss = Document::from_bytes("file.data", b"ordinary text".to_vec());
    assert_eq!(
        gated.scan_profiled(&hit, &mut scratch, &mut profile).len(),
        1
    );
    assert!(gated
        .scan_profiled(&miss, &mut scratch, &mut profile)
        .is_empty());
    assert_eq!(profile.rows(&gated)[0].candidates, 1);
}

#[test]
fn grouped_wide_regex_keeps_utf16le_matches() {
    let rules = r#"rule w { strings: $x = /[A-D][0-9]{5}/ wide condition: $x }"#;
    let input = Document::from_bytes("file.data", b"A\x001\x002\x003\x004\x005\x00".to_vec());
    let plain = RuleSet::from_yara_with(rules, &Config::default()).unwrap();
    let gated = RuleSet::from_yara_grouped(rules, &Config::default()).unwrap();
    assert_eq!(plain.scan(&input).len(), 1);
    assert_eq!(gated.scan(&input).len(), 1);
}
