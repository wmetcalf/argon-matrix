//! End-to-end foundation tests: build a document, compile rules, scan, assert.

use argon_matrix::model::Selector;
use argon_matrix::rule::{Condition, Predicate, Quant, Rule};
use argon_matrix::{Document, Matcher, RuleSet};

/// A RedTusk-ish structured document with nested entries, each carrying an `ocr`
/// buffer at different depths.
fn sample_doc() -> Document {
    let json = serde_json::json!({
        "extraction": {
            "entries": [
                { "path": "/", "ocr": "Welcome to the portal", "content_type": "text/html" },
                { "path": "/embedded/1", "ocr": "Please verify your account and enter your PASSWORD",
                  "content_type": "application/pdf" },
                { "path": "/embedded/2", "ocr": "nothing interesting here" }
            ]
        }
    });
    Document::from_json(&json)
}

fn pred(name: &str, sel: Selector, m: Matcher, q: Quant) -> Predicate {
    Predicate {
        name: name.into(),
        selector: sel,
        matcher: m,
        quant: q,
    }
}

#[test]
fn flatten_keeps_array_element_names() {
    let doc = sample_doc();
    // Every `ocr` across all nested entries is selectable by name, depth-agnostic.
    let ocr_nodes = doc.select(&Selector::Name("ocr".into()));
    assert_eq!(
        ocr_nodes.len(),
        3,
        "should find all three ocr buffers at any level"
    );
    assert!(ocr_nodes.iter().all(|n| n.name == "ocr"));
}

#[test]
fn any_quantifier_matches_credential_language_across_layers() {
    let doc = sample_doc();
    let rule = Rule {
        id: "phish:credential_language".into(),
        name: "Credential-harvest language".into(),
        category: "social_engineering".into(),
        severity: 60,
        confidence: 0.8,
        iterate: None,
        same: Vec::new(),
        enrich: None,
        scope: None,
        key: Vec::new(),
        ts: None,
        state: Vec::new(),
        extract: Vec::new(),
        meta: Vec::new(),
        silent: false,
        predicates: vec![
            pred(
                "verify",
                Selector::Name("ocr".into()),
                Matcher::content_nocase("verify your account"),
                Quant::Any,
            ),
            pred(
                "password",
                Selector::Name("ocr".into()),
                Matcher::content_nocase("password"),
                Quant::Any,
            ),
        ],
        condition: Condition::And(vec![
            Condition::Pred("verify".into()),
            Condition::Pred("password".into()),
        ]),
    };
    let rs = RuleSet::compile(vec![rule]).unwrap();
    let hits = rs.scan(&doc);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].rule_id, "phish:credential_language");
    assert_eq!(hits[0].risk_score, 48); // round(60 * 0.8)
    assert!(hits[0].evidence.iter().any(|p| p.contains("entries[1]")));
}

#[test]
fn negation_subclause_with_positive_anchor() {
    let doc = sample_doc();
    // "credential language present AND no entry is an internal template marker"
    let rule = Rule {
        id: "phish:not_internal".into(),
        name: "External credential page".into(),
        category: "social_engineering".into(),
        severity: 70,
        confidence: 0.9,
        iterate: None,
        same: Vec::new(),
        enrich: None,
        scope: None,
        key: Vec::new(),
        ts: None,
        state: Vec::new(),
        extract: Vec::new(),
        meta: Vec::new(),
        silent: false,
        predicates: vec![
            pred(
                "password",
                Selector::Name("ocr".into()),
                Matcher::content_nocase("password"),
                Quant::Any,
            ),
            pred(
                "tmpl",
                Selector::Name("ocr".into()),
                Matcher::content("INTERNAL-TEMPLATE-7731"),
                Quant::Any,
            ),
        ],
        condition: Condition::And(vec![
            Condition::Pred("password".into()),
            Condition::Not(Box::new(Condition::Pred("tmpl".into()))),
        ]),
    };
    let rs = RuleSet::compile(vec![rule]).unwrap();
    let hits = rs.scan(&doc);
    assert_eq!(
        hits.len(),
        1,
        "fires: password present, no internal-template marker"
    );
}

#[test]
fn regex_matcher_over_a_raw_buffer() {
    let doc = Document::from_bytes(
        "file.data",
        b"redirect to http://login.example.com/now".to_vec(),
    );
    let rule = Rule {
        id: "net:url_present".into(),
        name: "URL present".into(),
        category: "ioc".into(),
        severity: 30,
        confidence: 1.0,
        iterate: None,
        same: Vec::new(),
        enrich: None,
        scope: None,
        key: Vec::new(),
        ts: None,
        state: Vec::new(),
        extract: Vec::new(),
        meta: Vec::new(),
        silent: false,
        predicates: vec![pred(
            "url",
            Selector::Any,
            Matcher::regex(r"https?://[a-z0-9.\-]+").unwrap(),
            Quant::Any,
        )],
        condition: Condition::Pred("url".into()),
    };
    let rs = RuleSet::compile(vec![rule]).unwrap();
    let hits = rs.scan(&doc);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].risk_score, 30);
}

#[test]
fn no_match_emits_nothing() {
    let doc = Document::from_bytes("file.data", b"totally benign content".to_vec());
    let rule = Rule {
        id: "x:y".into(),
        name: "n".into(),
        category: "c".into(),
        severity: 10,
        confidence: 0.5,
        iterate: None,
        same: Vec::new(),
        enrich: None,
        scope: None,
        key: Vec::new(),
        ts: None,
        state: Vec::new(),
        extract: Vec::new(),
        meta: Vec::new(),
        silent: false,
        predicates: vec![pred(
            "a",
            Selector::Any,
            Matcher::content("malware"),
            Quant::Any,
        )],
        condition: Condition::Pred("a".into()),
    };
    let rs = RuleSet::compile(vec![rule]).unwrap();
    assert!(rs.scan(&doc).is_empty());
}
