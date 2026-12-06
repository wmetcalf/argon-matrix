//! Tests for the JSON rule DSL: parsing, condition expressions, validation.

use argon_matrix::{parse_ruleset, Document, RuleSet};

fn sample_doc() -> Document {
    let json = serde_json::json!({
        "extraction": {
            "entries": [
                { "ocr": "Welcome", "qr": [] },
                { "ocr": "Please verify your account, enter PASSWORD",
                  "qr": ["http://login.evil.example/now"] }
            ]
        }
    });
    Document::from_json(&json)
}

const RULES: &str = r#"
[
  {
    "id": "phish:branded_cred",
    "name": "Branded credential capture",
    "category": "phishing_delivery",
    "severity": 85,
    "confidence": 0.9,
    "strings": {
      "cred": { "buffer": "ocr", "content": "verify your account", "nocase": true },
      "pw":   { "buffer": "ocr", "content": "password", "nocase": true },
      "qr":   { "buffer": "qr",  "re": "^https?://" },
      "tmpl": { "buffer": "ocr", "content": "INTERNAL-TEMPLATE-7731" }
    },
    "condition": "(cred and pw) and (qr or false_never) and not tmpl"
  }
]
"#;

#[test]
fn parses_and_fires_dsl_rule() {
    // `false_never` is referenced but not defined -> should be a validation error,
    // so first prove the *valid* variant below. Here we use a corrected ruleset.
    let corrected = RULES.replace(" or false_never", "");
    let rules = parse_ruleset(&corrected).expect("ruleset should parse");
    assert_eq!(rules.len(), 1);
    let rs = RuleSet::compile(rules).unwrap();
    let hits = rs.scan(&sample_doc());
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].rule_id, "phish:branded_cred");
    assert_eq!(hits[0].risk_score, 77); // round(85 * 0.9) = 76.5 -> 77
}

#[test]
fn unknown_predicate_in_condition_is_rejected() {
    // A bare condition name that isn't a local predicate might be a CROSS-RULE
    // reference, so it's resolved (and rejected if truly unknown) at COMPILE — once
    // every rule id is known — not at parse.
    let rules = parse_ruleset(RULES).expect("parses; the unknown name resolves at compile");
    let err = RuleSet::compile(rules).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("false_never"), "got: {msg}");
}

#[test]
fn purely_negative_rule_is_rejected() {
    let r = r#"
    [{
      "id": "bad:pure_negative",
      "name": "nope",
      "category": "x",
      "severity": 10,
      "strings": { "a": { "buffer": "ocr", "content": "INTERNAL-TEMPLATE" } },
      "condition": "not a"
    }]"#;
    let err = parse_ruleset(r).unwrap_err();
    assert!(err.to_string().contains("purely-negative"), "got: {}", err);
}

#[test]
fn or_branch_without_anchor_is_rejected() {
    // `a or not b`: the `not b` branch has no positive anchor -> reject.
    let r = r#"
    [{
      "id": "bad:or_branch",
      "name": "nope",
      "category": "x",
      "severity": 10,
      "strings": {
        "a": { "buffer": "ocr", "content": "alpha" },
        "b": { "buffer": "ocr", "content": "bravo" }
      },
      "condition": "a or not b"
    }]"#;
    let err = parse_ruleset(r).unwrap_err();
    assert!(err.to_string().contains("purely-negative"), "got: {}", err);
}

#[test]
fn catch_all_buffer_spellings_all_select_every_node() {
    // "*", "any", and an absent `buffer` must all be the depth-agnostic catch-all:
    // they fire on the nested `ocr` node even though no node is literally named
    // "any" (which would NOT fire if treated as a name).
    for spelling in [r#""buffer": "*","#, r#""buffer": "any","#, ""] {
        let r = format!(
            r#"[{{
              "id": "x:catchall",
              "name": "n",
              "category": "c",
              "severity": 50,
              "strings": {{ "m": {{ {spelling} "content": "PASSWORD", "nocase": true }} }},
              "condition": "m"
            }}]"#
        );
        let rules = parse_ruleset(&r).unwrap_or_else(|e| panic!("parse {spelling:?}: {e}"));
        let rs = RuleSet::compile(rules).unwrap();
        assert_eq!(
            rs.scan(&sample_doc()).len(),
            1,
            "catch-all spelling {spelling:?} did not select the nested ocr node"
        );
    }
}

#[test]
fn count_quantifier_parses() {
    let r = r#"
    [{
      "id": "x:count",
      "name": "n",
      "category": "c",
      "severity": 50,
      "strings": { "u": { "buffer": "qr", "re": "^https?://", "quantify": "count>=1" } },
      "condition": "u"
    }]"#;
    let rules = parse_ruleset(r).expect("should parse count>=N");
    let rs = RuleSet::compile(rules).unwrap();
    assert_eq!(rs.scan(&sample_doc()).len(), 1);
}
