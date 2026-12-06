//! Rule-level multiplicity (`iterate`) — item 7. When a rule sets
//! `iterate: <predicate>`, the condition matching emits one Detection per matched
//! node of that predicate (each with its own single-path evidence) instead of one
//! aggregate Detection.

use argon_matrix::{parse_ruleset, Document, RuleSet};

fn rs(json: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(json).unwrap()).unwrap()
}

// Three OCR pages contain "password"; iterate emits one Detection per page.
#[test]
fn one_detection_per_matched_node() {
    let doc = Document::from_json(&serde_json::json!({
        "pages": [
            { "ocr": "enter your password" },
            { "ocr": "nothing here" },
            { "ocr": "password again" },
            { "ocr": "PASSWORD shout" }
        ]
    }));
    let r = r#"[{
      "id":"x:iter","name":"n","category":"c","severity":50,
      "strings":{ "pw":{"buffer":"ocr","content":"password","nocase":true} },
      "condition":"pw",
      "iterate":"pw"
    }]"#;
    let hits = rs(r).scan(&doc);
    assert_eq!(hits.len(), 3, "one per matching ocr node");
    assert!(hits.iter().all(|h| h.rule_id == "x:iter"));
    // each carries exactly its own single-path evidence.
    assert!(hits.iter().all(|h| h.evidence.len() == 1));
    let mut paths: Vec<&str> = hits.iter().map(|h| h.evidence[0].as_str()).collect();
    paths.sort();
    assert_eq!(paths, vec!["pages[0].ocr", "pages[2].ocr", "pages[3].ocr"]);
}

// Without `iterate`, the same rule emits a single aggregate Detection.
#[test]
fn without_iterate_single_detection() {
    let doc = Document::from_json(&serde_json::json!({
        "pages": [ { "ocr": "password" }, { "ocr": "password" } ]
    }));
    // `all` quant so both matching nodes contribute to the aggregate evidence.
    let r = r#"[{
      "id":"x:agg","name":"n","category":"c","severity":50,
      "strings":{ "pw":{"buffer":"ocr","content":"password","quantify":"all"} },
      "condition":"pw"
    }]"#;
    let hits = rs(r).scan(&doc);
    assert_eq!(hits.len(), 1, "one aggregate detection");
    assert_eq!(
        hits[0].evidence.len(),
        2,
        "aggregate evidence over all matches"
    );
}

// iterate over a different predicate than the sole anchor: the condition gates,
// the iterate predicate drives multiplicity.
#[test]
fn iterate_predicate_distinct_from_anchor() {
    let doc = Document::from_json(&serde_json::json!({
        "kind": "phish",
        "urls": [ { "u": "http://a.test" }, { "u": "http://b.test" } ]
    }));
    let r = r#"[{
      "id":"x:urls","name":"n","category":"c","severity":50,
      "strings":{
        "gate":{"buffer":"kind","content":"phish"},
        "url":{"buffer":"u","re":"https?://"}
      },
      "condition":"gate and url",
      "iterate":"url"
    }]"#;
    let hits = rs(r).scan(&doc);
    assert_eq!(hits.len(), 2, "one per url node");
    let mut paths: Vec<&str> = hits.iter().map(|h| h.evidence[0].as_str()).collect();
    paths.sort();
    assert_eq!(paths, vec!["urls[0].u", "urls[1].u"]);
}

// iterate naming a predicate that does not exist is rejected at compile.
#[test]
fn iterate_unknown_predicate_rejected() {
    let r = r#"[{
      "id":"x:bad","name":"n","category":"c","severity":50,
      "strings":{ "pw":{"buffer":"ocr","content":"password"} },
      "condition":"pw",
      "iterate":"nope"
    }]"#;
    let err = parse_ruleset(r).unwrap_err();
    assert!(
        format!("{err}").contains("iterate references unknown predicate"),
        "got: {err}"
    );
}
