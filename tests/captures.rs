//! Named captures → derived `cap:<name>` buffers — item 5. A regex predicate's
//! named groups become buffers that downstream predicates can match inside;
//! producers are evaluated before consumers via a topological order.

use argon_matrix::{parse_ruleset, Document, RuleSet};

fn rs(json: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(json).unwrap()).unwrap()
}

fn doc(buffer: &str, text: &str) -> Document {
    Document::from_json(&serde_json::json!({ buffer: text }))
}

// Capture a URL from html, then match inside the captured buffer. The consumer
// is declared BEFORE the producer to prove ordering is topological, not textual.
#[test]
fn capture_then_match_inside() {
    let r = r#"[{
      "id":"x:url","name":"n","category":"c","severity":50,
      "strings":{
        "bad":{"buffer":"cap:u","content":"evil.com"},
        "url":{"buffer":"html","re":"href=\"(?P<u>https?://[^\"]+)\""}
      },
      "condition":"url and bad"
    }]"#;
    let engine = rs(r);
    // captured url contains evil.com -> fire.
    assert_eq!(
        engine
            .scan(&doc("html", "<a href=\"http://evil.com/x\">go</a>"))
            .len(),
        1
    );
    // a url is captured, but it does not contain evil.com -> no fire.
    assert!(engine
        .scan(&doc("html", "<a href=\"http://good.com/x\">go</a>"))
        .is_empty());
    // evil.com present but NOT inside an href capture -> consumer sees no cap -> no fire.
    assert!(engine
        .scan(&doc("html", "plain text evil.com no link"))
        .is_empty());
}

// Multiple matches in one buffer produce multiple cap buffers; the consumer
// matches if ANY of them qualifies.
#[test]
fn multiple_captures_any_matches() {
    let r = r#"[{
      "id":"x:multi","name":"n","category":"c","severity":50,
      "strings":{
        "host":{"buffer":"log","re":"host=(?P<h>[a-z.]+)"},
        "c2":{"buffer":"cap:h","content":"bad.example"}
      },
      "condition":"host and c2"
    }]"#;
    let engine = rs(r);
    // second host is the bad one.
    assert_eq!(
        engine
            .scan(&doc("log", "host=ok.example host=bad.example end"))
            .len(),
        1
    );
    assert!(engine
        .scan(&doc("log", "host=ok.example host=fine.example"))
        .is_empty());
}

// Two-hop chain: cap A feeds a regex that produces cap B, matched at the end.
#[test]
fn chained_captures_two_hops() {
    let r = r#"[{
      "id":"x:chain","name":"n","category":"c","severity":50,
      "strings":{
        "outer":{"buffer":"data","re":"payload\\[(?P<inner>[^\\]]+)\\]"},
        "mid":{"buffer":"cap:inner","re":"key=(?P<v>\\w+)"},
        "leaf":{"buffer":"cap:v","content":"SECRET"}
      },
      "condition":"outer and mid and leaf"
    }]"#;
    let engine = rs(r);
    assert_eq!(
        engine
            .scan(&doc("data", "x payload[a;key=SECRET;b] y"))
            .len(),
        1
    );
    // inner captured, but key value is not SECRET.
    assert!(engine
        .scan(&doc("data", "x payload[a;key=PUBLIC;b] y"))
        .is_empty());
}

// A capture-dependency cycle must be rejected at compile time.
#[test]
fn capture_cycle_rejected() {
    // p produces cap:b but reads cap:a; q produces cap:a but reads cap:b → cycle.
    let r = r#"[{
      "id":"x:cyc","name":"n","category":"c","severity":50,
      "strings":{
        "p":{"buffer":"cap:a","re":"(?P<b>x)"},
        "q":{"buffer":"cap:b","re":"(?P<a>y)"}
      },
      "condition":"p and q"
    }]"#;
    let rules = parse_ruleset(r).unwrap();
    let err = RuleSet::compile(rules).unwrap_err();
    assert!(
        format!("{err}").contains("cycle"),
        "expected a cycle error, got: {err}"
    );
}

#[test]
fn fancy_captures_keep_lossy_text_for_downstream_predicates() {
    let rules = parse_ruleset(
        r#"[{"id":"label","name":"n","category":"c","severity":10,
            "strings":{
                "label":{"buffer":"data","re":"(?<label>.+)","engine":"fancy"},
                "part":{"path":"cap:label","re":"(?<part>.+)"},
                "text":{"buffer":"cap:part","content":"caf�"}
            },
            "condition":"text"}]"#,
    )
    .unwrap();
    assert!(rules[0].prefilter_ir().is_none());
    let engine = RuleSet::compile(rules).unwrap();
    let mut doc = Document::default();
    doc.push_bytes_buffer("data", b"caf\xc3".to_vec());
    assert_eq!(engine.scan(&doc).len(), 1);
}
