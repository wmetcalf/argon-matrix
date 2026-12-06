//! AI-analysis (or any) enrichment where the SCOPING defines the callout input:
//! `input: {record: <level>}` feeds the gate node's scoped sub-record (as JSON) to
//! the enricher, whose output re-enters as a buffer to match. The engine stays pure
//! — the host (here a stub) makes the "analysis"; argon only decides what is sent
//! (scoped/normalized evidence, not the raw artifact) and matches what comes back.

use argon_matrix::{parse_ruleset, Document, EnrichError, Enricher, EnrichmentRequest, RuleSet};

/// Records the exact bytes it was handed, returns a canned "analysis".
struct AiStub {
    seen: String,
    out: &'static str,
}
impl Enricher for AiStub {
    fn run(&mut self, req: &EnrichmentRequest) -> Result<Vec<u8>, EnrichError> {
        self.seen = String::from_utf8_lossy(&req.input_bytes().unwrap()).into_owned();
        Ok(self.out.as_bytes().to_vec())
    }
}

const RULE: &str = r#"[{
  "id":"r","name":"n","category":"phish","severity":80,
  "strings":{
    "g":{"buffer":"host","content":"paste.ee"},
    "v":{"path":"ai.verdict","content":"malicious"}
  },
  "condition":"g and v",
  "enrich":{"when":"g","tool":"ai","input":{"record":"record"},"as":"ai","contract":"json"}
}]"#;

fn doc() -> Document {
    Document::from_json(&serde_json::json!({
        "network": { "hosts": [
            { "host": "good.example", "proc": "chrome" },
            { "host": "paste.ee", "proc": "powershell", "port": 443 }
        ]}
    }))
}

#[test]
fn scoped_sub_record_is_the_callout_input() {
    let rs = RuleSet::compile(parse_ruleset(RULE).unwrap()).unwrap();
    let mut ai = AiStub {
        seen: String::new(),
        out: r#"{"verdict":"malicious","reason":"lure"}"#,
    };
    let dets = rs.scan_with_enricher(&doc(), &mut ai, 4).unwrap();
    assert_eq!(dets.len(), 1, "ai verdict re-entered and matched");
    // The enricher saw ONLY the matched host's record — not the whole doc, not the
    // sibling host.
    let seen: serde_json::Value = serde_json::from_str(&ai.seen).unwrap();
    assert_eq!(seen["host"], "paste.ee");
    assert_eq!(seen["proc"], "powershell");
    assert!(ai.seen.contains("443"));
    assert!(!ai.seen.contains("good.example"), "sibling not included");
    assert!(!ai.seen.contains("chrome"));
}

#[test]
fn benign_record_verdict_does_not_fire() {
    // Same rule, but the AI returns a benign verdict → re-entered buffer doesn't match.
    let rs = RuleSet::compile(parse_ruleset(RULE).unwrap()).unwrap();
    let mut ai = AiStub {
        seen: String::new(),
        out: r#"{"verdict":"benign"}"#,
    };
    assert!(rs
        .scan_with_enricher(&doc(), &mut ai, 4)
        .unwrap()
        .is_empty());
}

#[test]
fn list_scope_sends_sibling_records() {
    // `record: "list"` widens the scope to the whole hosts array — the callout then
    // sees every host (the analyst chooses the granularity of what's sent).
    let rule = r#"[{
      "id":"r","name":"n","category":"c","severity":50,
      "strings":{"g":{"buffer":"host","content":"paste.ee"},"v":{"path":"ai.seen_both","eq":true}},
      "condition":"g and v",
      "enrich":{"when":"g","tool":"ai","input":{"record":"list"},"as":"ai","contract":"json"}
    }]"#;
    let rs = RuleSet::compile(parse_ruleset(rule).unwrap()).unwrap();
    let mut ai = AiStub {
        seen: String::new(),
        out: r#"{"seen_both":true}"#,
    };
    let _ = rs.scan_with_enricher(&doc(), &mut ai, 4).unwrap();
    assert!(ai.seen.contains("paste.ee") && ai.seen.contains("good.example"));
}
