//! Detection-as-code test harness. A rule can carry inline `tests` fixtures — sample
//! inputs with the expected match/no-match outcome — that live WITH the rule and run
//! in CI, exactly like unit tests for detections:
//!
//! ```json
//! {
//!   "id": "mz_pe", "name": "...", "category": "...", "severity": 40,
//!   "strings": { "s": { "buffer": "*", "hex": "4D 5A" } },
//!   "condition": "s and uint16(0) == 0x5A4D",
//!   "tests": [
//!     { "name": "detects a PE header", "match": true,  "hex": "4d5a90000300" },
//!     { "name": "plain text is clean", "match": false, "bytes": "hello world" },
//!     { "name": "json doc buffer",     "match": true,  "doc": { "x": "MZ..." } }
//!   ]
//! }
//! ```
//!
//! The `tests` field is ignored by the compiler (unknown fields pass through), so
//! fixtures never affect matching. [`run`] compiles the ruleset once and checks every
//! fixture against it, returning a serializable [`TestReport`] a CLI/CI can print.

use serde::{Deserialize, Serialize};

use crate::dsl::deserialize_ruleset;
use crate::model::Document;
use crate::scanner::RuleSet;

/// Default path for raw file scans and inline byte fixtures.
pub const DEFAULT_BYTE_PATH: &str = "file.data";

/// One fixture: a sample input and whether the owning rule should fire on it. Provide
/// exactly one input form — `doc` (a JSON document), `hex` (a byte buffer as hex), or
/// `bytes` (a UTF-8 string buffer).
#[derive(Debug, Clone, Deserialize)]
struct Fixture {
    #[serde(default)]
    name: Option<String>,
    #[serde(rename = "match")]
    should_match: bool,
    #[serde(default)]
    doc: Option<serde_json::Value>,
    #[serde(default)]
    hex: Option<String>,
    #[serde(default)]
    bytes: Option<String>,
    #[serde(default)]
    path: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct RuleTests {
    id: String,
    #[serde(default)]
    tests: Vec<Fixture>,
}

/// Result of one fixture check.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CaseResult {
    pub rule_id: String,
    pub name: String,
    pub expected_match: bool,
    pub actual_match: bool,
    pub passed: bool,
    /// Set when the fixture itself was malformed (bad hex / no input) — counts as a
    /// failure so a broken test can't pass silently.
    pub error: Option<String>,
}

/// Aggregate of a ruleset's fixture run.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct TestReport {
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub cases: Vec<CaseResult>,
}

impl TestReport {
    pub fn ok(&self) -> bool {
        self.failed == 0
    }
}

/// Compile `ruleset_json` and run every rule's inline `tests` fixtures against it.
/// Accepts the same bare array and `{"rules": [...]}` forms as the rule compiler.
/// Inline `hex` and `bytes` fixtures use the CLI file path `file.data` by default.
/// Set a fixture's `path` to `"test"` to retain the previous path.
/// Cases with malformed hex or the wrong number of input forms are failures.
pub fn run(ruleset_json: &str) -> Result<TestReport, String> {
    let rs = RuleSet::from_json(ruleset_json).map_err(|e| e.to_string())?;
    let specs: Vec<RuleTests> = deserialize_ruleset(ruleset_json).map_err(|e| e.to_string())?;

    let mut cases = Vec::new();
    for spec in &specs {
        for (i, fx) in spec.tests.iter().enumerate() {
            let name = fx
                .name
                .clone()
                .unwrap_or_else(|| format!("{}#{i}", spec.id));
            let (actual, error) = match build_doc(fx) {
                Ok(doc) => (rs.scan(&doc).iter().any(|d| d.rule_id == spec.id), None),
                Err(e) => (false, Some(e)),
            };
            let passed = error.is_none() && actual == fx.should_match;
            cases.push(CaseResult {
                rule_id: spec.id.clone(),
                name,
                expected_match: fx.should_match,
                actual_match: actual,
                passed,
                error,
            });
        }
    }
    let passed = cases.iter().filter(|c| c.passed).count();
    Ok(TestReport {
        total: cases.len(),
        failed: cases.len() - passed,
        passed,
        cases,
    })
}

fn build_doc(fx: &Fixture) -> Result<Document, String> {
    let path = fx.path.as_deref().unwrap_or(DEFAULT_BYTE_PATH);
    match (&fx.doc, &fx.hex, &fx.bytes) {
        (Some(v), None, None) => Ok(Document::from_json(v)),
        (None, Some(h), None) => Ok(Document::from_bytes(path, decode_hex(h)?)),
        (None, None, Some(s)) => Ok(Document::from_bytes(path, s.clone().into_bytes())),
        (None, None, None) => Err("fixture needs one of `doc` / `hex` / `bytes`".into()),
        _ => Err("fixture must have EXACTLY one of `doc` / `hex` / `bytes`".into()),
    }
}

/// Decode a hex byte buffer, tolerating spaces (so `"4D 5A"` works like the DSL hex).
fn decode_hex(h: &str) -> Result<Vec<u8>, String> {
    let clean: Vec<u8> = h.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(2) {
        return Err("hex fixture must have an even number of digits".into());
    }
    clean
        .chunks(2)
        .map(|c| {
            let s = std::str::from_utf8(c).map_err(|_| "bad hex".to_string())?;
            u8::from_str_radix(s, 16).map_err(|e| format!("bad hex ({e})"))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULES: &str = r#"[
      {"id":"mz_pe","name":"PE header","category":"c","severity":40,
       "strings":{"s":{"buffer":"*","hex":"4D 5A"}},
       "condition":"s and uint16(0) == 0x5A4D",
       "tests":[
         {"name":"detects a PE","match":true,"hex":"4d5a90000300"},
         {"name":"text is clean","match":false,"bytes":"hello world"}
       ]},
      {"id":"evil","name":"evil","category":"c","severity":50,
       "strings":{"e":{"buffer":"body","content":"evil"}},"condition":"e",
       "tests":[
         {"name":"json doc match","match":true,"doc":{"body":"this is evil"}},
         {"name":"json doc clean","match":false,"doc":{"body":"benign"}}
       ]}
    ]"#;

    #[test]
    fn all_fixtures_pass_for_correct_rules() {
        let report = run(RULES).unwrap();
        assert_eq!(report.total, 4);
        assert!(report.ok(), "expected all green, got {:?}", report.cases);
    }

    #[test]
    fn fixtures_run_in_a_ruleset_wrapper() {
        let wrapped = format!(r#"{{"$schema":"rule.schema.json","rules":{RULES}}}"#);
        assert_eq!(run(&wrapped).unwrap(), run(RULES).unwrap());
    }

    #[test]
    fn inline_bytes_default_to_the_cli_file_path() {
        let rules = r#"[{"id":"file","name":"file","category":"c","severity":1,
          "strings":{"m":{"path":"file.data","content":"sample"}},"condition":"m",
          "tests":[{"match":true,"bytes":"sample"},{"match":true,"hex":"73616d706c65"}]}]"#;
        let report = run(rules).unwrap();
        assert_eq!(report.passed, 2, "{:?}", report.cases);
    }

    #[test]
    fn inline_bytes_allow_an_explicit_legacy_path() {
        let rules = r#"[{"id":"file","name":"file","category":"c","severity":1,
          "strings":{"m":{"path":"test","content":"sample"}},"condition":"m",
          "tests":[{"match":true,"bytes":"sample","path":"test"},
                   {"match":false,"bytes":"sample"}]}]"#;
        let report = run(rules).unwrap();
        assert_eq!(report.passed, 2, "{:?}", report.cases);
    }

    #[test]
    fn a_wrong_expectation_is_reported_as_failed() {
        // Same rule, but a fixture claims text should match (it shouldn't).
        let bad = r#"[{"id":"evil","name":"n","category":"c","severity":50,
          "strings":{"e":{"buffer":"body","content":"evil"}},"condition":"e",
          "tests":[{"name":"wrong","match":true,"doc":{"body":"benign"}}]}]"#;
        let report = run(bad).unwrap();
        assert_eq!(report.failed, 1);
        assert!(!report.cases[0].passed);
    }

    #[test]
    fn malformed_fixture_fails_not_errors() {
        let bad = r#"[{"id":"evil","name":"n","category":"c","severity":50,
          "strings":{"e":{"buffer":"body","content":"evil"}},"condition":"e",
          "tests":[{"name":"bad hex","match":true,"hex":"zz"}]}]"#;
        let report = run(bad).unwrap();
        assert_eq!(report.failed, 1);
        assert!(report.cases[0].error.is_some());
    }
}
