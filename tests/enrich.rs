//! Content-gated detection-as-code: the engine GATES on a cheap match, emits an
//! enrichment request (without executing anything), and on resume matches the
//! tool's output buffer. The default-feature tests use a mock `Enricher` (pure, no
//! process); a `command-enricher`-gated test exercises the real subprocess executor.

use std::collections::HashMap;

use argon_matrix::{
    file_digest, input_digest, parse_ruleset, CachingEnricher, Config, Document, EnrichError,
    Enricher, EnrichmentRequest, RuleSet, ScanLimits,
};

fn rs() -> RuleSet {
    RuleSet::compile(parse_ruleset(RULES).unwrap()).unwrap()
}

// A tool-keyed mock: maps each tool id to its output (for cascades / shared buffers).
struct KeyedMock {
    outputs: HashMap<String, Vec<u8>>,
    calls: usize,
}
impl Enricher for KeyedMock {
    fn run(&mut self, req: &EnrichmentRequest) -> Result<Vec<u8>, EnrichError> {
        self.calls += 1;
        Ok(self.outputs.get(&req.tool).cloned().unwrap_or_default())
    }
}

// Gate on "BLOB:" in `payload`; if it fires, run `decoder` on `payload` and feed
// the output back as `decoded`; the rule fires only if the decoded bytes contain
// "EVIL_C2".
const RULES: &str = r#"[
  {"id":"unpack:c2","name":"n","category":"c","severity":70,
   "strings":{
     "gate":{"buffer":"payload","content":"BLOB:"},
     "c2":{"buffer":"decoded","content":"EVIL_C2"}},
   "condition":"gate and c2",
   "enrich":{"when":"gate","tool":"decoder","input":"payload","as":"decoded","contract":"bytes"}}
]"#;

fn doc_with_blob() -> Document {
    Document::from_json(&serde_json::json!({"payload": "BLOB:ZXZpbA=="}))
}

// Mock executor: returns a fixed payload and counts invocations.
struct Mock {
    out: Vec<u8>,
    calls: usize,
}
impl Enricher for Mock {
    fn run(&mut self, _req: &EnrichmentRequest) -> Result<Vec<u8>, EnrichError> {
        self.calls += 1;
        Ok(self.out.clone())
    }
}

#[test]
fn gate_fires_emits_request_but_executes_nothing() {
    let outcome = rs().scan_enriched(&doc_with_blob());
    // Nothing fires yet (the decoded buffer is absent), but the gate asks for it.
    assert!(
        outcome.detections.is_empty(),
        "no detection before enrichment"
    );
    assert_eq!(outcome.enrichments.len(), 1);
    let req = &outcome.enrichments[0];
    assert_eq!(req.rule_id, "unpack:c2");
    assert_eq!(req.tool, "decoder");
    assert_eq!(req.as_buffer, "decoded");
    assert_eq!(req.input_buffer, "payload");
    assert_eq!(req.input_bytes().unwrap().as_ref(), b"BLOB:ZXZpbA==");
    assert_eq!(req.input_path(), None, "a buffer input is not file-backed");
}

#[test]
fn input_capture_feeds_only_the_extracted_slice() {
    // The gate is a regex with a named capture; `input:"cap:host"` feeds ONLY the
    // captured host to the tool, not the whole url.
    let rules = r#"[
      {"id":"c","name":"n","category":"c","severity":50,
       "strings":{"g":{"buffer":"url","re":"https?://(?P<host>[a-z.]+)/"},
                  "m":{"buffer":"out","content":"X"}},
       "condition":"g and m","enrich":{"when":"g","tool":"t","input":"cap:host","as":"out"}}
    ]"#;
    let rs = RuleSet::compile(parse_ruleset(rules).unwrap()).unwrap();
    let doc = Document::from_json(&serde_json::json!({"url": "http://evil.example.com/path"}));
    let outcome = rs.scan_enriched(&doc);
    assert_eq!(outcome.enrichments.len(), 1);
    let req = &outcome.enrichments[0];
    assert_eq!(req.input_bytes().unwrap().as_ref(), b"evil.example.com");
    assert_eq!(req.input_buffer, "cap:host");
}

#[test]
fn input_self_feeds_the_gate_node() {
    // `input:"self"` feeds the bytes of the single node the gate matched.
    let rules = r#"[
      {"id":"s","name":"n","category":"c","severity":50,
       "strings":{"g":{"buffer":"blob","content":"MALWARE"},"m":{"buffer":"out","content":"X"}},
       "condition":"g and m","enrich":{"when":"g","tool":"t","input":"self","as":"out"}}
    ]"#;
    let rs = RuleSet::compile(parse_ruleset(rules).unwrap()).unwrap();
    let doc = Document::from_json(&serde_json::json!({"blob": "xx MALWARE yy"}));
    let req = &rs.scan_enriched(&doc).enrichments[0];
    assert_eq!(req.input_bytes().unwrap().as_ref(), b"xx MALWARE yy");
}

#[test]
fn input_adjacent_feeds_a_sibling_in_the_same_record() {
    // The gate matches `entries[0].url`; the adjacent `body` in THAT record (not the
    // other entry's body) is fed to the tool.
    let rules = r#"[
      {"id":"a","name":"n","category":"c","severity":50,
       "strings":{"g":{"buffer":"url","content":"bad"},"m":{"buffer":"out","content":"X"}},
       "condition":"g and m",
       "enrich":{"when":"g","tool":"t","input":{"buffer":"body","scope":"record"},"as":"out"}}
    ]"#;
    let rs = RuleSet::compile(parse_ruleset(rules).unwrap()).unwrap();
    let doc = Document::from_json(&serde_json::json!({
        "entries": [{"url": "bad", "body": "PAYLOAD-A"}, {"url": "good", "body": "PAYLOAD-B"}]
    }));
    let req = &rs.scan_enriched(&doc).enrichments[0];
    assert_eq!(req.input_bytes().unwrap().as_ref(), b"PAYLOAD-A");
}

#[test]
fn input_capture_must_be_produced_by_the_gate() {
    // `cap:nope` is not a capture the gate regex produces → rejected at compile.
    let rules = r#"[
      {"id":"c","name":"n","category":"c","severity":50,
       "strings":{"g":{"buffer":"url","re":"(?P<host>[a-z]+)"},"m":{"buffer":"out","content":"X"}},
       "condition":"g and m","enrich":{"when":"g","tool":"t","input":"cap:nope","as":"out"}}
    ]"#;
    let err = parse_ruleset(rules).unwrap_err().to_string();
    assert!(
        err.contains("cap:nope") && err.contains("not a capture"),
        "{err}"
    );
}

#[test]
fn file_backed_input_is_a_path_handoff_with_streamed_digest() {
    // A buffer registered from a real file on disk: the callout carries the PATH
    // (no byte copy into the request) and a digest streamed from the file — content,
    // not the buffer name. An API/upload executor can still materialize the bytes.
    let path = std::path::Path::new("Cargo.toml");
    let rules = r#"[
      {"id":"f","name":"n","category":"c","severity":50,
       "strings":{"g":{"buffer":"payload","content":"argon-matrix"},"m":{"buffer":"out","content":"OK"}},
       "condition":"g and m","enrich":{"when":"g","tool":"t","input":"payload","as":"out"}}
    ]"#;
    let rs = RuleSet::compile(parse_ruleset(rules).unwrap()).unwrap();
    let mut doc = Document::new();
    doc.push_file_buffer("payload", path).unwrap();
    let outcome = rs.scan_enriched(&doc);
    assert_eq!(outcome.enrichments.len(), 1);
    let req = &outcome.enrichments[0];
    assert_eq!(
        req.input_path(),
        Some(path),
        "the callout gets the file path, not a copied buffer"
    );
    assert_eq!(
        req.input_digest,
        file_digest(path).unwrap(),
        "digest is streamed from the file content"
    );
    let on_disk = std::fs::read(path).unwrap();
    assert_eq!(
        req.input_bytes().unwrap().as_ref(),
        on_disk.as_slice(),
        "an upload-style executor can still read the bytes from the path"
    );
}

#[test]
fn gate_absent_no_request() {
    // The ~99% that don't hit the cheap anchor never trigger the tool.
    let doc = Document::from_json(&serde_json::json!({"payload": "harmless text"}));
    let outcome = rs().scan_enriched(&doc);
    assert!(outcome.detections.is_empty());
    assert!(
        outcome.enrichments.is_empty(),
        "no gate hit => no enrichment"
    );
}

#[test]
fn already_enriched_doc_matches_and_requests_nothing() {
    // If the decoded buffer is already present, the rule just fires and no request
    // is emitted (idempotent / resumable).
    let mut doc = doc_with_blob();
    doc.push_bytes_buffer("decoded", b"... EVIL_C2 ...".to_vec());
    let outcome = rs().scan_enriched(&doc);
    assert!(outcome.enrichments.is_empty(), "already fulfilled");
    assert_eq!(outcome.detections.len(), 1);
    assert_eq!(outcome.detections[0].rule_id, "unpack:c2");
}

#[test]
fn driver_resumes_and_matches() {
    let mut mock = Mock {
        out: b"decoded: EVIL_C2 beacon".to_vec(),
        calls: 0,
    };
    let dets = rs()
        .scan_with_enricher(&doc_with_blob(), &mut mock, 4)
        .unwrap();
    assert_eq!(mock.calls, 1, "tool runs exactly once (the gated ~1%)");
    assert_eq!(dets.len(), 1);
    assert_eq!(dets[0].rule_id, "unpack:c2");
}

#[test]
fn driver_no_match_when_tool_output_is_clean() {
    // Tool runs (gate fired) but its output doesn't contain the C2 marker -> no
    // detection. Proves the second-stage match is authoritative over the result.
    let mut mock = Mock {
        out: b"decoded: benign content".to_vec(),
        calls: 0,
    };
    let dets = rs()
        .scan_with_enricher(&doc_with_blob(), &mut mock, 4)
        .unwrap();
    assert_eq!(mock.calls, 1);
    assert!(dets.is_empty());
}

#[test]
fn gate_respects_node_size_limit() {
    // With a small max_node_bytes, the gate's node (payload) is over-limit and is
    // skipped by `scan` — so the gate must NOT fire (no wasted detonation on exactly
    // the capped input the limit exists to protect against).
    let cfg = Config {
        limits: ScanLimits {
            max_node_bytes: Some(4),
            ..Default::default()
        },
        ..Default::default()
    };
    let capped = RuleSet::compile_with(parse_ruleset(RULES).unwrap(), &cfg).unwrap();
    assert!(
        capped
            .scan_enriched(&doc_with_blob())
            .enrichments
            .is_empty(),
        "gate must not fire on an over-limit node"
    );
    // Default config (no cap): the gate fires -> exactly one request.
    assert_eq!(rs().scan_enriched(&doc_with_blob()).enrichments.len(), 1);
}

const CASCADE_RULES: &str = r#"[
  {"id":"r1","name":"n","category":"c","severity":50,
   "strings":{"g1":{"buffer":"payload","content":"START"},"s1":{"buffer":"stage1","content":"GO2"}},
   "condition":"g1 and s1",
   "enrich":{"when":"g1","tool":"t1","input":"payload","as":"stage1"}},
  {"id":"r2","name":"n","category":"c","severity":50,
   "strings":{"g2":{"buffer":"stage1","content":"GO2"},"s2":{"buffer":"stage2","content":"FINAL"}},
   "condition":"g2 and s2",
   "enrich":{"when":"g2","tool":"t2","input":"stage1","as":"stage2"}}
]"#;

#[test]
fn cascade_two_rounds() {
    // r1's output (stage1) satisfies r2's gate -> a second enrichment round.
    let rs = RuleSet::compile(parse_ruleset(CASCADE_RULES).unwrap()).unwrap();
    let mut mock = KeyedMock {
        outputs: HashMap::from([
            ("t1".to_string(), b"GO2 here".to_vec()),
            ("t2".to_string(), b"FINAL marker".to_vec()),
        ]),
        calls: 0,
    };
    let doc = Document::from_json(&serde_json::json!({"payload": "START now"}));
    let dets = rs.scan_with_enricher(&doc, &mut mock, 8).unwrap();
    let ids: std::collections::BTreeSet<&str> = dets.iter().map(|d| d.rule_id.as_str()).collect();
    assert!(
        ids.contains("r1") && ids.contains("r2"),
        "both cascade rules fire: {ids:?}"
    );
    assert_eq!(mock.calls, 2, "t1 then t2, each once");
}

const SHARED_RULES: &str = r#"[
  {"id":"a","name":"n","category":"c","severity":50,
   "strings":{"g":{"buffer":"payload","content":"X"},"m":{"buffer":"out","content":"HIT"}},
   "condition":"g and m","enrich":{"when":"g","tool":"sh","input":"payload","as":"out"}},
  {"id":"b","name":"n","category":"c","severity":50,
   "strings":{"g":{"buffer":"payload","content":"X"},"m":{"buffer":"out","content":"HIT"}},
   "condition":"g and m","enrich":{"when":"g","tool":"sh","input":"payload","as":"out"}}
]"#;

#[test]
fn two_rules_share_as_buffer_runs_tool_once() {
    let rs = RuleSet::compile(parse_ruleset(SHARED_RULES).unwrap()).unwrap();
    let mut mock = KeyedMock {
        outputs: HashMap::from([("sh".to_string(), b"HIT!".to_vec())]),
        calls: 0,
    };
    let doc = Document::from_json(&serde_json::json!({"payload": "X marks"}));
    let dets = rs.scan_with_enricher(&doc, &mut mock, 8).unwrap();
    let ids: std::collections::BTreeSet<&str> = dets.iter().map(|d| d.rule_id.as_str()).collect();
    assert!(
        ids.contains("a") && ids.contains("b"),
        "both rules fire: {ids:?}"
    );
    assert_eq!(mock.calls, 1, "the shared `out` buffer is detonated once");
}

// Two rules ask for the SAME (tool, content) under DIFFERENT output slots — the
// engine's per-`as` request-collapse can't merge them, so without a content cache
// the tool would run twice. `CachingEnricher` keys on `(tool, sha256(input))`, so
// the inner executor runs ONCE and the second slot is served from the cache.
const DIFFERENT_AS_RULES: &str = r#"[
  {"id":"a","name":"n","category":"c","severity":50,
   "strings":{"g":{"buffer":"payload","content":"X"},"m":{"buffer":"d1","content":"HIT"}},
   "condition":"g and m","enrich":{"when":"g","tool":"sh","input":"payload","as":"d1"}},
  {"id":"b","name":"n","category":"c","severity":50,
   "strings":{"g":{"buffer":"payload","content":"X"},"m":{"buffer":"d2","content":"HIT"}},
   "condition":"g and m","enrich":{"when":"g","tool":"sh","input":"payload","as":"d2"}}
]"#;

#[test]
fn caching_enricher_dedups_same_content_across_as_slots() {
    let rs = RuleSet::compile(parse_ruleset(DIFFERENT_AS_RULES).unwrap()).unwrap();
    let doc = Document::from_json(&serde_json::json!({"payload": "X marks"}));
    let mut mock = KeyedMock {
        outputs: HashMap::from([("sh".to_string(), b"HIT!".to_vec())]),
        calls: 0,
    };
    let (dets, hits);
    {
        let mut cache = CachingEnricher::new(&mut mock);
        dets = rs.scan_with_enricher(&doc, &mut cache, 8).unwrap();
        hits = cache.hits();
    }
    let ids: std::collections::BTreeSet<&str> = dets.iter().map(|d| d.rule_id.as_str()).collect();
    assert!(
        ids.contains("a") && ids.contains("b"),
        "both rules fire off the one parse: {ids:?}"
    );
    assert_eq!(
        mock.calls, 1,
        "same content, different `as` → tool runs once"
    );
    assert_eq!(hits, 1, "the second `as` slot was a cache hit");
}

#[test]
fn caching_enricher_seed_skips_the_callout_entirely() {
    // A content-addressed store (e.g. CAPE's `<sha256>` sample paths) already knows
    // the input's digest; `seed` primes the result so the tool is never invoked.
    let rs = RuleSet::compile(parse_ruleset(DIFFERENT_AS_RULES).unwrap()).unwrap();
    let doc = Document::from_json(&serde_json::json!({"payload": "X marks"}));
    let mut mock = KeyedMock {
        outputs: HashMap::from([("sh".to_string(), b"WRONG".to_vec())]),
        calls: 0,
    };
    let dets = {
        let mut cache = CachingEnricher::new(&mut mock);
        cache.seed("sh", input_digest(b"X marks"), b"HIT!".to_vec());
        rs.scan_with_enricher(&doc, &mut cache, 8).unwrap()
    };
    let ids: std::collections::BTreeSet<&str> = dets.iter().map(|d| d.rule_id.as_str()).collect();
    assert!(
        ids.contains("a") && ids.contains("b"),
        "seeded result matched"
    );
    assert_eq!(mock.calls, 0, "seeded digest ⇒ inner executor never runs");
}

#[test]
fn rejects_cap_gate() {
    let r = r#"[{"id":"x","name":"n","category":"c","severity":50,
      "strings":{"g":{"path":"cap:u","content":"x"},"m":{"buffer":"out","content":"y"}},
      "condition":"g and m","enrich":{"when":"g","tool":"t","input":"payload","as":"out"}}]"#;
    let err = parse_ruleset(r).unwrap_err().to_string();
    assert!(
        err.contains("cap:"),
        "expected cap: gate rejection, got: {err}"
    );
}

#[test]
fn rejects_as_equals_input() {
    let r = r#"[{"id":"x","name":"n","category":"c","severity":50,
      "strings":{"g":{"buffer":"payload","content":"x"}},
      "condition":"g","enrich":{"when":"g","tool":"t","input":"payload","as":"payload"}}]"#;
    let err = parse_ruleset(r).unwrap_err().to_string();
    assert!(err.contains("must differ from enrich.input"), "got: {err}");
}

#[test]
fn rejects_cap_as() {
    let r = r#"[{"id":"x","name":"n","category":"c","severity":50,
      "strings":{"g":{"buffer":"payload","content":"x"}},
      "condition":"g","enrich":{"when":"g","tool":"t","input":"payload","as":"cap:out"}}]"#;
    let err = parse_ruleset(r).unwrap_err().to_string();
    assert!(
        err.contains("cap:"),
        "expected cap: as rejection, got: {err}"
    );
}

#[cfg(feature = "command-enricher")]
mod command {
    use super::*;
    use argon_matrix::CommandEnricher;

    // Gate on lowercase "blob:"; uppercase via `tr a-z A-Z`; match "EVIL_C2".
    const TR_RULES: &str = r#"[
      {"id":"up:c2","name":"n","category":"c","severity":70,
       "strings":{
         "gate":{"buffer":"payload","content":"blob:"},
         "c2":{"buffer":"upper","content":"EVIL_C2"}},
       "condition":"gate and c2",
       "enrich":{"when":"gate","tool":"upper","input":"payload","as":"upper","contract":"bytes"}}
    ]"#;

    #[test]
    fn command_enricher_runs_allowlisted_tool() {
        let rs = RuleSet::compile(parse_ruleset(TR_RULES).unwrap()).unwrap();
        let doc = Document::from_json(&serde_json::json!({"payload": "blob:evil_c2 here"}));
        let mut enr = CommandEnricher::new().allow("upper", "tr", ["a-z", "A-Z"]);
        let dets = rs.scan_with_enricher(&doc, &mut enr, 4).unwrap();
        assert_eq!(dets.len(), 1, "tr-uppercased output should match EVIL_C2");
        assert_eq!(dets[0].rule_id, "up:c2");
    }

    #[cfg(unix)]
    #[test]
    fn output_from_a_failed_command_is_rejected() {
        let rs = RuleSet::compile(parse_ruleset(TR_RULES).unwrap()).unwrap();
        let doc = Document::from_json(&serde_json::json!({"payload": "blob:sample"}));
        let mut enr = CommandEnricher::new().allow("upper", "sh", ["-c", "printf EVIL_C2; exit 7"]);
        let err = rs.scan_with_enricher(&doc, &mut enr, 4).unwrap_err();
        assert!(matches!(err, EnrichError::ToolFailed { tool, msg }
            if tool == "upper" && msg.contains('7')));
    }

    #[test]
    fn unregistered_tool_errors() {
        let rs = RuleSet::compile(parse_ruleset(TR_RULES).unwrap()).unwrap();
        let doc = Document::from_json(&serde_json::json!({"payload": "blob:evil_c2"}));
        let mut enr = CommandEnricher::new(); // nothing allow-listed
        let err = rs.scan_with_enricher(&doc, &mut enr, 4).unwrap_err();
        assert!(matches!(err, EnrichError::UnknownTool(t) if t == "upper"));
    }

    #[test]
    fn hung_tool_is_killed_by_timeout() {
        use std::time::Duration;
        if std::process::Command::new("sleep")
            .arg("0")
            .status()
            .is_err()
        {
            return; // no `sleep` available — skip
        }
        let rs = RuleSet::compile(parse_ruleset(TR_RULES).unwrap()).unwrap();
        let doc = Document::from_json(&serde_json::json!({"payload": "blob:evil_c2"}));
        // The tool sleeps far past the timeout -> killed -> EnrichError::Timeout.
        let mut enr = CommandEnricher::new()
            .allow("upper", "sleep", ["30"])
            .with_timeout(Duration::from_millis(200));
        let err = rs.scan_with_enricher(&doc, &mut enr, 4).unwrap_err();
        assert!(
            matches!(err, EnrichError::Timeout { ref tool, .. } if tool == "upper"),
            "expected Timeout, got: {err:?}"
        );
    }
}

#[test]
fn cache_digest_includes_tool_executor_and_contract() {
    let doc = Document::from_json(&serde_json::json!({"payload":"BLOB:sample"}));
    let mut req = rs().scan_enriched(&doc).enrichments.remove(0);
    assert_eq!(req.cache_digest(), req.input_digest);
    req.tools.push(argon_matrix::enrich::ToolSpec {
        name: "inspect".into(),
        description: "Inspect the supplied record".into(),
        parameters: serde_json::json!({"type":"object"}),
        run_tool: "first_executor".into(),
        run_input: None,
        run_contract: argon_matrix::Contract::Bytes,
    });
    let initial = req.cache_digest();
    req.tools[0].run_tool = "second_executor".into();
    let changed_executor = req.cache_digest();
    assert_ne!(initial, changed_executor);
    req.tools[0].run_contract = argon_matrix::Contract::Json;
    assert_ne!(changed_executor, req.cache_digest());
}

#[test]
fn programmatic_byte_contract_rejects_json_projections() {
    let mut rules = parse_ruleset(RULES).unwrap();
    let enrich = rules[0].enrich.as_mut().unwrap();
    enrich.contract = argon_matrix::Contract::Bytes;
    enrich.outputs.push(argon_matrix::rule::OutputProjection {
        path: "status".into(),
        as_buffer: "projected".into(),
        decode: argon_matrix::Decode::None,
    });
    assert!(RuleSet::compile(rules).is_err());
}
