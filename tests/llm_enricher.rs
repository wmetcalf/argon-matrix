//! `LlmEnricher` — AI-gated inspection via an OpenAI-compatible chat-completions
//! endpoint. The cheap rule gate (`enrich.when`) decides WHEN to spend the call;
//! the model's JSON reply re-enters under the `as` buffer so later predicates match
//! `ai.verdict` / `ai.score`. The engine never calls out — this host enricher does.
//!
//! Two tests:
//!   * `gate_then_llm_then_match` — hermetic: a one-shot in-process HTTP server
//!     stands in for the model, so the full reqwest→parse→re-match path is exercised
//!     with no external network.
//!   * `live_qwen3` — env-gated (`ARGON_MATRIX_LLM_URL` + `ARGON_MATRIX_LLM_MODEL`,
//!     optional `ARGON_MATRIX_LLM_KEY`); runs a real gate→LLM→re-match. Skips when
//!     the vars are unset (CI / no endpoint reachable).
#![cfg(feature = "llm-enricher")]

use argon_matrix::{parse_ruleset, Document, LlmEnricher, RuleSet};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

// A rule that gates on a cheap marker, sends the (scoped) evidence to the LLM, and
// matches the model's structured verdict — the "gate cheap, then spend on the LLM,
// then match its JSON" shape.
const RULE: &str = r#"[{
  "id":"ai_triage","name":"ai triage","category":"ai","severity":80,
  "strings":{
    "gate":  {"buffer":"*","content":"ALERT"},
    "bad":   {"path":"ai.verdict","eq":"malicious"},
    "high":  {"path":"ai.score","ge":80}
  },
  "condition":"gate and bad and high",
  "enrich":{"when":"gate","tool":"llm","input":"*","as":"ai","contract":"json"}
}]"#;

/// A one-shot HTTP server that returns a fixed OpenAI-style body (with the reply
/// wrapped in ```json fences + a reasoning preamble, to prove extraction is robust).
/// Returns the `http://127.0.0.1:<port>/v1/chat/completions` URL to point at.
fn mock_openai(body_content: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut buf = [0u8; 16384];
        let _ = sock.read(&mut buf); // drain the request; content unimportant here
        let payload = format!(
            r#"{{"choices":[{{"message":{{"role":"assistant","content":{}}}}}]}}"#,
            serde_json::to_string(body_content).unwrap()
        );
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            payload.len(),
            payload
        );
        let _ = sock.write_all(resp.as_bytes());
    });
    format!("http://127.0.0.1:{port}/v1/chat/completions")
}

/// Like `mock_openai`, but also hands the raw request (headers + body) back through
/// a channel so a test can assert on the request SHAPE the enricher sent.
fn mock_openai_capture(body_content: &'static str) -> (String, std::sync::mpsc::Receiver<String>) {
    let (tx, rx) = std::sync::mpsc::channel();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut buf = [0u8; 65536];
        let n = sock.read(&mut buf).unwrap_or(0);
        let _ = tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());
        let payload = format!(
            r#"{{"choices":[{{"message":{{"role":"assistant","content":{}}}}}]}}"#,
            serde_json::to_string(body_content).unwrap()
        );
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            payload.len(),
            payload
        );
        let _ = sock.write_all(resp.as_bytes());
    });
    (format!("http://127.0.0.1:{port}/v1/chat/completions"), rx)
}

/// A mock that serves a SEQUENCE of full chat-completion response bodies, one per
/// connection — for the multi-turn agentic loop (turn 1: tool_call, turn 2: answer).
fn mock_openai_seq(bodies: Vec<&'static str>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for payload in bodies {
            let (mut sock, _) = match listener.accept() {
                Ok(s) => s,
                Err(_) => return,
            };
            let mut buf = [0u8; 65536];
            let _ = sock.read(&mut buf);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                payload.len(),
                payload
            );
            let _ = sock.write_all(resp.as_bytes());
        }
    });
    format!("http://127.0.0.1:{port}/v1/chat/completions")
}

fn doc() -> Document {
    Document::from_bytes("evidence", b"ALERT: outbound beacon to 198.51.100.42".to_vec())
}

// A model-driven (agentic) rule: the LLM may CALL `decode_qr`, which the broker runs
// locally via the bound engine `clippyshot_qr`. Tools are pure JSON in the rule.
const AGENTIC_RULE: &str = r#"[{
  "id":"ai_phish","name":"ai phish","category":"phish","severity":90,
  "strings":{
    "gate": {"buffer":"*","content":"%PDF"},
    "phish":{"path":"ai.verdict","eq":"phish"}
  },
  "condition":"gate and phish",
  "enrich":{"when":"gate","tool":"llm","input":"*","as":"ai","contract":"json",
    "tools":[{"name":"decode_qr",
              "description":"Decode QR codes in the document, returning their URLs.",
              "parameters":{"type":"object","properties":{}},
              "run":{"tool":"clippyshot_qr","input":"*","contract":"bytes"}}]}
}]"#;

// Broker for bound tools: resolves `clippyshot_qr` to a local (stub) QR decoder.
struct ToolBroker;
impl argon_matrix::Enricher for ToolBroker {
    fn run(
        &mut self,
        req: &argon_matrix::EnrichmentRequest,
    ) -> Result<Vec<u8>, argon_matrix::EnrichError> {
        match req.tool.as_str() {
            "clippyshot_qr" => Ok(b"http://evil.example/login".to_vec()),
            other => panic!("unexpected bound tool: {other}"),
        }
    }
}

#[test]
fn agentic_model_calls_local_tool_then_decides() {
    // Turn 1: the model asks to call decode_qr. Turn 2 (after the broker runs it and
    // feeds back the URL): the model returns its verdict.
    let url = mock_openai_seq(vec![
        r#"{"choices":[{"message":{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"decode_qr","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}"#,
        r#"{"choices":[{"message":{"role":"assistant","content":"{\"verdict\":\"phish\",\"score\":95}"}}]}"#,
    ]);
    let rs = RuleSet::compile(parse_ruleset(AGENTIC_RULE).unwrap()).unwrap();
    let mut ai = LlmEnricher::new(url, "tools-model")
        .system_prompt("Triage phishing. Call decode_qr to read QR codes, then reply JSON.")
        .tool_runner(Box::new(ToolBroker));
    let doc = Document::from_bytes("lure.pdf", b"%PDF-1.7 with a QR image".to_vec());
    let dets = rs.scan_with_enricher(&doc, &mut ai, 4).unwrap();
    assert!(
        dets.iter().any(|d| d.rule_id == "ai_phish"),
        "model called the local tool, got the URL, decided phish: {dets:?}"
    );
}

// Live agentic loop against the real model: aeon-ultimate (launched with
// --enable-auto-tool-choice --tool-call-parser=qwen3_coder) decides to call the
// local decode_qr tool, the broker runs it, the model judges the decoded URL.
//
//   ARGON_MATRIX_LLM_URL=http://localhost:11434/v1/chat/completions \
//   ARGON_MATRIX_LLM_MODEL=aeon-ultimate \
//   cargo test --features llm-enricher --test llm_enricher live_agentic -- --nocapture
#[test]
fn live_agentic() {
    let (Ok(url), Ok(model)) = (
        std::env::var("ARGON_MATRIX_LLM_URL"),
        std::env::var("ARGON_MATRIX_LLM_MODEL"),
    ) else {
        eprintln!("skipping live_agentic: set ARGON_MATRIX_LLM_URL + ARGON_MATRIX_LLM_MODEL");
        return;
    };
    let rs = RuleSet::compile(parse_ruleset(AGENTIC_RULE).unwrap()).unwrap();
    let mut ai = LlmEnricher::new(url, model)
        .system_prompt(
            "You are a phishing triage assistant inspecting a document. You CANNOT read QR \
             codes yourself — you MUST call the decode_qr tool to obtain any QR URL. After \
             you have the decoded URL, decide if it is a phishing lure and reply with ONLY a \
             JSON object {\"verdict\":\"phish\"|\"benign\",\"score\":0-100}.",
        )
        .temperature(0.0)
        .max_tokens(2048)
        .tool_runner(Box::new(ToolBroker));
    let doc = Document::from_bytes(
        "lure.pdf",
        b"%PDF-1.7 document containing a QR code image to scan".to_vec(),
    );
    let dets = rs
        .scan_with_enricher(&doc, &mut ai, 4)
        .expect("live agentic");
    eprintln!("live_agentic: {} detection(s): {:?}", dets.len(), dets);
    assert!(
        dets.iter().any(|d| d.rule_id == "ai_phish"),
        "model should call decode_qr, get the phishing URL, and flag it"
    );
}

#[test]
fn malformed_response_errors_clearly() {
    // HTTP 200 with no choices[0] → a clear error, not a Null masquerading as empty.
    let url = mock_openai_seq(vec![r#"{"choices":[]}"#]);
    let rs = RuleSet::compile(parse_ruleset(RULE).unwrap()).unwrap();
    let mut ai = LlmEnricher::new(url, "m");
    let err = rs.scan_with_enricher(&doc(), &mut ai, 4).unwrap_err();
    let msg = format!("{err:?}");
    assert!(
        msg.contains("malformed response"),
        "clear error, got: {msg}"
    );
}

#[test]
fn empty_content_error_reports_finish_reason() {
    // A reasoning model that ran out of tokens mid-thought: null content +
    // finish_reason=length. The error must name finish_reason (it's the fix signal).
    let url = mock_openai_seq(vec![
        r#"{"choices":[{"message":{"role":"assistant","content":null},"finish_reason":"length"}]}"#,
    ]);
    let rs = RuleSet::compile(parse_ruleset(RULE).unwrap()).unwrap();
    let mut ai = LlmEnricher::new(url, "m");
    let err = rs.scan_with_enricher(&doc(), &mut ai, 4).unwrap_err();
    let msg = format!("{err:?}");
    assert!(
        msg.contains("finish_reason=length"),
        "error names finish_reason, got: {msg}"
    );
}

#[test]
fn agentic_tool_call_request_advertises_schema() {
    // The first turn's request must advertise the tool schema (so the model can call).
    let (url, rx) = mock_openai_capture("{\"verdict\":\"benign\",\"score\":1}");
    let rs = RuleSet::compile(parse_ruleset(AGENTIC_RULE).unwrap()).unwrap();
    let mut ai = LlmEnricher::new(url, "tools-model").tool_runner(Box::new(ToolBroker));
    let doc = Document::from_bytes("lure.pdf", b"%PDF-1.7".to_vec());
    let _ = rs.scan_with_enricher(&doc, &mut ai, 4).unwrap();
    let req = rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
    let body = req.split("\r\n\r\n").nth(1).unwrap_or("");
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(v["tools"][0]["function"]["name"], "decode_qr");
    assert_eq!(v["tools"][0]["type"], "function");
}

// A minimal PNG header — enough for the enricher's magic-sniff to treat it as an image.
const PNG: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x01, 0x02, 0x03,
];

// The QR/phish shape: gate on a PNG screenshot, send it to the (vision) LLM, match
// the verdict. Mirrors `enrich_chain.rs`'s consumer but exercises the real enricher.
const IMG_RULE: &str = r#"[{
  "id":"qr_phish","name":"qr phish","category":"phish","severity":90,
  "strings":{
    "shot":  {"buffer":"*","content":"PNG"},
    "phish": {"path":"ai.verdict","eq":"phish"}
  },
  "condition":"shot and phish",
  "enrich":{"when":"shot","tool":"llm","input":"*","as":"ai","contract":"json"}
}]"#;

#[test]
fn image_input_sent_as_multimodal_part() {
    let (url, rx) = mock_openai_capture("{\"verdict\":\"phish\",\"score\":96}");
    let rs = RuleSet::compile(parse_ruleset(IMG_RULE).unwrap()).unwrap();
    let mut ai = LlmEnricher::new(url, "vision-model")
        .system_prompt("Is this a phishing lure? Reply ONLY JSON {verdict,score}.")
        .image_prompt("Inspect this screenshot for a phishing QR/lure.");
    let png = Document::from_bytes("shot", PNG.to_vec());
    let dets = rs.scan_with_enricher(&png, &mut ai, 4).unwrap();
    assert_eq!(dets.len(), 1, "phish verdict on the image → fired");

    let req = rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
    let body = req.split("\r\n\r\n").nth(1).unwrap_or("");
    let v: serde_json::Value = serde_json::from_str(body).expect("request body is JSON");
    let content = &v["messages"][1]["content"];
    assert!(
        content.is_array(),
        "image input → multimodal content array, got {content}"
    );
    assert_eq!(content[0]["type"], "text");
    assert_eq!(content[1]["type"], "image_url");
    let dataurl = content[1]["image_url"]["url"].as_str().unwrap();
    assert!(
        dataurl.starts_with("data:image/png;base64,"),
        "PNG data URI, got {dataurl}"
    );
}

// The combined shape: a single LLM enrichment carrying the decoded URL (primary,
// text) AND the screenshot (context, image) in one multimodal message — Will's
// "send the QR code AND screenshots". ClippyShot stubs feed both; the capturing
// mock asserts the request has both a labelled text part and an image_url part.
const COMBINED_RULES: &str = r#"[
  {"id":"cs_meta","name":"m","category":"render","severity":1,"silent":true,
   "strings":{"pdf":{"buffer":"*","content":"%PDF"}},"condition":"pdf",
   "enrich":{"when":"pdf","tool":"clippyshot","input":"*","as":"clippyshot","contract":"json"}},
  {"id":"cs_url","name":"u","category":"render","severity":1,"silent":true,
   "strings":{"pdf":{"buffer":"*","content":"%PDF"}},"condition":"pdf",
   "enrich":{"when":"pdf","tool":"clippyshot_url","input":"*","as":"qrurl","contract":"bytes"}},
  {"id":"cs_shot","name":"s","category":"render","severity":1,"silent":true,
   "strings":{"pdf":{"buffer":"*","content":"%PDF"}},"condition":"pdf",
   "enrich":{"when":"pdf","tool":"clippyshot_shot","input":"*","as":"shot","contract":"bytes"}},
  {"id":"qr_phish","name":"qr phishing lure","category":"phish","severity":90,
   "strings":{"has_qr":{"path":"clippyshot.qr_codes[0]","exists":true},
              "phish":{"path":"ai.verdict","eq":"phish"}},
   "condition":"has_qr and phish",
   "enrich":{"when":"has_qr","tool":"llm","input":"qrurl","as":"ai","contract":"json",
             "context":[{"label":"screenshot","input":"shot"}]}}
]"#;

#[test]
fn url_text_plus_screenshot_image_in_one_message() {
    let (url, rx) = mock_openai_capture("{\"verdict\":\"phish\",\"score\":95}");
    struct Dispatch {
        llm: LlmEnricher,
    }
    impl argon_matrix::Enricher for Dispatch {
        fn run(
            &mut self,
            req: &argon_matrix::EnrichmentRequest,
        ) -> Result<Vec<u8>, argon_matrix::EnrichError> {
            match req.tool.as_str() {
                "clippyshot" => {
                    Ok(br#"{"qr_codes":["http://evil.example/login"],"ocr":"x"}"#.to_vec())
                }
                "clippyshot_url" => Ok(b"http://evil.example/login".to_vec()),
                "clippyshot_shot" => Ok(PNG.to_vec()),
                "llm" => self.llm.run(req),
                other => panic!("unexpected tool: {other}"),
            }
        }
    }
    let mut disp = Dispatch {
        llm: LlmEnricher::new(url, "vision").system_prompt("Judge phishing. JSON {verdict,score}."),
    };
    let rs = RuleSet::compile(parse_ruleset(COMBINED_RULES).unwrap()).unwrap();
    let doc = Document::from_bytes("lure.pdf", b"%PDF-1.7 with QR".to_vec());
    let dets = rs.scan_with_enricher(&doc, &mut disp, 8).unwrap();
    assert!(dets.iter().any(|d| d.rule_id == "qr_phish"), "phish fired");

    let req = rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
    let body = req.split("\r\n\r\n").nth(1).unwrap_or("");
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    let content = &v["messages"][1]["content"];
    assert!(
        content.is_array(),
        "combined → content array, got {content}"
    );
    let parts = content.as_array().unwrap();
    let has_url_text = parts.iter().any(|p| {
        p["type"] == "text"
            && p["text"]
                .as_str()
                .is_some_and(|t| t.contains("http://evil.example/login"))
    });
    let has_image = parts.iter().any(|p| {
        p["type"] == "image_url"
            && p["image_url"]["url"]
                .as_str()
                .is_some_and(|u| u.starts_with("data:image/png;base64,"))
    });
    assert!(
        has_url_text,
        "the decoded URL text part is present: {content}"
    );
    assert!(
        has_image,
        "the screenshot image_url part is present: {content}"
    );
}

#[test]
fn text_input_stays_a_plain_string() {
    let (url, rx) = mock_openai_capture("{\"verdict\":\"malicious\",\"score\":90}");
    let rs = RuleSet::compile(parse_ruleset(RULE).unwrap()).unwrap();
    let mut ai = LlmEnricher::new(url, "m");
    let _ = rs.scan_with_enricher(&doc(), &mut ai, 4).unwrap();
    let req = rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
    let body = req.split("\r\n\r\n").nth(1).unwrap_or("");
    let v: serde_json::Value = serde_json::from_str(body).unwrap();
    assert!(
        v["messages"][1]["content"].is_string(),
        "text input → plain string content"
    );
}

#[test]
fn gate_then_llm_then_match() {
    // Model replies with fenced JSON + a <think> preamble → extraction strips both.
    let url = mock_openai(
        "<think>beacon-like</think>\n```json\n{\"verdict\":\"malicious\",\"score\":91}\n```",
    );
    let rs = RuleSet::compile(parse_ruleset(RULE).unwrap()).unwrap();
    let mut ai = LlmEnricher::new(url, "mock-model")
        .system_prompt("Classify. Reply ONLY JSON {verdict,score}.")
        .temperature(0.0)
        .max_tokens(64)
        .json_mode(true);
    let dets = rs.scan_with_enricher(&doc(), &mut ai, 4).unwrap();
    assert_eq!(dets.len(), 1, "verdict=malicious & score>=80 → fired");
    assert_eq!(dets[0].rule_id, "ai_triage");
}

#[test]
fn benign_verdict_does_not_fire() {
    let url = mock_openai("{\"verdict\":\"benign\",\"score\":5}");
    let rs = RuleSet::compile(parse_ruleset(RULE).unwrap()).unwrap();
    let mut ai = LlmEnricher::new(url, "mock-model");
    assert!(
        rs.scan_with_enricher(&doc(), &mut ai, 4)
            .unwrap()
            .is_empty(),
        "benign verdict → no detection"
    );
}

#[test]
fn no_gate_no_call() {
    // No ALERT marker → the gate never fires → the endpoint is never contacted.
    // Point at an unroutable port; if it were called the request would error out.
    let rs = RuleSet::compile(parse_ruleset(RULE).unwrap()).unwrap();
    let mut ai = LlmEnricher::new("http://127.0.0.1:1/v1/chat/completions", "mock-model");
    let clean = Document::from_bytes("evidence", b"nothing to see here".to_vec());
    assert!(rs
        .scan_with_enricher(&clean, &mut ai, 4)
        .unwrap()
        .is_empty());
}

// Real endpoint. Run with:
//   ARGON_MATRIX_LLM_URL=http://localhost:<port>/v1/chat/completions \
//   ARGON_MATRIX_LLM_MODEL=qwen3 \
//   cargo test --features llm-enricher --test llm_enricher live_qwen3 -- --nocapture
#[test]
fn live_qwen3() {
    let (Ok(url), Ok(model)) = (
        std::env::var("ARGON_MATRIX_LLM_URL"),
        std::env::var("ARGON_MATRIX_LLM_MODEL"),
    ) else {
        eprintln!("skipping live_qwen3: set ARGON_MATRIX_LLM_URL + ARGON_MATRIX_LLM_MODEL");
        return;
    };

    let mut ai = LlmEnricher::new(url, model)
        .system_prompt(
            "You are a malware triage assistant. Given evidence, reply with ONLY a JSON \
             object {\"verdict\":\"malicious\"|\"benign\",\"score\":0-100} and nothing else.",
        )
        .temperature(0.0)
        // Reasoning models (Qwen3) spend tokens on a hidden reasoning pass BEFORE the
        // final answer — too small a budget yields finish_reason="length" + null
        // content. Give ample headroom so the JSON verdict is actually emitted.
        .max_tokens(2048)
        .json_mode(true);
    if let Ok(key) = std::env::var("ARGON_MATRIX_LLM_KEY") {
        ai = ai.api_key(key);
    }

    let rs = RuleSet::compile(parse_ruleset(RULE).unwrap()).unwrap();
    let dets = rs
        .scan_with_enricher(&doc(), &mut ai, 4)
        .expect("live LLM call");
    // We can't assert the model's exact verdict, but the full path must run clean:
    // gate fired → request sent → JSON parsed → re-matched. Print the outcome.
    eprintln!("live_qwen3: {} detection(s): {:?}", dets.len(), dets);
}

// The full ClippyShot → QR-gate → LLM phishing chain against the real model. The
// The QR decoder is deterministic and is stubbed in this test.
// the LLM judges the NORMALIZED decoded URL — the architecture the live data argued
// for (a VLM misread the QR pixels; the decoded URL is judged correctly).
//
//   ARGON_MATRIX_LLM_URL=http://localhost:11434/v1/chat/completions \
//   ARGON_MATRIX_LLM_MODEL=aeon-ultimate \
//   cargo test --features llm-enricher --test llm_enricher live_qr_phish -- --nocapture
const CHAIN_RULES: &str = r#"[
  {"id":"cs_meta","name":"cs meta","category":"render","severity":1,"silent":true,
   "strings":{"pdf":{"buffer":"*","content":"%PDF"}},"condition":"pdf",
   "enrich":{"when":"pdf","tool":"clippyshot","input":"*","as":"clippyshot","contract":"json"}},
  {"id":"cs_url","name":"cs url","category":"render","severity":1,"silent":true,
   "strings":{"pdf":{"buffer":"*","content":"%PDF"}},"condition":"pdf",
   "enrich":{"when":"pdf","tool":"clippyshot_url","input":"*","as":"qrurl","contract":"bytes"}},
  {"id":"cs_shot","name":"cs shot","category":"render","severity":1,"silent":true,
   "strings":{"pdf":{"buffer":"*","content":"%PDF"}},"condition":"pdf",
   "enrich":{"when":"pdf","tool":"clippyshot_shot","input":"*","as":"shot","contract":"bytes"}},
  {"id":"qr_phish","name":"qr phishing lure","category":"phish","severity":90,
   "strings":{"has_qr":{"path":"clippyshot.qr_codes[0]","exists":true},
              "phish":{"path":"ai.verdict","eq":"phish"}},
   "condition":"has_qr and phish",
   "enrich":{"when":"has_qr","tool":"llm","input":"qrurl","as":"ai","contract":"json",
             "context":[{"label":"screenshot","input":"shot"}]}}
]"#;

// A real QR PNG (370x370) encoding the phishing URL — the screenshot ClippyShot
// would render. The live model gets BOTH the decoded URL (authoritative) and this.
const QR_PNG: &[u8] = include_bytes!("fixtures/qr.png");

#[test]
fn live_qr_phish() {
    let (Ok(url), Ok(model)) = (
        std::env::var("ARGON_MATRIX_LLM_URL"),
        std::env::var("ARGON_MATRIX_LLM_MODEL"),
    ) else {
        eprintln!("skipping live_qr_phish: set ARGON_MATRIX_LLM_URL + ARGON_MATRIX_LLM_MODEL");
        return;
    };

    const PHISH_URL: &[u8] = b"http://paypa1-secure-login.example/verify";
    struct Dispatch {
        llm: LlmEnricher,
    }
    impl argon_matrix::Enricher for Dispatch {
        fn run(
            &mut self,
            req: &argon_matrix::EnrichmentRequest,
        ) -> Result<Vec<u8>, argon_matrix::EnrichError> {
            match req.tool.as_str() {
                // ClippyShot's deterministic QR decode + screenshot (stubbed).
                "clippyshot" => Ok(format!(
                    r#"{{"qr_codes":["{}"],"ocr":"Scan to verify your account"}}"#,
                    String::from_utf8_lossy(PHISH_URL)
                )
                .into_bytes()),
                "clippyshot_url" => Ok(PHISH_URL.to_vec()),
                "clippyshot_shot" => Ok(QR_PNG.to_vec()),
                "llm" => self.llm.run(req), // the REAL model
                other => panic!("unexpected tool: {other}"),
            }
        }
    }

    let llm = LlmEnricher::new(url, model)
        .system_prompt(
            "You are a phishing triage assistant. You receive a URL decoded from a QR code \
             found in a document (authoritative) plus the screenshot it came from. Decide if \
             it is a phishing lure. Reply with ONLY a JSON object \
             {\"verdict\":\"phish\"|\"benign\",\"score\":0-100} and nothing else.",
        )
        .temperature(0.0)
        .max_tokens(2048)
        .json_mode(true);
    let mut disp = Dispatch { llm };

    let rs = RuleSet::compile(parse_ruleset(CHAIN_RULES).unwrap()).unwrap();
    let doc = Document::from_bytes("lure.pdf", b"%PDF-1.7 with an embedded QR image".to_vec());
    let dets = rs
        .scan_with_enricher(&doc, &mut disp, 8)
        .expect("live chain");
    eprintln!("live_qr_phish: {} detection(s): {:?}", dets.len(), dets);
    assert!(
        dets.iter().any(|d| d.rule_id == "qr_phish"),
        "the model should flag the phishing URL → qr_phish fires"
    );
}
