//! enrich → enrich CASCADE: a second enrichment gated on a *prior* enrichment's
//! output. This is the ClippyShot → LLM phishing-triage shape Will described:
//!
//!   1. ClippyShot (silent producers) render a doc → a `clippyshot` JSON envelope
//!      (decoded `qr_codes`) + a `shot` screenshot image buffer.
//!   2. A consumer rule gates on `clippyshot.qr_codes` actually being present (cheap,
//!      structured) and only THEN sends the screenshot to the LLM — you never run a
//!      vision model over every document; the gate is the whole point.
//!   3. The LLM's `{verdict,score}` re-enters as `ai` and the rule matches `phish`.
//!
//! The fixpoint driver (`scan_with_enricher`) re-scans after each round, so round 1
//! produces the ClippyShot artifacts and round 2's gate (which needs them) can fire.
//! Stubs stand in for the real engines; this proves the ENGINE cascade, independent
//! of any backend.

use argon_matrix::{parse_ruleset, Document, EnrichError, Enricher, EnrichmentRequest, RuleSet};

const PNG: &[u8] = &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x01];

// Three rules: two SILENT ClippyShot producers (no detection — they just inject
// artifacts) + one phishing consumer that chains off them.
const RULES: &str = r#"[
  {"id":"cs_meta","name":"clippyshot meta","category":"render","severity":1,"silent":true,
   "strings":{"pdf":{"buffer":"*","content":"%PDF"}},
   "condition":"pdf",
   "enrich":{"when":"pdf","tool":"clippyshot","input":"*","as":"clippyshot","contract":"json"}},

  {"id":"cs_shot","name":"clippyshot screenshot","category":"render","severity":1,"silent":true,
   "strings":{"pdf":{"buffer":"*","content":"%PDF"}},
   "condition":"pdf",
   "enrich":{"when":"pdf","tool":"clippyshot_shot","input":"*","as":"shot","contract":"bytes"}},

  {"id":"qr_phish","name":"qr phishing lure","category":"phish","severity":90,
   "strings":{
     "has_qr":{"path":"clippyshot.qr_codes[0]","exists":true},
     "phish": {"path":"ai.verdict","eq":"phish"}
   },
   "condition":"has_qr and phish",
   "enrich":{"when":"has_qr","tool":"llm","input":"shot","as":"ai","contract":"json"}}
]"#;

fn pdf_doc() -> Document {
    Document::from_bytes("lure.pdf", b"%PDF-1.7 ... contains a QR image ...".to_vec())
}

/// Stub for all three engines. `qr` controls whether ClippyShot "found" a QR code;
/// `llm_calls` counts LLM invocations (to prove the gate suppresses it when no QR).
struct Stub<'a> {
    qr: bool,
    llm_calls: &'a std::cell::Cell<usize>,
    saw_image: &'a std::cell::Cell<bool>,
}
impl Enricher for Stub<'_> {
    fn run(&mut self, req: &EnrichmentRequest) -> Result<Vec<u8>, EnrichError> {
        match req.tool.as_str() {
            "clippyshot" => {
                let qr = if self.qr {
                    r#"["http://evil.example/login"]"#
                } else {
                    "[]"
                };
                Ok(format!(r#"{{"qr_codes":{qr},"ocr":"Scan to verify"}}"#).into_bytes())
            }
            "clippyshot_shot" => Ok(PNG.to_vec()), // the screenshot image
            "llm" => {
                self.llm_calls.set(self.llm_calls.get() + 1);
                // Prove the downstream enrichment received the IMAGE bytes (the
                // `shot` buffer), i.e. a prior enrichment's output flowed as input.
                let bytes = req.input_bytes().unwrap();
                if bytes.starts_with(&[0x89, 0x50, 0x4E, 0x47]) {
                    self.saw_image.set(true);
                }
                Ok(br#"{"verdict":"phish","score":95}"#.to_vec())
            }
            other => panic!("unexpected tool: {other}"),
        }
    }
}

#[test]
fn clippyshot_qr_then_llm_phish_cascade() {
    let rs = RuleSet::compile(parse_ruleset(RULES).unwrap()).unwrap();
    let calls = std::cell::Cell::new(0);
    let saw_image = std::cell::Cell::new(false);
    let mut stub = Stub {
        qr: true,
        llm_calls: &calls,
        saw_image: &saw_image,
    };
    let dets = rs.scan_with_enricher(&pdf_doc(), &mut stub, 8).unwrap();

    let ids: Vec<&str> = dets.iter().map(|d| d.rule_id.as_str()).collect();
    assert_eq!(
        ids,
        vec!["qr_phish"],
        "only the consumer emits (producers are silent)"
    );
    assert_eq!(calls.get(), 1, "LLM called once, after the QR gate");
    assert!(
        saw_image.get(),
        "the LLM received the ClippyShot screenshot as input"
    );
}

#[test]
fn no_qr_means_no_llm_call() {
    // ClippyShot finds no QR code → the consumer's gate never fires → the expensive
    // LLM is never called. This is the cost-gating guarantee.
    let rs = RuleSet::compile(parse_ruleset(RULES).unwrap()).unwrap();
    let calls = std::cell::Cell::new(0);
    let saw_image = std::cell::Cell::new(false);
    let mut stub = Stub {
        qr: false,
        llm_calls: &calls,
        saw_image: &saw_image,
    };
    let dets = rs.scan_with_enricher(&pdf_doc(), &mut stub, 8).unwrap();
    assert!(dets.is_empty(), "no QR → no phishing detection");
    assert_eq!(calls.get(), 0, "no QR → the LLM is never spent");
}
