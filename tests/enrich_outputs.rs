//! Multi-output enrichment: ONE callout, the engine projects sub-values of the
//! tool's JSON envelope into several typed buffers. This makes the ClippyShot →
//! QR/phish pattern honest — a real ClippyShot runs ONCE and returns screenshot +
//! OCR + QR together, instead of one detonation per buffer.

use argon_matrix::{parse_ruleset, Document, EnrichError, Enricher, EnrichmentRequest, RuleSet};
use std::cell::Cell;

// base64 of a 12-byte PNG header (\x89PNG\r\n\x1a\n\x00\x01\x02\x03).
const PNG_B64: &str = "iVBORw0KGgoAAQID";
const PNG: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x01, 0x02, 0x03,
];

// One ClippyShot enrichment with three outputs: the whole envelope (primary `as`,
// for gating on qr_codes), the base64 screenshot decoded into a raw `shot` bytes
// buffer, and the decoded URL hoisted into a `qrurl` text buffer.
const RULES: &str = r#"[
  {"id":"cs","name":"clippyshot","category":"render","severity":1,"silent":true,
   "strings":{"pdf":{"buffer":"*","content":"%PDF"}},
   "condition":"pdf",
   "enrich":{"when":"pdf","tool":"clippyshot","input":"*","as":"clippyshot","contract":"json",
     "outputs":[
       {"as":"shot","path":"screenshot_png","decode":"base64"},
       {"as":"qrurl","path":"qr_codes[0]"}
     ]}},
  {"id":"qr_phish","name":"qr phishing lure","category":"phish","severity":90,
   "strings":{
     "has_qr": {"path":"clippyshot.qr_codes[0]","exists":true},
     "evil":   {"buffer":"qrurl","content":"evil.example"},
     "is_png": {"buffer":"shot","content":"PNG"}
   },
   "condition":"has_qr and evil and is_png"}
]"#;

struct ClippyShot<'a>(&'a Cell<usize>);
impl Enricher for ClippyShot<'_> {
    fn run(&mut self, req: &EnrichmentRequest) -> Result<Vec<u8>, EnrichError> {
        assert_eq!(req.tool, "clippyshot");
        self.0.set(self.0.get() + 1);
        // The single envelope a real ClippyShot run returns.
        Ok(format!(
            r#"{{"qr_codes":["http://evil.example/login"],"ocr":"Scan to verify","screenshot_png":"{PNG_B64}"}}"#
        )
        .into_bytes())
    }
}

#[test]
fn one_callout_projects_many_buffers() {
    let rs = RuleSet::compile(parse_ruleset(RULES).unwrap()).unwrap();
    let calls = Cell::new(0);
    let mut cs = ClippyShot(&calls);
    let doc = Document::from_bytes("lure.pdf", b"%PDF-1.7 with a QR image".to_vec());
    let dets = rs.scan_with_enricher(&doc, &mut cs, 8).unwrap();

    assert!(
        dets.iter().any(|d| d.rule_id == "qr_phish"),
        "envelope (qr_codes) + decoded URL (qrurl) + decoded screenshot (shot) all matched: {dets:?}"
    );
    assert_eq!(
        calls.get(),
        1,
        "the engine ran ONCE; all three buffers came from the single envelope"
    );
}

#[test]
fn projected_screenshot_is_raw_decoded_bytes() {
    // Prove the `shot` buffer holds the RAW decoded image, not the base64 text —
    // a downstream multimodal enricher can feed it straight to a vision model.
    struct Capture<'a>(&'a std::cell::RefCell<Vec<u8>>);
    impl Enricher for Capture<'_> {
        fn run(&mut self, req: &EnrichmentRequest) -> Result<Vec<u8>, EnrichError> {
            match req.tool.as_str() {
                "clippyshot" => Ok(format!(
                    r#"{{"qr_codes":["http://evil.example/x"],"screenshot_png":"{PNG_B64}"}}"#
                )
                .into_bytes()),
                "sink" => {
                    *self.0.borrow_mut() = req.input_bytes().unwrap().to_vec();
                    Ok(br#"{"ok":true}"#.to_vec())
                }
                other => panic!("unexpected tool {other}"),
            }
        }
    }
    // cs projects `shot`; a second silent enrichment feeds `shot` to a `sink` tool
    // that records exactly what bytes it received.
    let rules = r#"[
      {"id":"cs","name":"cs","category":"r","severity":1,"silent":true,
       "strings":{"pdf":{"buffer":"*","content":"%PDF"}},"condition":"pdf",
       "enrich":{"when":"pdf","tool":"clippyshot","input":"*","as":"clippyshot","contract":"json",
         "outputs":[{"as":"shot","path":"screenshot_png","decode":"base64"}]}},
      {"id":"feed","name":"feed","category":"r","severity":1,"silent":true,
       "strings":{"haveshot":{"buffer":"shot","content":"PNG"}},"condition":"haveshot",
       "enrich":{"when":"haveshot","tool":"sink","input":"shot","as":"sunk","contract":"json"}}
    ]"#;
    let rs = RuleSet::compile(parse_ruleset(rules).unwrap()).unwrap();
    let seen = std::cell::RefCell::new(Vec::new());
    let mut cap = Capture(&seen);
    let doc = Document::from_bytes("f.pdf", b"%PDF".to_vec());
    rs.scan_with_enricher(&doc, &mut cap, 8).unwrap();
    assert_eq!(
        &*seen.borrow(),
        PNG,
        "sink received the raw decoded PNG bytes"
    );
}
