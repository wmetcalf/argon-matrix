//! `base64_alphabet` — YARA `base64("ALPHABET")` custom-alphabet base64 search.

use argon_matrix::{parse_ruleset, Document, RuleSet};

const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
// A distinct 64-char alphabet (standard, reversed).
const CUSTOM: &[u8; 64] = b"/+9876543210zyxwvutsrqponmlkjihgfedcbaZYXWVUTSRQPONMLKJIHGFEDCBA";

/// base64 (no padding) of `data` under `alpha`.
fn b64(data: &[u8], alpha: &[u8; 64]) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(alpha[((n >> 18) & 63) as usize]);
        out.push(alpha[((n >> 12) & 63) as usize]);
        if chunk.len() > 1 {
            out.push(alpha[((n >> 6) & 63) as usize]);
        }
        if chunk.len() > 2 {
            out.push(alpha[(n & 63) as usize]);
        }
    }
    out
}

fn rs(json: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(json).unwrap()).unwrap()
}

fn doc_with(encoded: &[u8]) -> Document {
    let mut bytes = b"junk....".to_vec();
    bytes.extend_from_slice(encoded);
    bytes.extend_from_slice(b"....junk");
    let mut d = Document::from_json(&serde_json::json!({}));
    d.push_bytes_buffer("data".to_string(), bytes);
    d
}

#[test]
fn custom_alphabet_matches_custom_encoding_only() {
    // "SECRET" is 6 bytes (a clean multiple of 3 → the alignment-0 encoding is a
    // searched substring), and the two alphabets encode it differently.
    let custom_enc = b64(b"SECRET", CUSTOM);
    let std_enc = b64(b"SECRET", STD);
    assert_ne!(custom_enc, std_enc, "alphabets must differ for this data");

    let custom_rule = rs(r##"[{"id":"c","name":"n","category":"c","severity":50,
        "strings":{"a":{"buffer":"data","content":"SECRET",
            "base64_alphabet":"/+9876543210zyxwvutsrqponmlkjihgfedcbaZYXWVUTSRQPONMLKJIHGFEDCBA"}},
        "condition":"a"}]"##);
    let std_rule = rs(r#"[{"id":"c","name":"n","category":"c","severity":50,
        "strings":{"a":{"buffer":"data","content":"SECRET","base64":true}},
        "condition":"a"}]"#);

    // custom-encoded blob: matched by the custom-alphabet rule, NOT by standard.
    assert_eq!(custom_rule.scan(&doc_with(&custom_enc)).len(), 1);
    assert!(std_rule.scan(&doc_with(&custom_enc)).is_empty());

    // standard-encoded blob: the reverse.
    assert_eq!(std_rule.scan(&doc_with(&std_enc)).len(), 1);
    assert!(custom_rule.scan(&doc_with(&std_enc)).is_empty());
}

#[test]
fn wrong_length_alphabet_rejected() {
    let bad = parse_ruleset(
        r#"[{"id":"c","name":"n","category":"c","severity":50,
            "strings":{"a":{"buffer":"data","content":"x","base64_alphabet":"too-short"}},
            "condition":"a"}]"#,
    );
    let ok = match bad {
        Ok(rules) => RuleSet::compile(rules).is_ok(),
        Err(_) => false,
    };
    assert!(!ok, "a non-64-char alphabet must be rejected");
}
