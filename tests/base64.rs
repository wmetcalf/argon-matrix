//! `base64` / `base64wide` content modifiers (YARA-style) — item 12b. A needle
//! is matched against the base64 encoding of surrounding data at any byte
//! alignment, via the three trimmed alignment variants.

use argon_matrix::{parse_ruleset, Document, RuleSet};

const NEEDLE: &str = "this program cannot";

/// Standard padded base64 — what real encoders emit; the trimmed alignment
/// variants the engine searches for are interior substrings of this.
fn b64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (chunk[0] as u32) << 16 | b1 << 8 | b2;
        out.push(A[((n >> 18) & 63) as usize] as char);
        out.push(A[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            A[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            A[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn rule(modifier: &str) -> RuleSet {
    let json = format!(
        r#"[{{"id":"b64","name":"n","category":"c","severity":50,
        "strings":{{"m":{{"buffer":"*","content":"{NEEDLE}","{modifier}":true}}}},
        "condition":"m"}}]"#
    );
    RuleSet::compile(parse_ruleset(&json).unwrap()).unwrap()
}

#[test]
fn base64_matches_all_three_alignments() {
    let rs = rule("base64");
    for pad in 0..3 {
        // needle sits at byte offset `pad` (alignment pad%3); a suffix ensures
        // the needle is interior so trailing-trim is genuinely exercised.
        let mut plain = vec![b'A'; pad];
        plain.extend_from_slice(NEEDLE.as_bytes());
        plain.extend_from_slice(b"ZZZZ");
        let hay = b64(&plain);
        let hits = rs.scan(&Document::from_bytes("f", hay.into_bytes()));
        assert_eq!(hits.len(), 1, "alignment {pad} should match");
    }
}

#[test]
fn plaintext_does_not_match_base64_rule() {
    let rs = rule("base64");
    let hits = rs.scan(&Document::from_bytes(
        "f",
        b"this program cannot be run in DOS mode".to_vec(),
    ));
    assert!(
        hits.is_empty(),
        "plaintext must not match a base64-only rule"
    );
}

#[test]
fn base64wide_matches_wide_form() {
    let rs = rule("base64wide");
    // widen (UTF-16LE) then base64; embed interior.
    let mut plain: Vec<u8> = NEEDLE.bytes().flat_map(|b| [b, 0]).collect();
    plain.extend_from_slice(b"ZZZZ");
    let hay = b64(&plain);
    assert_eq!(
        rs.scan(&Document::from_bytes("f", hay.into_bytes())).len(),
        1
    );

    // the plain (non-wide) base64 must NOT match a base64wide rule.
    let ascii = b64(NEEDLE.as_bytes());
    assert!(rs
        .scan(&Document::from_bytes("f", ascii.into_bytes()))
        .is_empty());
}
