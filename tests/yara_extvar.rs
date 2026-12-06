//! YARA external variables (CAPE `isLNK`, `filename`, `extension`, …) → predicates
//! over a host-injected `ext` artifact. A bare external is a boolean
//! (`isLNK` ⟺ `ext.isLNK == true`); `<cmp>` and `contains` forms are also lowered.
//! Unknown bare identifiers still reject (allowlist), so a typo never silently
//! becomes a never-firing rule.

use argon_matrix::{import_yara, Document, RuleSet};

fn rs(src: &str) -> RuleSet {
    RuleSet::compile(import_yara(src).unwrap()).unwrap()
}

/// A document carrying `text` plus an injected `ext` artifact.
fn doc(text: &[u8], ext: serde_json::Value) -> Document {
    let mut d = Document::from_bytes("f", text.to_vec());
    d.push_json_buffer("ext", &ext);
    d
}

#[test]
fn bare_boolean_external() {
    let e = rs(r#"rule r { strings: $s = "payload" condition: isLNK and $s }"#);
    assert!(!e
        .scan(&doc(b"a payload", serde_json::json!({"isLNK": true})))
        .is_empty());
    // false → no fire (eq true, not mere presence)
    assert!(e
        .scan(&doc(b"a payload", serde_json::json!({"isLNK": false})))
        .is_empty());
    // absent ext → no fire (safe)
    assert!(e
        .scan(&Document::from_bytes("f", b"a payload".to_vec()))
        .is_empty());
    // string present but not a lnk → no fire
    assert!(e
        .scan(&doc(b"no needle", serde_json::json!({"isLNK": true})))
        .is_empty());
}

#[test]
fn external_comparison_and_contains() {
    let eq = rs(r#"rule r { condition: extension == ".lnk" }"#);
    assert!(!eq
        .scan(&doc(b"x", serde_json::json!({"extension": ".lnk"})))
        .is_empty());
    assert!(eq
        .scan(&doc(b"x", serde_json::json!({"extension": ".exe"})))
        .is_empty());

    let has = rs(r#"rule r { condition: filename contains "invoice" }"#);
    assert!(!has
        .scan(&doc(
            b"x",
            serde_json::json!({"filename": "2024_invoice.lnk"})
        ))
        .is_empty());
    assert!(has
        .scan(&doc(b"x", serde_json::json!({"filename": "report.pdf"})))
        .is_empty());
}

#[test]
fn unknown_identifier_still_rejects() {
    assert!(import_yara(r#"rule r { condition: someUndeclaredThing }"#).is_err());
}
