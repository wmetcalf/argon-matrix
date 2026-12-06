//! YARA `math.entropy(0, filesize) <cmp> V` → the engine's whole-buffer entropy
//! matcher. `>=`/`>` map to an entropy `min` band, `<=`/`<` to a `max` band. A
//! windowed call or any other `math.*` function is rejected (no miscompile).

use argon_matrix::{import_yara, Document, RuleSet};

fn fires(src: &str, bytes: Vec<u8>) -> bool {
    let e = RuleSet::compile(import_yara(src).unwrap()).unwrap();
    !e.scan(&Document::from_bytes("f", bytes)).is_empty()
}

fn high_entropy() -> Vec<u8> {
    (0..=255u8).cycle().take(4096).collect() // ~8.0 bits/byte
}
fn low_entropy() -> Vec<u8> {
    vec![b'A'; 4096] // 0.0 bits/byte
}

#[test]
fn entropy_min_band() {
    let r = r#"rule r { condition: math.entropy(0, filesize) >= 7.5 }"#;
    assert!(fires(r, high_entropy()));
    assert!(!fires(r, low_entropy()));
}

#[test]
fn entropy_max_band() {
    let r = r#"rule r { condition: math.entropy(0, filesize) <= 1.0 }"#;
    assert!(fires(r, low_entropy()));
    assert!(!fires(r, high_entropy()));
}

#[test]
fn integer_threshold_ok() {
    // a bare integer threshold is accepted too
    assert!(fires(
        r#"rule r { condition: math.entropy(0, filesize) > 7 }"#,
        high_entropy()
    ));
}

#[test]
fn unsupported_math_forms_reject() {
    for bad in [
        r#"rule r { condition: math.entropy(10, 50) > 7.0 }"#, // windowed
        r#"rule r { condition: math.mean(0, filesize) > 100.0 }"#, // other fn
        r#"rule r { condition: math.entropy(0, filesize) == 7.0 }"#, // exact eq meaningless
    ] {
        assert!(import_yara(bad).is_err(), "should reject: {bad}");
    }
}
