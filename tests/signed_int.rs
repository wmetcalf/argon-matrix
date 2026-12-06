//! Signed `intN`/`intNbe` byte-read accessors (YARA `int8`/`int16`/`int32`…) and
//! negative integer literals in numeric conditions. `intN` sign-extends the read;
//! `uintN` stays unsigned. Exercised both engine-native and through the importer.

use argon_matrix::{import_yara, parse_ruleset, Document, RuleSet};

fn native(cond: &str) -> RuleSet {
    let j = format!(
        r#"[{{"id":"r","name":"n","category":"c","severity":50,"strings":{{}},"condition":{}}}]"#,
        serde_json::Value::String(cond.to_string())
    );
    RuleSet::compile(parse_ruleset(&j).unwrap()).unwrap()
}

fn imported(cond: &str) -> RuleSet {
    RuleSet::compile(import_yara(&format!("rule r {{ condition: {cond} }}")).unwrap()).unwrap()
}

fn d(bytes: Vec<u8>) -> Document {
    Document::from_bytes("f", bytes)
}

#[test]
fn signed_vs_unsigned_byte() {
    // 0xFF: int8 == -1, uint8 == 255.
    for rs in [native("int8(0) == -1"), imported("int8(0) == -1")] {
        assert_eq!(rs.scan(&d(vec![0xFF])).len(), 1);
        assert!(rs.scan(&d(vec![0x01])).is_empty());
    }
    for rs in [native("uint8(0) == 255"), imported("uint8(0) == 255")] {
        assert_eq!(rs.scan(&d(vec![0xFF])).len(), 1);
    }
}

#[test]
fn signed_word_little_and_big_endian() {
    // bytes 00 80: int16 (LE) == -32768; int16be == 0x0080 == 128.
    assert_eq!(
        imported("int16(0) == -32768")
            .scan(&d(vec![0x00, 0x80]))
            .len(),
        1
    );
    assert_eq!(
        imported("int16be(0) == 128")
            .scan(&d(vec![0x00, 0x80]))
            .len(),
        1
    );
    // A positive signed value reads normally.
    assert_eq!(
        imported("int16(0) == 1").scan(&d(vec![0x01, 0x00])).len(),
        1
    );
}

#[test]
fn signed_int64_negative() {
    // int64 reinterprets all 64 bits → 0xFF*8 == -1 (regression: was undefined).
    assert_eq!(imported("int64(0) == -1").scan(&d(vec![0xFF; 8])).len(), 1);
    assert_eq!(native("int64(0) == -1").scan(&d(vec![0xFF; 8])).len(), 1);
    // uint64 of the same bytes is NOT representable as i64 → undefined → no match.
    assert!(imported("uint64(0) == -1")
        .scan(&d(vec![0xFF; 8]))
        .is_empty());
}

#[test]
fn negative_literal_comparisons() {
    // int8(0) >= 0 is false for 0xFF (-1); true for 0x7F (127).
    assert!(imported("int8(0) >= 0").scan(&d(vec![0xFF])).is_empty());
    assert_eq!(imported("int8(0) >= 0").scan(&d(vec![0x7F])).len(), 1);
    // negative literal on the engine side directly.
    assert_eq!(native("int8(0) < -100").scan(&d(vec![0x80])).len(), 1); // -128 < -100
}
