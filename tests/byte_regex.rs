//! Byte-mode regex (`\xNN` over raw buffers) — punch-list Y5.
//!
//! In the regex crate's default Unicode mode `\xC6` is codepoint U+00C6 (UTF-8
//! `C3 86`) and `.` is a UTF-8 codepoint, so a YARA-style byte regex can't match a
//! raw buffer. argon-matrix detects `\xNN` escapes and compiles them byte-wise (`(?-u)`),
//! feeding the same effective pattern to atom extraction so the prefilter is sound.

use argon_matrix::{parse_ruleset, Document, Matcher, RuleSet};

fn rs(json: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(json).unwrap()).unwrap()
}

fn d(bytes: &[u8]) -> Document {
    Document::from_bytes("f", bytes.to_vec())
}

// A `\xNN` byte escape matches the raw byte (not its UTF-8 codepoint encoding).
#[test]
fn byte_escape_matches_raw_byte() {
    let e = rs(r#"[{"id":"x","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*","re":"\\xC6\\x45"}},"condition":"m"}]"#);
    assert_eq!(e.scan(&d(&[0x00, 0xC6, 0x45, 0xFF])).len(), 1);
    assert!(e.scan(&d(&[0x00, 0x43, 0x36, 0xFF])).is_empty());
    // the UTF-8 encoding of U+00C6 (C3 86) must NOT match a `\xC6` byte regex.
    assert!(e.scan(&d(&[0xC3, 0x86, 0x45])).is_empty());
}

// The real shellcode_stack_strings shape matches a crafted stack-string buffer.
#[test]
fn shellcode_stack_strings_shape() {
    let e = rs(r#"[{"id":"x","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*",
            "re":"(\\xC6\\x45.[a-zA-Z0-9 -~]){4,}\\xC6\\x45.\\x00"}},"condition":"m"}]"#);
    // 4x [C6 45 <any> <printable>] then C6 45 <any> 00.
    let hit = [
        0xC6, 0x45, 0xF0, 0x41, 0xC6, 0x45, 0xF1, 0x42, 0xC6, 0x45, 0xF2, 0x43, 0xC6, 0x45, 0xF3,
        0x44, 0xC6, 0x45, 0xF4, 0x00,
    ];
    assert_eq!(e.scan(&d(&hit)).len(), 1);
    // only 3 printable groups before the terminator -> below the {4,} floor.
    let miss = [
        0xC6, 0x45, 0xF0, 0x41, 0xC6, 0x45, 0xF1, 0x42, 0xC6, 0x45, 0xF2, 0x43, 0xC6, 0x45, 0xF4,
        0x00,
    ];
    assert!(e.scan(&d(&miss)).is_empty());
}

// Ordinary ASCII regexes are unchanged (no `\xNN` → no byte-mode prefix).
#[test]
fn ascii_regex_still_works() {
    let e = rs(r#"[{"id":"x","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*","re":"mal[0-9]+ware"}},"condition":"m"}]"#);
    assert_eq!(e.scan(&d(b"... mal42ware ...")).len(), 1);
    assert!(e.scan(&d(b"... malware ...")).is_empty());
}

// Atom extraction is byte-correct: a fixed byte run yields the right MPM atom
// (so the prefilter narrows on the real bytes, not a UTF-8 mis-encoding).
#[test]
fn byte_regex_atom_is_sound() {
    let m = Matcher::regex("\\xDE\\xAD\\xBE\\xEF").unwrap();
    assert_eq!(m.atoms(), vec![vec![0xDE, 0xAD, 0xBE, 0xEF]]);
}
