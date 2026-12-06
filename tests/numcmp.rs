//! Computed-offset numeric conditions (`NumCmp`) via the NATIVE DSL — `uintN(...)`
//! byte reads with arithmetic, nested reads, and `@a[i]`-relative offsets, all
//! evaluated per buffer (a node's bytes).

use argon_matrix::{parse_ruleset, Document, RuleSet};
use serde_json::json;

fn rs(j: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(j).unwrap()).unwrap()
}

#[test]
fn uintn_literal_offset() {
    // No strings — a pure numeric condition. `uint16(0) == 0x5a4d` = MZ at start.
    let e = rs(r#"[{"id":"mz","name":"n","category":"c","severity":50,
        "strings":{},"condition":"uint16(0) == 0x5a4d"}]"#);
    assert_eq!(
        e.scan(&Document::from_bytes("f", vec![0x4D, 0x5A, 0, 0]))
            .len(),
        1
    );
    assert!(e
        .scan(&Document::from_bytes("f", vec![0x7F, 0x45]))
        .is_empty());
}

#[test]
fn arithmetic_and_precedence() {
    // uint8(1 + 1*2) reads byte at offset 3.
    let e = rs(r#"[{"id":"a","name":"n","category":"c","severity":50,
        "strings":{},"condition":"uint8(1 + 1 * 2) == 0x99"}]"#);
    assert_eq!(
        e.scan(&Document::from_bytes("f", vec![0, 0, 0, 0x99]))
            .len(),
        1
    );
    assert!(e
        .scan(&Document::from_bytes("f", vec![0x99, 0, 0, 0]))
        .is_empty());
}

#[test]
fn nested_uint_pe_header() {
    let e = rs(
        r#"[{"id":"pe","name":"n","category":"c","severity":60,"strings":{},
        "condition":"uint16(0) == 0x5a4d and uint32(uint32(0x3c)) == 0x4550"}]"#,
    );
    let mut buf = vec![0u8; 0x44];
    buf[0] = 0x4D;
    buf[1] = 0x5A;
    buf[0x3C] = 0x40;
    buf[0x40..0x44].copy_from_slice(&[0x50, 0x45, 0, 0]);
    assert_eq!(e.scan(&Document::from_bytes("f", buf)).len(), 1);
}

#[test]
fn match_relative_read() {
    // `@m[1]` = offset of the first match of `m`; read the dword right after it.
    let e = rs(r#"[{"id":"sz","name":"n","category":"c","severity":50,
        "strings":{"m":{"buffer":"*","content":"SIZE"}},
        "condition":"m and uint32(@m[1] + 4) == 16"}]"#);
    let mut s = b"SIZE".to_vec();
    s.extend_from_slice(&16u32.to_le_bytes());
    assert_eq!(e.scan(&Document::from_bytes("f", s.clone())).len(), 1);
    s[4] = 9;
    assert!(e.scan(&Document::from_bytes("f", s)).is_empty());
}

#[test]
fn out_of_bounds_read_is_no_match() {
    // Reading past the buffer end is undefined → no match (never panics).
    let e = rs(r#"[{"id":"oob","name":"n","category":"c","severity":50,
        "strings":{},"condition":"uint32(100) == 0"}]"#);
    assert!(e.scan(&Document::from_bytes("f", vec![0u8; 4])).is_empty());
}

#[test]
fn big_endian_read() {
    let e = rs(r#"[{"id":"be","name":"n","category":"c","severity":50,
        "strings":{},"condition":"uint16be(0) == 0x4d5a"}]"#);
    assert_eq!(
        e.scan(&Document::from_bytes("f", vec![0x4D, 0x5A])).len(),
        1
    );
    assert!(e
        .scan(&Document::from_bytes("f", vec![0x5A, 0x4D]))
        .is_empty());
}

#[test]
fn per_buffer_existential_over_structured_doc() {
    // The numeric read is per-buffer: it holds if SOME node's bytes satisfy it.
    let e = rs(
        r#"[{"id":"any","name":"n","category":"c","severity":50,"strings":{},
        "condition":"uint16(0) == 0x4241"}]"#,
    );
    // "AB" → uint16 LE = 0x41 | 0x42<<8 = 0x4241, in one nested field's value.
    let doc = Document::from_json(&json!({ "outer": { "blob": "ABpayload", "other": "zzz" } }));
    assert_eq!(e.scan(&doc).len(), 1);
    let miss = Document::from_json(&json!({ "outer": { "blob": "zz", "other": "qq" } }));
    assert!(e.scan(&miss).is_empty());
}
