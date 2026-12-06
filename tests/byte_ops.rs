//! `byte_test` (read N bytes @ offset, compare, endianness, bitmask, negate) and
//! `isdataat` (absolute presence test, with negation).

use argon_matrix::matcher::byte_test_eval_for_test as bt_eval;
use argon_matrix::{ByteOp, Document, Endian, Matcher, RuleSet};

fn rs(json: &str) -> RuleSet {
    RuleSet::compile(argon_matrix::parse_ruleset(json).unwrap()).unwrap()
}

// ---- unit-level: the eval helper -----------------------------------------

#[test]
fn byte_test_big_vs_little_endian() {
    let buf = [0x01, 0x00]; // BE = 256, LE = 1
    assert!(bt_eval(&buf, 2, ByteOp::Eq, 256, 0, Endian::Big, None));
    assert!(bt_eval(&buf, 2, ByteOp::Eq, 1, 0, Endian::Little, None));
    assert!(!bt_eval(&buf, 2, ByteOp::Eq, 1, 0, Endian::Big, None));
}

#[test]
fn byte_test_offset_and_ops() {
    let buf = [0xff, 0xff, 0x10]; // byte @2 = 0x10 = 16
    assert!(bt_eval(&buf, 1, ByteOp::Gt, 15, 2, Endian::Big, None));
    assert!(bt_eval(&buf, 1, ByteOp::Ge, 16, 2, Endian::Big, None));
    assert!(bt_eval(&buf, 1, ByteOp::Lt, 17, 2, Endian::Big, None));
    assert!(bt_eval(&buf, 1, ByteOp::Le, 16, 2, Endian::Big, None));
    assert!(bt_eval(&buf, 1, ByteOp::Ne, 1, 2, Endian::Big, None));
    assert!(!bt_eval(&buf, 1, ByteOp::Eq, 1, 2, Endian::Big, None));
}

#[test]
fn byte_test_bitmask_normalizes() {
    // value 0xA5; mask 0xF0 -> (0xA5 & 0xF0) >> 4 = 0x0A = 10.
    let buf = [0xA5];
    assert!(bt_eval(&buf, 1, ByteOp::Eq, 10, 0, Endian::Big, Some(0xF0)));
    // low nibble: (0xA5 & 0x0F) >> 0 = 5.
    assert!(bt_eval(&buf, 1, ByteOp::Eq, 5, 0, Endian::Big, Some(0x0F)));
    // bitand op against the raw extracted value (no mask): 0xA5 & 0x01 != 0.
    assert!(bt_eval(&buf, 1, ByteOp::BitAnd, 0x01, 0, Endian::Big, None));
    assert!(!bt_eval(
        &buf,
        1,
        ByteOp::BitAnd,
        0x02,
        0,
        Endian::Big,
        None
    ));
}

#[test]
fn byte_test_out_of_bounds_is_false() {
    let buf = [0x01, 0x02];
    assert!(!bt_eval(&buf, 4, ByteOp::Eq, 0, 0, Endian::Big, None)); // reads past end
    assert!(!bt_eval(&buf, 1, ByteOp::Eq, 0, 9, Endian::Big, None)); // offset past end
    assert!(!bt_eval(&buf, 0, ByteOp::Eq, 0, 0, Endian::Big, None)); // bad num_bytes
}

// ---- matcher-level: negate -----------------------------------------------

#[test]
fn byte_test_matcher_negate() {
    let m = Matcher::byte_test(1, ByteOp::Eq, 0x10, 0, Endian::Big, None, false);
    let v = argon_matrix::Value::Bytes(vec![0x10]);
    assert!(m.is_match(&v));
    let mn = Matcher::byte_test(1, ByteOp::Eq, 0x10, 0, Endian::Big, None, true);
    assert!(!mn.is_match(&v));
}

// ---- DSL / end-to-end -----------------------------------------------------

#[test]
fn dsl_byte_test_hex_value_and_bitmask() {
    // PE-ish: 2 bytes @0 big-endian == 0x4D5A ("MZ").
    let r = r#"[{"id":"x:bt","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*","byte_test":{"bytes":2,"op":"=","value":"0x4D5A","offset":0}}},
        "condition":"m"}]"#;
    let engine = rs(r);
    assert_eq!(
        engine
            .scan(&Document::from_bytes("f", vec![0x4D, 0x5A, 0x90, 0x00]))
            .len(),
        1
    );
    assert!(engine
        .scan(&Document::from_bytes("f", vec![0x00, 0x00]))
        .is_empty());
}

#[test]
fn dsl_byte_test_little_endian_gt() {
    let r = r#"[{"id":"x:le","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*","byte_test":{"bytes":2,"op":">","value":1000,"offset":0,"endian":"little"}}},
        "condition":"m"}]"#;
    let engine = rs(r);
    // LE bytes [0xE8,0x03] = 1000; need > 1000 so use [0xE9,0x03] = 1001.
    assert_eq!(
        engine
            .scan(&Document::from_bytes("f", vec![0xE9, 0x03]))
            .len(),
        1
    );
    assert!(engine
        .scan(&Document::from_bytes("f", vec![0xE8, 0x03]))
        .is_empty());
}

#[test]
fn dsl_byte_test_negate() {
    let r = r#"[{"id":"x:nt","name":"n","category":"c","severity":10,
        "strings":{
            "anchor":{"buffer":"*","content":"PK"},
            "notzip":{"buffer":"*","byte_test":{"bytes":1,"op":"=","value":3,"offset":2,"negate":true}}
        },
        "condition":"anchor and notzip"}]"#;
    let engine = rs(r);
    // "PK\x03" -> byte@2 == 3, negate -> notzip false -> no match.
    assert!(engine
        .scan(&Document::from_bytes("f", b"PK\x03\x04".to_vec()))
        .is_empty());
    // "PK\x05" -> byte@2 != 3, negate -> notzip true -> match.
    assert_eq!(
        engine
            .scan(&Document::from_bytes("f", b"PK\x05\x06".to_vec()))
            .len(),
        1
    );
}

#[test]
fn dsl_isdataat_offset_and_negate() {
    // isdataat: 8 -> there must be data at index 8 (len > 8).
    let r = r#"[{"id":"x:ida","name":"n","category":"c","severity":10,
        "strings":{
            "anchor":{"buffer":"*","content":"hdr"},
            "long":{"buffer":"*","isdataat":8}
        },
        "condition":"anchor and long"}]"#;
    let engine = rs(r);
    assert_eq!(
        engine
            .scan(&Document::from_bytes("f", b"hdrXXXXXXXX".to_vec()))
            .len(),
        1
    );
    assert!(engine
        .scan(&Document::from_bytes("f", b"hdrXX".to_vec()))
        .is_empty());

    // negated form: assert there is NOT data at offset 8 (a short buffer).
    let r2 = r#"[{"id":"x:idn","name":"n","category":"c","severity":10,
        "strings":{
            "anchor":{"buffer":"*","content":"hdr"},
            "short":{"buffer":"*","isdataat":{"offset":8,"negate":true}}
        },
        "condition":"anchor and short"}]"#;
    let engine2 = rs(r2);
    assert_eq!(
        engine2
            .scan(&Document::from_bytes("f", b"hdrXX".to_vec()))
            .len(),
        1
    );
    assert!(engine2
        .scan(&Document::from_bytes("f", b"hdrXXXXXXXX".to_vec()))
        .is_empty());
}
