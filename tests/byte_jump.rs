//! `byte_jump` content-chain step — item 6. Reads a value from the buffer and
//! moves the chain cursor; a following `content` pinned with `within` proves the
//! cursor landed exactly where the jump arithmetic says it should.

use argon_matrix::{parse_ruleset, Document, RuleSet};

fn rs(json: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(json).unwrap()).unwrap()
}

fn d(bytes: Vec<u8>) -> Document {
    Document::from_bytes("f", bytes)
}

// Default (from-field): cursor = end-of-read-field + value. content pinned at the
// cursor via within == needle length.
#[test]
fn length_prefixed_jump() {
    let r = r#"[{"id":"x:lp","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*","chain":[
            {"byte_jump":{"bytes":1,"offset":0}},
            {"content":"MZ","distance":0,"within":2}
        ]}},
        "condition":"m"}]"#;
    let engine = rs(r);
    // [3][ABC][MZ]: read 3, dest = 1 + 3 = 4, "MZ" sits exactly at 4 -> match.
    assert_eq!(
        engine.scan(&d(vec![3, b'A', b'B', b'C', b'M', b'Z'])).len(),
        1
    );
    // [2][ABC][MZ]: dest = 1 + 2 = 3 (points at 'C'), "MZ" not at 3 -> no match.
    assert!(engine
        .scan(&d(vec![2, b'A', b'B', b'C', b'M', b'Z']))
        .is_empty());
}

// multiplier: count * element-size.
#[test]
fn multiplier_scales_jump() {
    let r = r#"[{"id":"x:mul","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*","chain":[
            {"byte_jump":{"bytes":1,"offset":0,"multiplier":4}},
            {"content":"END","distance":0,"within":3}
        ]}},
        "condition":"m"}]"#;
    let engine = rs(r);
    // [2][8 filler bytes][END]: 2*4=8, dest = 1 + 8 = 9 -> "END" at 9.
    let mut buf = vec![2u8];
    buf.extend(std::iter::repeat_n(b'.', 8));
    buf.extend(b"END");
    assert_eq!(engine.scan(&d(buf)).len(), 1);
}

// relative: read at cursor+offset after a prior content match.
#[test]
fn relative_jump_after_content() {
    let r = r#"[{"id":"x:rel","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*","chain":[
            {"content":"HDR"},
            {"byte_jump":{"bytes":1,"offset":0,"relative":true}},
            {"content":"FLAG","distance":0,"within":4}
        ]}},
        "condition":"m"}]"#;
    let engine = rs(r);
    // "HDR"(0..3) [2](3) "XX"(4,5) "FLAG"(6..10): after HDR cursor=3, read@3=2,
    // dest = 4 + 2 = 6 -> FLAG at 6.
    let mut buf = b"HDR".to_vec();
    buf.push(2);
    buf.extend(b"XXFLAG");
    assert_eq!(engine.scan(&d(buf)).len(), 1);
}

// from_beginning: cursor = value (absolute from buffer start).
#[test]
fn from_beginning() {
    let r = r#"[{"id":"x:fb","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*","chain":[
            {"byte_jump":{"bytes":1,"offset":0,"from_beginning":true}},
            {"content":"GO","distance":0,"within":2}
        ]}},
        "condition":"m"}]"#;
    let engine = rs(r);
    // [5][xxxx][GO]: dest = 5 -> "GO" at 5.
    assert_eq!(
        engine
            .scan(&d(vec![5, b'x', b'x', b'x', b'x', b'G', b'O']))
            .len(),
        1
    );
}

// from_end with a negative multiplier: cursor = len + value.
#[test]
fn from_end_negative() {
    let r = r#"[{"id":"x:fe","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*","chain":[
            {"byte_jump":{"bytes":1,"offset":0,"multiplier":-1,"from_end":true}},
            {"content":"FLAG","distance":0,"within":4}
        ]}},
        "condition":"m"}]"#;
    let engine = rs(r);
    // [4][FLAG] len=5: read 4, jump=-4, dest = 5 - 4 = 1 -> "FLAG" at 1.
    assert_eq!(engine.scan(&d(vec![4, b'F', b'L', b'A', b'G'])).len(), 1);
}

// align: round the jump up to the next multiple of 4.
#[test]
fn align_rounds_up() {
    let r = r#"[{"id":"x:al","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*","chain":[
            {"byte_jump":{"bytes":1,"offset":0,"align":4}},
            {"content":"OK","distance":0,"within":2}
        ]}},
        "condition":"m"}]"#;
    let engine = rs(r);
    // value 5 -> aligned to 8, dest = 1 + 8 = 9 -> "OK" at 9.
    let mut buf = vec![5u8];
    buf.extend(std::iter::repeat_n(b'.', 8));
    buf.extend(b"OK");
    assert_eq!(engine.scan(&d(buf)).len(), 1);

    // a NON-aligned rule on the same bytes lands at 1+5=6 (a filler), no match.
    let r_noalign = r#"[{"id":"x:na","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*","chain":[
            {"byte_jump":{"bytes":1,"offset":0}},
            {"content":"OK","distance":0,"within":2}
        ]}},
        "condition":"m"}]"#;
    let mut buf2 = vec![5u8];
    buf2.extend(std::iter::repeat_n(b'.', 8));
    buf2.extend(b"OK");
    assert!(rs(r_noalign).scan(&d(buf2)).is_empty());
}

// Out-of-bounds read and out-of-range destination both fail the chain safely.
#[test]
fn out_of_bounds_is_safe() {
    // read 4 bytes from a 1-byte buffer -> read OOB -> no match, no panic.
    let r = r#"[{"id":"x:oob","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*","chain":[
            {"byte_jump":{"bytes":4,"offset":0}},
            {"content":"ZZ","distance":0,"within":2}
        ]}},
        "condition":"m"}]"#;
    assert!(rs(r).scan(&d(vec![9, b'Z', b'Z'])).is_empty());

    // destination jumps far past the end -> no match.
    let r2 = r#"[{"id":"x:far","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*","chain":[
            {"byte_jump":{"bytes":1,"offset":0,"multiplier":100}},
            {"content":"ZZ","distance":0,"within":2}
        ]}},
        "condition":"m"}]"#;
    assert!(rs(r2).scan(&d(vec![9, b'Z', b'Z'])).is_empty());
}

#[test]
fn later_content_occurrence_can_supply_relative_jump() {
    let r = r#"[{"id":"x:later","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*","chain":[
            {"content":"HDR"},
            {"byte_jump":{"bytes":1,"offset":0,"relative":true}},
            {"content":"END","within":3}
        ]}},
        "condition":"m"}]"#;
    let engine = rs(r);
    assert_eq!(engine.scan(&d(b"HDR\x00xxHDR\x02xxEND".to_vec())).len(), 1);
}
