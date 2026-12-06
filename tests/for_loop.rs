//! `for` iterators via the native DSL: integer-range (`for q i in (lo..hi)`) and
//! string-set (`for q of (set)`), with the loop var / `$` in scope, computed
//! offsets in the body, nesting, and the vacuous-`all` semantics. Buffer-scoped.

use argon_matrix::{parse_ruleset, Document, RuleSet};

fn rs(j: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(j).unwrap()).unwrap()
}
fn d(b: &[u8]) -> Document {
    Document::from_bytes("f", b.to_vec())
}

#[test]
fn int_range_any_with_computed_offset() {
    // "for any i in (1..#m): uint32(@m[i] + 4) == 16" — SOME "MARK" has a 16-dword
    // 4 bytes after it. (marker is 4 bytes, so @m[i] + 4 = right after it.)
    let e = rs(r#"[{"id":"r","name":"n","category":"c","severity":50,
        "strings":{"m":{"buffer":"*","content":"MARK"}},
        "condition":"for any i in (1..#m) : ( uint32(@m[i] + 4) == 16 )"}]"#);
    // Two markers: first followed by 9, second by 16 → the second satisfies.
    let mut buf = b"MARK".to_vec();
    buf.extend_from_slice(&9u32.to_le_bytes());
    buf.extend_from_slice(b"MARK");
    buf.extend_from_slice(&16u32.to_le_bytes());
    assert_eq!(e.scan(&d(&buf)).len(), 1, "the 2nd MARK has 16 after it");
    // Neither followed by 16 → no match.
    let mut none = b"MARK".to_vec();
    none.extend_from_slice(&9u32.to_le_bytes());
    assert!(e.scan(&d(&none)).is_empty());
}

#[test]
fn int_range_all() {
    // "for all i in (1..#m): @m[i] < 50" — every match of m is before offset 50.
    let e = rs(r#"[{"id":"r","name":"n","category":"c","severity":50,
        "strings":{"m":{"buffer":"*","content":"X"}},
        "condition":"for all i in (1..#m) : ( @m[i] < 50 )"}]"#);
    assert_eq!(e.scan(&d(b"X..X..X")).len(), 1, "all three X before 50");
    // One X past offset 50 → `all` fails.
    let mut buf = vec![b'.'; 60];
    buf[0] = b'X';
    buf[55] = b'X';
    assert!(e.scan(&d(&buf)).is_empty());
}

#[test]
fn vacuous_all_over_empty_range() {
    // `for all i in (1..#m)` with no `m` matches → empty range → vacuously TRUE.
    let e = rs(r#"[{"id":"r","name":"n","category":"c","severity":50,
        "strings":{"m":{"buffer":"*","content":"ZZZ"}},
        "condition":"for all i in (1..#m) : ( @m[i] == 0 )"}]"#);
    assert_eq!(
        e.scan(&d(b"no marker here")).len(),
        1,
        "vacuously true (YARA semantics)"
    );
}

#[test]
fn string_set_any_and_all() {
    // for any of (a,b): $ at 0  — some set member matches at offset 0.
    let any = rs(r#"[{"id":"r","name":"n","category":"c","severity":50,
        "strings":{"a":{"buffer":"*","content":"AAA"},"b":{"buffer":"*","content":"BBB"}},
        "condition":"for any of (a, b) : ( $ at 0 )"}]"#);
    assert_eq!(any.scan(&d(b"BBB at start")).len(), 1);
    assert!(
        any.scan(&d(b"..AAA ..BBB")).is_empty(),
        "neither at offset 0"
    );

    // for all of (a,b): $  — every set member is present.
    let all = rs(r#"[{"id":"r","name":"n","category":"c","severity":50,
        "strings":{"a":{"buffer":"*","content":"AAA"},"b":{"buffer":"*","content":"BBB"}},
        "condition":"for all of (a, b) : ( $ )"}]"#);
    assert_eq!(all.scan(&d(b"AAA and BBB")).len(), 1);
    assert!(all.scan(&d(b"AAA only")).is_empty());
}

#[test]
fn nested_for_with_dollar_in_computed_range() {
    // The Flash-exploit shape (simplified): for any header i, all set members match
    // within a computed window around the header.
    //   for any i in (1..#hdr) : ( for all of (s1, s2) : ( $ in (@hdr[i] .. @hdr[i] + 32) ) )
    let e = rs(r#"[{"id":"r","name":"n","category":"c","severity":70,
        "strings":{
          "hdr":{"buffer":"*","content":"HDR"},
          "s1":{"buffer":"*","content":"alpha"},
          "s2":{"buffer":"*","content":"beta"}
        },
        "condition":"for any i in (1..#hdr) : ( for all of (s1, s2) : ( $ in (@hdr[1]..@hdr[1] + 32) ) )"}]"#);
    // HDR at 0, alpha and beta both within 32 bytes → match.
    let near = b"HDR alpha beta xx".to_vec();
    assert_eq!(e.scan(&d(&near)).len(), 1);
    // beta pushed far past the window → `all` fails.
    let mut far = b"HDR alpha ".to_vec();
    far.extend_from_slice(&[b'.'; 40]);
    far.extend_from_slice(b"beta");
    assert!(e.scan(&d(&far)).is_empty());
}
