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

#[test]
fn computed_conditions_validate_local_predicate_names() {
    let strings = r#""a":{"buffer":"*","content":"red"}"#;
    for condition in [
        "for any i in (0..0) : (missing)",
        "for any i in (0..#missing) : (a)",
        "for any of (a, missing) : ($)",
        "for any i in (0..0) : (missing in (i..i + 1))",
    ] {
        let rule = format!(
            r#"[{{"id":"r","name":"n","category":"c","severity":50,
               "strings":{{{strings}}},"condition":"{condition}"}}]"#
        );
        let rejected = match parse_ruleset(&rule) {
            Ok(rules) => RuleSet::compile(rules).is_err(),
            Err(_) => true,
        };
        assert!(rejected, "{condition}");
    }
}

#[test]
fn none_quantifier_in_a_loop_allows_an_empty_selection() {
    let rules = rs(r#"[{"id":"r","name":"n","category":"c","severity":50,
        "strings":{"marker":{"buffer":"title","content":"Review"},
                   "no_flag":{"buffer":"status","content":"Flag","quantify":"none"}},
        "condition":"marker and for any i in (0..0) : (uint8(i) == 90 and no_flag)"}]"#);
    let doc = Document::from_json(&serde_json::json!({"title":"Review","note":"Zebra"}));
    assert_eq!(rules.scan(&doc).len(), 1);
    let forbidden =
        Document::from_json(&serde_json::json!({"title":"Review","note":"Zebra","status":"Flag"}));
    assert!(rules.scan(&forbidden).is_empty());
    let clean_status =
        Document::from_json(&serde_json::json!({"title":"Review","note":"Zebra","status":"Clean"}));
    assert_eq!(rules.scan(&clean_status).len(), 1);
}

#[test]
fn undefined_bounds_cannot_satisfy_a_universal_loop() {
    let rules = rs(r#"[{"id":"r","name":"n","category":"c","severity":50,
        "strings":{"a":{"buffer":"title","content":"red"}},
        "condition":"a and for all i in (@a[1]..@a[1]) : (uint8(i) == 90)"}]"#);
    let doc = Document::from_json(&serde_json::json!({"title":"red","note":"red"}));
    assert!(rules.scan(&doc).is_empty());
}

#[test]
fn none_quantifier_can_match_the_selected_buffer_inside_a_loop() {
    let rules = rs(r#"[{"id":"r","name":"n","category":"c","severity":50,
        "strings":{"marker":{"buffer":"title","content":"Review"},
                   "no_flag":{"path":"statuses[*]","content":"Flag","quantify":"none"}},
        "condition":"marker and for any i in (0..0) : (uint8(i) == 90 and no_flag)"}]"#);
    let doc =
        Document::from_json(&serde_json::json!({"title":"Review","statuses":["Zebra","Flag"]}));
    assert_eq!(rules.scan(&doc).len(), 1);
}

#[test]
fn negated_span_comparisons_distinguish_missing_matches_from_another_buffer() {
    for comparison in ["@a[2] < 10", "!a[2] == 3"] {
        let rule = format!(
            r#"[{{"id":"r","name":"n","category":"c","severity":50,
                "strings":{{"a":{{"buffer":"payload","content":"AAA"}}}},
                "condition":"a and for any i in (1..1) : (not ({comparison}))"}}]"#
        );
        let rules = rs(&rule);
        let one = Document::from_json(&serde_json::json!({"payload":"AAA","other":"xx"}));
        let two = Document::from_json(&serde_json::json!({"payload":"AAA AAA","other":"xx"}));
        assert_eq!(rules.scan(&one).len(), 1, "{comparison}");
        assert!(rules.scan(&two).is_empty(), "{comparison}");
    }
}

#[test]
fn zero_occurrence_index_remains_undefined_under_negation() {
    use argon_matrix::Condition;

    // The DSL rejects zero, but callers can construct the condition directly.
    for comparison in ["@a[1] < 10", "!a[1] == 3"] {
        let spec = format!(
            r#"[{{"id":"r","name":"n","category":"c","severity":50,
                "strings":{{"a":{{"buffer":"*","content":"AAA"}}}},
                "condition":"for any i in (1..1) : (not ({comparison}))"}}]"#
        );
        let mut rules = parse_ruleset(&spec).unwrap();
        let Condition::For { body, .. } = &mut rules[0].condition else {
            panic!("expected loop");
        };
        let Condition::Not(span) = body.as_mut() else {
            panic!("expected negation");
        };
        match span.as_mut() {
            Condition::Offset { index, .. } | Condition::Length { index, .. } => *index = 0,
            _ => panic!("expected span comparison"),
        }
        assert!(
            RuleSet::compile(rules).unwrap().scan(&d(b"AAA")).is_empty(),
            "{comparison}"
        );
    }
}

#[test]
fn loop_limits_do_not_turn_an_undecided_loop_into_a_match_under_negation() {
    use argon_matrix::{Config, ScanLimits};

    for (inner, input) in [
        ("for any i in (0..4) : (uint8(i) == 88)", b"....X"),
        ("for all i in (0..4) : (uint8(i) == 46)", b"....."),
        ("for 2 i in (0..4) : (uint8(i) == 88)", b"X...X"),
    ] {
        let rule = format!(
            r#"[{{"id":"r","name":"n","category":"c","severity":50,
                "strings":{{}},"condition":"for any j in (0..0) : (not ({inner}))"}}]"#
        );
        let limits = ScanLimits {
            max_for_iterations: Some(2),
            ..Default::default()
        };
        let rules = RuleSet::from_json_with(
            &rule,
            &Config {
                limits,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(rules.scan(&d(input)).is_empty(), "{inner}");
    }
}

#[test]
fn a_capped_loop_keeps_decidable_thresholds() {
    use argon_matrix::{Config, ScanLimits};

    let rule = r#"[{"id":"r","name":"n","category":"c","severity":50,"strings":{},
        "condition":"for any j in (0..0) : (not (for 2 i in (0..2) : (uint8(i) == 88)))"}]"#;
    let config = Config {
        limits: ScanLimits {
            max_for_iterations: Some(2),
            ..Default::default()
        },
        ..Default::default()
    };
    let rules = RuleSet::from_json_with(rule, &config).unwrap();
    assert_eq!(rules.scan(&d(b"..X")).len(), 1, "too few positions remain");
    assert!(rules.scan(&d(b"XX.")).is_empty(), "threshold already met");
    assert!(
        rules.scan(&d(b"X..")).is_empty(),
        "threshold still possible"
    );
}
