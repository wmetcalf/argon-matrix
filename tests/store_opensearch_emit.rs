//! OpenSearch query-DSL emitter (pure `IR -> query`) — punch-list P2.
#![cfg(feature = "store")]

use argon_matrix::{parse_ruleset, FieldKind, FieldMapping, OpenSearchEmitter, Rule};

fn rule(json: &str) -> Rule {
    parse_ruleset(json).unwrap().pop().unwrap()
}

fn ir(json: &str) -> argon_matrix::RulePrefilterIr {
    rule(json).prefilter_ir().expect("pushable")
}

fn compact(v: &serde_json::Value) -> String {
    serde_json::to_string(v).unwrap()
}

// A mapped literal → a case-sensitive substring wildcard on the concrete field.
#[test]
fn mapped_literal_becomes_wildcard() {
    let m = FieldMapping::identity("__any__")
        .map_name("signature", ["signatures.name"])
        .set_kind("signatures.name", FieldKind::Keyword);
    let e = OpenSearchEmitter::new(m);
    let q = e
        .query(&ir(r#"[{"id":"x","name":"n","category":"c","severity":50,
            "strings":{"m":{"buffer":"signature","content":"ransom"}},"condition":"m"}]"#))
        .unwrap();
    assert_eq!(
        compact(&q),
        r#"{"wildcard":{"signatures.name":{"value":"*ransom*"}}}"#
    );
}

#[test]
fn source_prefilter_leaves_array_paths_to_the_matcher() {
    let mapping = FieldMapping::identity("__any__")
        .map_path("entries[*].label", "entries.label")
        .set_kind("entries.label", FieldKind::Keyword);
    let e = OpenSearchEmitter::new(mapping);
    let r = ir(r#"[{"id":"x","name":"n","category":"c","severity":50,
        "strings":{"m":{"path":"entries[*].label","content":"ready"}},"condition":"m"}]"#);
    assert!(e.query(&r).is_some());
    assert!(e.source_query(&r).is_none());
}

// `a and b` → the two predicate groups are AND-ed (`bool.must`): a candidate must
// match both, not either (the tight narrowing).
#[test]
fn clause_ands_predicate_groups() {
    let m = FieldMapping::identity("__any__")
        .map_name("signature", ["signatures.name"])
        .set_kind("signatures.name", FieldKind::Keyword)
        .map_name("fname", ["target.file.name"])
        .set_kind("target.file.name", FieldKind::Keyword);
    let e = OpenSearchEmitter::new(m);
    let q = e
        .query(&ir(r#"[{"id":"x","name":"n","category":"c","severity":50,
            "strings":{"a":{"buffer":"signature","content":"ransom"},
                       "b":{"buffer":"fname","content":"invoice"}},
            "condition":"a and b"}]"#))
        .unwrap();
    assert_eq!(
        compact(&q),
        r#"{"bool":{"must":[{"wildcard":{"signatures.name":{"value":"*ransom*"}}},{"wildcard":{"target.file.name":{"value":"*invoice*"}}}]}}"#
    );
}

#[test]
fn exists_becomes_exists_query() {
    let m = FieldMapping::identity("__any__").map_name("cape", ["CAPE.payloads"]);
    let e = OpenSearchEmitter::new(m);
    let q = e
        .query(&ir(r#"[{"id":"x","name":"n","category":"c","severity":50,
            "strings":{"s":{"buffer":"cape","exists":true}},"condition":"s"}]"#))
        .unwrap();
    assert_eq!(compact(&q), r#"{"exists":{"field":"CAPE.payloads"}}"#);
}

// Any / unmapped buffer → no concrete field → un-pushable (full-window).
#[test]
fn any_buffer_is_unpushable() {
    let e = OpenSearchEmitter::new(FieldMapping::identity("__any__"));
    assert!(e
        .query(&ir(r#"[{"id":"x","name":"n","category":"c","severity":50,
            "strings":{"m":{"buffer":"*","content":"evil"}},"condition":"m"}]"#,))
        .is_none());
}

// Negation contributes no term (and never a must_not).
#[test]
fn negation_emits_no_term() {
    let m = FieldMapping::identity("__any__")
        .map_name("sig", ["signatures.name"])
        .set_kind("signatures.name", FieldKind::Keyword)
        .map_name("allow", ["info.allowlisted"]);
    let e = OpenSearchEmitter::new(m);
    let q = e
        .query(&ir(
            r#"[{"id":"x","name":"n","category":"c","severity":50,
            "strings":{"a":{"buffer":"sig","content":"ransom"},"b":{"buffer":"allow","content":"yes"}},
            "condition":"a and not b"}]"#,
        ))
        .unwrap();
    let s = compact(&q);
    assert_eq!(
        s,
        r#"{"wildcard":{"signatures.name":{"value":"*ransom*"}}}"#
    );
    assert!(!s.contains("must_not"));
    assert!(!s.contains("allowlisted"));
}

// Wildcard metacharacters in a literal are escaped.
#[test]
fn wildcard_metachars_escaped() {
    let m = FieldMapping::identity("__any__")
        .map_name("uri", ["network.http.uri"])
        .set_kind("network.http.uri", FieldKind::Keyword);
    let e = OpenSearchEmitter::new(m);
    let q = e
        .query(&ir(r#"[{"id":"x","name":"n","category":"c","severity":50,
            "strings":{"m":{"buffer":"uri","content":"a*b?c"}},"condition":"m"}]"#))
        .unwrap();
    assert_eq!(
        compact(&q),
        r#"{"wildcard":{"network.http.uri":{"value":"*a\\*b\\?c*"}}}"#
    );
}

// An equality (`eq`) anchor on a KEYWORD field → an exact `term` (index seek),
// not a substring wildcard.
#[test]
fn eq_on_keyword_becomes_term() {
    let m = FieldMapping::identity("__any__")
        .map_name("protocol", ["protocol"])
        .set_kind("protocol", FieldKind::Keyword);
    let e = OpenSearchEmitter::new(m);
    let q = e
        .query(&ir(r#"[{"id":"x","name":"n","category":"c","severity":50,
            "strings":{"m":{"buffer":"protocol","eq":"rdp"}},"condition":"m"}]"#))
        .unwrap();
    assert_eq!(compact(&q), r#"{"term":{"protocol":"rdp"}}"#);
}

#[test]
fn analyzed_text_remains_confirm_only() {
    let mapping = FieldMapping::identity("__any__").map_name("message", ["message"]);
    let emitter = OpenSearchEmitter::new(mapping);
    for predicate in [r#""eq":"New York""#, r#""content":"New York""#] {
        let rules = format!(
            r#"[{{"id":"x","name":"n","category":"c","severity":50,
            "strings":{{"m":{{"buffer":"message",{predicate}}}}},"condition":"m"}}]"#
        );
        assert!(emitter.query(&ir(&rules)).is_none(), "{predicate}");
    }
}

// A numeric range on a NUMERIC field → a `range` query.
#[test]
fn range_on_numeric_becomes_range() {
    let m = FieldMapping::identity("__any__")
        .map_name("size", ["size"])
        .set_kind("size", FieldKind::Numeric);
    let e = OpenSearchEmitter::new(m);
    let q = e
        .query(&ir(r#"[{"id":"x","name":"n","category":"c","severity":50,
            "strings":{"m":{"buffer":"size","gt":1000}},"condition":"m"}]"#))
        .unwrap();
    assert_eq!(compact(&q), r#"{"range":{"size":{"gt":1000}}}"#);
}

// A numeric range on an undeclared (text) field is not soundly expressible → the
// rule is un-pushable (confirm over the full window) rather than miscompiled.
#[test]
fn range_on_non_numeric_is_unpushable() {
    let m = FieldMapping::identity("__any__").map_name("size", ["size"]);
    let e = OpenSearchEmitter::new(m);
    assert!(e
        .query(&ir(r#"[{"id":"x","name":"n","category":"c","severity":50,
            "strings":{"m":{"buffer":"size","gt":1000}},"condition":"m"}]"#))
        .is_none());
}

// All-or-nothing: a range over a buffer fanning out to a numeric AND a non-numeric
// field is un-pushable — emitting only the numeric one would drop a doc matching
// via the non-numeric sibling.
#[test]
fn range_partial_numeric_fanout_is_unpushable() {
    let m = FieldMapping::identity("__any__")
        .map_name("val", ["a_num", "b_txt"])
        .set_kind("a_num", FieldKind::Numeric);
    let e = OpenSearchEmitter::new(m);
    assert!(e
        .query(&ir(r#"[{"id":"x","name":"n","category":"c","severity":50,
            "strings":{"m":{"buffer":"val","gt":1000}},"condition":"m"}]"#))
        .is_none());
}

// `in [..]` on a keyword field lowers to per-member equality anchors → a
// bool/should of `term`s (a `terms`-class set query, index-served).
#[test]
fn in_set_on_keyword_becomes_should_of_terms() {
    let m = FieldMapping::identity("__any__")
        .map_name("protocol", ["protocol"])
        .set_kind("protocol", FieldKind::Keyword);
    let e = OpenSearchEmitter::new(m);
    let q = e
        .query(&ir(r#"[{"id":"x","name":"n","category":"c","severity":50,
            "strings":{"m":{"buffer":"protocol","in":["rdp","ssh"]}},"condition":"m"}]"#))
        .unwrap();
    assert_eq!(
        compact(&q),
        r#"{"bool":{"minimum_should_match":1,"should":[{"term":{"protocol":"rdp"}},{"term":{"protocol":"ssh"}}]}}"#
    );
}

// A group with a PARTIALLY-inexpressible predicate must be DROPPED, never AND-ed as
// a mandatory partial conjunct — else a doc matching via the dropped alternative is
// excluded. Case: `in:["rdp",6]` on a text field — `rdp` expresses (wildcard), the
// numeric `6` does not → the whole group drops, leaving only the gate.
#[test]
fn partial_alternative_group_dropped_not_anded() {
    let m = FieldMapping::identity("__any__")
        .map_name("gate", ["gate"])
        .set_kind("gate", FieldKind::Keyword)
        .map_name("proto", ["proto"])
        .set_kind("proto", FieldKind::Keyword);
    let e = OpenSearchEmitter::new(m);
    let q = e
        .query(&ir(r#"[{"id":"x","name":"n","category":"c","severity":50,
            "strings":{"a":{"buffer":"gate","content":"alpha"},
                       "b":{"buffer":"proto","in":["rdp",6]}},
            "condition":"a and b"}]"#))
        .unwrap();
    let s = compact(&q);
    assert!(s.contains("alpha"), "gate group kept: {s}");
    assert!(
        !s.contains("rdp"),
        "the group with an unsupported member must be omitted: {s}"
    );
}

// content ascii+wide: the wide variant is NUL-bearing (inexpressible as a
// wildcard), so the group is partial → dropped (not an ASCII-only mandatory term).
#[test]
fn ascii_wide_partial_group_dropped() {
    let m = FieldMapping::identity("__any__")
        .map_name("gate", ["gate"])
        .set_kind("gate", FieldKind::Keyword)
        .map_name("blob", ["blob"])
        .set_kind("blob", FieldKind::Keyword);
    let e = OpenSearchEmitter::new(m);
    let q = e
        .query(&ir(r#"[{"id":"x","name":"n","category":"c","severity":50,
            "strings":{"a":{"buffer":"gate","content":"alpha"},
                       "b":{"buffer":"blob","content":"secret","ascii":true,"wide":true}},
            "condition":"a and b"}]"#))
        .unwrap();
    let s = compact(&q);
    assert!(s.contains("alpha"));
    assert!(
        !s.contains("secret"),
        "ascii-only partial of an ascii+wide group must not be AND-ed: {s}"
    );
}

#[test]
fn query_union_bool_should() {
    let e = OpenSearchEmitter::new(
        FieldMapping::identity("__any__")
            .map_name("sig", ["signatures.name"])
            .set_kind("signatures.name", FieldKind::Keyword),
    );
    let rules = parse_ruleset(
        r#"[
        {"id":"a","name":"n","category":"c","severity":50,
         "strings":{"m":{"buffer":"sig","content":"ransom"}},"condition":"m"},
        {"id":"b","name":"n","category":"c","severity":50,
         "strings":{"m":{"buffer":"sig","content":"dropper"}},"condition":"m"}
    ]"#,
    )
    .unwrap();
    let irs: Vec<_> = rules.iter().map(|r| r.prefilter_ir().unwrap()).collect();
    let q = e.query_union(&irs).unwrap();
    assert_eq!(
        compact(&q),
        r#"{"bool":{"minimum_should_match":1,"should":[{"wildcard":{"signatures.name":{"value":"*ransom*"}}},{"wildcard":{"signatures.name":{"value":"*dropper*"}}}]}}"#
    );
}
