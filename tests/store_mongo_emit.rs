//! MongoDB find-filter emitter (pure `IR -> filter`) — store pushdown (Mongo).
#![cfg(feature = "store")]

use argon_matrix::{parse_ruleset, FieldKind, FieldMapping, MongoEmitter, Rule};

fn rule(json: &str) -> Rule {
    parse_ruleset(json).unwrap().pop().unwrap()
}

fn ir(json: &str) -> argon_matrix::RulePrefilterIr {
    rule(json).prefilter_ir().expect("pushable")
}

fn compact(v: &serde_json::Value) -> String {
    serde_json::to_string(v).unwrap()
}

// A mapped buffer → a $regex substring probe on the concrete field.
#[test]
fn mapped_literal_becomes_regex_probe() {
    let m = FieldMapping::identity("__any__").map_name("signature", ["signatures.name"]);
    let e = MongoEmitter::new(m);
    let f = e
        .filter(&ir(r#"[{"id":"x","name":"n","category":"c","severity":50,
            "strings":{"m":{"buffer":"signature","content":"ransom"}},"condition":"m"}]"#))
        .unwrap();
    assert_eq!(compact(&f), r#"{"signatures.name":{"$regex":"ransom"}}"#);
}

// Equality on a keyword field → exact $eq; numeric range on a numeric field → $gt.
#[test]
fn eq_keyword_and_numeric_range() {
    let m = FieldMapping::identity("__any__")
        .map_name("protocol", ["protocol"])
        .set_kind("protocol", FieldKind::Keyword)
        .map_name("size", ["size"])
        .set_kind("size", FieldKind::Numeric);
    let e = MongoEmitter::new(m);
    let eq = e
        .filter(&ir(r#"[{"id":"x","name":"n","category":"c","severity":50,
            "strings":{"m":{"buffer":"protocol","eq":"rdp"}},"condition":"m"}]"#))
        .unwrap();
    assert_eq!(compact(&eq), r#"{"protocol":{"$eq":"rdp"}}"#);
    let rng = e
        .filter(&ir(r#"[{"id":"x","name":"n","category":"c","severity":50,
            "strings":{"m":{"buffer":"size","gt":1000}},"condition":"m"}]"#))
        .unwrap();
    assert_eq!(compact(&rng), r#"{"size":{"$gt":1000}}"#);
}

// Two clause members → $or.
// `a and b` → the two predicate groups are AND-ed ($and): a candidate must match
// both, not either.
#[test]
fn clause_ands_predicate_groups() {
    let m = FieldMapping::identity("__any__")
        .map_name("signature", ["signatures.name"])
        .map_name("fname", ["target.file.name"]);
    let e = MongoEmitter::new(m);
    let f = e
        .filter(&ir(r#"[{"id":"x","name":"n","category":"c","severity":50,
            "strings":{"a":{"buffer":"signature","content":"ransom"},
                       "b":{"buffer":"fname","content":"invoice"}},
            "condition":"a and b"}]"#))
        .unwrap();
    assert_eq!(
        compact(&f),
        r#"{"$and":[{"signatures.name":{"$regex":"ransom"}},{"target.file.name":{"$regex":"invoice"}}]}"#
    );
}

// Regex metacharacters in a literal are escaped for $regex.
#[test]
fn regex_metachars_escaped() {
    let m = FieldMapping::identity("__any__").map_name("url", ["network.http.uri"]);
    let e = MongoEmitter::new(m);
    let f = e
        .filter(&ir(r#"[{"id":"x","name":"n","category":"c","severity":50,
            "strings":{"m":{"buffer":"url","content":"a.exe?x"}},"condition":"m"}]"#))
        .unwrap();
    assert_eq!(
        compact(&f),
        r#"{"network.http.uri":{"$regex":"a\\.exe\\?x"}}"#
    );
}

// Exists → a $exists probe.
#[test]
fn exists_becomes_exists_probe() {
    let m = FieldMapping::identity("__any__").map_name("cape", ["CAPE.payloads"]);
    let e = MongoEmitter::new(m);
    let f = e
        .filter(&ir(r#"[{"id":"x","name":"n","category":"c","severity":50,
            "strings":{"s":{"buffer":"cape","exists":true}},"condition":"s"}]"#))
        .unwrap();
    assert_eq!(compact(&f), r#"{"CAPE.payloads":{"$exists":true}}"#);
}

// Any / unmapped buffer → no concrete Mongo field → un-pushable (full-window).
#[test]
fn any_buffer_is_unpushable_in_mongo() {
    let e = MongoEmitter::new(FieldMapping::identity("__any__"));
    assert!(e
        .filter(&ir(r#"[{"id":"x","name":"n","category":"c","severity":50,
            "strings":{"m":{"buffer":"*","content":"evil"}},"condition":"m"}]"#,))
        .is_none());
}

// Negation contributes no term (and the anchor still pushes).
#[test]
fn negation_emits_no_term() {
    let m = FieldMapping::identity("__any__")
        .map_name("sig", ["signatures.name"])
        .map_name("allow", ["info.allowlisted"]);
    let e = MongoEmitter::new(m);
    let f = e
        .filter(&ir(
            r#"[{"id":"x","name":"n","category":"c","severity":50,
            "strings":{"a":{"buffer":"sig","content":"ransom"},"b":{"buffer":"allow","content":"yes"}},
            "condition":"a and not b"}]"#,
        ))
        .unwrap();
    let s = compact(&f);
    assert_eq!(s, r#"{"signatures.name":{"$regex":"ransom"}}"#);
    assert!(!s.contains("allowlisted"));
}
