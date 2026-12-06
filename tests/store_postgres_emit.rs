//! Postgres SQL emitter (pure `IR -> WHERE`) — store-pushdown T7.
#![cfg(feature = "store")]

use argon_matrix::{parse_ruleset, FieldKind, FieldMapping, PostgresEmitter, Rule};

fn rule(json: &str) -> Rule {
    parse_ruleset(json).unwrap().pop().unwrap()
}

fn ir(json: &str) -> argon_matrix::RulePrefilterIr {
    rule(json).prefilter_ir().expect("pushable")
}

// Any-buffer content → ILIKE on the catch-all column.
#[test]
fn any_buffer_literal_uses_catchall_column() {
    let e = PostgresEmitter::new(FieldMapping::identity("doc_text"));
    let w = e
        .where_clause(&ir(r#"[{"id":"x","name":"n","category":"c","severity":50,
            "strings":{"m":{"buffer":"*","content":"evil"}},"condition":"m"}]"#))
        .unwrap();
    assert_eq!(w, "doc_text ILIKE '%evil%'");
}

// Equality on a mapped field → element-aware jsonb `@>` containment (matches a
// scalar OR an array element, exact — NOT `(doc #>> path) = v`, which drops
// array/object nodes); numeric range on a declared-numeric field → a `::numeric`
// cast comparison.
#[test]
fn eq_containment_and_numeric_range() {
    let mapping = FieldMapping::identity("doc_text")
        .map_name("protocol", ["network.protocol"])
        .map_name("size", ["file.size"])
        .set_kind("file.size", FieldKind::Numeric);
    let e = PostgresEmitter::new(mapping);
    let eq = e
        .where_clause(&ir(r#"[{"id":"x","name":"n","category":"c","severity":50,
            "strings":{"m":{"buffer":"protocol","eq":"rdp"}},"condition":"m"}]"#))
        .unwrap();
    assert_eq!(
        eq,
        r#"jsonb_path_exists(doc, '$."network"."protocol" ? (@ == "rdp")')"#
    );
    let rng = e
        .where_clause(&ir(r#"[{"id":"x","name":"n","category":"c","severity":50,
            "strings":{"m":{"buffer":"size","gt":1000}},"condition":"m"}]"#))
        .unwrap();
    assert_eq!(
        rng,
        r#"jsonb_path_exists(doc, '$."file"."size" ? (@ > 1000)')"#
    );
}

// A numeric range over a buffer that fans out to BOTH a numeric and a non-numeric
// store field must be un-pushable (all-or-nothing): emitting only the numeric one
// would drop a doc that matches via the non-numeric sibling.
#[test]
fn range_partial_numeric_fanout_is_unpushable() {
    let mapping = FieldMapping::identity("doc_text")
        .map_name("val", ["a.num", "b.txt"])
        .set_kind("a.num", FieldKind::Numeric); // b.txt left as Text
    let e = PostgresEmitter::new(mapping);
    assert!(e
        .where_clause(&ir(r#"[{"id":"x","name":"n","category":"c","severity":50,
            "strings":{"m":{"buffer":"val","gt":1000}},"condition":"m"}]"#))
        .is_none());
}

// A numeric range on a field NOT declared numeric is not soundly castable → the
// rule is un-pushable (full-window) rather than risking a runtime cast error.
#[test]
fn range_on_undeclared_field_is_unpushable() {
    let mapping = FieldMapping::identity("doc_text").map_name("size", ["file.size"]);
    let e = PostgresEmitter::new(mapping);
    assert!(e
        .where_clause(&ir(r#"[{"id":"x","name":"n","category":"c","severity":50,
            "strings":{"m":{"buffer":"size","gt":1000}},"condition":"m"}]"#))
        .is_none());
}

// A mapped named buffer → JSONB text extraction of the mapped path.
#[test]
fn mapped_name_becomes_jsonb_path() {
    let mapping =
        FieldMapping::identity("doc_text").map_name("command_line", ["process.command_line"]);
    let e = PostgresEmitter::new(mapping);
    let w = e
        .where_clause(&ir(r#"[{"id":"x","name":"n","category":"c","severity":50,
            "strings":{"m":{"buffer":"command_line","content":"powershell"}},"condition":"m"}]"#))
        .unwrap();
    assert_eq!(
        w,
        r#"jsonb_path_exists(doc, '$."process"."command_line" ? (@ like_regex "powershell")')"#
    );
}

// Two predicates AND-ed in one clause → AND-ed groups (the tight narrowing): a
// candidate must contain BOTH, not either.
#[test]
fn clause_ands_its_predicate_groups() {
    let e = PostgresEmitter::new(FieldMapping::identity("doc_text"));
    let w = e
        .where_clause(&ir(r#"[{"id":"x","name":"n","category":"c","severity":50,
            "strings":{"a":{"buffer":"*","content":"evil"},"b":{"buffer":"*","content":"malware"}},
            "condition":"a and b"}]"#))
        .unwrap();
    assert_eq!(
        w,
        "(doc_text ILIKE '%evil%' AND doc_text ILIKE '%malware%')"
    );
}

// A1: a negated predicate contributes no term — never NOT LIKE.
#[test]
fn negation_emits_no_term() {
    let e = PostgresEmitter::new(FieldMapping::identity("doc_text"));
    let w = e
        .where_clause(&ir(
            r#"[{"id":"x","name":"n","category":"c","severity":50,
            "strings":{"a":{"buffer":"*","content":"evil"},"b":{"buffer":"*","content":"allowlisted"}},
            "condition":"a and not b"}]"#,
        ))
        .unwrap();
    assert_eq!(w, "doc_text ILIKE '%evil%'");
    assert!(!w.contains("allowlisted"));
    assert!(!w.to_uppercase().contains("NOT LIKE"));
}

// A sub-3-byte atom is dropped (trigram needs >=3B); if that empties the only
// clause the rule cannot be narrowed → None (full-window).
#[test]
fn short_atom_makes_rule_full_window() {
    let e = PostgresEmitter::new(FieldMapping::identity("doc_text"));
    let w = e.where_clause(&ir(r#"[{"id":"x","name":"n","category":"c","severity":50,
        "strings":{"m":{"buffer":"*","content":"MZ"}},"condition":"m"}]"#));
    assert_eq!(w, None);
}

// A3: base64 atoms are emitted as the ENCODED forms, never the plaintext.
#[test]
fn base64_emits_encoded_not_plaintext() {
    let e = PostgresEmitter::new(FieldMapping::identity("doc_text"));
    let w = e
        .where_clause(&ir(
            r#"[{"id":"x","name":"n","category":"c","severity":50,
            "strings":{"m":{"buffer":"*","content":"this program","base64":true}},"condition":"m"}]"#,
        ))
        .unwrap();
    assert!(
        !w.contains("this program"),
        "must not push the plaintext: {w}"
    );
    assert!(w.contains("ILIKE"));
}

// Exists → a jsonb presence test (no ILIKE).
#[test]
fn exists_becomes_presence_test() {
    let e = PostgresEmitter::new(FieldMapping::identity("doc_text"));
    let w = e
        .where_clause(&ir(r#"[{"id":"x","name":"n","category":"c","severity":50,
            "strings":{"s":{"buffer":"signature","exists":true}},"condition":"s"}]"#))
        .unwrap();
    assert_eq!(w, r#"doc @? '$.**."signature"'"#);
}

// A single-quote in a literal is escaped for the SQL string.
#[test]
fn single_quote_is_escaped() {
    let e = PostgresEmitter::new(FieldMapping::identity("doc_text"));
    let w = e
        .where_clause(&ir(r#"[{"id":"x","name":"n","category":"c","severity":50,
            "strings":{"m":{"buffer":"*","content":"o'brien"}},"condition":"m"}]"#))
        .unwrap();
    assert_eq!(w, "doc_text ILIKE '%o''brien%'");
}

// where_union ORs several rules' predicates.
#[test]
fn union_ors_rules() {
    let e = PostgresEmitter::new(FieldMapping::identity("doc_text"));
    let rules = parse_ruleset(
        r#"[
        {"id":"a","name":"n","category":"c","severity":50,
         "strings":{"m":{"buffer":"*","content":"evil"}},"condition":"m"},
        {"id":"b","name":"n","category":"c","severity":50,
         "strings":{"m":{"buffer":"*","content":"badness"}},"condition":"m"}
    ]"#,
    )
    .unwrap();
    let irs: Vec<_> = rules.iter().map(|r| r.prefilter_ir().unwrap()).collect();
    let w = e.where_union(&irs).unwrap();
    assert_eq!(
        w,
        "(doc_text ILIKE '%evil%') OR (doc_text ILIKE '%badness%')"
    );
}
