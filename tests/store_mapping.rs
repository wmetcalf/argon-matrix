//! Field mapping + compile report — store-pushdown T6.
#![cfg(feature = "store")]

use argon_matrix::{parse_ruleset, FieldKind, FieldMapping, RuleSet, Selector, StoreScanner};

fn ruleset(json: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(json).unwrap()).unwrap()
}

#[test]
fn name_maps_fan_out() {
    let m = FieldMapping::identity("doc_text")
        .map_name("command_line", ["process.command_line", "process.args"]);
    let r = m.resolve(&Selector::Name("command_line".into()));
    assert_eq!(r.fields, vec!["process.command_line", "process.args"]);
    assert!(!r.fell_back);
}

#[test]
fn unmapped_name_widens_to_any_field_and_is_flagged() {
    let m = FieldMapping::identity("doc_text");
    let r = m.resolve(&Selector::Name("mystery".into()));
    // recall-safe: never empty; widened to the catch-all, flagged as a fallback.
    assert_eq!(r.fields, vec!["doc_text"]);
    assert!(r.fell_back);
}

#[test]
fn path_resolves_to_field_or_identity() {
    let m = FieldMapping::identity("doc_text").map_path("a.b.c", "nested.field");
    assert_eq!(
        m.resolve(&Selector::Path("a.b.c".into())).fields,
        vec!["nested.field"]
    );
    // unconfigured path → itself.
    assert_eq!(m.resolve(&Selector::Path("x.y".into())).fields, vec!["x.y"]);
}

#[test]
fn any_resolves_to_any_field() {
    let m = FieldMapping::identity("doc_text");
    assert_eq!(m.resolve(&Selector::Any).fields, vec!["doc_text"]);
}

#[test]
fn field_kind_defaults_to_text() {
    let m = FieldMapping::identity("doc_text").set_kind("port", FieldKind::Numeric);
    assert_eq!(m.kind("port"), FieldKind::Numeric);
    assert_eq!(m.kind("unknown"), FieldKind::Text);
}

#[test]
fn compile_report_lists_unpushable_and_unmapped() {
    // c:evil uses Any (never unmapped); s:scoped uses named buffers ocr/kind
    // (ocr mapped, kind NOT); b:magic is un-pushable (byte_test only).
    let rs = ruleset(
        r#"[
        {"id":"c:evil","name":"n","category":"c","severity":50,
         "strings":{"m":{"buffer":"*","content":"evil"}},"condition":"m"},
        {"id":"s:scoped","name":"n","category":"c","severity":50,
         "strings":{"o":{"buffer":"ocr","content":"verify"},"k":{"buffer":"kind","content":"login"}},
         "condition":"o and k"},
        {"id":"b:magic","name":"n","category":"c","severity":50,
         "strings":{"x":{"buffer":"*","byte_test":{"bytes":2,"op":"=","value":"0x4d5a","offset":0}}},
         "condition":"x"}
    ]"#,
    );
    let scanner = StoreScanner::new(rs);
    let mapping = FieldMapping::identity("doc_text").map_name("ocr", ["ocr_text"]);
    let report = scanner.compile_report(&mapping);

    assert_eq!(report.unpushable, vec!["b:magic"]);
    // only `kind` is an unmapped named buffer in a pushable rule (`ocr` is mapped,
    // `*`/Any is never unmapped, and b:magic's buffer isn't counted — it's full-window).
    assert_eq!(report.unmapped, vec!["kind"]);
}
