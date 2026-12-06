//! The `json` enrichment contract — an enricher emits a STRUCTURED artifact that
//! the matcher selects with `path`/`buffer` + `eq`/`in`/compare/`exists`. This is
//! the "engine callout" route for `pe.`-style modules: a rule gates on the MZ
//! magic bytes (cheap prefilter anchor), the host calls out to a PE parser, and
//! its parsed-struct JSON re-enters as the `pe` artifact — no PE parsing in the
//! matcher.

use argon_matrix::{parse_ruleset, Document, EnrichError, Enricher, EnrichmentRequest, RuleSet};

/// A stand-in "pe" parser: given MZ-gated bytes, emit a parsed-PE struct as JSON.
/// (In production this is a goblin/object-backed Enricher or a blastbox job.)
struct PeStub;
impl Enricher for PeStub {
    fn run(&mut self, req: &EnrichmentRequest) -> Result<Vec<u8>, EnrichError> {
        assert_eq!(req.tool, "pe");
        // The structured artifact the callout returns.
        Ok(br#"{
            "number_of_sections": 3,
            "machine": 332,
            "entry_point": 4096,
            "sections": [
                {"name": ".text",  "characteristics": 1610612768},
                {"name": ".data",  "characteristics": 3221225536},
                {"name": ".reloc", "characteristics": 1107296320}
            ]
        }"#
        .to_vec())
    }
}

// A rule using `pe.`-style fields: gate on MZ, enrich to the `pe` artifact, then
// match its structured fields. This is exactly the shape the YARA importer would
// emit for `uint16(0)==0x5a4d and pe.number_of_sections == 3 and ...`.
const RULE: &str = r#"[{
  "id":"pe_demo","name":"n","category":"pe","severity":60,
  "strings":{
    "mz":   {"buffer":"*","content":"MZ"},
    "nsec": {"path":"pe.number_of_sections","eq":3},
    "text": {"buffer":"name","content":".text"},
    "mach": {"path":"pe.machine","eq":332}
  },
  "condition":"mz and nsec and text and mach",
  "enrich":{"when":"mz","tool":"pe","input":"*","as":"pe","contract":"json"}
}]"#;

fn pe_bytes() -> Document {
    // MZ header + filler (the raw file the `pe` tool would parse).
    let mut b = b"MZ".to_vec();
    b.extend_from_slice(&[0x90u8; 64]);
    Document::from_bytes("f", b)
}

#[test]
fn json_artifact_matched_by_structured_fields() {
    let rs = RuleSet::compile(parse_ruleset(RULE).unwrap()).unwrap();
    let mut pe = PeStub;
    let dets = rs.scan_with_enricher(&pe_bytes(), &mut pe, 4).unwrap();
    assert_eq!(dets.len(), 1, "pe artifact fields all matched");
    assert_eq!(dets[0].rule_id, "pe_demo");
}

#[test]
fn no_match_when_a_pe_field_differs() {
    // Same rule, but require 5 sections — the artifact has 3 → no match.
    let rule = RULE.replace("\"eq\":3", "\"eq\":5");
    let rs = RuleSet::compile(parse_ruleset(&rule).unwrap()).unwrap();
    let mut pe = PeStub;
    assert!(rs
        .scan_with_enricher(&pe_bytes(), &mut pe, 4)
        .unwrap()
        .is_empty());
}

#[test]
fn no_mz_no_callout() {
    // No MZ → the gate never fires → the `pe` tool is never called, no match.
    struct Boom;
    impl Enricher for Boom {
        fn run(&mut self, _r: &EnrichmentRequest) -> Result<Vec<u8>, EnrichError> {
            panic!("enricher must not run when the MZ gate is absent");
        }
    }
    let rs = RuleSet::compile(parse_ruleset(RULE).unwrap()).unwrap();
    let mut boom = Boom;
    let doc = Document::from_bytes("f", b"not a pe file".to_vec());
    assert!(rs
        .scan_with_enricher(&doc, &mut boom, 4)
        .unwrap()
        .is_empty());
}

// Several rules gating on the SAME engine + artifact → the engine is called ONCE
// and every rule matches the single retrieved result.
#[test]
fn one_callout_serves_multiple_rules() {
    use std::cell::Cell;
    struct Counting<'a>(&'a Cell<usize>);
    impl Enricher for Counting<'_> {
        fn run(&mut self, _r: &EnrichmentRequest) -> Result<Vec<u8>, EnrichError> {
            self.0.set(self.0.get() + 1);
            Ok(br#"{"number_of_sections":3,"machine":332}"#.to_vec())
        }
    }
    // Two rules, both gate on MZ and enrich the same `pe` artifact over the same
    // input, then match different fields of it.
    let rules = r#"[
      {"id":"r_sections","name":"n","category":"pe","severity":50,
       "strings":{"mz":{"buffer":"*","content":"MZ"},"nsec":{"path":"pe.number_of_sections","eq":3}},
       "condition":"mz and nsec",
       "enrich":{"when":"mz","tool":"pe","input":"*","as":"pe","contract":"json"}},
      {"id":"r_machine","name":"n","category":"pe","severity":50,
       "strings":{"mz":{"buffer":"*","content":"MZ"},"mach":{"path":"pe.machine","eq":332}},
       "condition":"mz and mach",
       "enrich":{"when":"mz","tool":"pe","input":"*","as":"pe","contract":"json"}}
    ]"#;
    let rs = RuleSet::compile(parse_ruleset(rules).unwrap()).unwrap();
    let runs = Cell::new(0);
    let mut enr = Counting(&runs);
    let dets = rs.scan_with_enricher(&pe_bytes(), &mut enr, 4).unwrap();
    let ids: Vec<&str> = dets.iter().map(|d| d.rule_id.as_str()).collect();
    assert!(
        ids.contains(&"r_sections") && ids.contains(&"r_machine"),
        "both fired: {ids:?}"
    );
    assert_eq!(
        runs.get(),
        1,
        "the `pe` engine was called exactly once for the artifact"
    );
}

#[test]
fn array_fields_are_depth_agnostic() {
    // `pe.sections[*].name` are all selectable by the `name` buffer (depth-agnostic)
    // and by exact path. A `for`-style "any section is .reloc" via path works too.
    let rule = r#"[{
      "id":"sec","name":"n","category":"pe","severity":50,
      "strings":{
        "mz":{"buffer":"*","content":"MZ"},
        "reloc":{"path":"pe.sections[2].name","eq":".reloc"}
      },
      "condition":"mz and reloc",
      "enrich":{"when":"mz","tool":"pe","input":"*","as":"pe","contract":"json"}
    }]"#;
    let rs = RuleSet::compile(parse_ruleset(rule).unwrap()).unwrap();
    let mut pe = PeStub;
    assert_eq!(
        rs.scan_with_enricher(&pe_bytes(), &mut pe, 4)
            .unwrap()
            .len(),
        1
    );
}
