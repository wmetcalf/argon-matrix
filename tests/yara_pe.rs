//! YARA `pe.` module → enrichment lowering. An imported `pe.` rule gains an MZ gate
//! and a `pe` enrichment callout; the matcher never parses PE itself — a PE-parser
//! enricher injects the `pe` artifact that the synthesized `path:"pe.…"` predicates
//! select. Mirrors the `enrich_json` route, driven through the YARA importer.

use argon_matrix::{import_yara, Document, EnrichError, Enricher, EnrichmentRequest, RuleSet};

/// A stand-in PE parser: emit a parsed-PE struct as JSON for any MZ-gated callout.
struct PeStub(&'static str);
impl Enricher for PeStub {
    fn run(&mut self, req: &EnrichmentRequest) -> Result<Vec<u8>, EnrichError> {
        assert_eq!(req.tool, "pe");
        Ok(self.0.as_bytes().to_vec())
    }
}

const PE_ARTIFACT: &str = r#"{
    "number_of_sections": 3,
    "machine": 332,
    "entry_point": 4096,
    "imphash": "aabbccddeeff00112233445566778899",
    "sections": [
        {"name": ".text",  "characteristics": 1610612768},
        {"name": ".data",  "characteristics": 3221225536},
        {"name": ".rdata", "characteristics": 1073741888}
    ]
}"#;

fn mz_doc() -> Document {
    let mut b = b"MZ".to_vec();
    b.extend_from_slice(b"this program cannot be run in DOS mode");
    Document::from_bytes("f", b)
}

fn fires(yara: &str, artifact: &'static str) -> bool {
    let rs = RuleSet::compile(import_yara(yara).unwrap()).unwrap();
    let mut pe = PeStub(artifact);
    !rs.scan_with_enricher(&mz_doc(), &mut pe, 4)
        .unwrap()
        .is_empty()
}

#[test]
fn scalar_and_literal_index_fields() {
    let yara = r#"rule pe_demo {
        strings: $s = "DOS mode"
        condition: $s and pe.number_of_sections == 3
                   and pe.machine == 0x14c and pe.entry_point >= 4096
                   and pe.sections[0].name == ".text"
    }"#;
    assert!(fires(yara, PE_ARTIFACT), "all pe fields match");
}

#[test]
fn mismatch_does_not_fire() {
    let yara = r#"rule pe_demo { condition: pe.number_of_sections == 99 }"#;
    assert!(!fires(yara, PE_ARTIFACT), "section count differs");
}

#[test]
fn imphash_empty_call_is_a_field() {
    let yara = r#"rule imp { condition: pe.imphash() == "aabbccddeeff00112233445566778899" }"#;
    assert!(fires(yara, PE_ARTIFACT));
    let bad = r#"rule imp { condition: pe.imphash() == "0000" }"#;
    assert!(!fires(bad, PE_ARTIFACT));
}

#[test]
fn numeric_comparisons() {
    assert!(fires(
        r#"rule r { condition: pe.entry_point > 4000 and pe.entry_point < 5000 }"#,
        PE_ARTIFACT
    ));
    assert!(!fires(
        r#"rule r { condition: pe.entry_point > 5000 }"#,
        PE_ARTIFACT
    ));
    assert!(fires(
        r#"rule r { condition: pe.number_of_sections != 4 }"#,
        PE_ARTIFACT
    ));
}

#[test]
fn no_pe_artifact_means_no_fire() {
    // Same rule, but a non-MZ document → no callout → pe.* paths absent → no fire.
    let rs = RuleSet::compile(
        import_yara(r#"rule r { condition: pe.number_of_sections == 3 }"#).unwrap(),
    )
    .unwrap();
    let mut pe = PeStub(PE_ARTIFACT);
    let doc = Document::from_bytes("f", b"not a pe file at all".to_vec());
    assert!(rs.scan_with_enricher(&doc, &mut pe, 4).unwrap().is_empty());
}

#[test]
fn for_over_sections_any() {
    // "some section is named .rdata" — layout-independent via the [*] rewrite.
    let yara = r#"rule r { condition:
        for any i in (0..pe.number_of_sections) : ( pe.sections[i].name == ".rdata" ) }"#;
    assert!(fires(yara, PE_ARTIFACT));
    let miss = r#"rule r { condition:
        for any i in (0..pe.number_of_sections) : ( pe.sections[i].name == ".nope" ) }"#;
    assert!(!fires(miss, PE_ARTIFACT));
}

#[test]
fn for_over_sections_multi_value_or_body() {
    // The packer-rule shape: `for any i: (name==A or name==B or …)` — a disjunction
    // over one section field, distributed soundly to OR of quantify-any predicates.
    let yara = r#"rule packed { condition:
        for any i in (0 .. pe.number_of_sections) : (
            ( pe.sections[i].name == ".enigma0" or pe.sections[i].name == ".enigma1" )
        ) }"#;
    let art = r#"{"number_of_sections":2,"sections":[{"name":".text"},{"name":".enigma1"}]}"#;
    assert!(fires(yara, art));
    let clean = r#"{"number_of_sections":2,"sections":[{"name":".text"},{"name":".data"}]}"#;
    assert!(!fires(yara, clean));
}

#[test]
fn for_over_sections_and_body_same_object() {
    // `for any i: (sections[i].name==X and sections[i].characteristics==Y)` →
    // a same-object group: BOTH must hold for ONE section.
    let yara = r#"rule r { condition: for any i in (0..pe.number_of_sections) :
        ( pe.sections[i].name == ".x" and pe.sections[i].characteristics == 96 ) }"#;
    let same = r#"{"number_of_sections":2,"sections":[{"name":".y","characteristics":0},{"name":".x","characteristics":96}]}"#;
    assert!(fires(yara, same));
    // name and characteristics match, but in DIFFERENT sections → must NOT fire.
    let cross = r#"{"number_of_sections":2,"sections":[{"name":".x","characteristics":0},{"name":".y","characteristics":96}]}"#;
    assert!(!fires(yara, cross));
}

#[test]
fn for_in_array_iterable_form() {
    // `for any v in pe.<array> : ( v.<field> … )` — single field, `contains`, and
    // an `and`-body (same-object), exercising the iterable (non-range) for form.
    let nighthawk = r#"rule r { condition: for any s in pe.sections : ( s.name == ".profile" ) }"#;
    assert!(fires(
        nighthawk,
        r#"{"sections":[{"name":".text"},{"name":".profile"}]}"#
    ));
    assert!(!fires(nighthawk, r#"{"sections":[{"name":".text"}]}"#));

    let romcom = r#"rule r { condition: for any fn in pe.export_details : ( fn.forward_name contains "Dll" ) }"#;
    assert!(fires(
        romcom,
        r#"{"export_details":[{"forward_name":"ntdll.DllX"}]}"#
    ));

    // and-body over the iterable form → same-object (Renamer shape).
    let renamer = r#"rule r { condition: for any d in pe.data_directories :
        ( d.virtual_address != 0 and d.size > 100 ) }"#;
    let same = r#"{"data_directories":[{"virtual_address":0,"size":0},{"virtual_address":4096,"size":512}]}"#;
    assert!(fires(renamer, same));
    let cross = r#"{"data_directories":[{"virtual_address":4096,"size":0},{"virtual_address":0,"size":512}]}"#;
    assert!(!fires(renamer, cross));
}

#[test]
fn pe_contains_operator() {
    // `pe.<field> contains "X"` (substring) — plain and inside a section for-loop.
    let art = r#"{"number_of_sections":1,"imphash":"deadbeefcafe",
        "sections":[{"name":".bxpck0"}]}"#;
    assert!(fires(
        r#"rule r { condition: pe.imphash() contains "beef" }"#,
        art
    ));
    assert!(!fires(
        r#"rule r { condition: pe.imphash() contains "zzzz" }"#,
        art
    ));
    assert!(fires(
        r#"rule r { condition: for any i in (0..pe.number_of_sections) : ( pe.sections[i].name contains ".bxpck" ) }"#,
        art
    ));
}

#[test]
fn for_over_sections_all() {
    // every section characteristics == 1610612768 → false here (they differ).
    let all_same = r#"rule r { condition:
        for all i in (0..pe.number_of_sections) : ( pe.sections[i].characteristics == 1610612768 ) }"#;
    assert!(!fires(all_same, PE_ARTIFACT));
    // A 1-section artifact where the lone section matches → `all` holds.
    let one = r#"{"number_of_sections":1,"sections":[{"name":".text"}]}"#;
    let all_text = r#"rule r { condition:
        for all i in (0..pe.number_of_sections) : ( pe.sections[i].name == ".text" ) }"#;
    assert!(fires(all_text, one));
}

#[test]
fn enrichment_tools_surfaces_pe_requirement() {
    // A pe. rule requires a `pe` enricher; expose that so a plain scan() (which
    // would silently never fire these) can be guarded against.
    let pe = RuleSet::compile(import_yara(r#"rule p { condition: pe.machine == 332 }"#).unwrap())
        .unwrap();
    assert!(pe.enrichment_tools().contains("pe"));
    let plain =
        RuleSet::compile(import_yara(r#"rule q { strings: $a = "x" condition: $a }"#).unwrap())
            .unwrap();
    assert!(plain.enrichment_tools().is_empty());
}

#[test]
fn unsupported_pe_forms_error_cleanly() {
    for bad in [
        r#"rule r { condition: pe.characteristics & 0x2000 }"#, // bitwise
        r#"rule r { condition: pe.version_info["CompanyName"] == "x" }"#, // map access
    ] {
        assert!(import_yara(bad).is_err(), "should reject: {bad}");
    }
}

#[test]
fn imports_two_arg_same_object() {
    // pe.imports("dll","func") correlates BOTH to one import entry.
    let y = r#"rule r { condition: pe.imports("kernel32.dll", "VirtualAlloc") }"#;
    let same = r#"{"imports":[{"dll":"kernel32.dll","functions":["VirtualAlloc","lstrcpy"]}]}"#;
    assert!(fires(y, same));
    // dll and func present, but in DIFFERENT entries → must NOT fire.
    let cross = r#"{"imports":[{"dll":"kernel32.dll","functions":["lstrcpy"]},
                               {"dll":"ws2_32.dll","functions":["VirtualAlloc"]}]}"#;
    assert!(!fires(y, cross));
}

#[test]
fn exports_imports_and_bare_boolean() {
    // pe.exports("X") / pe.imports("dll") → array-membership; bare pe.X → boolean.
    let art = r#"{"is_dll":true,"number_of_exports":2,
        "exports":["ReflectiveLoader","stub"],
        "imports":[{"dll":"kernel32.dll","functions":["VirtualAlloc"]}]}"#;
    assert!(fires(
        r#"rule r { condition: pe.exports("ReflectiveLoader") }"#,
        art
    ));
    assert!(!fires(r#"rule r { condition: pe.exports("nope") }"#, art));
    assert!(fires(
        r#"rule r { condition: pe.imports("kernel32.dll") }"#,
        art
    ));
    assert!(!fires(
        r#"rule r { condition: pe.imports("ws2_32.dll") }"#,
        art
    ));
    assert!(fires(
        r#"rule r { condition: pe.is_dll() and pe.number_of_exports == 2 and pe.exports("stub") }"#,
        art
    ));
}
