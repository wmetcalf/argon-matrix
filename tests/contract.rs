//! Contract inference over a CAPE `cuckoo.analysis`-shaped artifact, and proof that
//! the matcher stays structureless (no contract required to scan).

use argon_matrix::contract::{Contract, IssueLevel};
use argon_matrix::{parse_ruleset, Document, RuleSet};
use serde_json::json;

/// A couple of synthetic CAPE reports (the real `cuckoo.analysis` shape).
fn cuckoo_docs() -> Vec<serde_json::Value> {
    vec![
        json!({
            "info": {"id": 1234, "score": 8.5},
            "target": {"file": {"name": "evil.docx", "size": 51200, "type": "Zip archive data"}},
            "signatures": [
                {"name": "injection_runpe", "severity": 3},
                {"name": "network_http", "severity": 2}
            ],
            "network": {"http": [{"uri": "http://evil.example/x"}], "hosts": ["1.2.3.4"]}
        }),
        json!({
            "info": {"id": 1235, "score": 2.0},
            "target": {"file": {"name": "doc2.bin", "size": 10, "type": "data"}},
            "signatures": [{"name": "antidebug", "severity": 1}],
            "network": {"hosts": ["8.8.8.8"]}
        }),
    ]
}

#[test]
fn infers_cuckoo_analysis_shape() {
    let docs = cuckoo_docs();
    let c = Contract::infer_json(docs.iter());
    assert_eq!(c.doc_count, 2);

    // `name` appears under BOTH signatures[] and target.file → the catalog records
    // every path, which is what makes the generated mapping recall-safe.
    let name = c.fields.get("name").expect("name field");
    assert_eq!(
        name.paths.iter().cloned().collect::<Vec<_>>(),
        vec![
            "signatures.name".to_string(),
            "target.file.name".to_string()
        ]
    );
    assert!(name.in_array, "signatures is an array");
    assert!(!name.is_numeric());

    // numeric fields are detected as numeric.
    assert!(c.fields["severity"].is_numeric());
    assert!(c.fields["score"].is_numeric());
    assert!(c.fields["id"].is_numeric());

    // array-of-objects and array-of-scalars both surface their leaf names + paths.
    assert_eq!(
        c.fields["uri"].paths.iter().next().map(String::as_str),
        Some("network.http.uri")
    );
    assert_eq!(
        c.fields["hosts"].paths.iter().next().map(String::as_str),
        Some("network.hosts")
    );
    assert!(c.fields["hosts"].in_array);

    // doc-frequency: `name` is in both docs; `uri` in only one.
    assert_eq!(c.fields["name"].docs, 2);
    assert_eq!(c.fields["uri"].docs, 1);

    // the catalog renders and names a real path.
    let md = c.render_markdown();
    assert!(md.contains("signatures.name"), "{md}");
}

// The engine matches the same depth-agnostic rule across totally different shapes,
// with NO contract involved — inference is additive, the matcher is structureless.
#[test]
fn matcher_stays_structureless_without_a_contract() {
    let rs = RuleSet::compile(
        parse_ruleset(
            r#"[{"id":"r","name":"n","category":"c","severity":50,
            "strings":{"m":{"buffer":"name","content":"injection"}},"condition":"m"}]"#,
        )
        .unwrap(),
    )
    .unwrap();
    let cape = Document::from_json(&json!({"signatures": [{"name": "injection_runpe"}]}));
    let other = Document::from_json(&json!({"deep": {"deeper": {"name": "injection here"}}}));
    assert_eq!(rs.scan(&cape).len(), 1, "matches the CAPE shape");
    assert_eq!(
        rs.scan(&other).len(),
        1,
        "matches a completely different shape — no contract, structureless"
    );
}

// Locked-mode validation: a rule whose selectors all back onto the contract is
// clean; an unknown field/path is an error; a type-mismatched matcher is a warning.
#[test]
fn locked_mode_validation_flags_unknown_and_mismatch() {
    let c = Contract::infer_json(cuckoo_docs().iter());

    // (1) A clean rule: `name` is a known text field, `score` a known numeric field.
    let ok = parse_ruleset(
        r#"[{"id":"ok","name":"n","category":"c","severity":50,
            "strings":{
                "m":{"buffer":"name","content":"injection"},
                "s":{"buffer":"score","ge":5}
            },"condition":"m and s"}]"#,
    )
    .unwrap();
    assert!(c.validate_rules(&ok).is_empty(), "all selectors are backed");

    // (2) An unknown buffer name → Error.
    let bad = parse_ruleset(
        r#"[{"id":"bad","name":"n","category":"c","severity":50,
            "strings":{"m":{"buffer":"nmae","content":"x"}},"condition":"m"}]"#,
    )
    .unwrap();
    let issues = c.validate_rules(&bad);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].level, IssueLevel::Error);
    assert_eq!(issues[0].selector, "nmae");
    assert_eq!(issues[0].predicate, "m");

    // (3) An unknown exact path → Error.
    let bad_path = parse_ruleset(
        r#"[{"id":"bp","name":"n","category":"c","severity":50,
            "strings":{"m":{"path":"target.file.nope","content":"x"}},"condition":"m"}]"#,
    )
    .unwrap();
    let issues = c.validate_rules(&bad_path);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].level, IssueLevel::Error);

    // (4) A KNOWN path resolves (array indices collapse the same as the contract).
    let ok_path = parse_ruleset(
        r#"[{"id":"op","name":"n","category":"c","severity":50,
            "strings":{"m":{"path":"signatures[0].name","content":"injection"}},"condition":"m"}]"#,
    )
    .unwrap();
    assert!(
        c.validate_rules(&ok_path).is_empty(),
        "collapsed path is known"
    );

    // (5) Numeric comparison on a text-only field → Warning (not Error).
    let mismatch = parse_ruleset(
        r#"[{"id":"mm","name":"n","category":"c","severity":50,
            "strings":{"m":{"buffer":"name","ge":3}},"condition":"m"}]"#,
    )
    .unwrap();
    let issues = c.validate_rules(&mismatch);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].level, IssueLevel::Warning);
    assert!(
        issues[0].message.contains("numeric comparison"),
        "{}",
        issues[0].message
    );

    // (6) Content match on a numeric-only field → Warning.
    let mismatch2 = parse_ruleset(
        r#"[{"id":"m2","name":"n","category":"c","severity":50,
            "strings":{"m":{"buffer":"score","content":"8"}},"condition":"m"}]"#,
    )
    .unwrap();
    let issues = c.validate_rules(&mismatch2);
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].level, IssueLevel::Warning);
    assert!(
        issues[0].message.contains("numeric-only"),
        "{}",
        issues[0].message
    );
}

// The `*`/`any` catch-all and `cap:` derived buffers are exempt — they don't name a
// document field, so a structureless raw-bytes rule never trips locked-mode checks.
#[test]
fn locked_mode_exempts_catchall_and_derived_buffers() {
    let c = Contract::infer_json(cuckoo_docs().iter());
    let rules = parse_ruleset(
        r#"[{"id":"r","name":"n","category":"c","severity":50,
            "strings":{
                "anybuf":{"buffer":"*","content":"MZ"},
                "deflt":{"content":"PK"}
            },"condition":"anybuf and deflt"}]"#,
    )
    .unwrap();
    assert!(
        c.validate_rules(&rules).is_empty(),
        "Any selectors are exempt"
    );
}

#[cfg(feature = "store")]
#[test]
fn samples_a_contract_from_a_store_backend() {
    use argon_matrix::MemoryCorpusBackend;
    // Load the synthetic CAPE docs into the reference store backend, then sample the
    // contract back out of it — same catalog as inferring from the docs directly.
    let mut backend = MemoryCorpusBackend::new();
    for (i, doc) in cuckoo_docs().iter().enumerate() {
        backend.insert(i.to_string(), Document::from_json(doc));
    }
    let c = Contract::sample_backend(&backend, usize::MAX);
    assert_eq!(c.doc_count, 2);
    assert!(c.fields.contains_key("name"));
    assert!(c.fields["score"].is_numeric());

    // A `limit` smaller than the corpus samples a deterministic prefix.
    let c1 = Contract::sample_backend(&backend, 1);
    assert_eq!(c1.doc_count, 1);
}

#[cfg(feature = "store")]
#[test]
fn generates_a_recall_safe_field_mapping() {
    // The generated mapping carries `name` → BOTH paths, so a store query can't miss
    // a match hiding under a path the author didn't think of.
    let c = Contract::infer_json(cuckoo_docs().iter());
    let _mapping = c.to_field_mapping("doc_text");
    // Smoke: building succeeds and the contract knew both paths for `name`.
    assert_eq!(c.fields["name"].paths.len(), 2);
}
