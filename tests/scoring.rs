use argon_matrix::{model::Document, scanner::RuleSet, scoring::Finding};
use serde_json::{json, Value};

fn profile() -> Value {
    json!({
    "rules":[{"id":"disk","severity":85,"confidence":0.9,"strings":{"s":{"buffer":"event","content":"probe"}},"condition":"s"},
    {"id":"other","severity":42,"strings":{"s":{"buffer":"event","content":"probe"}},"condition":"s"}],
    "score_overrides":[
    {"id":"partial","rule_id":"disk","when":{"package":"app"},"action":{"type":"multiply_score","value":0.25}},
    {"id":"limit","rule_id":"disk","when":{"package":"app"},"action":{"type":"cap_score","value":0.1}},
    {"id":"event","rule_id":"disk","when":{"package":"tool"},"evidence":[{"path":"event"}],"action":{"type":"cap_score","value":0.1}},
    {"id":"zero","rule_id":"disk","when":{"package":"another"},"action":{"type":"exclude"}}
    ]})
}
#[test]
fn native_preserves_precision_order_and_evidence() {
    let v = profile();
    let old = RuleSet::from_json(&v["rules"].to_string()).unwrap();
    let rs = RuleSet::from_json(&v.to_string()).unwrap();
    for (pkg, score, rounded) in [
        ("app", 19.125, 19),
        ("tool", 0.1, 0),
        ("another", 0., 0),
        ("unknown", 76.5, 77),
    ] {
        let doc = Document::from_json(&json!({"package":pkg,"event":"probe"}));
        let a = old.scan(&doc);
        assert_eq!(rs.scan(&doc), a);
        let b = rs.scan_scored(&doc);
        assert_eq!(b.len(), 2);
        assert_eq!(a[1], b[1].detection);
        assert_eq!(a[0].evidence, b[0].evidence);
        assert_eq!(b[0].precise_score(), score);
        assert_eq!(b[0].risk_score, rounded);
        if pkg == "unknown" {
            assert_eq!(a[0], b[0].detection);
            assert!(serde_json::to_value(&b[0])
                .unwrap()
                .get("score_adjustment")
                .is_none());
        } else {
            assert_eq!(b[0].score_adjustment.as_ref().unwrap().original, 76.5);
        }
    }
}
#[test]
fn batch_requires_every_event_and_keeps_fractional_values() {
    let rs = RuleSet::from_json(
        &json!({"rules":[],"score_overrides":[{
 "id":"cut","rule_id":"id","max_events":2,
 "evidence":[{"path":"file","keys":{"subset_of":["A","B"]},"n":{"range":[1,4]}}],
 "action":{"type":"cap_score","value":0.125}}]})
        .to_string(),
    )
    .unwrap();
    let good = json!({"path":"file","keys":["B","A"],"n":4});
    let mut findings = vec![];
    for e in [
        json!([good]),
        json!([good, good]),
        json!([]),
        json!([good, good, good]),
        json!([good,{"path":"file"}]),
        json!([{"path":"file","keys":["X"],"n":1}]),
        json!([{"path":"file","keys":[],"n":4}]),
        json!([{"path":"file","keys":["A"],"n":5}]),
    ] {
        findings.push(
            serde_json::from_value::<Finding>(json!({"rule_id":"id","score":1.25,"evidence":e}))
                .unwrap(),
        );
    }
    let out = rs.score_findings(&findings).unwrap();
    assert_eq!(out.len(), 8);
    assert!(out[..2].iter().all(|v| v.score == 0.125));
    assert!(out[2..]
        .iter()
        .all(|v| v.score == 1.25 && v.override_id.is_none()));
    findings[0].score = f64::NAN;
    assert!(rs.score_findings(&findings).is_err());
}
#[test]
fn rejects_invalid_profiles() {
    let mut v = profile();
    for action in [
        json!({"type":"multiply_score","value":2}),
        json!({"type":"cap_score","value":-0.1}),
        json!({"type":"exclude","typo":true}),
    ] {
        v["score_overrides"][0]["action"] = action;
        assert!(RuleSet::from_json(&v.to_string()).is_err());
    }
    for field in [
        json!({}),
        json!({"package":null}),
        json!({"x":{"range":[5,2]}}),
        json!({"x":{"subset_of":[]}}),
    ] {
        let mut v = profile();
        v["score_overrides"][0]["when"] = field;
        assert!(RuleSet::from_json(&v.to_string()).is_err());
    }
    let mut v = profile();
    v["score_overrides"][1]["id"] = json!("partial");
    assert!(RuleSet::from_json(&v.to_string()).is_err());
}

#[test]
fn missing_or_ambiguous_fields_do_not_discount() {
    let rs = RuleSet::from_json(&profile().to_string()).unwrap();
    let mut doc = Document::from_json(&json!({"package":"app","event":"probe"}));
    doc.nodes.push(
        doc.nodes
            .iter()
            .find(|n| n.name == "package")
            .unwrap()
            .clone(),
    );
    assert!(rs.scan_scored(&doc)[0].score_adjustment.is_none());
    let mut v = profile();
    v["score_overrides"][0]["evidence"] = json!([]);
    assert!(RuleSet::from_json(&v.to_string()).is_err());
}

#[test]
#[cfg(feature = "capi")]
fn ffi_preserves_fractional_scores_and_rejects_invalid_input() {
    use argon_matrix::ffi::*;
    use std::ffi::{CStr, CString};
    let input = CString::new(profile().to_string()).unwrap();
    let handle = unsafe { argon_matrix_compile(input.as_ptr(), std::ptr::null_mut()) };
    assert!(!handle.is_null());
    let findings =
        CString::new(r#"[{"rule_id":"disk","score":0.5,"context":{"package":"app"}}]"#).unwrap();
    unsafe {
        let ptr = argon_matrix_score_json(handle, findings.as_ptr());
        assert!(!ptr.is_null());
        let result: Value = serde_json::from_slice(CStr::from_ptr(ptr).to_bytes()).unwrap();
        argon_matrix_string_free(ptr);
        assert_eq!(result[0]["score"], 0.125);
        assert!(argon_matrix_score_json(handle, input.as_ptr()).is_null());
        assert!(argon_matrix_score_json(std::ptr::null(), findings.as_ptr()).is_null());
    }
    unsafe { argon_matrix_ruleset_free(handle) };
}

#[test]
#[cfg(feature = "python")]
fn python_score_json_keeps_fractions() {
    use pyo3::prelude::*;
    Python::with_gil(|py| {
        let rs = py
            .get_type::<argon_matrix::python::PyRuleSet>()
            .call1((profile().to_string(),))
            .unwrap();
        let data = r#"[{"rule_id":"disk","context":{"package":"app"},"score":0.5}]"#;
        let result: String = rs
            .call_method1("score_json", (data,))
            .unwrap()
            .extract()
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&result).unwrap()[0]["score"],
            0.125
        );
        assert!(rs.call_method1("score_json", ("{}",)).is_err());
    });
}

#[test]
fn score_arithmetic_is_fractional_and_discount_only() {
    for (kind, value, score, expected) in [
        ("divide_score", 2.5, 1.25, 0.5),
        ("divide_score", 1.0, 0.25, 0.25),
        ("subtract_score", 0.125, 0.5, 0.375),
        ("subtract_score", 3.75, 1.25, 0.0),
        ("subtract_score", 0.0, 1.25, 1.25),
        ("set_score", 0.125, 2.0, 0.125),
        ("set_score", 3.0, 1.25, 1.25),
        ("set_score", 3.0, 0.0, 0.0),
        ("set_score", 0.0, 3.0, 0.0),
    ] {
        let mut v = profile();
        v["score_overrides"][0]["action"] = json!({"type":kind, "value":value});
        let rs = RuleSet::from_json(&v.to_string()).unwrap();
        let f: Finding = serde_json::from_value(json!({
            "rule_id":"disk", "score":score, "context":{"package":"app"}
        }))
        .unwrap();
        let out = rs.score_findings(&[f]).unwrap();
        assert_eq!(out[0].override_id.as_deref(), Some("partial"));
        assert_eq!(out[0].original, score);
        assert_eq!(out[0].score, expected, "{kind} {value}");
    }
}

#[test]
fn native_arithmetic_uses_unrounded_input() {
    for (kind, value, score) in [
        ("divide_score", 4.0, 19.125),
        ("subtract_score", 0.25, 76.25),
        ("set_score", 0.125, 0.125),
        ("set_score", 95.0, 76.5),
    ] {
        let mut v = profile();
        v["score_overrides"][0]["action"] = json!({"type":kind,"value":value});
        let rs = RuleSet::from_json(&v.to_string()).unwrap();
        let doc = Document::from_json(&json!({"package":"app","event":"probe"}));
        let out = rs.scan_scored(&doc);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].precise_score(), score);
        assert_eq!(out[0].risk_score, score.round() as u8);
        assert_eq!(out[1].rule_id, "other");
        assert!(out[1].score_adjustment.is_none());
    }
}

#[test]
fn invalid_arithmetic_is_rejected_at_compile_time() {
    for kind in ["divide_score", "subtract_score", "set_score"] {
        for action in [
            json!({"type":kind}),
            json!({"type":kind,"value":-0.5}),
            json!({"type":kind,"value":"2"}),
            json!({"type":kind,"value":null}),
        ] {
            let mut v = profile();
            v["score_overrides"][0]["action"] = action;
            assert!(RuleSet::from_json(&v.to_string()).is_err());
        }
    }
    for value in [0.0, 0.99] {
        let mut v = profile();
        v["score_overrides"][0]["action"] = json!({"type":"divide_score","value":value});
        assert!(RuleSet::from_json(&v.to_string()).is_err());
    }
}

#[test]
fn second_witness_cannot_be_hidden_by_quantifier_short_circuit() {
    let mut v = profile();
    v["score_overrides"][2]["evidence"] = json!([{"path":"items[0].event"}]);
    v["score_overrides"][2]["max_events"] = json!(1);
    let rs = RuleSet::from_json(&v.to_string()).unwrap();
    let scan = |items: Value| {
        rs.scan_scored(&Document::from_json(
            &json!({"package":"tool","items":items}),
        ))
    };
    let single = scan(json!([{"event":"probe"}]));
    let mixed = scan(json!([{"event":"probe"},{"event":"probe"}]));
    assert_eq!(single[0].precise_score(), 0.1);
    assert_eq!(mixed[0].evidence, single[0].evidence);
    assert_eq!(mixed[0].precise_score(), 76.5);
}

#[cfg(feature = "capi")]
#[test]
fn duplicate_raw_keys_never_discount() {
    use argon_matrix::ffi::*;
    use std::ffi::CString;
    let rules = CString::new(profile().to_string()).unwrap();
    let handle = unsafe { argon_matrix_compile(rules.as_ptr(), std::ptr::null_mut()) };
    let doc = CString::new(r#"{"package":"unknown","package":"app","event":"probe"}"#).unwrap();
    let findings = CString::new(
        r#"[{"rule_id":"disk","score":1,"context":{"package":"bad","package":"app"}}]"#,
    )
    .unwrap();
    assert!(!handle.is_null());
    let ptr = unsafe { argon_matrix_scan_json(handle, doc.as_ptr()) };
    assert!(!ptr.is_null());
    let hits: Value =
        serde_json::from_slice(unsafe { std::ffi::CStr::from_ptr(ptr) }.to_bytes()).unwrap();
    unsafe { argon_matrix_string_free(ptr) };
    assert_eq!(hits[0]["risk_score"], 77);
    assert_eq!(hits.as_array().unwrap().len(), 2);
    assert!(hits[0].get("score_adjustment").is_none());
    assert!(unsafe { argon_matrix_score_json(handle, findings.as_ptr()) }.is_null());
    unsafe { argon_matrix_ruleset_free(handle) };
}

#[test]
fn score_transport_preserves_fractional_bits() {
    let inputs: Vec<Finding> =
        serde_json::from_str(r#"[{"rule_id":"sample","score":0.41000000000000003}]"#).unwrap();
    assert_eq!(inputs[0].score, 0.41000000000000003);
}

#[test]
fn require_all_protects_mixed_batches_without_changing_default() {
    let mut v = profile();
    let inputs=Finding::parse_json(r#"[{"rule_id":"disk","score":3.0,"context":{"package":"app"}},{"rule_id":"unknown","score":5.5}]"#).unwrap();
    let default = RuleSet::from_json(&v.to_string()).unwrap();
    assert_eq!(default.score_findings(&inputs).unwrap()[0].score, 0.75);
    v["score_batch_mode"] = json!("require_all");
    let rs = RuleSet::from_json(&v.to_string()).unwrap();
    let output = rs.score_findings(&inputs).unwrap();
    assert!(output
        .iter()
        .all(|d| d.override_id.is_none() && d.score == d.original));
    assert_eq!(rs.score_findings(&inputs[..1]).unwrap()[0].score, 0.75);
    v["score_batch_mode"] = json!("all");
    assert!(RuleSet::from_json(&v.to_string()).is_err());
}

#[test]
fn coverage_accepts_scored_rules() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_argon-matrix"))
        .arg("coverage")
        .arg("examples/scoring.json")
        .output()
        .unwrap();
    assert!(out.status.success(), "{:?}", out.stderr);
}

#[test]
fn keys_cannot_impersonate_nested_paths() {
    for (path, good, bad) in [
        (
            "a.b.event",
            json!({"a":{"b":{"event":"probe"}}}),
            json!({"":{"a.b":{"event":"probe"}}}),
        ),
        (
            "[0].event",
            json!([{"event":"probe"}]),
            json!({"[0]":{"event":"probe"}}),
        ),
    ] {
        let mut v = profile();
        v["score_overrides"] = json!([{"id":"approved","rule_id":"disk","evidence":[{"path":path}],"action":{"type":"exclude"}}]);
        let rs = RuleSet::from_json(&v.to_string()).unwrap();
        assert_eq!(rs.scan_scored(&Document::from_json(&good))[0].risk_score, 0);
        assert_eq!(rs.scan_scored(&Document::from_json(&bad))[0].risk_score, 77);
    }
}

#[test]
fn earlier_context_override_survives_unavailable_evidence() {
    let mut v = profile();
    v["rules"][0]["scope"] = json!("items");
    let rs = RuleSet::from_json(&v.to_string()).unwrap();
    let doc = Document::from_json(&json!({"package":"app","items":[{"event":"probe"}]}));
    assert_eq!(rs.scan_scored(&doc)[0].precise_score(), 19.125);
}

#[test]
fn node_cap_stops_context_only_discount() {
    let mut config = argon_matrix::Config::default();
    config.limits.max_node_bytes = Some(5);
    let mut v = profile();
    v["score_overrides"] = json!([{"id":"x","rule_id":"disk","when":{"package":"maintenance"},"action":{"type":"exclude"}}]);
    let rs = RuleSet::from_json_with(&v.to_string(), &config).unwrap();
    let doc = Document::from_json(&json!({"package":"maintenance","event":"probe"}));
    assert_eq!(rs.scan_scored(&doc)[0].risk_score, 77);
}

#[test]
fn preserve_unscored_legacy_json_but_reject_duplicate_policy_keys() {
    let rules = r#"[{"id":"x","severity":20,"severity":40,"strings":{"s":{"content":"probe"}},"condition":"s"}]"#;
    assert_eq!(RuleSet::from_json(rules).unwrap().rules()[0].severity, 40);
    assert!(
        RuleSet::from_json(r#"{"rules":[],"score_overrides":[],"score_overrides":[]}"#).is_err()
    );
}

#[test]
fn original_detection_literal_is_source_compatible() {
    use argon_matrix::Detection;
    fn marker() -> Detection {
        Detection {
            rule_id: "NATIVE_SENTINEL".into(),
            name: "n".into(),
            category: "c".into(),
            severity: 0,
            confidence: 0.0,
            risk_score: 0,
            source_tool: "test".into(),
            evidence: vec![],
            subject: None,
            run: None,
            meta: Vec::new(),
        }
    }

    assert_eq!(marker().risk_score, 0);
}
