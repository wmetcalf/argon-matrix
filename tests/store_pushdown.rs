//! Store-backed detection over the in-memory corpus backend — store-pushdown
//! T4/T5. The load-bearing property: a store-backed run emits exactly the
//! detections a full in-memory scan over the same documents would.
#![cfg(feature = "store")]

use argon_matrix::{
    parse_ruleset, CorpusBackend, Detection, Document, MemoryCorpusBackend, RuleSet, StoreScanner,
};

fn ruleset(json: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(json).unwrap()).unwrap()
}

// A stable sorted key per detection so two runs can be compared order-independently.
fn keys(v: Vec<Detection>) -> Vec<String> {
    let mut ks: Vec<String> = v
        .into_iter()
        .map(|d| format!("{}|{:?}|{:?}", d.rule_id, d.subject, d.evidence))
        .collect();
    ks.sort();
    ks
}

fn corpus() -> Vec<(String, Document)> {
    vec![
        (
            "d1".into(),
            Document::from_bytes("d1", b"this is evil".to_vec()),
        ),
        (
            "d2".into(),
            Document::from_bytes("d2", b"go to http://bad.test now".to_vec()),
        ),
        (
            "d3".into(),
            Document::from_bytes("d3", b"evil but allowlisted here".to_vec()),
        ),
        (
            "d4".into(),
            Document::from_bytes("d4", b"please run POWERSHELL".to_vec()),
        ),
        (
            "d5".into(),
            Document::from_bytes("d5", vec![0x4d, 0x5a, 0x90, 0x00, b'x']),
        ),
        (
            "d6".into(),
            Document::from_json(&serde_json::json!({"pages":[{"phash":"f0f0f0f0f0f0f0f1"}]})),
        ),
        (
            "d7".into(),
            Document::from_json(
                &serde_json::json!({"entries":[{"ocr":"please verify","kind":"login"}]}),
            ),
        ),
        (
            "d8".into(),
            Document::from_bytes("d8", b"nothing of interest here".to_vec()),
        ),
    ]
}

fn backend() -> MemoryCorpusBackend {
    let mut b = MemoryCorpusBackend::new();
    for (id, doc) in corpus() {
        b.insert(id, doc);
    }
    b
}

fn full_scan(rs: &RuleSet) -> Vec<Detection> {
    corpus().iter().flat_map(|(_, d)| rs.scan(d)).collect()
}

// All-pushable ruleset: only candidates are fetched, yet the result equals a full
// scan — and a benign document is never even a candidate (narrowing works).
const PUSHABLE_RULES: &str = r#"[
  {"id":"c:evil","name":"n","category":"c","severity":50,
   "strings":{"m":{"buffer":"*","content":"evil"}},"condition":"m"},
  {"id":"n:ext","name":"n","category":"c","severity":50,
   "strings":{"m":{"buffer":"*","content":"evil"},"allow":{"buffer":"*","content":"allowlisted"}},
   "condition":"m and not allow"},
  {"id":"r:url","name":"n","category":"c","severity":30,
   "strings":{"u":{"buffer":"*","re":"https?://[a-z.]+"}},"condition":"u"},
  {"id":"h:img","name":"n","category":"c","severity":70,
   "strings":{"h":{"buffer":"phash","hamming":"f0f0f0f0f0f0f0f0","max_distance":4}},"condition":"h"},
  {"id":"s:entry","name":"n","category":"c","severity":80,
   "strings":{"ocr":{"buffer":"ocr","content":"verify"},"kind":{"buffer":"kind","content":"login"}},
   "same":[{"as":"e","container":"entries","of":["ocr","kind"]}],"condition":"e"}
]"#;

#[test]
fn pushable_store_scan_equals_full_scan() {
    let store = StoreScanner::new(ruleset(PUSHABLE_RULES));
    assert!(
        store.unpushable().is_empty(),
        "every rule should be pushable"
    );
    let got = store.scan(&backend());
    assert_eq!(keys(got), keys(full_scan(&ruleset(PUSHABLE_RULES))));
}

#[test]
fn benign_document_is_not_a_candidate() {
    let rs = ruleset(PUSHABLE_RULES);
    let irs: Vec<_> = rs.rules().iter().filter_map(|r| r.prefilter_ir()).collect();
    let refs: Vec<&_> = irs.iter().collect();
    let cands = backend().candidates(&refs);
    assert!(
        !cands.contains(&"d8".to_string()),
        "benign doc must be filtered out, got {cands:?}"
    );
    // and the doc that has a literal but is rejected by Stage 2 (evil+allowlisted)
    // IS a candidate (over-selection is expected and fine).
    assert!(cands.contains(&"d3".to_string()));
}

#[test]
fn negation_is_confirmed_not_pushed() {
    // d3 ("evil but allowlisted") is a candidate for n:ext (via "evil"), but
    // Stage 2 rejects it because "allowlisted" is present.
    let dets = StoreScanner::new(ruleset(PUSHABLE_RULES)).scan(&backend());
    let next_on_d3 = dets
        .iter()
        .any(|d| d.rule_id == "n:ext" && d.evidence.iter().any(|e| e.contains("d3")));
    assert!(
        !next_on_d3,
        "negation must hold even though the store over-selected d3"
    );
    // n:ext still fires on d1 ("this is evil", no allowlist).
    assert!(dets.iter().any(|d| d.rule_id == "n:ext"));
}

// Compare predicates (equality + numeric range) are pushable via the new equals/
// range IR anchors — and the store-backed scan must still equal a full scan, with
// benign docs (missing the field, or out of range) correctly handled by Stage 2.
fn compare_corpus() -> Vec<(String, Document)> {
    vec![
        (
            "p1".into(),
            Document::from_json(&serde_json::json!({"protocol":"rdp","size":2000})),
        ),
        (
            "p2".into(),
            Document::from_json(&serde_json::json!({"protocol":"tcp","size":500})),
        ),
        (
            "p3".into(),
            Document::from_json(&serde_json::json!({"protocol":"rdp","size":500})),
        ),
        (
            "p4".into(),
            Document::from_json(&serde_json::json!({"note":"no protocol or size here"})),
        ),
    ]
}

const COMPARE_RULES: &str = r#"[
  {"id":"eq:proto","name":"n","category":"c","severity":50,
   "strings":{"m":{"buffer":"protocol","eq":"rdp"}},"condition":"m"},
  {"id":"rng:size","name":"n","category":"c","severity":50,
   "strings":{"m":{"buffer":"size","gt":1000}},"condition":"m"},
  {"id":"in:proto","name":"n","category":"c","severity":50,
   "strings":{"m":{"buffer":"protocol","in":["rdp","ssh"]}},"condition":"m"}
]"#;

#[test]
fn compare_anchors_store_scan_equals_full_scan() {
    let rs = ruleset(COMPARE_RULES);
    // Both Compare rules must be pushable now (equals / range anchors).
    let store = StoreScanner::new(ruleset(COMPARE_RULES));
    assert!(
        store.unpushable().is_empty(),
        "Compare rules should be pushable, unpushable={:?}",
        store.unpushable()
    );

    let mut b = MemoryCorpusBackend::new();
    for (id, doc) in compare_corpus() {
        b.insert(id, doc);
    }
    let got = store.scan(&b);
    let full: Vec<Detection> = compare_corpus()
        .iter()
        .flat_map(|(_, d)| rs.scan(d))
        .collect();
    let full_keys = keys(full);
    assert_eq!(keys(got), full_keys, "store scan must equal full scan");

    // p1/p3 (protocol rdp) match eq:proto and in:proto; p1 also rng:size.
    assert!(full_keys.iter().any(|k| k.starts_with("eq:proto")));
    assert!(full_keys.iter().any(|k| k.starts_with("rng:size")));
    assert!(full_keys.iter().any(|k| k.starts_with("in:proto")));
}

// AND-within-clause tightening: a rule `a and b` must (1) still equal a full scan,
// and (2) NOT mark a doc that has only one of the two predicates as a candidate —
// the whole point of AND-ing the groups instead of OR-ing them.
#[test]
fn and_clause_narrows_to_co_occurrence() {
    const RULE: &str = r#"[{"id":"ab","name":"n","category":"c","severity":50,
        "strings":{"a":{"buffer":"*","content":"alpha"},"b":{"buffer":"*","content":"bravo"}},
        "condition":"a and b"}]"#;
    let docs = vec![
        ("both", "alpha and bravo here"),
        ("a_only", "alpha only"),
        ("b_only", "bravo only"),
        ("neither", "nothing"),
    ];
    let mut b = MemoryCorpusBackend::new();
    for (id, text) in &docs {
        b.insert(*id, Document::from_bytes(*id, text.as_bytes().to_vec()));
    }
    let rs = ruleset(RULE);

    // Candidacy: only the co-occurrence doc is a candidate (AND narrowed out the
    // single-predicate docs — under the old OR, a_only/b_only were candidates too).
    let irs: Vec<_> = rs.rules().iter().filter_map(|r| r.prefilter_ir()).collect();
    let refs: Vec<&_> = irs.iter().collect();
    let mut cands = b.candidates(&refs);
    cands.sort();
    assert_eq!(
        cands,
        vec!["both".to_string()],
        "AND must narrow to co-occurrence"
    );

    // And the store scan still equals a full scan (only `both` detects).
    let store = StoreScanner::new(ruleset(RULE));
    let got = store.scan(&b);
    let full: Vec<Detection> = docs
        .iter()
        .flat_map(|(id, text)| rs.scan(&Document::from_bytes(*id, text.as_bytes().to_vec())))
        .collect();
    let full_keys = keys(full);
    assert_eq!(keys(got), full_keys);
    assert_eq!(full_keys.len(), 1);
}

// A `quantify:"none"` predicate matches when its content is ABSENT — its atom must
// NOT become a required presence anchor (it would invert the rule). Found by the
// AND-tightening adversarial review (the AND made the latent bug a guaranteed drop).
#[test]
fn quant_none_predicate_is_not_anchored() {
    // Fires when "alpha" present AND "benignmarker" ABSENT.
    const RULE: &str = r#"[{"id":"qn","name":"n","category":"c","severity":50,
        "strings":{"a":{"buffer":"*","content":"alpha"},
                   "b":{"buffer":"*","content":"benignmarker","quantify":"none"}},
        "condition":"a and b"}]"#;
    let rs = ruleset(RULE);
    let doc = Document::from_bytes("d", b"alpha without the marker".to_vec());

    // Stage-2 fires (alpha present, benignmarker absent).
    assert_eq!(rs.scan(&doc).len(), 1, "Stage-2 must fire");

    // Store candidacy must keep it (anchored on `a`, NOT requiring `b` present).
    let irs: Vec<_> = rs.rules().iter().filter_map(|r| r.prefilter_ir()).collect();
    let refs: Vec<&_> = irs.iter().collect();
    let mut b = MemoryCorpusBackend::new();
    b.insert("d", doc);
    assert!(
        b.candidates(&refs).contains(&"d".to_string()),
        "quant:none predicate wrongly required present → dropped a true match"
    );
    assert_eq!(StoreScanner::new(rs).scan(&b).len(), 1);
}

// Adding un-pushable rules (nocase, byte_test) forces a full-window pass; the
// result still equals a full scan, and the un-pushable rules are reported.
const MIXED_RULES: &str = r#"[
  {"id":"c:evil","name":"n","category":"c","severity":50,
   "strings":{"m":{"buffer":"*","content":"evil"}},"condition":"m"},
  {"id":"i:nocase","name":"n","category":"c","severity":40,
   "strings":{"m":{"buffer":"*","content":"powershell","nocase":true}},"condition":"m"},
  {"id":"b:magic","name":"n","category":"c","severity":60,
   "strings":{"m":{"buffer":"*","byte_test":{"bytes":2,"op":"=","value":"0x4d5a","offset":0}}},
   "condition":"m"}
]"#;

#[test]
fn mixed_store_scan_equals_full_scan_and_reports_unpushable() {
    let store = StoreScanner::new(ruleset(MIXED_RULES));
    let mut up = store.unpushable();
    up.sort();
    assert_eq!(up, vec!["b:magic", "i:nocase"]);
    let got = store.scan(&backend());
    // sanity: the un-pushable rules genuinely fire (via the full-window pass).
    assert!(got.iter().any(|d| d.rule_id == "i:nocase")); // d4 "POWERSHELL"
    assert!(got.iter().any(|d| d.rule_id == "b:magic")); // d5 "MZ.."
    assert_eq!(keys(got), keys(full_scan(&ruleset(MIXED_RULES))));
}
