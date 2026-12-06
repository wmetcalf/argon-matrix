//! Methodology dispatch seam (DB-independent). Verifies how [`StoreScanner`]
//! routes between a backend's native in-store engine and the generic candidacy →
//! fetch → Stage-2 path — without needing any live datastore.
#![cfg(feature = "store")]

use argon_matrix::{
    parse_ruleset, CorpusBackend, Detection, Document, MemoryCorpusBackend, Methodology,
    RulePrefilterIr, RuleSet, StoreScanner,
};

fn ruleset() -> RuleSet {
    RuleSet::compile(
        parse_ruleset(
            r#"[{"id":"c:evil","name":"n","category":"c","severity":50,
                 "strings":{"m":{"buffer":"*","content":"evil"}},"condition":"m"}]"#,
        )
        .unwrap(),
    )
    .unwrap()
}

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

// A backend whose generic path returns the real corpus, but whose *native*
// methodology returns a recognizable sentinel — so we can tell which path ran.
struct StubNative {
    mem: MemoryCorpusBackend,
}

impl CorpusBackend for StubNative {
    fn candidates(&self, irs: &[&RulePrefilterIr]) -> Vec<String> {
        self.mem.candidates(irs)
    }
    fn fetch(&self, ids: &[String]) -> Vec<(String, Document)> {
        self.mem.fetch(ids)
    }
    fn all_ids(&self) -> Vec<String> {
        self.mem.all_ids()
    }
    fn detections(&self, _rs: &RuleSet) -> Option<Vec<Detection>> {
        Some(vec![marker()])
    }
}

fn stub() -> StubNative {
    let mut mem = MemoryCorpusBackend::new();
    mem.insert("d1", Document::from_bytes("d1", b"this is evil".to_vec()));
    StubNative { mem }
}

#[test]
fn auto_and_native_use_the_native_engine_when_present() {
    let store = StoreScanner::new(ruleset());
    let b = stub();
    for m in [Methodology::Auto, Methodology::Native] {
        let dets = store.scan_with(&b, m);
        assert_eq!(dets.len(), 1);
        assert_eq!(
            dets[0].rule_id, "NATIVE_SENTINEL",
            "{m:?} should run native"
        );
    }
    assert!(store.native_detections(&b).is_some());
}

#[test]
fn generic_ignores_a_present_native_engine() {
    let store = StoreScanner::new(ruleset());
    let dets = store.scan_with(&stub(), Methodology::Generic);
    // Generic ran candidacy + Stage-2 → the real rule fired, never the sentinel.
    assert_eq!(dets.len(), 1);
    assert_eq!(dets[0].rule_id, "c:evil");
}

#[test]
fn backend_without_native_falls_back_to_generic() {
    // MemoryCorpusBackend does not override detections() → native is unavailable.
    let mut mem = MemoryCorpusBackend::new();
    mem.insert("d1", Document::from_bytes("d1", b"this is evil".to_vec()));
    let store = StoreScanner::new(ruleset());

    assert!(
        store.native_detections(&mem).is_none(),
        "a backend with no native engine reports None"
    );
    // Auto and Native both degrade to the (identical, sound) generic path.
    for m in [Methodology::Auto, Methodology::Native, Methodology::Generic] {
        let dets = store.scan_with(&mem, m);
        assert_eq!(dets.len(), 1, "{m:?}");
        assert_eq!(dets[0].rule_id, "c:evil");
    }
}
