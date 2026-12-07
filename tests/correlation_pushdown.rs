//! Differential recall net for the correlation Step-2 pushdown: the pushdown path
//! must produce IDENTICAL detections to a full in-process scan_stream over the same
//! events. The pushdown only narrows WHICH keys are replayed; the engine decides.
#![cfg(feature = "store")]

use argon_matrix::{
    parse_ruleset, CandidateKeys, CorrelationBackend, CorrelationIr, Detection, Document,
    EventBatch, EventStream, MemoryEventStore, MemoryState, RuleSet, Selector, StateStore,
};
use serde_json::json;

fn rs(json: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(json).unwrap()).unwrap()
}

// A producer rule sets `seen` keyed by host when "login" appears; a consumer fires
// when host has seen ≥1 prior login and now shows "exfil".
const RULES: &str = r#"[
  {"id":"set","name":"set","category":"c","severity":10,
   "strings":{"m":{"buffer":"event","content":"login"}},
   "condition":"m","key":[{"buffer":"host"}],"ts":{"buffer":"ts"},
   "state":{"set":["seen"]}},
  {"id":"hit","name":"hit","category":"c","severity":50,
   "strings":{"m":{"buffer":"event","content":"exfil"}},
   "condition":"m and isset(seen)","key":[{"buffer":"host"}],"ts":{"buffer":"ts"}}
]"#;

#[test]
fn correlation_ir_marks_pushable() {
    let engine = rs(RULES);
    let ir = engine.correlation_ir();
    assert!(
        ir.prune,
        "all rules correlated + atom-anchored + keyed → prunable"
    );
    assert_eq!(ir.rules.len(), 2);
}

#[test]
fn correlation_ir_falls_back() {
    // A plain (non-correlated) rule alongside correlated ones disables pruning.
    let engine = rs(r#"[
      {"id":"plain","name":"p","category":"c","severity":10,
       "strings":{"m":{"buffer":"event","content":"x"}},"condition":"m"},
      {"id":"hit","name":"h","category":"c","severity":50,
       "strings":{"m":{"buffer":"event","content":"exfil"}},
       "condition":"m and isset(seen)","key":[{"buffer":"host"}]}
    ]"#);
    assert!(
        !engine.correlation_ir().prune,
        "a plain rule disables key pruning"
    );

    // An empty-key (global partition) correlated rule also disables pruning.
    let g = rs(r#"[
      {"id":"g","name":"g","category":"c","severity":10,
       "strings":{"m":{"buffer":"event","content":"login"}},
       "condition":"m","state":{"set":["seen"]}}
    ]"#);
    assert!(
        !g.correlation_ir().prune,
        "empty key → global partition → no prune"
    );
}

fn ev(host: &str, event: &str, ts: u64) -> Document {
    Document::from_json(&json!({"host": host, "event": event, "ts": ts}))
}

#[test]
fn window_counts_allow_multiple_flag_writes_per_document() {
    let engine = rs(r#"[
      {"id":"first","name":"first","category":"c","severity":10,"silent":true,
       "strings":{"m":{"buffer":"event","content":"login"}},"condition":"m",
       "key":[{"buffer":"host"}],"ts":{"buffer":"ts"},"state":{"set":["seen"]}},
      {"id":"second","name":"second","category":"c","severity":10,"silent":true,
       "strings":{"m":{"buffer":"event","content":"accepted"}},"condition":"m",
       "key":[{"buffer":"host"}],"ts":{"buffer":"ts"},"state":{"set":["seen"]}},
      {"id":"hit","name":"hit","category":"c","severity":50,
       "strings":{"m":{"buffer":"event","content":"ready"}},
       "condition":"m and count(seen,10) >= 2","key":[{"buffer":"host"}],"ts":{"buffer":"ts"}}
    ]"#);
    let docs = vec![ev("a", "login accepted", 1), ev("a", "ready", 2)];
    let mut full = EventBatch::new(docs.clone());
    let expected = engine.scan_stream(&mut full, &mut MemoryState::new());
    assert_eq!(expected.len(), 1);
    let store = MemoryEventStore::new(docs, Selector::Name("ts".into()));
    let actual = engine
        .scan_stream_pushdown(&store, &mut MemoryState::new())
        .unwrap();
    assert_eq!(
        actual.iter().map(|d| &d.rule_id).collect::<Vec<_>>(),
        vec![&expected[0].rule_id]
    );
}

#[test]
fn sequence_timed_correlation_keeps_events_for_other_keys() {
    let rules = r#"[
      {"id":"open","name":"open","category":"c","severity":10,"silent":true,
       "strings":{"m":{"buffer":"event","content":"open"}},"condition":"m",
       "key":[{"buffer":"host"}],"state":{"set":["opened"]}},
      {"id":"closed","name":"closed","category":"c","severity":50,
       "strings":{"m":{"buffer":"event","content":"close"}},
       "condition":"m and not isset(opened,1)","key":[{"buffer":"host"}]}
    ]"#;
    for rules in [
        rules.to_owned(),
        rules.replace(r#""key":["#, r#""ts":{"buffer":"absent"},"key":["#),
    ] {
        let engine = rs(&rules);
        let docs = vec![ev("a", "open", 1), ev("b", "idle", 2), ev("a", "close", 3)];
        let mut full = EventBatch::new(docs.clone());
        let expected = engine.scan_stream(&mut full, &mut MemoryState::new());
        assert_eq!(expected.len(), 1);
        let store = MemoryEventStore::new(docs, Selector::Name("ts".into()));
        let actual = engine
            .scan_stream_pushdown(&store, &mut MemoryState::new())
            .unwrap();
        assert_eq!(
            actual.iter().map(|d| &d.rule_id).collect::<Vec<_>>(),
            vec![&expected[0].rule_id]
        );
    }
}

#[test]
fn sequence_fallback_preserves_ticks_pruned_from_a_previous_batch() {
    struct ObservedReplay {
        inner: MemoryEventStore,
        last_filtered: std::cell::Cell<Option<bool>>,
    }

    impl CorrelationBackend for ObservedReplay {
        fn replay_event_count(&self) -> Option<usize> {
            self.inner.replay_event_count()
        }

        fn candidate_keys(&self, ir: &CorrelationIr) -> Option<CandidateKeys> {
            self.inner.candidate_keys(ir)
        }

        fn stream(&self, keys: Option<&CandidateKeys>) -> Result<Box<dyn EventStream>, String> {
            self.last_filtered.set(Some(keys.is_some()));
            self.inner.stream(keys)
        }
    }

    let engine = rs(&RULES
        .replace("isset(seen)", "isset(seen,1)")
        .replace(r#""id":"set""#, r#""id":"set","silent":true"#));
    let clock = Selector::Name("ts".into());
    let first = vec![
        ev("clock", "idle", 1),
        ev("clock", "idle", 2),
        ev("a", "login", 3),
    ];
    let second = vec![Document::from_json(&json!({"host":"a","event":"exfil"}))];

    let mut full_state = MemoryState::new();
    engine.scan_stream(&mut EventBatch::new(first.clone()), &mut full_state);
    let expected = engine.scan_stream(&mut EventBatch::new(second.clone()), &mut full_state);
    assert_eq!(expected[0].rule_id, "hit");

    let first = ObservedReplay {
        inner: MemoryEventStore::new(first, clock.clone()),
        last_filtered: std::cell::Cell::new(None),
    };
    let second = ObservedReplay {
        inner: MemoryEventStore::new(second, clock),
        last_filtered: std::cell::Cell::new(None),
    };
    let mut push_state = MemoryState::new();
    engine
        .scan_stream_pushdown(&first, &mut push_state)
        .unwrap();
    assert_eq!(first.last_filtered.get(), Some(true));

    let hits = engine
        .scan_stream_pushdown(&second, &mut push_state)
        .unwrap();
    assert_eq!(second.last_filtered.get(), Some(false));
    assert_eq!(push_state.peek_seq(), full_state.peek_seq());
    assert_eq!(hits[0].rule_id, "hit");
}

#[test]
fn window_counts_require_the_same_clock_as_replay() {
    let rules = RULES
        .replace(
            r#""ts":{"buffer":"ts"}"#,
            r#""ts":{"buffer":"source_clock"}"#,
        )
        .replace("isset(seen)", "count(seen,3) >= 2")
        .replace(r#""id":"set""#, r#""id":"set","silent":true"#);
    let engine = rs(&rules);
    let docs = vec![
        ev("a", "login", 1),
        ev("a", "login", 100),
        ev("a", "exfil", 101),
    ];
    let mut full = EventBatch::new(docs.clone());
    assert_eq!(
        engine.scan_stream(&mut full, &mut MemoryState::new()).len(),
        1
    );
    let store = MemoryEventStore::new(docs, Selector::Name("ts".into()));
    let actual = engine
        .scan_stream_pushdown(&store, &mut MemoryState::new())
        .unwrap();
    assert_eq!(
        actual
            .iter()
            .map(|det| det.rule_id.as_str())
            .collect::<Vec<_>>(),
        vec!["hit"]
    );
}

#[test]
fn window_candidacy_preserves_zero_thresholds_and_prior_state() {
    let rules = RULES.replace("isset(seen)", "count(seen,10) >= 2");
    let exact_zero = rs(&rules.replace(">= 2", "== 0"));
    let store = MemoryEventStore::new(vec![ev("a", "exfil", 3)], Selector::Name("ts".into()));
    let hits = exact_zero
        .scan_stream_pushdown(&store, &mut MemoryState::new())
        .unwrap();
    assert_eq!(hits.len(), 1);

    let engine = rs(&rules);
    let store = MemoryEventStore::new(
        vec![ev("a", "login", 2), ev("a", "exfil", 3)],
        Selector::Name("ts".into()),
    );
    let mut ongoing = MemoryState::new();
    ongoing.set("a", "seen", 1);
    let hits = engine.scan_stream_pushdown(&store, &mut ongoing).unwrap();
    assert_eq!(
        hits.iter().map(|d| d.rule_id.as_str()).collect::<Vec<_>>(),
        vec!["set", "hit"]
    );
}

#[test]
fn window_candidacy_retains_state_writes_for_the_next_batch() {
    let engine = rs(&RULES
        .replace("isset(seen)", "count(seen,10) >= 2")
        .replace(r#""id":"set""#, r#""id":"set","silent":true"#));
    let clock = Selector::Name("ts".into());
    let first = MemoryEventStore::new(
        vec![ev("a", "login", 1), ev("a", "login", 2)],
        clock.clone(),
    );
    let second = MemoryEventStore::new(vec![ev("a", "exfil", 3)], clock);
    let mut state = MemoryState::new();
    assert!(engine
        .scan_stream_pushdown(&first, &mut state)
        .unwrap()
        .is_empty());
    let hits = engine.scan_stream_pushdown(&second, &mut state).unwrap();
    assert_eq!(
        hits.iter()
            .map(|det| det.rule_id.as_str())
            .collect::<Vec<_>>(),
        vec!["hit"]
    );
}

#[test]
fn composite_best_effort_stream_continues_other_children_after_a_failure() {
    struct FirstThenError(bool);
    impl EventStream for FirstThenError {
        fn next_event(&mut self) -> Option<Document> {
            self.try_next_event().ok().flatten()
        }
        fn try_next_event(&mut self) -> Result<Option<Document>, String> {
            if std::mem::replace(&mut self.0, false) {
                Ok(Some(ev("a", "login", 1)))
            } else {
                Err("cursor stopped".into())
            }
        }
    }
    struct Stops;
    impl CorrelationBackend for Stops {
        fn candidate_keys(&self, _: &CorrelationIr) -> Option<CandidateKeys> {
            None
        }
        fn stream(&self, _: Option<&CandidateKeys>) -> Result<Box<dyn EventStream>, String> {
            Ok(Box::new(FirstThenError(true)))
        }
    }
    let healthy = MemoryEventStore::new(vec![ev("a", "exfil", 2)], Selector::Name("ts".into()));
    let backend = CompositeCorrelationBackend::new(vec![Box::new(Stops), Box::new(healthy)], "ts");
    let mut legacy = backend.stream(None).unwrap();
    let mut checked = backend.stream(None).unwrap();
    let engine = rs(RULES);
    assert!(engine
        .scan_stream(&mut legacy, &mut MemoryState::new())
        .iter()
        .any(|d| d.rule_id == "hit"));
    assert_eq!(
        engine
            .try_scan_stream(&mut checked, &mut MemoryState::new())
            .unwrap_err(),
        "cursor stopped"
    );
}

#[test]
fn candidate_keys_are_recall_complete() {
    let engine = rs(RULES);
    let store = MemoryEventStore::new(
        vec![
            ev("a", "login", 1), // host a: producer atom matches
            ev("a", "exfil", 2), // host a: consumer atom matches
            ev("b", "noise", 3), // host b: nothing relevant
        ],
        Selector::Name("ts".into()),
    );
    let keys: CandidateKeys = store.candidate_keys(&engine.correlation_ir()).unwrap();
    let all: std::collections::BTreeSet<String> = keys
        .per_rule
        .iter()
        .flat_map(|(_, ks)| ks.iter().cloned())
        .collect();
    assert!(all.contains("a"), "host a matches both rules' atoms");
    assert!(!all.contains("b"), "host b has no relevant event");
}

// The reusable equivalence assertion: pushdown == full in-process scan_stream.
fn assert_equivalent(engine: &RuleSet, events: Vec<Document>, ts: &Selector) {
    let mut full_store = MemoryState::new();
    let mut batch = EventBatch::sorted_by_ts(events.clone(), ts);
    let full = engine.scan_stream(&mut batch, &mut full_store);

    let backend = MemoryEventStore::new(events, ts.clone());
    let mut push_store = MemoryState::new();
    let pushed = engine
        .scan_stream_pushdown(&backend, &mut push_store)
        .unwrap();

    let key = |d: &Detection| (d.rule_id.clone(), d.evidence.clone());
    let mut a: Vec<_> = full.iter().map(key).collect();
    let mut b: Vec<_> = pushed.iter().map(key).collect();
    a.sort();
    b.sort();
    assert_eq!(a, b, "pushdown changed the verdict");
}

#[test]
fn pushdown_matches_full_scan_simple_isset() {
    let engine = rs(RULES);
    let ts = Selector::Name("ts".into());
    let events = vec![
        ev("a", "login", 1),
        ev("b", "noise", 2),
        ev("a", "exfil", 3), // host a fires (saw login first)
        ev("c", "exfil", 4), // host c never saw login → no fire
    ];
    assert_equivalent(&engine, events, &ts);
}

// count(flag, within) threshold, just-under and just-over, plus an unrelated key.
const COUNT_RULES: &str = r#"[
  {"id":"fail","name":"f","category":"c","severity":10,
   "strings":{"m":{"buffer":"event","content":"fail"}},
   "condition":"m","key":[{"buffer":"user"}],"ts":{"buffer":"ts"},
   "state":{"set":["bad"]}},
  {"id":"brute","name":"b","category":"c","severity":80,
   "strings":{"m":{"buffer":"event","content":"fail"}},
   "condition":"m and count(bad, 100) >= 3","key":[{"buffer":"user"}],"ts":{"buffer":"ts"}}
]"#;

fn uev(user: &str, event: &str, ts: u64) -> Document {
    Document::from_json(&json!({"user": user, "event": event, "ts": ts}))
}

#[test]
fn pushdown_matches_count_threshold() {
    let engine = rs(COUNT_RULES);
    let ts = Selector::Name("ts".into());
    let events = vec![
        uev("alice", "fail", 1),
        uev("alice", "fail", 2),
        uev("alice", "fail", 3), // alice trips
        uev("bob", "fail", 4),
        uev("bob", "fail", 5), // bob: only 2
        uev("carol", "ok", 6), // carol: none
    ];
    assert_equivalent(&engine, events, &ts);
}

#[test]
fn pushdown_matches_with_unset_and_out_of_order() {
    // unset clears state; events delivered out of ts order (both paths sort by ts).
    let engine = rs(r#"[
      {"id":"open","name":"o","category":"c","severity":10,
       "strings":{"m":{"buffer":"event","content":"open"}},
       "condition":"m","key":[{"buffer":"sess"}],"ts":{"buffer":"ts"},"state":{"set":["live"]}},
      {"id":"close","name":"c","category":"c","severity":10,
       "strings":{"m":{"buffer":"event","content":"close"}},
       "condition":"m","key":[{"buffer":"sess"}],"ts":{"buffer":"ts"},"state":{"unset":["live"]}},
      {"id":"act","name":"a","category":"c","severity":50,
       "strings":{"m":{"buffer":"event","content":"act"}},
       "condition":"m and isset(live)","key":[{"buffer":"sess"}],"ts":{"buffer":"ts"}}
    ]"#);
    let ts = Selector::Name("ts".into());
    let mk = |sess: &str, event: &str, t: u64| {
        Document::from_json(&json!({"sess": sess, "event": event, "ts": t}))
    };
    let events = vec![
        mk("s1", "act", 4), // out of order on purpose
        mk("s1", "open", 1),
        mk("s1", "close", 3),
        mk("s1", "act", 2), // live between open(1) and close(3) → fires
        mk("s2", "act", 5), // never opened → no fire
    ];
    assert_equivalent(&engine, events, &ts);
}

#[test]
fn pushdown_matches_multi_key_selector() {
    // Two correlated rules keyed on DIFFERENT fields → candidacy is a union.
    let engine = rs(r#"[
      {"id":"h","name":"h","category":"c","severity":10,
       "strings":{"m":{"buffer":"event","content":"login"}},
       "condition":"m","key":[{"buffer":"host"}],"ts":{"buffer":"ts"},"state":{"set":["seen"]}},
      {"id":"hit","name":"hit","category":"c","severity":50,
       "strings":{"m":{"buffer":"event","content":"exfil"}},
       "condition":"m and isset(seen)","key":[{"buffer":"host"}],"ts":{"buffer":"ts"}},
      {"id":"u","name":"u","category":"c","severity":10,
       "strings":{"m":{"buffer":"event","content":"su"}},
       "condition":"m","key":[{"buffer":"user"}],"ts":{"buffer":"ts"},"state":{"set":["root"]}}
    ]"#);
    let ts = Selector::Name("ts".into());
    let events = vec![
        Document::from_json(&json!({"host":"a","user":"x","event":"login","ts":1})),
        Document::from_json(&json!({"host":"a","user":"y","event":"exfil","ts":2})),
        Document::from_json(&json!({"host":"b","user":"x","event":"su","ts":3})),
    ];
    assert_equivalent(&engine, events, &ts);
}

#[test]
fn pushdown_fallback_paths_match_full_scan() {
    let ts = Selector::Name("ts".into());
    // (a) plain rule present → full-stream fallback.
    let mixed = rs(r#"[
      {"id":"plain","name":"p","category":"c","severity":10,
       "strings":{"m":{"buffer":"event","content":"ping"}},"condition":"m"},
      {"id":"hit","name":"h","category":"c","severity":50,
       "strings":{"m":{"buffer":"event","content":"exfil"}},
       "condition":"m and isset(seen)","key":[{"buffer":"host"}],"ts":{"buffer":"ts"}}
    ]"#);
    let events = vec![ev("a", "ping", 1), ev("a", "exfil", 2)];
    assert_equivalent(&mixed, events, &ts);

    // (b) empty-key (global) correlated rule → full-stream fallback.
    let global = rs(r#"[
      {"id":"g1","name":"g1","category":"c","severity":10,
       "strings":{"m":{"buffer":"event","content":"login"}},
       "condition":"m","ts":{"buffer":"ts"},"state":{"set":["seen"]}},
      {"id":"g2","name":"g2","category":"c","severity":50,
       "strings":{"m":{"buffer":"event","content":"exfil"}},
       "condition":"m and isset(seen)","ts":{"buffer":"ts"}}
    ]"#);
    let events = vec![ev("a", "login", 1), ev("b", "exfil", 2)];
    assert_equivalent(&global, events, &ts);
}

// --- Phase 2A: window-count candidacy with a SILENT producer ---
// Silent producer sets `bad` on each "fail" (emits nothing); consumer alerts when
// count(bad,100) >= 3. The silent producer contributes no candidate keys, so the
// window-count pruning is exact: only keys reaching the threshold survive.
const SILENT_BRUTE: &str = r#"[
  {"id":"fail","name":"f","category":"c","severity":10,"silent":true,
   "strings":{"m":{"buffer":"event","content":"fail"}},
   "condition":"m","key":[{"buffer":"user"}],"ts":{"buffer":"ts"},"state":{"set":["bad"]}},
  {"id":"brute","name":"b","category":"c","severity":80,
   "strings":{"m":{"buffer":"event","content":"fail"}},
   "condition":"m and count(bad, 100) >= 3","key":[{"buffer":"user"}],"ts":{"buffer":"ts"}}
]"#;

fn windowed_keys(store: &MemoryEventStore, engine: &RuleSet) -> std::collections::BTreeSet<String> {
    store
        .candidate_keys_windowed(&engine.correlation_ir())
        .expect("windowing supported")
        .per_rule
        .iter()
        .flat_map(|(_, k)| k.iter().cloned())
        .collect()
}

#[test]
fn windowed_candidacy_prunes_below_threshold() {
    let engine = rs(SILENT_BRUTE);
    let store = MemoryEventStore::new(
        vec![
            uev("alice", "fail", 1),
            uev("alice", "fail", 2),
            uev("alice", "fail", 3), // 3 → meets count>=3
            uev("bob", "fail", 4),
            uev("bob", "fail", 5), // 2 → below
            uev("carol", "ok", 6), // 0
        ],
        Selector::Name("ts".into()),
    );
    let all = windowed_keys(&store, &engine);
    assert!(all.contains("alice"));
    assert!(!all.contains("bob"), "bob (2<3) pruned by window count");
    assert!(!all.contains("carol"));
}

#[test]
fn windowed_pushdown_equivalent_to_full_scan() {
    let engine = rs(SILENT_BRUTE);
    let ts = Selector::Name("ts".into());
    let events = vec![
        uev("alice", "fail", 1),
        uev("alice", "fail", 2),
        uev("alice", "fail", 3),
        uev("bob", "fail", 4),
        uev("bob", "fail", 5),
        uev("carol", "ok", 6),
    ];
    assert_equivalent(&engine, events, &ts);
}

#[test]
fn windowed_candidacy_respects_window_bound() {
    // count(bad, 10) >= 3: three fails spread across ts 1/50/100 never fit one
    // 10-unit window → pruned, and end-to-end equivalent (no fire).
    let engine = rs(r#"[
      {"id":"fail","name":"f","category":"c","severity":10,"silent":true,
       "strings":{"m":{"buffer":"event","content":"fail"}},
       "condition":"m","key":[{"buffer":"user"}],"ts":{"buffer":"ts"},"state":{"set":["bad"]}},
      {"id":"brute","name":"b","category":"c","severity":80,
       "strings":{"m":{"buffer":"event","content":"fail"}},
       "condition":"m and count(bad, 10) >= 3","key":[{"buffer":"user"}],"ts":{"buffer":"ts"}}
    ]"#);
    let ts = Selector::Name("ts".into());
    let store = MemoryEventStore::new(
        vec![
            uev("dave", "fail", 1),
            uev("dave", "fail", 50),
            uev("dave", "fail", 100),
        ],
        ts.clone(),
    );
    assert!(
        !windowed_keys(&store, &engine).contains("dave"),
        "spread-out fails don't fit the 10-unit window"
    );
    let events = vec![
        uev("dave", "fail", 1),
        uev("dave", "fail", 50),
        uev("dave", "fail", 100),
    ];
    assert_equivalent(&engine, events, &ts);
}

// --- Phase 2B: generic multi-source (cross-collection) ---
use argon_matrix::{MultiSourceEventStore, SourceSpec};

// Canonical cross-collection rule: a SILENT producer over the "analysis" source sets
// `flagged` (keyed by the canonical key); the consumer over the "calls" source fires
// when an API matches AND the same key was flagged. The two sources name the join key
// differently (`info.id` vs `task_id`) — normalized onto `__corr_key`.
const XRULE: &str = r#"[
  {"id":"flag","name":"flag","category":"c","severity":10,"silent":true,
   "strings":{"m":{"buffer":"yara","content":"hit"}},
   "condition":"m","key":[{"buffer":"__corr_key"}],"ts":{"buffer":"__corr_ts"},
   "state":{"set":["flagged"]}},
  {"id":"beh","name":"beh","category":"c","severity":80,
   "strings":{"m":{"buffer":"api","content":"VirtualAlloc"}},
   "condition":"m and isset(flagged)","key":[{"buffer":"__corr_key"}],"ts":{"buffer":"__corr_ts"}}
]"#;

fn assert_equivalent_multi(engine: &RuleSet, backend: &MultiSourceEventStore) {
    let mut full_store = MemoryState::new();
    let mut full_stream = backend.normalized_stream();
    let full = engine.scan_stream(&mut full_stream, &mut full_store);

    let mut push_store = MemoryState::new();
    let pushed = engine
        .scan_stream_pushdown(backend, &mut push_store)
        .unwrap();

    let key = |d: &Detection| (d.rule_id.clone(), d.evidence.clone());
    let mut a: Vec<_> = full.iter().map(key).collect();
    let mut b: Vec<_> = pushed.iter().map(key).collect();
    a.sort();
    b.sort();
    assert_eq!(a, b, "multi-source pushdown changed the verdict");
}

#[test]
fn cross_collection_join_fires_and_is_equivalent() {
    let engine = rs(XRULE);
    let analysis = SourceSpec::new(
        vec![json!({"info":{"id":1}, "ts":10, "yara":"hit"})], // task 1 flagged
        "info.id",
        "ts",
    );
    let calls = SourceSpec::new(
        vec![
            json!({"task_id":1, "ts":20, "api":"VirtualAlloc"}), // task 1 → fires
            json!({"task_id":2, "ts":21, "api":"VirtualAlloc"}), // task 2 not flagged → no fire
        ],
        "task_id",
        "ts",
    );
    let backend = MultiSourceEventStore::new(vec![analysis, calls], "__corr_key", "__corr_ts");

    // The cross-collection rule actually fires once (task 1).
    let mut store = MemoryState::new();
    let dets = engine.scan_stream_pushdown(&backend, &mut store).unwrap();
    assert_eq!(dets.len(), 1, "behavior on a statically-flagged sample");
    assert_eq!(dets[0].rule_id, "beh");

    // ...and the pruned path equals the full normalized stream.
    assert_equivalent_multi(&engine, &backend);
}

#[test]
fn array_join_field_fans_out() {
    // A "files" source whose `_task_ids: [1,3]` ties one file to multiple tasks —
    // each becomes a normalized event under its own key. Flag both tasks, then a call
    // on each task fires.
    let files = SourceSpec::new(
        vec![json!({"_task_ids":[1,3], "ts":5, "yara":"hit"})],
        "_task_ids",
        "ts",
    );
    let calls = SourceSpec::new(
        vec![
            json!({"task_id":1, "ts":20, "api":"VirtualAlloc"}),
            json!({"task_id":3, "ts":21, "api":"VirtualAlloc"}),
            json!({"task_id":2, "ts":22, "api":"VirtualAlloc"}), // not in the file → no fire
        ],
        "task_id",
        "ts",
    );
    let engine = rs(XRULE);
    let backend = MultiSourceEventStore::new(vec![files, calls], "__corr_key", "__corr_ts");
    let mut store = MemoryState::new();
    let dets = engine.scan_stream_pushdown(&backend, &mut store).unwrap();
    assert_eq!(
        dets.len(),
        2,
        "tasks 1 and 3 (the file's tasks) fire, not 2"
    );
    assert_equivalent_multi(&engine, &backend);
}

// --- Phase 4: cross-STORE correlation (CompositeCorrelationBackend) ---
use argon_matrix::CompositeCorrelationBackend;

fn assert_equivalent_composite(engine: &RuleSet, backend: &CompositeCorrelationBackend) {
    let mut full_store = MemoryState::new();
    let mut full_stream = CorrelationBackend::stream(backend, None).unwrap();
    let full = engine.scan_stream(&mut full_stream, &mut full_store);

    let mut push_store = MemoryState::new();
    let pushed = engine
        .scan_stream_pushdown(backend, &mut push_store)
        .unwrap();

    let key = |d: &Detection| (d.rule_id.clone(), d.evidence.clone());
    let mut a: Vec<_> = full.iter().map(key).collect();
    let mut b: Vec<_> = pushed.iter().map(key).collect();
    a.sort();
    b.sort();
    assert_eq!(a, b, "cross-store pushdown changed the verdict");
}

#[test]
fn cross_store_join_two_backends() {
    // Producer events live in "store A", consumer events in "store B" — different
    // backends, joined by the canonical key, merged by ts. (Both happen to be
    // in-memory MultiSourceEventStores; the composite treats them as opaque stores.)
    let engine = rs(XRULE);
    let store_a = MultiSourceEventStore::new(
        vec![SourceSpec::new(
            vec![
                json!({"info":{"id":1}, "ts":10, "yara":"hit"}),
                json!({"info":{"id":2}, "ts":11, "clean":true}),
            ],
            "info.id",
            "ts",
        )],
        "__corr_key",
        "__corr_ts",
    );
    let store_b = MultiSourceEventStore::new(
        vec![SourceSpec::new(
            vec![
                json!({"task_id":1, "ts":20, "api":"VirtualAlloc"}), // flagged → fires
                json!({"task_id":2, "ts":21, "api":"VirtualAlloc"}), // not flagged → no fire
            ],
            "task_id",
            "ts",
        )],
        "__corr_key",
        "__corr_ts",
    );
    let composite =
        CompositeCorrelationBackend::new(vec![Box::new(store_a), Box::new(store_b)], "__corr_ts");

    let mut store = MemoryState::new();
    let dets = engine.scan_stream_pushdown(&composite, &mut store).unwrap();
    assert_eq!(
        dets.len(),
        1,
        "task 1: flagged in store A, behavior in store B"
    );
    assert_eq!(dets[0].rule_id, "beh");

    assert_equivalent_composite(&engine, &composite);
}

// --- soundness: a candidacy error must fall back to a full stream, never miss ---

/// A backend whose candidacy always "fails" (returns None, as a live store would on
/// a dropped connection / SQLITE_BUSY) but can still stream. The driver must fall
/// back to the full stream and produce the correct detections.
struct FlakyCandidacy(MemoryEventStore);
impl CorrelationBackend for FlakyCandidacy {
    fn replay_event_count(&self) -> Option<usize> {
        self.0.replay_event_count()
    }

    fn candidate_keys(&self, _ir: &CorrelationIr) -> Option<CandidateKeys> {
        None // simulate a transient candidacy-query error
    }
    fn candidate_keys_windowed(&self, _ir: &CorrelationIr) -> Option<CandidateKeys> {
        None
    }
    fn stream(&self, keys: Option<&CandidateKeys>) -> Result<Box<dyn EventStream>, String> {
        self.0.stream(keys)
    }
}

#[test]
fn candidacy_error_falls_back_to_full_stream() {
    let engine = rs(RULES);
    let ts = Selector::Name("ts".into());
    let events = vec![ev("a", "login", 1), ev("a", "exfil", 3)]; // host a should fire
    let flaky = FlakyCandidacy(MemoryEventStore::new(events, ts));

    let mut store = MemoryState::new();
    let dets = engine.scan_stream_pushdown(&flaky, &mut store).unwrap();

    // If the driver had used the (errored→empty) candidate set, it would stream no
    // events and MISS the consumer. The full-stream fallback keeps it sound.
    assert!(
        dets.iter().any(|d| d.rule_id == "hit"),
        "candidacy error → full-stream fallback → consumer still fired (not missed)"
    );
}
