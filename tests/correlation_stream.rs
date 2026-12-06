//! `scan_stream` — run an ordered event stream through `scan_stateful`. The stream
//! source is generic: an in-memory `EventBatch` here, a DB `ORDER BY ts` cursor in
//! production. Also proves a custom `EventStream` impl (a fake cursor) plugs in.

use argon_matrix::model::Selector;
use argon_matrix::{parse_ruleset, Document, EventBatch, EventStream, MemoryState, RuleSet};
use serde_json::{json, Value};

fn rs(j: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(j).unwrap()).unwrap()
}
fn ev(v: Value) -> Document {
    Document::from_json(&v)
}

// Brute force: >= 3 fails in 60 ts-units for one user.
const BRUTE: &str = r#"[
  {"id":"rec","name":"r","category":"c","severity":10,
   "key":[{"path":"user"}],"ts":{"path":"t"},
   "strings":{"a":{"buffer":"evt","content":"fail"}},
   "condition":"a","state":{"set":"f"}},
  {"id":"bf","name":"b","category":"c","severity":80,
   "key":[{"path":"user"}],"ts":{"path":"t"},
   "strings":{"a":{"buffer":"evt","content":"fail"}},
   "condition":"a and count(f, 60) >= 3"}
]"#;

fn fail(user: &str, t: u64) -> Value {
    json!({ "user": user, "t": t, "evt": "fail" })
}

#[test]
fn scan_stream_matches_one_by_one() {
    let engine = rs(BRUTE);
    let events = vec![fail("bob", 100), fail("bob", 120), fail("bob", 140)];

    // Driver over a batch.
    let mut batch = EventBatch::new(events.iter().cloned().map(ev).collect());
    let mut s1 = MemoryState::new();
    let streamed = engine.scan_stream(&mut batch, &mut s1);

    // Manual one-by-one in the same order.
    let mut s2 = MemoryState::new();
    let mut manual = Vec::new();
    for e in &events {
        manual.extend(engine.scan_stateful(&ev(e.clone()), &mut s2));
    }

    let ids =
        |d: &[argon_matrix::Detection]| d.iter().map(|x| x.rule_id.clone()).collect::<Vec<_>>();
    assert_eq!(ids(&streamed), ids(&manual));
    assert!(
        ids(&streamed).contains(&"bf".to_string()),
        "brute force trips"
    );
}

#[test]
fn sorted_by_ts_fixes_out_of_order_input() {
    let engine = rs(BRUTE);
    // Same three fails, shuffled out of ts order.
    let shuffled = [fail("bob", 140), fail("bob", 100), fail("bob", 120)];

    // Without sorting, the windowed count can be wrong (events arrive jumbled).
    // With sorted_by_ts the stream is ts-ascending -> the 3rd fail trips bf.
    let mut batch = EventBatch::sorted_by_ts(
        shuffled.iter().cloned().map(ev).collect(),
        &Selector::Name("t".into()),
    );
    let mut store = MemoryState::new();
    let hits = engine.scan_stream(&mut batch, &mut store);
    assert!(
        hits.iter().any(|d| d.rule_id == "bf"),
        "ts-sorted stream trips brute force"
    );
}

#[test]
fn stream_partitions_by_key() {
    let engine = rs(BRUTE);
    // 3 fails but across 3 users -> nobody hits 3.
    let events = vec![fail("a", 10), fail("b", 20), fail("c", 30)];
    let mut batch = EventBatch::new(events.into_iter().map(ev).collect());
    let mut store = MemoryState::new();
    let hits = engine.scan_stream(&mut batch, &mut store);
    assert!(hits.iter().all(|d| d.rule_id != "bf"));
}

// A custom EventStream — what a real store cursor (`SELECT ... ORDER BY ts`)
// implements: yield rows one at a time without holding the whole corpus.
struct FakeCursor {
    rows: std::vec::IntoIter<Value>,
}
impl EventStream for FakeCursor {
    fn next_event(&mut self) -> Option<Document> {
        self.rows.next().map(|v| Document::from_json(&v))
    }
}

#[test]
fn custom_event_stream_plugs_in() {
    let engine = rs(BRUTE);
    let rows: Vec<Value> = [fail("eve", 1), fail("eve", 2), fail("eve", 3)].to_vec();
    let mut cursor = FakeCursor {
        rows: rows.into_iter(),
    };
    let mut store = MemoryState::new();
    let hits = engine.scan_stream(&mut cursor, &mut store);
    assert!(
        hits.iter().any(|d| d.rule_id == "bf"),
        "a custom (DB-cursor-style) stream drives correlation"
    );
}

#[test]
fn empty_stream_is_fine() {
    let engine = rs(BRUTE);
    let mut batch = EventBatch::new(Vec::new());
    let mut store = MemoryState::new();
    assert!(engine.scan_stream(&mut batch, &mut store).is_empty());
}

#[test]
fn checked_scan_propagates_an_error_through_a_boxed_cursor() {
    struct FailedCursor(bool);

    impl EventStream for FailedCursor {
        fn next_event(&mut self) -> Option<Document> {
            self.try_next_event().ok().flatten()
        }

        fn try_next_event(&mut self) -> Result<Option<Document>, String> {
            if std::mem::replace(&mut self.0, false) {
                Ok(Some(ev(fail("bob", 100))))
            } else {
                Err("cursor read failed".to_string())
            }
        }
    }

    let mut stream: Box<dyn EventStream> = Box::new(FailedCursor(true));
    assert_eq!(
        rs(BRUTE)
            .try_scan_stream(&mut stream, &mut MemoryState::new())
            .unwrap_err(),
        "cursor read failed"
    );
}
