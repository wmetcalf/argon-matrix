//! Keyed, time-aware correlation: `key` + `set`/`isset`/`unset` + `within`, over a
//! stream of events via `scan_stateful`. Fully generic — the "key" is whatever
//! value the selectors point at (here `job`, but the engine has no idea).

use argon_matrix::{parse_ruleset, Document, MemoryState, RuleSet};
use serde_json::{json, Value};

fn rs(j: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(j).unwrap()).unwrap()
}

fn ev(v: Value) -> Document {
    Document::from_json(&v)
}

// Setter: when an event for a job contacts the C2, set `c2` for that job.
// Checker: fire when a download happens for a job that previously set `c2`.
const RULES: &str = r#"[
  {
    "id":"set:c2","name":"c2 contact","category":"net","severity":40,
    "key":[{"path":"job"}],
    "strings":{ "c2":{"buffer":"dst","content":"paste.ee"} },
    "condition":"c2",
    "state":{"set":"c2_seen"}
  },
  {
    "id":"c2_then_download","name":"download after c2","category":"net","severity":90,
    "key":[{"path":"job"}],
    "strings":{ "dl":{"buffer":"api","content":"InternetReadFile"} },
    "condition":"dl and isset(c2_seen)"
  }
]"#;

#[test]
fn flag_set_then_checked_same_key() {
    let engine = rs(RULES);
    let mut store = MemoryState::new();

    // Event 1 (job A): C2 contact -> sets c2_seen for A. The checker doesn't fire
    // (no download yet).
    let h1 = engine.scan_stateful(&ev(json!({ "job": "A", "dst": "paste.ee" })), &mut store);
    assert_eq!(h1.len(), 1);
    assert_eq!(h1[0].rule_id, "set:c2");

    // Event 2 (job A): download -> checker fires (c2_seen is set for A).
    let h2 = engine.scan_stateful(
        &ev(json!({ "job": "A", "api": "InternetReadFile" })),
        &mut store,
    );
    assert_eq!(h2.len(), 1);
    assert_eq!(h2[0].rule_id, "c2_then_download");
}

#[test]
fn isset_is_partitioned_by_key() {
    let engine = rs(RULES);
    let mut store = MemoryState::new();

    // job A contacts C2; job B does not.
    engine.scan_stateful(&ev(json!({ "job": "A", "dst": "paste.ee" })), &mut store);

    // Download under job B -> must NOT fire (c2_seen is set for A, not B).
    let hb = engine.scan_stateful(
        &ev(json!({ "job": "B", "api": "InternetReadFile" })),
        &mut store,
    );
    assert!(hb.is_empty(), "state must not leak across keys");

    // Download under job A -> fires.
    let ha = engine.scan_stateful(
        &ev(json!({ "job": "A", "api": "InternetReadFile" })),
        &mut store,
    );
    assert_eq!(ha.len(), 1);
}

#[test]
fn order_matters_download_before_c2_does_not_fire() {
    let engine = rs(RULES);
    let mut store = MemoryState::new();
    // Download arrives FIRST (no c2_seen yet) -> no fire.
    let h = engine.scan_stateful(
        &ev(json!({ "job": "A", "api": "InternetReadFile" })),
        &mut store,
    );
    assert!(h.is_empty());
}

// `within` window: isset only counts if the flag was set recently (in ts-units).
const WINDOWED: &str = r#"[
  {
    "id":"set","name":"s","category":"c","severity":10,
    "key":[{"path":"job"}], "ts":{"path":"t"},
    "strings":{ "a":{"buffer":"evt","content":"login"} },
    "condition":"a","state":{"set":"login"}
  },
  {
    "id":"fast_followup","name":"f","category":"c","severity":50,
    "key":[{"path":"job"}], "ts":{"path":"t"},
    "strings":{ "b":{"buffer":"evt","content":"transfer"} },
    "condition":"b and isset(login, 100)"
  }
]"#;

#[test]
fn within_window_gates_on_ts() {
    let engine = rs(WINDOWED);

    // login at t=1000, transfer at t=1050 -> 50 <= 100 -> fire.
    let mut s1 = MemoryState::new();
    engine.scan_stateful(
        &ev(json!({ "job": "A", "t": 1000, "evt": "login" })),
        &mut s1,
    );
    let near = engine.scan_stateful(
        &ev(json!({ "job": "A", "t": 1050, "evt": "transfer" })),
        &mut s1,
    );
    assert_eq!(near.len(), 1, "within window");

    // login at t=1000, transfer at t=1200 -> 200 > 100 -> no fire.
    let mut s2 = MemoryState::new();
    engine.scan_stateful(
        &ev(json!({ "job": "A", "t": 1000, "evt": "login" })),
        &mut s2,
    );
    let far = engine.scan_stateful(
        &ev(json!({ "job": "A", "t": 1200, "evt": "transfer" })),
        &mut s2,
    );
    assert!(far.is_empty(), "outside window");
}

// unset clears the flag.
const UNSET: &str = r#"[
  {
    "id":"open","name":"o","category":"c","severity":10,
    "key":[{"path":"job"}],
    "strings":{ "a":{"buffer":"evt","content":"open"} },
    "condition":"a","state":{"set":"open"}
  },
  {
    "id":"close","name":"cl","category":"c","severity":10,
    "key":[{"path":"job"}],
    "strings":{ "a":{"buffer":"evt","content":"close"} },
    "condition":"a","state":{"unset":"open"}
  },
  {
    "id":"use_while_open","name":"u","category":"c","severity":50,
    "key":[{"path":"job"}],
    "strings":{ "a":{"buffer":"evt","content":"use"} },
    "condition":"a and isset(open)"
  }
]"#;

#[test]
fn unset_clears_flag() {
    let engine = rs(UNSET);
    let mut store = MemoryState::new();
    engine.scan_stateful(&ev(json!({ "job": "A", "evt": "open" })), &mut store);
    let before = engine.scan_stateful(&ev(json!({ "job": "A", "evt": "use" })), &mut store);
    assert_eq!(before.len(), 1, "open -> use fires");
    engine.scan_stateful(&ev(json!({ "job": "A", "evt": "close" })), &mut store);
    let after = engine.scan_stateful(&ev(json!({ "job": "A", "evt": "use" })), &mut store);
    assert!(after.is_empty(), "after close, use no longer fires");
}

// A tuple key: (host, job). Same job id on different hosts is a different key.
const TUPLE: &str = r#"[
  {
    "id":"set","name":"s","category":"c","severity":10,
    "key":[{"path":"host"},{"path":"job"}],
    "strings":{ "a":{"buffer":"evt","content":"a"} },
    "condition":"a","state":{"set":"f"}
  },
  {
    "id":"chk","name":"c","category":"c","severity":50,
    "key":[{"path":"host"},{"path":"job"}],
    "strings":{ "b":{"buffer":"evt","content":"b"} },
    "condition":"b and isset(f)"
  }
]"#;

#[test]
fn tuple_key_distinguishes_components() {
    let engine = rs(TUPLE);
    let mut store = MemoryState::new();
    engine.scan_stateful(
        &ev(json!({ "host": "h1", "job": "7", "evt": "a" })),
        &mut store,
    );
    // same job id, different host -> different key -> no fire.
    let other = engine.scan_stateful(
        &ev(json!({ "host": "h2", "job": "7", "evt": "b" })),
        &mut store,
    );
    assert!(other.is_empty());
    // same (host, job) -> fire.
    let same = engine.scan_stateful(
        &ev(json!({ "host": "h1", "job": "7", "evt": "b" })),
        &mut store,
    );
    assert_eq!(same.len(), 1);
}

#[test]
fn deep_key_path_is_fine() {
    // The key can be buried arbitrarily deep — it's just a path selector.
    let engine = rs(r#"[
      {"id":"s","name":"s","category":"c","severity":10,
       "key":[{"path":"meta.analysis.info.id"}],
       "strings":{"a":{"buffer":"evt","content":"x"}},
       "condition":"a","state":{"set":"f"}},
      {"id":"c","name":"c","category":"c","severity":50,
       "key":[{"path":"meta.analysis.info.id"}],
       "strings":{"b":{"buffer":"evt","content":"y"}},
       "condition":"b and isset(f)"}
    ]"#);
    let mut store = MemoryState::new();
    let mk = |evt: &str| json!({ "meta": { "analysis": { "info": { "id": 42 } } }, "evt": evt });
    engine.scan_stateful(&ev(mk("x")), &mut store);
    let h = engine.scan_stateful(&ev(mk("y")), &mut store);
    assert_eq!(h.len(), 1, "deep nested key id resolves and correlates");
}

#[test]
fn plain_rules_still_work_under_scan_stateful() {
    // A non-correlation rule behaves exactly like scan().
    let engine = rs(r#"[{"id":"p","name":"p","category":"c","severity":10,
        "strings":{"a":{"buffer":"evt","content":"hello"}},"condition":"a"}]"#);
    let mut store = MemoryState::new();
    let h = engine.scan_stateful(&ev(json!({ "evt": "hello world" })), &mut store);
    assert_eq!(h.len(), 1);
}

#[test]
fn isset_false_in_plain_scan() {
    // Under plain scan() there is no store, so isset is always false.
    let engine = rs(r#"[{"id":"c","name":"c","category":"c","severity":50,
        "key":[{"path":"job"}],
        "strings":{"b":{"buffer":"api","content":"x"}},
        "condition":"b and isset(nope)"}]"#);
    let doc = ev(json!({ "job": "A", "api": "x" }));
    assert!(
        engine.scan(&doc).is_empty(),
        "isset is false without a state store"
    );
}

// Windowed counting: a brute-force rule — ">= 3 failed logins in 60 units for one
// user". The setter records each fail; the checker fires on the 3rd within window.
const BRUTE: &str = r#"[
  {
    "id":"fail","name":"f","category":"c","severity":10,
    "key":[{"path":"user"}], "ts":{"path":"t"},
    "strings":{ "a":{"buffer":"evt","content":"login_fail"} },
    "condition":"a","state":{"set":"failed"}
  },
  {
    "id":"bruteforce","name":"b","category":"c","severity":80,
    "key":[{"path":"user"}], "ts":{"path":"t"},
    "strings":{ "a":{"buffer":"evt","content":"login_fail"} },
    "condition":"a and count(failed, 60) >= 3"
  }
]"#;

#[test]
fn count_threshold_within_window() {
    let engine = rs(BRUTE);
    let mut store = MemoryState::new();
    let fail = |t: u64| json!({ "user": "bob", "t": t, "evt": "login_fail" });

    // 1st & 2nd fail: setter records, but count < 3 -> bruteforce silent.
    let h1 = engine.scan_stateful(&ev(fail(100)), &mut store);
    assert_eq!(h1.len(), 1, "only the setter fires");
    let h2 = engine.scan_stateful(&ev(fail(120)), &mut store);
    assert_eq!(h2.len(), 1);

    // 3rd fail at t=140 -> 3 in [80,140] -> bruteforce fires (setter + bruteforce).
    let h3 = engine.scan_stateful(&ev(fail(140)), &mut store);
    let ids: Vec<&str> = h3.iter().map(|d| d.rule_id.as_str()).collect();
    assert!(
        ids.contains(&"bruteforce"),
        "3rd fail in window trips it: {ids:?}"
    );
}

#[test]
fn count_window_slides_old_falls_out() {
    let engine = rs(BRUTE);
    let mut store = MemoryState::new();
    let fail = |t: u64| json!({ "user": "bob", "t": t, "evt": "login_fail" });
    // Two fails far apart, then one more — only 2 are within any 60-unit window.
    engine.scan_stateful(&ev(fail(100)), &mut store);
    engine.scan_stateful(&ev(fail(500)), &mut store);
    let h = engine.scan_stateful(&ev(fail(540)), &mut store);
    // window [480,540] holds {500,540} = 2 < 3 -> no bruteforce.
    assert!(
        h.iter().all(|d| d.rule_id != "bruteforce"),
        "stale fail at t=100 is outside the window"
    );
}

#[test]
fn count_is_partitioned_by_key() {
    let engine = rs(BRUTE);
    let mut store = MemoryState::new();
    // 3 fails but spread across THREE users -> no single user hits 3.
    for (u, t) in [("a", 10u64), ("b", 20), ("c", 30)] {
        let h = engine.scan_stateful(
            &ev(json!({ "user": u, "t": t, "evt": "login_fail" })),
            &mut store,
        );
        assert!(h.iter().all(|d| d.rule_id != "bruteforce"));
    }
}

#[test]
fn max_keys_evicts_lru() {
    // Bound to 2 keys; a 3rd key evicts the least-recently-written one.
    let engine = rs(r#"[
      {"id":"s","name":"s","category":"c","severity":10,
       "key":[{"path":"job"}],
       "strings":{"a":{"buffer":"evt","content":"open"}},
       "condition":"a","state":{"set":"open"}},
      {"id":"u","name":"u","category":"c","severity":50,
       "key":[{"path":"job"}],
       "strings":{"a":{"buffer":"evt","content":"use"}},
       "condition":"a and isset(open)"}
    ]"#);
    let mut store = MemoryState::new().max_keys(2);
    engine.scan_stateful(&ev(json!({ "job": "A", "evt": "open" })), &mut store);
    engine.scan_stateful(&ev(json!({ "job": "B", "evt": "open" })), &mut store);
    // A and B held.
    assert_eq!(store.key_count(), 2);
    // C arrives -> evicts the LRU key (A) -> {B, C}.
    engine.scan_stateful(&ev(json!({ "job": "C", "evt": "open" })), &mut store);
    assert_eq!(store.key_count(), 2);
    // A was evicted: its `use` no longer fires.
    let a = engine.scan_stateful(&ev(json!({ "job": "A", "evt": "use" })), &mut store);
    assert!(a.is_empty(), "A's state was evicted");
    // B is still live.
    let b = engine.scan_stateful(&ev(json!({ "job": "B", "evt": "use" })), &mut store);
    assert_eq!(b.len(), 1, "B survived");
}

#[test]
fn ttl_prunes_stale_state() {
    // with_ttl(50): a flag set at t=1000 is gone by t=1100.
    let engine = rs(r#"[
      {"id":"s","name":"s","category":"c","severity":10,
       "key":[{"path":"job"}],"ts":{"path":"t"},
       "strings":{"a":{"buffer":"evt","content":"open"}},
       "condition":"a","state":{"set":"open"}},
      {"id":"u","name":"u","category":"c","severity":50,
       "key":[{"path":"job"}],"ts":{"path":"t"},
       "strings":{"a":{"buffer":"evt","content":"use"}},
       "condition":"a and isset(open)"}
    ]"#);
    let mut store = MemoryState::with_ttl(50);
    engine.scan_stateful(
        &ev(json!({ "job": "A", "t": 1000, "evt": "open" })),
        &mut store,
    );
    // use at t=1030 -> within ttl -> fires.
    let near = engine.scan_stateful(
        &ev(json!({ "job": "A", "t": 1030, "evt": "use" })),
        &mut store,
    );
    assert_eq!(near.len(), 1);
    // use at t=1100 -> 100 > 50 ttl -> expired -> no fire.
    let far = engine.scan_stateful(
        &ev(json!({ "job": "A", "t": 1100, "evt": "use" })),
        &mut store,
    );
    assert!(far.is_empty(), "ttl expired the flag");
}
