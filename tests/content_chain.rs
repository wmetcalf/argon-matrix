//! Suricata/Snort-style ordered content chain with relative anchoring
//! (distance/within), matched via the SPM (memmem) after the MPM prefilter.

use argon_matrix::{parse_ruleset, Document, RuleSet};

fn rs(json: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(json).unwrap()).unwrap()
}

const WITHIN_20: &str = r#"
[{ "id":"x:chain", "name":"n", "category":"c", "severity":50,
   "strings": { "c": { "buffer":"*", "chain":[
       { "content":"BEGIN" },
       { "content":"END", "distance":0, "within":20 }
   ] } },
   "condition":"c" }]
"#;

#[test]
fn end_within_window_after_begin_matches() {
    assert_eq!(
        rs(WITHIN_20)
            .scan(&Document::from_bytes("f", b"xx BEGIN....END yy".to_vec()))
            .len(),
        1
    );
}

#[test]
fn end_too_far_after_begin_no_match() {
    let json = r#"
    [{ "id":"x:chain", "name":"n", "category":"c", "severity":50,
       "strings": { "c": { "buffer":"*", "chain":[
           { "content":"BEGIN" },
           { "content":"END", "distance":0, "within":3 }
       ] } },
       "condition":"c" }]"#;
    assert!(rs(json)
        .scan(&Document::from_bytes(
            "f",
            b"BEGIN................END".to_vec()
        ))
        .is_empty());
}

#[test]
fn chain_is_ordered() {
    let json = r#"
    [{ "id":"x:chain", "name":"n", "category":"c", "severity":50,
       "strings": { "c": { "buffer":"*", "chain":[
           { "content":"BEGIN" }, { "content":"END" }
       ] } },
       "condition":"c" }]"#;
    // END appears before BEGIN -> the ordered chain does not match.
    assert!(rs(json)
        .scan(&Document::from_bytes("f", b"END then BEGIN".to_vec()))
        .is_empty());
}

// First-step OFFSET/DEPTH bound the absolute search window (Suricata semantics):
// `depth` caps how far into the buffer the match may end.
#[test]
fn first_step_depth_bounds_the_window() {
    let json = r#"
    [{ "id":"x:mz", "name":"n", "category":"c", "severity":50,
       "strings": { "c": { "buffer":"*", "chain":[
           { "content":"MZ", "offset":0, "depth":2 }
       ] } },
       "condition":"c" }]"#;
    // MZ within the first 2 bytes -> match.
    assert_eq!(
        rs(json)
            .scan(&Document::from_bytes("f", b"MZ\x90\x00PE".to_vec()))
            .len(),
        1
    );
    // MZ shifted past depth:2 (starts at byte 1, would end at 3) -> no match.
    assert!(rs(json)
        .scan(&Document::from_bytes("f", b"\x00MZ\x90".to_vec()))
        .is_empty());
}

// `offset` floors where the first step may start.
#[test]
fn first_step_offset_floors_the_start() {
    let json = r#"
    [{ "id":"x:pe", "name":"n", "category":"c", "severity":50,
       "strings": { "c": { "buffer":"*", "chain":[
           { "content":"PE", "offset":4 }
       ] } },
       "condition":"c" }]"#;
    // PE at or after offset 4 -> match.
    assert_eq!(
        rs(json)
            .scan(&Document::from_bytes("f", b"MZ--PE--".to_vec()))
            .len(),
        1
    );
    // PE only before the offset floor (at 0) -> no match.
    assert!(rs(json)
        .scan(&Document::from_bytes("f", b"PE------".to_vec()))
        .is_empty());
}

#[test]
fn first_step_seeds_the_prefilter_but_still_correct() {
    // "BEGIN" literal anchors the MPM; a doc lacking it never matches.
    assert!(rs(WITHIN_20)
        .scan(&Document::from_bytes(
            "f",
            b"no markers here at all".to_vec()
        ))
        .is_empty());
}

#[test]
fn overlapping_content_occurrences_can_anchor_the_chain() {
    let json = r#"[{"id":"x:overlap","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*","chain":[
            {"content":"aba","nocase":true},
            {"content":"END","within":3}
        ]}},
        "condition":"m"}]"#;
    let engine = rs(json);
    assert_eq!(
        engine
            .scan(&Document::from_bytes("f", b"AbAbAEND".to_vec()))
            .len(),
        1
    );
}

#[test]
fn content_must_fit_entirely_within_one_anchor_window() {
    let json = r#"[{"id":"x:windows","name":"n","category":"c","severity":10,
        "strings":{"m":{"buffer":"*","chain":[
            {"content":"A"},
            {"content":"foo","distance":3,"within":4}
        ]}},
        "condition":"m"}]"#;
    let engine = rs(json);
    let doc = Document::from_bytes("f", b"A..A..foo..".to_vec());
    // The two windows overlap, but "foo" extends past the end of the first
    // window and starts before the second.
    assert!(engine.scan(&doc).is_empty());
}

#[test]
fn repeated_labels_share_reachable_cursors() {
    use argon_matrix::{ChainStep, ContentStep, Matcher, Value};

    let label = ChainStep::Content(ContentStep {
        needle: b"OP".to_vec(),
        within: Some(80),
        ..Default::default()
    });
    let mut steps = vec![label; 12];
    steps.push(ChainStep::Content(ContentStep {
        needle: b"CL".to_vec(),
        within: Some(2),
        ..Default::default()
    }));
    let matcher = Matcher::content_chain(steps);
    let mut log = b"OP".repeat(40);
    log.extend_from_slice(b"..CL");
    assert!(!matcher.is_match(&Value::Bytes(log)));
}
