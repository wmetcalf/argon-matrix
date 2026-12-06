//! Property test: the Stage-1 prefilter is recall-complete for the count/positional
//! operators (`#`, `@`, `!`, `at`, `in`).
//!
//! For each rule condition `C` we compile two rules over random documents:
//!   R  = C                       (prefiltered the normal way, via C's anchors)
//!   R2 = (C) and __sent          (__sent matches a sentinel embedded in EVERY doc)
//! `__sent` is always present, so R2's *truth* equals C's; but AND-ing it makes R2
//! a Stage-1 candidate for every doc, so R2 is effectively always-evaluated — the
//! ground truth. R uses C's real anchors. If R and R2 ever disagree, R's prefilter
//! dropped a document where C truly holds → an unsound anchor. They must be equal.

use argon_matrix::{parse_ruleset, Document, RuleSet};

const SENT: &[u8] = b"S3NT1NEL";

fn compile(strings: &str, cond: &str) -> RuleSet {
    let j = format!(
        r##"[{{"id":"r","name":"n","category":"c","severity":50,"strings":{strings},"condition":"{cond}"}}]"##
    );
    RuleSet::compile(parse_ruleset(&j).unwrap()).unwrap()
}

fn doc(bytes: Vec<u8>) -> Document {
    let mut d = Document::from_json(&serde_json::json!({}));
    d.push_bytes_buffer("data".to_string(), bytes);
    d
}

/// Deterministic LCG — keeps the test reproducible (no ambient randomness).
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }
    fn upto(&mut self, n: usize) -> usize {
        (self.next() as usize) % n.max(1)
    }
}

fn insert_at(v: &mut Vec<u8>, pos: usize, token: &[u8]) {
    let p = pos.min(v.len());
    for (k, b) in token.iter().enumerate() {
        v.insert(p + k, *b);
    }
}

/// A random doc with the sentinel embedded and tokens (`AB`/`MZ`) sometimes planted
/// at random positions — outcomes are arbitrary; R2 is the ground truth regardless.
fn rand_doc(rng: &mut Rng) -> Vec<u8> {
    let n = rng.upto(40);
    let mut v: Vec<u8> = (0..n).map(|_| (rng.next() % 256) as u8).collect();
    for _ in 0..rng.upto(4) {
        let pos = rng.upto(v.len() + 1);
        insert_at(&mut v, pos, b"AB");
    }
    if rng.next().is_multiple_of(2) {
        let pos = rng.upto(v.len() + 1);
        insert_at(&mut v, pos, b"MZ");
    }
    let pos = rng.upto(v.len() + 1);
    insert_at(&mut v, pos, SENT);
    v
}

/// Build R2's strings (C's strings + the always-present sentinel) and condition.
fn with_sentinel(strings: &str, cond: &str) -> (String, String) {
    let inner = &strings[1..strings.len() - 1]; // drop the outer { }
    let s2 = format!("{{{inner},\"__sent\":{{\"buffer\":\"data\",\"content\":\"S3NT1NEL\"}}}}");
    (s2, format!("({cond}) and __sent"))
}

#[test]
fn prefilter_is_recall_complete_for_positional_ops() {
    // Each `C` must be a valid standalone rule (has a positive anchor).
    let a = r#"{"a":{"buffer":"data","content":"AB"}}"#;
    let ab = r#"{"a":{"buffer":"data","content":"AB"},"b":{"buffer":"data","content":"MZ"}}"#;
    let cases: &[(&str, &str)] = &[
        (a, "#a >= 2"),
        (a, "@a[1] < 6"),
        (a, "@a[2] >= 0"),
        (a, "!a[1] == 2"),
        (a, "a at 0"),
        (a, "a in (0..10)"),
        (ab, "a and #b >= 1"),
        (ab, "a and not (#b > 2)"),
        (ab, "@a[1] < 4 or b at 0"),
        (ab, "2 of (a, b)"),
        (ab, "a and b in (0..50)"),
    ];

    let mut rng = Rng(0x1234_5678_9abc_def0);
    let mut total = 0usize;
    for (strings, cond) in cases {
        let r = compile(strings, cond);
        let (s2, c2) = with_sentinel(strings, cond);
        let r2 = compile(&s2, &c2);
        for _ in 0..400 {
            let bytes = rand_doc(&mut rng);
            let d = doc(bytes.clone());
            let r_fires = !r.scan(&d).is_empty();
            let r2_fires = !r2.scan(&d).is_empty();
            assert_eq!(
                r_fires, r2_fires,
                "prefilter recall mismatch: cond={cond:?} doc={bytes:?}"
            );
            total += 1;
        }
    }
    assert!(total >= 4000);
}
