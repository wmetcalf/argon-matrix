//! Tunable MPM atom-length cutoff (`Config::mpm_atom_max_len`) — Snort/Suricata-
//! style fast-pattern truncation. Truncating an atom to a prefix stays
//! recall-complete (Stage 2 confirms the full pattern); it only widens candidacy.

use argon_matrix::{parse_ruleset, Config, Document, RuleSet};

const JSON: &str = r#"[{"id":"x","name":"n","category":"c","severity":10,
    "strings":{"m":{"buffer":"*","content":"injection_runpe_marker"}},"condition":"m"}]"#;

fn d(b: &[u8]) -> Document {
    Document::from_bytes("f", b.to_vec())
}

fn with_cutoff(n: Option<usize>) -> RuleSet {
    let cfg = Config {
        mpm_atom_max_len: n,
        ..Config::default()
    };
    RuleSet::compile_with(parse_ruleset(JSON).unwrap(), &cfg).unwrap()
}

// A 4-byte cutoff yields the SAME detections as the full atom on every input.
#[test]
fn cutoff_preserves_detections() {
    let full = with_cutoff(None);
    let cut = with_cutoff(Some(4));
    for input in [
        &b"x injection_runpe_marker x"[..], // match
        &b"nothing relevant here"[..],      // no match
        &b"injektion soup"[..],             // prefix "inje" but not the full string
    ] {
        assert_eq!(
            full.scan(&d(input)).len(),
            cut.scan(&d(input)).len(),
            "cutoff changed detection for {input:?}"
        );
    }
    assert_eq!(cut.scan(&d(b"a injection_runpe_marker b")).len(), 1);
    assert!(cut.scan(&d(b"injektion soup")).is_empty());
}

// The cutoff widens candidacy (the prefix hits more) but Stage 2 still rejects —
// observable via the built-in profiler.
#[test]
fn cutoff_widens_candidacy_only() {
    // "injektion" contains the 4-byte prefix "inje" but not the full content.
    let probe = d(b"injektion soup");

    let full = with_cutoff(None);
    let mut pf = full.profile();
    let mut sf = full.scratch();
    assert!(full.scan_profiled(&probe, &mut sf, &mut pf).is_empty());
    assert_eq!(
        pf.rows(&full)[0].candidates,
        0,
        "full atom absent → not a candidate"
    );

    let cut = with_cutoff(Some(4));
    let mut pc = cut.profile();
    let mut sc = cut.scratch();
    assert!(cut.scan_profiled(&probe, &mut sc, &mut pc).is_empty());
    assert_eq!(
        pc.rows(&cut)[0].candidates,
        1,
        "truncated prefix hit → candidate (but Stage 2 rejects → no detection)"
    );
}
