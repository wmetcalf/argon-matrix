//! #18: a catastrophic-backtracking ("ReDoS") pattern forced onto the fancy-regex
//! fallback must terminate within the backtrack budget and report no-match, not hang.
//! The look-ahead forces fancy-regex (the linear engine, which can't ReDoS, rejects
//! it); the nested quantifier would backtrack exponentially without the bound.

use argon_matrix::{matcher::Matcher, Value};

#[test]
fn redos_pattern_terminates_bounded() {
    // `(?=(a+)+$)` — look-ahead → fancy-regex; `(a+)+` over a non-matching tail is
    // the classic exponential blowup. Reaching this assertion at all proves it did
    // not hang (it aborts at REGEX_BACKTRACK_LIMIT and yields no-match).
    let m = Matcher::regex_with("(?=(a+)+$)", Default::default(), Default::default()).unwrap();
    let hay = Value::Str(format!("{}!", "a".repeat(40)));
    assert!(
        !m.is_match(&hay),
        "ReDoS input bounded → no match, not a hang"
    );
}
