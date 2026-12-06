//! Balanced-pair extraction (`balanced`) — item 4. Lua `%b` and YARA-style tag
//! pairs: carve top-level balanced spans, then match a sub-predicate inside.

use argon_matrix::{parse_ruleset, Document, RuleSet};

fn rs(json: &str) -> RuleSet {
    RuleSet::compile(parse_ruleset(json).unwrap()).unwrap()
}

fn doc(bytes: &str) -> Document {
    Document::from_bytes("f", bytes.as_bytes().to_vec())
}

// <script>...</script> tag pair, matching content inside the span.
#[test]
fn script_tag_pair_inner_content() {
    let r = r#"[{"id":"x:script","name":"n","category":"c","severity":10,
        "strings":{"s":{"buffer":"*","balanced":{
            "open":"<script>","close":"</script>",
            "match":{"content":"eval("}
        }}},
        "condition":"s"}]"#;
    let engine = rs(r);
    // eval is INSIDE the script span -> match.
    assert_eq!(
        engine
            .scan(&doc("<html><script>x=eval(atob('aa'))</script></html>"))
            .len(),
        1
    );
    // eval is OUTSIDE the script span -> no match.
    assert!(engine
        .scan(&doc("eval(1);<script>harmless()</script>"))
        .is_empty());
}

// Lua %b-style single-char nesting: extract the outermost (...) group; nested
// parens must not split it.
#[test]
fn paren_nesting_outermost_span() {
    let r = r#"[{"id":"x:paren","name":"n","category":"c","severity":10,
        "strings":{"s":{"buffer":"*","balanced":{
            "open":"(","close":")",
            "match":{"content":"secret"}
        }}},
        "condition":"s"}]"#;
    let engine = rs(r);
    // "secret" lives in a nested paren; the outer span content includes it.
    assert_eq!(engine.scan(&doc("call( a, (x secret y), b )")).len(), 1);
    // not present at all.
    assert!(engine.scan(&doc("call( a, (x y), b )")).is_empty());
}

// Recursive balanced: outer braces, then an inner balanced over brackets inside
// each brace span.
#[test]
fn recursive_inner_balanced() {
    let r = r#"[{"id":"x:rec","name":"n","category":"c","severity":10,
        "strings":{"s":{"buffer":"*","balanced":{
            "open":"{","close":"}",
            "match":{"balanced":{
                "open":"[","close":"]",
                "match":{"content":"flag"}
            }}
        }}},
        "condition":"s"}]"#;
    let engine = rs(r);
    // flag is inside [..] which is inside {..} -> match.
    assert_eq!(engine.scan(&doc("a { b [c flag d] e } f")).len(), 1);
    // flag is inside {..} but NOT inside any [..] -> no match.
    assert!(engine.scan(&doc("a { b flag d } f")).is_empty());
    // flag is inside [..] but NOT inside {..} -> no match.
    assert!(engine.scan(&doc("a [c flag d] b")).is_empty());
}

// open == close (quote pairing): no nesting, sequential pairs.
#[test]
fn quote_pairs_sequential() {
    let r = r#"[{"id":"x:q","name":"n","category":"c","severity":10,
        "strings":{"s":{"buffer":"*","balanced":{
            "open":"\"","close":"\"",
            "match":{"content":"powershell"}
        }}},
        "condition":"s"}]"#;
    let engine = rs(r);
    // first quoted string contains the needle.
    assert_eq!(
        engine
            .scan(&doc("cmd=\"run powershell now\" arg=\"x\""))
            .len(),
        1
    );
    // needle is OUTSIDE the quoted regions.
    assert!(engine.scan(&doc("powershell \"a\" \"b\"")).is_empty());
}

// `open` (>=2 bytes) is the prefilter anchor: a buffer without it is not even a
// candidate, so a balanced rule does not become always-eval.
#[test]
fn open_delimiter_is_prefilter_anchor() {
    let r = r#"[{"id":"x:anchor","name":"n","category":"c","severity":10,
        "strings":{"s":{"buffer":"*","balanced":{
            "open":"<script>","close":"</script>",
            "match":{"content":"x"}
        }}},
        "condition":"s"}]"#;
    let engine = rs(r);
    // No "<script>" present at all -> filtered out, no match.
    assert!(engine.scan(&doc("nothing to see, x is here")).is_empty());
    // present and span contains x.
    assert_eq!(engine.scan(&doc("<script>x</script>")).len(), 1);
}
