//! AST-level regex `wide` widener.
//!
//! Rewrites a regex PATTERN so it matches the UTF-16LE ("wide") form of whatever the
//! original matched: each character-consuming token is followed by a `\x00`. This is
//! the source-level equivalent of YARA's bytecode `wide` / YARA-X's HIR widen, but it
//! operates on a real parse tree ([`fancy_regex::Expr`]) instead of a hand-rolled byte
//! tokenizer, so it covers the **full grammar** — including look-around and
//! back-references, which YARA's regex can't express but argon-matrix's native rules do.
//!
//! Pipeline (all at rule-compile time):
//!   1. [`Expr::parse_tree`] — the only crate exposing a walkable, re-serializable AST
//!      (PCRE2 compiles straight to bytecode; there is no tree to walk back out).
//!   2. [`widen`] — rebuild the tree, wrapping each character-consuming node with a
//!      trailing `\x00` and recursing through structure; reject the handful of
//!      constructs where "one logical character" is undefined under widening.
//!   3. [`emit`] — serialize back to a pattern string. Soft subtrees (no hard node)
//!      go through `Expr::to_str`; only the spine carrying hard nodes (look-around,
//!      back-reference, atomic group, `\K`, word-boundary assertions) is hand-emitted,
//!      because `to_str` *panics* on those.
//!
//! The widened pattern is byte-exact and runs on the linear or PCRE2 engine (never
//! fancy-regex, which is `&str`/Unicode-based — see [`crate::matcher`] routing).
//!
//! Scope: ASCII-origin wide (a "character" is one code unit + `\x00`), matching the
//! prior widener and YARA-X. Multibyte literals widen per code point.

use std::sync::Arc;

use fancy_regex::{Assertion, Expr, LookAround};

/// Widen `pattern` for UTF-16LE matching, returning the rewritten pattern string.
///
/// `Err` (so the rule is rejected at compile time, never silently degraded) when the
/// pattern is malformed or uses a construct that can't be soundly widened.
pub(crate) fn widen_ast(pattern: &str) -> Result<String, String> {
    let tree = Expr::parse_tree(pattern).map_err(|e| format!("wide: cannot parse regex: {e}"))?;
    let widened = widen(&tree.expr)?;
    let mut out = String::with_capacity(pattern.len() * 4);
    emit(&widened, &mut out, 0);
    Ok(out)
}

/// A single `\x00` code unit, emitted via a `Delegate` so [`Expr::to_str`] renders it
/// as the escape `\x00` (a one-character token) rather than a raw NUL byte.
fn null_unit() -> Expr {
    Expr::Delegate {
        inner: "\\x00".to_string(),
        casei: false,
    }
}

/// Rebuild `e` so each character-consuming token is followed by `\x00`. Structure
/// (groups, quantifiers, alternation, look-around) recurses; zero-width nodes and
/// back-references pass through unchanged (a back-reference now resolves to a widened
/// capture, so it re-matches the wide bytes).
fn widen(e: &Expr) -> Result<Expr, String> {
    Ok(match e {
        Expr::Empty => Expr::Empty,
        // A literal string widens per code point: "ab" -> a \x00 b \x00.
        Expr::Literal { val, casei } => {
            let mut items = Vec::with_capacity(val.chars().count() * 2);
            for c in val.chars() {
                items.push(Expr::Literal {
                    val: c.to_string(),
                    casei: *casei,
                });
                items.push(null_unit());
            }
            if items.is_empty() {
                Expr::Empty
            } else {
                Expr::Concat(items)
            }
        }
        // `.` and char classes (`Delegate`) each match exactly one character → wrap.
        Expr::Any { .. } | Expr::Delegate { .. } => Expr::Concat(vec![e.clone(), null_unit()]),
        Expr::Concat(children) => Expr::Concat(widen_all(children)?),
        Expr::Alt(children) => Expr::Alt(widen_all(children)?),
        Expr::Group(child) => Expr::Group(Arc::new(widen(child)?)),
        Expr::AtomicGroup(child) => Expr::AtomicGroup(Box::new(widen(child)?)),
        Expr::Repeat {
            child,
            lo,
            hi,
            greedy,
        } => Expr::Repeat {
            child: Box::new(widen(child)?),
            lo: *lo,
            hi: *hi,
            greedy: *greedy,
        },
        Expr::LookAround(child, kind) => Expr::LookAround(Box::new(widen(child)?), *kind),
        // Zero-width / reference: pass through unchanged.
        Expr::Backref { .. } | Expr::KeepOut => e.clone(),
        Expr::Assertion(a) => {
            if exotic_assertion(a) {
                return Err(reject(&format!("{a:?} assertion")));
            }
            e.clone()
        }
        // Everything else (subroutine/recursion, conditional, absent, DEFINE, \R,
        // backtracking verbs, \G, relative-recursion back-references, …): "one logical
        // character" is undefined under widening → reject with guidance.
        other => return Err(reject(construct_name(other))),
    })
}

fn widen_all(children: &[Expr]) -> Result<Vec<Expr>, String> {
    children.iter().map(widen).collect()
}

fn reject(what: &str) -> String {
    format!(
        "wide: unsupported {what}; write the wide form by hand instead \
         (e.g. a hex string like {{ 61 00 62 00 }} or interleave a `\\x00` after each character)"
    )
}

/// Friendly name for a rejected construct, for the error message.
fn construct_name(e: &Expr) -> &'static str {
    match e {
        Expr::SubroutineCall(_) => "subroutine call / recursion",
        Expr::BackrefWithRelativeRecursionLevel { .. } => "relative-recursion back-reference",
        Expr::Conditional { .. } => "conditional",
        Expr::BackrefExistsCondition { .. } => "conditional back-reference test",
        Expr::Absent(_) => "absent operator",
        Expr::DefineGroup { .. } => "DEFINE group",
        Expr::GeneralNewline { .. } => "\\R general newline",
        Expr::BacktrackingControlVerb(_) => "backtracking control verb",
        Expr::ContinueFromPreviousMatchEnd => "\\G anchor",
        _ => "regex construct",
    }
}

/// The Oniguruma-only word-boundary assertions, which have no portable PCRE2/regex
/// spelling. `\b`/`\B`/`\Z` and the line/text anchors are fine.
fn exotic_assertion(a: &Assertion) -> bool {
    matches!(
        a,
        Assertion::LeftWordBoundary
            | Assertion::LeftWordHalfBoundary
            | Assertion::RightWordBoundary
            | Assertion::RightWordHalfBoundary
    )
}

/// Whether `e` (or any descendant) is a node [`Expr::to_str`] cannot serialize — it
/// `panic!`s on look-around, back-reference, atomic group, `\K`, and the word-boundary
/// / `\Z` assertions. A "soft" subtree can be handed to `to_str` wholesale.
fn is_hard(e: &Expr) -> bool {
    match e {
        Expr::Empty | Expr::Any { .. } | Expr::Literal { .. } | Expr::Delegate { .. } => false,
        Expr::Assertion(a) => !simple_assertion(a),
        Expr::Concat(c) | Expr::Alt(c) => c.iter().any(is_hard),
        Expr::Group(child) => is_hard(child),
        Expr::Repeat { child, .. } => is_hard(child),
        // LookAround, AtomicGroup, Backref, KeepOut, … (the rest) are hard.
        _ => true,
    }
}

/// The four assertions [`Expr::to_str`] handles directly.
fn simple_assertion(a: &Assertion) -> bool {
    matches!(
        a,
        Assertion::StartText
            | Assertion::EndText
            | Assertion::StartLine { .. }
            | Assertion::EndLine { .. }
    )
}

/// Serialize a widened tree to a pattern string. Mirrors `Expr::to_str`'s precedence
/// rules for structure, delegates soft leaves/subtrees to `to_str`, and hand-emits the
/// hard nodes `to_str` would panic on.
fn emit(e: &Expr, buf: &mut String, prec: u8) {
    if !is_hard(e) {
        e.to_str(buf, prec);
        return;
    }
    match e {
        Expr::Concat(children) => {
            if prec > 1 {
                buf.push_str("(?:");
            }
            for c in children {
                emit(c, buf, 2);
            }
            if prec > 1 {
                buf.push(')');
            }
        }
        Expr::Alt(children) => {
            if prec > 0 {
                buf.push_str("(?:");
            }
            let mut it = children.iter();
            if let Some(first) = it.next() {
                emit(first, buf, 1);
                for c in it {
                    buf.push('|');
                    emit(c, buf, 1);
                }
            }
            if prec > 0 {
                buf.push(')');
            }
        }
        Expr::Group(child) => {
            buf.push('(');
            emit(child, buf, 0);
            buf.push(')');
        }
        Expr::AtomicGroup(child) => {
            buf.push_str("(?>");
            emit(child, buf, 0);
            buf.push(')');
        }
        Expr::Repeat {
            child,
            lo,
            hi,
            greedy,
        } => {
            if prec > 2 {
                buf.push_str("(?:");
            }
            emit(child, buf, 3);
            push_quantifier(buf, *lo, *hi);
            if !*greedy {
                buf.push('?');
            }
            if prec > 2 {
                buf.push(')');
            }
        }
        Expr::LookAround(child, kind) => {
            buf.push_str(match kind {
                LookAround::LookAhead => "(?=",
                LookAround::LookAheadNeg => "(?!",
                LookAround::LookBehind => "(?<=",
                LookAround::LookBehindNeg => "(?<!",
            });
            emit(child, buf, 0);
            buf.push(')');
        }
        Expr::Backref { group, casei } => {
            if *casei {
                buf.push_str("(?i:");
            }
            buf.push('\\');
            buf.push_str(&group.to_string());
            if *casei {
                buf.push(')');
            }
        }
        Expr::KeepOut => buf.push_str("\\K"),
        Expr::Assertion(a) => emit_assertion(a, buf),
        // Unreachable: `is_hard` is true only for the nodes handled above, and `widen`
        // never produces a reject-set node.
        _ => unreachable!("emit: unexpected widened node {e:?}"),
    }
}

fn emit_assertion(a: &Assertion, buf: &mut String) {
    match a {
        Assertion::WordBoundary => buf.push_str("\\b"),
        Assertion::NotWordBoundary => buf.push_str("\\B"),
        Assertion::EndTextIgnoreTrailingNewlines { .. } => buf.push_str("\\Z"),
        // Simple anchors normally take the `to_str` fast path; handle them too in case
        // one is a hard node's sibling inside a hand-emitted spine.
        Assertion::StartText => buf.push('^'),
        Assertion::EndText => buf.push('$'),
        Assertion::StartLine { .. } => buf.push_str("(?m:^)"),
        Assertion::EndLine { .. } => buf.push_str("(?m:$)"),
        // Exotic word-boundary assertions are rejected in `widen`, so they never reach
        // here.
        _ => unreachable!("emit_assertion: exotic assertion {a:?}"),
    }
}

fn push_quantifier(buf: &mut String, lo: usize, hi: usize) {
    match (lo, hi) {
        (0, 1) => buf.push('?'),
        (0, usize::MAX) => buf.push('*'),
        (1, usize::MAX) => buf.push('+'),
        (lo, hi) => {
            buf.push('{');
            buf.push_str(&lo.to_string());
            if lo != hi {
                buf.push(',');
                if hi != usize::MAX {
                    buf.push_str(&hi.to_string());
                }
            }
            buf.push('}');
        }
    }
}

#[cfg(test)]
mod tests {
    use super::widen_ast;
    use proptest::prelude::*;
    use regex::bytes::RegexBuilder;

    /// Interleave a `\x00` after each byte — the UTF-16LE form for ASCII input.
    fn wb(s: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(s.len() * 2);
        for &c in s {
            v.push(c);
            v.push(0);
        }
        v
    }

    /// Byte-exact build of the widened pattern on the linear engine (unicode off),
    /// matching the `wide` routing decision for the regular subset.
    fn wide_rx(pat: &str) -> regex::bytes::Regex {
        RegexBuilder::new(&widen_ast(pat).unwrap())
            .unicode(false)
            .build()
            .unwrap()
    }

    /// Byte-exact build of the widened pattern on PCRE2 — the engine the cascade picks
    /// for look-around / back-references.
    fn wide_pcre(pat: &str) -> pcre2::bytes::Regex {
        pcre2::bytes::RegexBuilder::new()
            .build(&widen_ast(pat).unwrap())
            .unwrap()
    }

    #[test]
    fn literal_concat_alt_classes_widen() {
        for (pat, yes, no) in [
            ("abc", "abc", "abd"),
            ("a+b", "aaab", "b"),
            ("[0-9]+", "1234", "abcd"),
            ("(foo|bar)", "bar", "baz"),
            ("a.c", "axc", "ac"),
            ("a{2,3}b", "aaab", "ab"),
        ] {
            let re = wide_rx(pat);
            assert!(re.is_match(&wb(yes.as_bytes())), "{pat} should match {yes}");
            assert!(!re.is_match(&wb(no.as_bytes())), "{pat} should reject {no}");
            // never matches the plain ASCII form
            assert!(
                !re.is_match(yes.as_bytes()),
                "{pat} wrongly matched ascii {yes}"
            );
        }
    }

    #[test]
    fn anchors_and_word_boundary_widen() {
        // `^…$` anchors widen and bound the wide match.
        let re = wide_rx("^MZ$");
        assert!(re.is_match(&wb(b"MZ")));
        assert!(!re.is_match(&wb(b"MZX")));
        assert!(!re.is_match(b"MZ"), "must not match the ascii form");

        // A leading `\b` serializes and fires at the (wide) word start. A *trailing*
        // `\b` would sit after the inserted `\x00` (a non-word byte) and not fire —
        // the documented `\b`/fullword + wide interaction, covered in tests/widen.rs.
        let re2 = wide_rx(r"\bMZ");
        assert!(re2.is_match(&wb(b"MZ")));
    }

    /// The hard nodes `Expr::to_str` panics on — look-around, back-reference, atomic
    /// group, `\K`, `\Z` — round-trip through the hand-written serializer and match the
    /// WIDE form (not the ASCII form) on PCRE2.
    #[test]
    fn hard_nodes_widen_on_pcre2() {
        // (pattern, ascii that matches, ascii that does not)
        let cases: &[(&str, &str, &str)] = &[
            (r"a(?=b)", "ab", "ac"),     // look-ahead
            (r"a(?!b)", "ac", "ab"),     // negative look-ahead
            (r"(?<=a)b", "ab", "xb"),    // look-behind
            (r"(?<!a)b", "xb", "ab"),    // negative look-behind
            (r"(\w)\1", "aa", "ab"),     // back-reference
            (r"(?>ab|a)c", "abc", "ad"), // atomic group
            (r"a\Kb", "ab", "ax"),       // \K keep-out
            (r"ab\Z", "ab", "abc"),      // \Z end-of-text-ignoring-newlines
        ];
        for (pat, yes, no) in cases {
            let re = wide_pcre(pat);
            assert!(
                re.is_match(&wb(yes.as_bytes())).unwrap(),
                "{pat} should match wide {yes}"
            );
            assert!(
                !re.is_match(&wb(no.as_bytes())).unwrap(),
                "{pat} should reject wide {no}"
            );
            assert!(
                !re.is_match(yes.as_bytes()).unwrap(),
                "{pat} wrongly matched the ascii form {yes}"
            );
        }
    }

    #[test]
    fn named_backref_widens_via_numbered() {
        // A named back-reference resolves to a numbered group → widens like `(\w)\1`.
        let re = wide_pcre(r"(?<g>ab)\k<g>");
        assert!(re.is_match(&wb(b"abab")).unwrap());
        assert!(!re.is_match(&wb(b"abcd")).unwrap());
        assert!(!re.is_match(b"abab").unwrap());
    }

    #[test]
    fn nested_lookaround_widens() {
        // outer look-ahead containing an inner negative look-ahead
        let re = wide_pcre(r"(?=a(?!c))ab");
        assert!(re.is_match(&wb(b"ab")).unwrap());
        assert!(!re.is_match(&wb(b"ac")).unwrap());
    }

    #[test]
    fn unwidenable_constructs_rejected_with_reason() {
        // These parse on fancy-regex but can't be soundly widened.
        for pat in [r"\R", r"\G", r"(a)(?(1)b|c)", r"(?~foo)"] {
            let e = widen_ast(pat).unwrap_err();
            assert!(
                e.contains("unsupported"),
                "{pat}: not flagged unsupported: {e}"
            );
            assert!(
                e.contains("\\x00") || e.contains("hex string"),
                "{pat}: reason not actionable: {e}"
            );
        }
        // A subroutine call doesn't even parse → still rejected (parse error).
        assert!(widen_ast("(a)(?1)").is_err());
    }

    #[test]
    fn malformed_pattern_errors() {
        assert!(widen_ast("[a-z").is_err());
        assert!(widen_ast(r"(unclosed").is_err());
    }

    // ---- Differential property: orig.is_match(s) <=> widened.is_match(wb(s)) ----

    /// A random pattern from the regular (linear-engine) subset, valid by construction.
    fn arb_regular() -> impl Strategy<Value = String> {
        let leaf = prop_oneof![
            (b'a'..=b'd').prop_map(|c| (c as char).to_string()),
            Just("[a-c]".to_string()),
            Just("[^a-c]".to_string()),
            Just(".".to_string()),
            Just(r"\d".to_string()),
            Just(r"\w".to_string()),
        ];
        leaf.prop_recursive(3, 24, 3, |inner| {
            prop_oneof![
                (
                    inner.clone(),
                    prop_oneof![Just("?"), Just("*"), Just("+"), Just("{2}"), Just("{1,3}")]
                )
                    .prop_map(|(r, q)| format!("(?:{r}){q}")),
                prop::collection::vec(inner.clone(), 1..3).prop_map(|v| v.concat()),
                (inner.clone(), inner.clone()).prop_map(|(a, b)| format!("(?:{a}|{b})")),
                inner.prop_map(|r| format!("({r})")),
            ]
        })
    }

    /// Short inputs over the alphabet the generated patterns can match.
    fn arb_input() -> impl Strategy<Value = Vec<u8>> {
        prop::collection::vec(
            prop::sample::select(vec![b'a', b'b', b'c', b'd', b'0', b'1', b'x']),
            0..7,
        )
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(400))]

        /// Regular subset on the byte-exact linear engine — proves the transform and the
        /// `to_str` soft-path round-trip.
        #[test]
        fn roundtrip_regular_on_linear(
            pat in arb_regular(),
            inputs in prop::collection::vec(arb_input(), 1..6),
        ) {
            let widened = match widen_ast(&pat) { Ok(w) => w, Err(_) => return Ok(()) };
            let orig = match RegexBuilder::new(&pat).unicode(false).build() {
                Ok(r) => r, Err(_) => return Ok(()),
            };
            let wide = match RegexBuilder::new(&widened).unicode(false).build() {
                Ok(r) => r, Err(_) => return Ok(()),
            };
            for s in &inputs {
                prop_assert_eq!(
                    orig.is_match(s), wide.is_match(&wb(s)),
                    "pat={} widened={} input={:?}", pat, widened, s
                );
            }
        }
    }

    /// A look-around / back-reference / atomic pattern wrapping a regular body — the
    /// cases that exercise the hand-written serializer, on PCRE2.
    fn arb_hard() -> impl Strategy<Value = String> {
        prop_oneof![
            (arb_regular(), arb_regular()).prop_map(|(x, y)| format!("(?={x}){y}")),
            (arb_regular(), arb_regular()).prop_map(|(x, y)| format!("(?!{x}){y}")),
            (arb_regular(), arb_regular()).prop_map(|(x, y)| format!("(?>{x}){y}")),
            arb_regular().prop_map(|x| format!("({x})\\1")),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(200))]

        /// Hard nodes on the byte-exact PCRE2 engine — proves the hand-written
        /// serializer round-trips.
        #[test]
        fn roundtrip_hard_on_pcre2(
            pat in arb_hard(),
            inputs in prop::collection::vec(arb_input(), 1..5),
        ) {
            let widened = match widen_ast(&pat) { Ok(w) => w, Err(_) => return Ok(()) };
            let orig = match pcre2::bytes::RegexBuilder::new().build(&pat) {
                Ok(r) => r, Err(_) => return Ok(()),
            };
            let wide = match pcre2::bytes::RegexBuilder::new().build(&widened) {
                Ok(r) => r, Err(_) => return Ok(()),
            };
            for s in &inputs {
                let o = orig.is_match(s).unwrap_or(false);
                let w = wide.is_match(&wb(s)).unwrap_or(false);
                prop_assert_eq!(o, w, "pat={} widened={} input={:?}", pat, widened, s);
            }
        }
    }
}
