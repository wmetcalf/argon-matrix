//! Grouped byte-regex prefilter. The original matcher still evaluates each hit.

use regex_syntax::hir::{Class, Hir, HirKind};
use regex_syntax::utf8::Utf8Sequences;
use std::fmt::Write;
use vectorscan_rs::{BlockDatabase, Flag, Pattern};

const MAX_EXPRESSION: usize = 4_096;
const MAX_EXPANDED_STATES: usize = 4_096;
const MAX_REPEAT: u32 = 255;

/// Compile a portable byte expression whose match is necessary for an exact
/// match. A missing expression leaves the original matcher eligible everywhere.
pub(crate) fn canonical_regex(pattern: &str, pcre: bool) -> Option<String> {
    if pattern.len() > MAX_EXPRESSION {
        return None;
    }
    let normalized;
    let pattern = if pcre {
        normalized = pcre_pattern(pattern)?;
        &normalized
    } else {
        pattern
    };
    let hir = regex_syntax::ParserBuilder::new()
        .unicode(!pcre)
        .utf8(false)
        .nest_limit(64)
        .build()
        .parse(pattern)
        .ok()?;
    // HIR counts assertions as zero width, so this also excludes patterns
    // that become vacuous after assertion removal.
    if hir.properties().minimum_len()? == 0 {
        return None;
    }
    let mut expression = String::new();
    emit(&hir, &mut expression)?;
    Some(expression)
}

/// Accept the shared PCRE2/regex-syntax byte grammar before lowering it to HIR.
/// PCRE2 is constructed with its default byte character tables. Inline
/// options that could change those tables or switch to another grammar are
/// excluded, along with escapes and class syntax that differ between engines.
fn pcre_pattern(mut pattern: &str) -> Option<String> {
    for verb in ["(*LIMIT_MATCH=", "(*LIMIT_DEPTH="] {
        if let Some(setting) = pattern.strip_prefix(verb) {
            let (digits, tail) = setting.split_once(')')?;
            if digits.is_empty() || digits.len() > 10 || !digits.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            digits.parse::<u32>().ok()?;
            pattern = tail;
        }
    }
    if !pattern.is_ascii() {
        return None;
    }

    let mut out = String::with_capacity(pattern.len());
    let mut cursor = 0;
    let mut in_class = false;
    let mut leading_options = true;
    while cursor < pattern.len() {
        let remaining = &pattern.as_bytes()[cursor..];
        let count = match remaining {
            [b'\\', b'x', a, b, ..] if a.is_ascii_hexdigit() && b.is_ascii_hexdigit() => 4,
            // Rust accepts additional assertion names here, while PCRE2 can
            // consume the braced text literally after the boundary.
            [b'\\', b'b' | b'B', b'{', ..] => return None,
            [b'\\', ch, ..]
                if b"afnrtdDsSwW".contains(ch)
                    || br"\.^$*+?{}[]()|-".contains(ch)
                    || (!in_class && b"AzbB".contains(ch)) =>
            {
                2
            }
            [b'\\', ..] => return None,
            [b'[', tail @ ..] if !in_class => {
                if matches!(
                    tail.strip_prefix(b"^").unwrap_or(tail).first(),
                    Some(b']') | None
                ) {
                    return None;
                }
                in_class = true;
                1
            }
            [b'[', ..] => return None,
            [b']', ..] if in_class => {
                in_class = false;
                1
            }
            [b'&', b'&', ..] | [b'-', b'-', ..] | [b'~', b'~', ..] if in_class => return None,
            [b'(', b'*', ..] if !in_class => return None,
            [b'(', b'?', tail @ ..] if !in_class => {
                let flags = tail
                    .iter()
                    .take_while(|b| matches!(b, b'i' | b'm' | b's'))
                    .count();
                match tail.get(flags) {
                    Some(b':') => 3 + flags,
                    Some(b')') if leading_options && flags != 0 => {
                        let end = cursor + 3 + flags;
                        out.push_str(&pattern[cursor..end]);
                        cursor = end;
                        continue;
                    }
                    _ => return None,
                }
            }
            [b'?' | b'+' | b'*', b'+', ..] if !in_class => return None,
            [b'{', ..] if !in_class => {
                let len = pcre_repeat_len(remaining)?;
                if remaining.get(len) == Some(&b'+') {
                    return None;
                }
                len
            }
            [b'}', ..] if !in_class => return None,
            [b'.', ..] if !in_class => {
                // The PCRE2 build can choose its newline convention. Consuming
                // any byte is a superset of every dot mode.
                out.push_str(r"[\x00-\xFF]");
                leading_options = false;
                cursor += 1;
                continue;
            }
            _ => 1,
        };
        leading_options = false;
        out.push_str(&pattern[cursor..cursor + count]);
        cursor += count;
    }
    Some(out)
}

fn byte(out: &mut String, b: u8) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.push_str(r"\x");
    out.push(HEX[(b >> 4) as usize] as char);
    out.push(HEX[(b & 0xF) as usize] as char);
}

fn range(out: &mut String, start: u8, end: u8) {
    byte(out, start);
    if start != end {
        out.push('-');
        byte(out, end);
    }
}

fn class(out: &mut String, ranges: impl ExactSizeIterator<Item = (u8, u8)>) -> Option<usize> {
    if ranges.len() == 0 {
        return None;
    }
    out.push('[');
    for (start, end) in ranges {
        range(out, start, end);
    }
    out.push(']');
    Some(1)
}

fn unicode_class(out: &mut String, class: &regex_syntax::hir::ClassUnicode) -> Option<usize> {
    let mut states = 0;
    out.push_str("(?:");
    for span in class.iter() {
        for sequence in Utf8Sequences::new(span.start(), span.end()) {
            if states != 0 {
                out.push('|');
            }
            for b in sequence.as_slice() {
                if b.start == b.end {
                    byte(out, b.start);
                } else {
                    out.push('[');
                    range(out, b.start, b.end);
                    out.push(']');
                }
                states += 1;
            }
            if out.len() > MAX_EXPRESSION {
                return None;
            }
        }
    }
    out.push(')');
    (states != 0).then_some(states)
}

/// Emit a byte-only regular language. Dropping zero-width conditions and
/// forgetting capture and greediness can only add possible exact match spans.
/// Count repetition expansion as a separate limit from serialized size.
fn emit(hir: &Hir, out: &mut String) -> Option<usize> {
    if hir.properties().maximum_len() == Some(0) {
        return Some(0);
    }
    let states = match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => 0,
        HirKind::Literal(literal) => {
            for &b in literal.0.iter() {
                byte(out, b);
            }
            literal.0.len()
        }
        HirKind::Class(Class::Bytes(c)) => {
            class(out, c.ranges().iter().map(|r| (r.start(), r.end())))?
        }
        HirKind::Class(Class::Unicode(c)) if c.is_ascii() => class(
            out,
            c.ranges().iter().map(|r| (r.start() as u8, r.end() as u8)),
        )?,
        HirKind::Class(Class::Unicode(c)) => unicode_class(out, c)?,
        HirKind::Capture(c) => emit(&c.sub, out)?,
        HirKind::Concat(parts) => {
            let mut sum = 0;
            for part in parts {
                sum += emit(part, out)?;
                if sum > MAX_EXPANDED_STATES {
                    return None;
                }
            }
            sum
        }
        HirKind::Alternation(parts) => {
            out.push_str("(?:");
            let mut sum = 0;
            for (i, part) in parts.iter().enumerate() {
                if i != 0 {
                    out.push('|');
                }
                sum += emit(part, out)?;
                if sum > MAX_EXPANDED_STATES {
                    return None;
                }
            }
            out.push(')');
            sum
        }
        HirKind::Repetition(repetition) => {
            let copies = repetition.max.unwrap_or(repetition.min.saturating_add(1));
            if copies > MAX_REPEAT {
                return None;
            }
            out.push_str("(?:");
            let sub_states = emit(&repetition.sub, out)?;
            match (repetition.min, repetition.max) {
                (0, None) => out.push_str(")*"),
                (1, None) => out.push_str(")+"),
                (0, Some(1)) => out.push_str(")?"),
                (min, Some(max)) if min == max => write!(out, "){{{min}}}").ok()?,
                (min, Some(max)) => write!(out, "){{{min},{max}}}").ok()?,
                (min, None) => write!(out, "){{{min},}}").ok()?,
            }
            sub_states * copies as usize
        }
    };
    (states <= MAX_EXPANDED_STATES && out.len() <= MAX_EXPRESSION).then_some(states)
}

#[derive(Debug)]
pub(crate) struct RegexGate(BlockDatabase);

impl RegexGate {
    pub(crate) fn build(expressions: &[String]) -> Option<Self> {
        if expressions.is_empty() || u32::try_from(expressions.len()).is_err() {
            return None;
        }
        let patterns = expressions
            .iter()
            .enumerate()
            .map(|(id, expression)| {
                Pattern::new(
                    expression.as_bytes().to_vec(),
                    Flag::SINGLEMATCH,
                    Some(id as u32),
                )
            })
            .collect();
        BlockDatabase::new(patterns).ok().map(Self)
    }

    /// A failure may follow partial results. Callers must ignore all misses
    /// when this returns false.
    pub(crate) fn scan_buffers(&self, buffers: &[&[u8]], hit: &mut dyn FnMut(usize)) -> bool {
        crate::mpm::try_vectorscan(&self.0, buffers, &mut |id| {
            hit(id);
            true
        })
    }
}

fn pcre_repeat_len(pattern: &[u8]) -> Option<usize> {
    let tail = pattern.strip_prefix(b"{")?;
    let end = tail.iter().position(|&byte| byte == b'}')?;
    let body = &tail[..end];
    let min_end = body
        .iter()
        .position(|&byte| !byte.is_ascii_digit())
        .unwrap_or(body.len());
    if min_end == 0 {
        return None;
    }
    match &body[min_end..] {
        [] => Some(end + 2),
        [b',', max @ ..] if max.iter().all(u8::is_ascii_digit) => Some(end + 2),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compile(patterns: &[&str], pcre: bool) -> RegexGate {
        let expressions: Vec<_> = patterns
            .iter()
            .map(|pattern| canonical_regex(pattern, pcre).expect(pattern))
            .collect();
        RegexGate::build(&expressions).expect("portable expressions compile")
    }

    fn hits(gate: &RegexGate, buffers: &[&[u8]]) -> Vec<usize> {
        let mut hits = Vec::new();
        assert!(gate.scan_buffers(buffers, &mut |id| hits.push(id)));
        hits.sort_unstable();
        hits
    }

    #[test]
    fn block_scan_preserves_pattern_ids_and_buffer_boundaries() {
        let gate = compile(
            &[r"[A-Z]{2}[0-9]{2}", r"[x-z]{3}", r"[A-Z]{2}[0-9]{2}"],
            false,
        );
        assert_eq!(hits(&gate, &[b"AB12 CD34", b"xyz"]), [0, 1, 2]);
        assert!(hits(&gate, &[b"AB", b"12"]).is_empty());
    }

    #[test]
    fn linear_gate_preserves_raw_and_unicode_byte_matches() {
        let patterns = [
            r"(?-u)(?:\x80-\x00|\xFF\x00){2}",
            r"(?-u)[\x80-\xFF]\x00[\x00-\x7F]\x00",
            r"(?i:[Kk][Ω-ω])",
            r".{2}",
            r"(?-u)[^\x00-\x7f]{2}",
        ];
        let gate = compile(&patterns, false);
        let exact: Vec<_> = patterns
            .iter()
            .map(|p| regex::bytes::Regex::new(p).unwrap())
            .collect();
        for buffer in [
            &b""[..],
            b"\x80-\x00\xff\x00",
            b"\x89\x00a\x00",
            b"\x89a\x00",
            b"\xff\x80",
            b"\n\n",
            "Kω".as_bytes(),
            "🙂ë".as_bytes(),
            "α".as_bytes(),
        ] {
            let expected: Vec<_> = exact
                .iter()
                .enumerate()
                .filter_map(|(id, r)| r.is_match(buffer).then_some(id))
                .collect();
            assert_eq!(hits(&gate, &[buffer]), expected, "{buffer:?}");
        }
    }

    #[test]
    fn assertion_projection_keeps_all_possible_matches() {
        let pattern = r"\b(?:\A|^)[A-Z]{3}\z";
        let gate = compile(&[pattern], false);
        for buffer in [&b"ABC"[..], b"prefix ABC!", b"ABC\xFF"] {
            assert_eq!(hits(&gate, &[buffer]), [0]);
        }
        assert!(hits(&gate, &[b"ab-"]).is_empty());
    }

    #[test]
    #[cfg(not(no_pcre2))]
    fn pcre_byte_subset_covers_exact_matches() {
        let patterns = [
            r"(*LIMIT_MATCH=1000000)(*LIMIT_DEPTH=1000000)\A[0-9]{2,4}[A-F]\z",
            r"(?i)\b[a-z]{3}(?:\d|\s)",
            r"(?i:[a-z])(?s:.)[\x80-\xff]\x00",
            r"[^X][\w\d\s]\x80",
            r"\x90\x00[\xFA-\xff]\x00",
        ];
        let gate = compile(&patterns, true);
        let exact: Vec<_> = patterns
            .iter()
            .map(|p| pcre2::bytes::Regex::new(p).unwrap())
            .collect();
        for buffer in [
            &b"12A"[..],
            b"\xff ABc1",
            b"ABC\x0b",
            b"A\n\xfe\x00",
            b"!_\x80",
            b"\x90\x00\xfe\x00",
            b"no match",
        ] {
            let hits = hits(&gate, &[buffer]);
            for (id, regex) in exact.iter().enumerate() {
                if regex.is_match(buffer).unwrap() {
                    assert!(hits.contains(&id), "{} on {buffer:?}", patterns[id]);
                }
            }
        }
        assert!(hits(&gate, &[b"no match"]).is_empty());
    }

    #[test]
    fn incompatible_or_empty_expressions_fall_back() {
        for pattern in [
            r"(?=air)[a-z]{3}",
            r"([a-z])\1",
            r"[\v]a",
            r"(*UTF)\w{3}",
            r"(*CRLF)..b",
            r"(*LIMIT_MATCH=4294967296)[a-z]{3}",
            r"(*LIMIT_MATCH=12)(*LIMIT_MATCH=25)[a-z]{3}",
            r"[a&&b]",
            r"[a--b]",
            r"[a~~b]",
            r"[[:digit:]]{3}",
            r"[]ab]",
            r"(?x)a b",
            r"a(?i)b",
            r"[a-z]++",
            r"ab\b{start}cd",
            r"ab\b{end-half}cd",
            r"a{ 2 }",
            r"a{,2}",
            r"\x{80}",
            r"\123",
        ] {
            assert!(canonical_regex(pattern, true).is_none(), "{pattern:?}");
        }
        for pattern in [r"\b", "[A-Z]*", r"[a&&b]", "(?:[ab]{200}){200}"] {
            assert!(canonical_regex(pattern, false).is_none(), "{pattern:?}");
        }
        assert!(RegexGate::build(&[]).is_none());
        assert!(RegexGate::build(&["[".to_string()]).is_none());
    }
}
