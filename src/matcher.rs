//! Per-value matchers. A matcher answers "does this value match?" and, when it
//! can, contributes literal *atoms* to the MPM prefilter.
//!
//! Implemented: `Content` (literal, nocase, + `ascii`/`wide`/`xor` modifiers),
//! `ContentChain` (Suricata-style ordered/relative matching —
//! offset/depth/distance/within + `byte_jump` cursor steps — via the memmem SPM
//! after the MPM prefilter),
//! `Regex` (linear `regex` → fancy-regex → PCRE2 cascade with a per-rule engine
//! override, and atom extraction where the selected dialect provides a sound
//! raw-byte proof), `Hex` (YARA-style hex strings: fixed bytes, `??`/nibble
//! wildcards, bounded `[n-m]` jumps → a byte-mode linear regex; longest fixed-run
//! atom), `ByteTest`/`IsDataAt` (Suricata byte ops), `Balanced`
//! (Lua `%b` / tag-pair extraction with a recursive sub-matcher), `Compare`,
//! `Exists`, and `Hamming` (perceptual image-hash distance via rosetta-squint,
//! prefiltered by a BK-tree).
//! Regex named groups become `cap:<name>` derived buffers (see
//! [`Matcher::produced_captures`]/[`Matcher::collect_captures`]) that downstream
//! predicates match inside, evaluated in the scanner's topological order.
//! Roadmap: base64 content modifier.

use std::borrow::Cow;
use std::cell::Cell;

use crate::config::Pcre2Config;
use crate::model::Value;

#[derive(Clone, Copy, Default)]
pub(crate) struct MatcherDiagnostics {
    pub regex_errors: usize,
    pub balanced_extracts_capped: usize,
}

thread_local! {
    static MATCHER_DIAGNOSTICS: Cell<Option<MatcherDiagnostics>> = const { Cell::new(None) };
}

pub(crate) fn with_matcher_diagnostics<T>(scan: impl FnOnce() -> T) -> (T, MatcherDiagnostics) {
    struct Restore(Option<MatcherDiagnostics>);
    impl Drop for Restore {
        fn drop(&mut self) {
            MATCHER_DIAGNOSTICS.with(|counts| counts.set(self.0));
        }
    }

    let _restore =
        Restore(MATCHER_DIAGNOSTICS.with(|c| c.replace(Some(MatcherDiagnostics::default()))));
    let value = scan();
    let counts = MATCHER_DIAGNOSTICS.with(Cell::get).unwrap_or_default();
    (value, counts)
}

fn record_matcher_issue(counter: impl FnOnce(&mut MatcherDiagnostics) -> &mut usize) {
    MATCHER_DIAGNOSTICS.with(|counts| {
        if let Some(mut current) = counts.get() {
            let count = counter(&mut current);
            *count = count.saturating_add(1);
            counts.set(Some(current));
        }
    });
}

fn regex_result<T, E>(result: Result<T, E>) -> Option<T> {
    result
        .inspect_err(|_| record_matcher_issue(|counts| &mut counts.regex_errors))
        .ok()
}

/// Comparison operator for [`Matcher::Compare`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpOp {
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
}

/// Right-hand side of a comparison.
#[derive(Debug, Clone, PartialEq)]
pub enum CmpVal {
    Int(i64),
    Float(f64),
    Str(String),
    Bool(bool),
}

/// Endianness for [`Matcher::ByteTest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Endian {
    #[default]
    Big,
    Little,
}

/// Operator for [`Matcher::ByteTest`] (Suricata `byte_test`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteOp {
    Lt,
    Le,
    Gt,
    Ge,
    Eq,
    Ne,
    /// Bitwise AND — matches when `(extracted & value) != 0`.
    BitAnd,
}

/// How to pick the regex backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RegexPref {
    /// Cascade: linear -> fancy-regex -> PCRE2 (the default).
    #[default]
    Auto,
    /// Require the linear, ReDoS-safe engine (error if the pattern needs more).
    Linear,
    /// Require fancy-regex (pure Rust: lookaround + backreferences).
    Fancy,
    /// Require PCRE2-JIT (full PCRE; needs the `pcre2` feature). Use when you
    /// need guaranteed PCRE2 semantics rather than fancy-regex's subset.
    Pcre,
}

/// The regex backend chosen per pattern. Tier 1 is the linear, ReDoS-safe engine
/// (`regex` crate, with atom extraction); patterns it rejects cascade to
/// fancy-regex (pure Rust: lookaround + backreferences) and then to PCRE2-JIT
/// (full PCRE, under the `pcre2` feature). fancy-regex is **not** 100%
/// PCRE2-compatible, so PCRE2 is both the deepest fallback and the way to force
/// exact PCRE semantics (`RegexPref::Pcre`).
#[derive(Debug, Clone)]
pub enum RegexEngine {
    Linear(regex::bytes::Regex),
    Fancy(std::sync::Arc<fancy_regex::Regex>),
    /// Not available on wasm targets (PCRE2 is C; `wasm32-unknown-unknown` has no C
    /// toolchain) — rules needing PCRE2 fail closed at compile time there.
    #[cfg(not(no_pcre2))]
    Pcre(std::sync::Arc<pcre2::bytes::Regex>),
}

impl RegexEngine {
    /// Whether this pattern is running on the safe linear engine.
    pub fn is_linear(&self) -> bool {
        matches!(self, RegexEngine::Linear(_))
    }

    fn is_match(&self, v: &Value) -> bool {
        match self {
            RegexEngine::Linear(re) => v.as_bytes().is_some_and(|b| re.is_match(b)),
            RegexEngine::Fancy(re) => {
                fancy_text(v).is_some_and(|s| regex_result(re.is_match(s.as_ref())).unwrap_or(false))
            }
            #[cfg(not(no_pcre2))]
            RegexEngine::Pcre(re) => v
                .as_bytes()
                .is_some_and(|b| regex_result(re.is_match(b)).unwrap_or(false)),
        }
    }

    /// Number of non-overlapping matches in `v` (for `#pred` occurrence counts).
    fn count(&self, v: &Value) -> usize {
        match self {
            RegexEngine::Linear(re) => v.as_bytes().map_or(0, |b| re.find_iter(b).count()),
            RegexEngine::Fancy(re) => {
                fancy_text(v).map_or(0, |s| re.find_iter(s.as_ref()).map_while(regex_result).count())
            }
            #[cfg(not(no_pcre2))]
            RegexEngine::Pcre(re) => v
                .as_bytes()
                .map_or(0, |b| re.find_iter(b).map_while(regex_result).count()),
        }
    }

    /// Match spans `(offset, length)` of every match in `v` (for `@`/`!`/`at`).
    fn spans(&self, v: &Value) -> Vec<(usize, usize)> {
        match self {
            RegexEngine::Linear(re) => v.as_bytes().map_or(Vec::new(), |b| {
                re.find_iter(b).map(|m| (m.start(), m.len())).collect()
            }),
            RegexEngine::Fancy(re) => fancy_spans(re, v),
            #[cfg(not(no_pcre2))]
            RegexEngine::Pcre(re) => v.as_bytes().map_or(Vec::new(), |b| {
                re.find_iter(b)
                    .map_while(regex_result)
                    .map(|m| (m.start(), m.end() - m.start()))
                    .collect()
            }),
        }
    }

    /// The named capture-group names this pattern declares (for `cap:<name>`
    /// derived buffers). Works across all three engines.
    fn capture_group_names(&self) -> Vec<String> {
        match self {
            RegexEngine::Linear(re) => re
                .capture_names()
                .flatten()
                .map(|s| s.to_string())
                .collect(),
            RegexEngine::Fancy(re) => re
                .capture_names()
                .flatten()
                .map(|s| s.to_string())
                .collect(),
            #[cfg(not(no_pcre2))]
            RegexEngine::Pcre(re) => re
                .capture_names()
                .iter()
                .flatten()
                .map(|s| s.to_string())
                .collect(),
        }
    }

    /// Extract each requested group across all matches. Linear and PCRE2 captures
    /// preserve source bytes. Fancy captures contain UTF-8 bytes from the same
    /// lossy text view used for matching, including any replacement characters.
    fn collect_captures(&self, v: &Value, names: &[String], out: &mut Vec<(String, Vec<u8>)>) {
        if names.is_empty() {
            return;
        }
        match self {
            RegexEngine::Linear(re) => {
                if let Some(b) = v.as_bytes() {
                    for caps in re.captures_iter(b) {
                        for n in names {
                            if let Some(m) = caps.name(n) {
                                out.push((n.clone(), m.as_bytes().to_vec()));
                            }
                        }
                    }
                }
            }
            RegexEngine::Fancy(re) => {
                if let Some(s) = fancy_text(v) {
                    for caps in re.captures_iter(s.as_ref()).map_while(regex_result) {
                        for n in names {
                            if let Some(m) = caps.name(n) {
                                out.push((n.clone(), m.as_str().as_bytes().to_vec()));
                            }
                        }
                    }
                }
            }
            #[cfg(not(no_pcre2))]
            RegexEngine::Pcre(re) => {
                if let Some(b) = v.as_bytes() {
                    for caps in re.captures_iter(b).map_while(regex_result) {
                        for n in names {
                            if let Some(m) = caps.name(n) {
                                out.push((n.clone(), m.as_bytes().to_vec()));
                            }
                        }
                    }
                }
            }
        }
    }
}

fn fancy_text(v: &Value) -> Option<Cow<'_, str>> {
    v.as_str()
        .map(Cow::Borrowed)
        .or_else(|| v.as_bytes().map(String::from_utf8_lossy))
}

fn fancy_spans(re: &fancy_regex::Regex, v: &Value) -> Vec<(usize, usize)> {
    let (Some(text), Some(bytes)) = (fancy_text(v), v.as_bytes()) else {
        return Vec::new();
    };
    let matches = re.find_iter(text.as_ref()).map_while(regex_result);
    if matches!(text, Cow::Borrowed(_)) {
        return matches.map(|m| (m.start(), m.end() - m.start())).collect();
    }

    // from_utf8_lossy emits one U+FFFD per invalid UTF-8 chunk. Endpoints are
    // UTF-8 boundaries, so they cannot land inside the replacement. A match
    // reported from a lookaround may move backward, so map endpoints separately.
    let rewrites: Vec<_> = bytes
        .utf8_chunks()
        .scan((0, 0), |(source_end, expansion), chunk| {
            let invalid = chunk.invalid().len();
            *source_end += chunk.valid().len() + invalid;
            if invalid == 0 {
                Some(None)
            } else {
                *expansion += char::REPLACEMENT_CHARACTER.len_utf8() - invalid;
                Some(Some((*source_end + *expansion, *expansion)))
            }
        })
        .flatten()
        .collect();
    let source_offset = |offset| {
        let completed = rewrites.partition_point(|&(end, _)| end <= offset);
        let expansion = completed
            .checked_sub(1)
            .map_or(0, |index| rewrites[index].1);
        offset - expansion
    };

    matches
        .map(|m| {
            let start = source_offset(m.start());
            (start, source_offset(m.end()) - start)
        })
        .collect()
}

/// True if `pattern` contains a `\xNN` byte escape (an unescaped `\x`), which
/// implies byte rather than Unicode-codepoint semantics.
fn needs_byte_mode(pattern: &str) -> bool {
    let b = pattern.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' {
            if b.get(i + 1) == Some(&b'x') {
                return true;
            }
            i += 2; // skip the escaped char (so `\\x` is a literal backslash + x)
        } else {
            i += 1;
        }
    }
    false
}

/// Prepend an inline `(?-u)` (disable Unicode → byte-wise matching) when the
/// pattern carries byte escapes and isn't already byte-mode. No-op otherwise, so
/// ordinary (ASCII/Unicode) patterns are unchanged.
fn byte_mode_pattern(pattern: &str) -> String {
    if needs_byte_mode(pattern) && !pattern.starts_with("(?-u") {
        format!("(?-u){pattern}")
    } else {
        pattern.to_string()
    }
}

pub(crate) fn build_linear(pattern: &str) -> Result<RegexEngine, String> {
    regex::bytes::Regex::new(pattern)
        .map(RegexEngine::Linear)
        .map_err(|e| format!("regex {pattern:?} not valid for the linear engine: {e}"))
}

/// Deliberate backtracking bound for the fancy-regex fallback (a step budget, not a
/// timeout). Untrusted patterns/inputs that would catastrophically backtrack (ReDoS)
/// hit this and return an Err, which the engine treats as a no-match (see the
/// `.unwrap_or(false)` / `filter_map(Result::ok)` in `RegexEngine`) — bounded, never
/// a hang. The safe linear engine has no backtracking; this only applies to patterns
/// the cascade pushes to fancy-regex (look-around/back-references).
pub const REGEX_BACKTRACK_LIMIT: usize = 1_000_000;

fn build_fancy(pattern: &str) -> Result<RegexEngine, String> {
    // fancy-regex is &str/Unicode-based; the `(?-u)` byte-mode prefix is the regex
    // crate's syntax, so strip it (a byte pattern would be running on Linear/PCRE2
    // anyway — fancy is only reached when those reject the pattern).
    let pattern = pattern.strip_prefix("(?-u)").unwrap_or(pattern);
    fancy_regex::RegexBuilder::new(pattern)
        .backtrack_limit(REGEX_BACKTRACK_LIMIT)
        .build()
        .map(|re| RegexEngine::Fancy(std::sync::Arc::new(re)))
        .map_err(|e| format!("regex {pattern:?} not valid for fancy-regex: {e}"))
}

#[cfg(not(no_pcre2))]
pub(crate) fn build_pcre(pattern: &str, pcre2: Pcre2Config) -> Result<RegexEngine, String> {
    // `pcre2::bytes` is byte-oriented by default (`\xNN` is a byte, `.` a byte),
    // so the regex-crate `(?-u)` byte-mode prefix is unnecessary and not valid
    // PCRE2 syntax — strip it.
    let pattern = pattern.strip_prefix("(?-u)").unwrap_or(pattern);
    // Bound catastrophic backtracking with leading global verbs (the pcre2 crate
    // exposes no match/depth-limit setter). An exceeded limit returns an error at
    // match time, which `RegexEngine::Pcre` maps to no-match — fail-safe, like the
    // fancy-regex backtrack budget. Verbs must precede all pattern content.
    let mut prefix = String::new();
    if let Some(m) = pcre2.match_limit {
        prefix.push_str(&format!("(*LIMIT_MATCH={m})"));
    }
    if let Some(d) = pcre2.depth_limit {
        prefix.push_str(&format!("(*LIMIT_DEPTH={d})"));
    }
    let limited;
    let pattern: &str = if prefix.is_empty() {
        pattern
    } else {
        limited = format!("{prefix}{pattern}");
        &limited
    };
    // Honour the configured JIT stack size, and try JIT first (falling back to
    // the non-JIT interpreter if JIT is unavailable or can't compile this
    // pattern). A genuinely invalid pattern still errors via the interpreter.
    let build = |jit: bool| {
        let mut b = pcre2::bytes::RegexBuilder::new();
        b.max_jit_stack_size(pcre2.jit_stack_size);
        if jit {
            b.jit(true);
        }
        b.build(pattern)
    };
    let re = if pcre2.jit {
        match build(true) {
            Ok(re) => re,
            Err(_) => {
                build(false).map_err(|e| format!("regex {pattern:?} not valid for PCRE2: {e}"))?
            }
        }
    } else {
        build(false).map_err(|e| format!("regex {pattern:?} not valid for PCRE2: {e}"))?
    };
    Ok(RegexEngine::Pcre(std::sync::Arc::new(re)))
}

/// PCRE2 is C compiled by the `cc` crate — unavailable on bare wasm
/// (`wasm32-unknown-unknown`: no C toolchain/libc). WASI builds DO have PCRE2. Rules
/// that need the PCRE2 tier (`engine:"pcre2"`, or `wide` + look-around/back-reference)
/// FAIL CLOSED at rule-compile time on bare wasm rather than silently degrading to a
/// non-byte-exact engine.
#[cfg(no_pcre2)]
pub(crate) fn build_pcre(pattern: &str, _pcre2: Pcre2Config) -> Result<RegexEngine, String> {
    Err(format!(
        "regex {pattern:?} requires PCRE2, which is unavailable on bare wasm \
         (wasm32-unknown-unknown); use a WASI build for the PCRE2 tier"
    ))
}

/// Build the regex backend under a preference; `Auto` cascades
/// linear -> fancy-regex -> PCRE2.
///
/// `wide` patterns must match raw bytes (incl. the inserted `\x00`). fancy-regex is
/// `&str`/Unicode-based (it runs over a lossy UTF-8 view of the haystack), so it is
/// **excluded** for them: `Auto` then cascades linear -> PCRE2, and an explicit
/// `RegexPref::Fancy` is an error.
fn build_regex_engine(
    pattern: &str,
    pref: RegexPref,
    pcre2: Pcre2Config,
    wide: bool,
) -> Result<RegexEngine, String> {
    if wide && matches!(pref, RegexPref::Fancy) {
        return Err(format!(
            "regex {pattern:?}: the fancy engine is not byte-exact and cannot run a \
             `wide` pattern; use the linear or pcre2 engine"
        ));
    }
    match pref {
        RegexPref::Linear => build_linear(pattern),
        RegexPref::Fancy => build_fancy(pattern),
        RegexPref::Pcre => build_pcre(pattern, pcre2),
        RegexPref::Auto => {
            if let Ok(e) = build_linear(pattern) {
                return Ok(e);
            }
            if wide {
                // Skip fancy (not byte-exact); go straight to the byte-exact PCRE2.
                return build_pcre(pattern, pcre2);
            }
            match build_fancy(pattern) {
                Ok(e) => Ok(e),
                Err(fancy_err) => build_pcre(pattern, pcre2)
                    .map_err(|pcre_err| format!("{fancy_err}; {pcre_err}")),
            }
        }
    }
}

/// One literal step in a [`Matcher::ContentChain`] — a literal plus optional
/// positional constraints. `offset`/`depth` are absolute (from the buffer start;
/// used on the first step); `distance`/`within` are relative to the END of the
/// previous step's match / the current cursor (Suricata semantics).
#[derive(Debug, Clone, Default)]
pub struct ContentStep {
    pub needle: Vec<u8>,
    pub nocase: bool,
    pub offset: Option<usize>,
    pub depth: Option<usize>,
    pub distance: Option<i64>,
    pub within: Option<usize>,
}

/// Where a [`ByteJump`] computes the new cursor from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum JumpFrom {
    /// Default Suricata behaviour: the byte just past the read field, plus the
    /// computed value.
    #[default]
    Field,
    /// From the start of the buffer.
    Beginning,
    /// From the end of the buffer (value is typically negative).
    End,
}

/// Suricata `byte_jump` as a content-chain step: read `num_bytes` at `offset`
/// (relative to the cursor when `relative`, else absolute), interpret as an
/// integer (`endian`), apply `* multiplier + post_offset`, round the result up
/// to a multiple of `align` (when `align > 1`), then move the cursor per `from`.
/// Subsequent chain steps anchor off the moved cursor.
#[derive(Debug, Clone)]
pub struct ByteJump {
    pub num_bytes: usize,
    pub offset: i64,
    pub relative: bool,
    pub endian: Endian,
    pub multiplier: i64,
    pub post_offset: i64,
    pub align: usize,
    pub from: JumpFrom,
}

/// A step in a [`Matcher::ContentChain`]: either a literal to find or a
/// `byte_jump` that repositions the shared cursor.
#[derive(Debug, Clone)]
pub enum ChainStep {
    Content(ContentStep),
    ByteJump(ByteJump),
}

/// Modifiers for [`Matcher::content_modified`] — YARA-style `ascii`/`wide`/`xor`
/// (+ `nocase`) and `base64`/`base64wide`.
#[derive(Debug, Clone, Default)]
pub struct ContentMods {
    pub nocase: bool,
    pub ascii: bool,
    pub wide: bool,
    /// Inclusive xor key range; `Some((k, k))` = single key.
    pub xor: Option<(u8, u8)>,
    /// Search for the needle's base64 encoding (all three byte alignments).
    pub base64: bool,
    /// Search for the base64 encoding of the wide (UTF-16LE) needle.
    pub base64wide: bool,
    /// Custom 64-byte base64 alphabet (YARA `base64("ALPHABET")`); `None` = the
    /// standard `A-Za-z0-9+/`. Applies to both `base64` and `base64wide`.
    pub base64_alphabet: Option<[u8; 64]>,
    /// Require each match to be bounded by a non-word byte on both sides (YARA
    /// `fullword`). A Stage-2 refinement; the atom is unchanged.
    pub fullword: bool,
}

impl ContentMods {
    /// Expand a base needle into the byte-forms to search for, each tagged with
    /// whether it has WIDE stride (UTF-16LE: one logical char = 2 bytes) so the
    /// `fullword` boundary check looks back 2 bytes, not 1. Only the plain `wide`
    /// form is wide-stride: base64 forms are encoded text (byte stride), and an
    /// xor'd wide form has its `\x00` interleave corrupted by the key (byte stride).
    /// Compile the byte-forms into [`ContentVariant`]s, each carrying a reusable
    /// `memmem::Finder` (and a lowercased finder when `nocase`) built ONCE here at
    /// rule-compile time rather than per scan.
    fn variants(&self, needle: &[u8]) -> Vec<ContentVariant> {
        self.variant_bytes(needle)
            .into_iter()
            .map(|(bytes, wide)| ContentVariant::new(bytes, wide, self.nocase))
            .collect()
    }

    fn variant_bytes(&self, needle: &[u8]) -> Vec<(Vec<u8>, bool)> {
        // base64 takes over: search the encoded forms, never the raw bytes
        // (YARA disallows combining base64 with nocase/xor; we just ignore them).
        if self.base64 || self.base64wide {
            const STD: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let alpha = self.base64_alphabet.as_ref().unwrap_or(STD);
            let mut out: Vec<(Vec<u8>, bool)> = Vec::new();
            if self.base64 {
                out.extend(
                    base64_alignments(needle, alpha)
                        .into_iter()
                        .map(|v| (v, false)),
                );
            }
            if self.base64wide {
                out.extend(
                    base64_alignments(&widen(needle), alpha)
                        .into_iter()
                        .map(|v| (v, false)),
                );
            }
            return out;
        }
        // ascii form is included unless `wide` is set without `ascii` (YARA rule).
        let mut bases: Vec<(Vec<u8>, bool)> = Vec::new();
        if self.ascii || !self.wide {
            bases.push((needle.to_vec(), false));
        }
        if self.wide {
            bases.push((widen(needle), true));
        }
        if bases.is_empty() {
            bases.push((needle.to_vec(), false));
        }
        match self.xor {
            Some((lo, hi)) => {
                let mut out = Vec::new();
                for (base, _wide) in &bases {
                    for k in lo..=hi {
                        // xor corrupts the wide `\x00` interleave → byte stride.
                        out.push((base.iter().map(|b| b ^ k).collect(), false));
                    }
                }
                out
            }
            None => bases,
        }
    }
}

/// Cap on an open-ended or oversized hex jump (`[n-]`) — bounds the compiled
/// automaton and worst-case match work.
pub const HEX_JUMP_CAP: usize = 1024;

/// One token of a parsed hex string.
#[derive(Debug, Clone)]
enum HexToken {
    /// A byte class: match `b` where `(b & mask) == val`. `0xFF` mask = a fixed
    /// byte; `0x00` = `??`; `0x0F`/`0xF0` = a nibble wildcard.
    Class { mask: u8, val: u8 },
    /// A jump of `min..=max` arbitrary bytes (`[n-m]`/`[n-]`/`[n]`).
    Jump { min: usize, max: usize },
    /// A YARA alternation `( a | b | ... )` — each branch is a full hex
    /// sub-sequence (may itself contain jumps, wildcards, and nested alternations).
    Alt(Vec<Vec<HexToken>>),
}

/// One nibble char: `Some(None)` = `?` wildcard, `Some(Some(v))` = hex digit,
/// `None` = invalid.
fn hex_nib(c: u8) -> Option<Option<u8>> {
    match c {
        b'?' => Some(None),
        b'0'..=b'9' => Some(Some(c - b'0')),
        b'a'..=b'f' => Some(Some(c - b'a' + 10)),
        b'A'..=b'F' => Some(Some(c - b'A' + 10)),
        _ => None,
    }
}

/// Build a byte-class token from two adjacent nibble characters.
fn hex_byte_token(c1: u8, c2: u8) -> Result<HexToken, String> {
    let hi = hex_nib(c1).ok_or_else(|| format!("hex: invalid char {:?}", c1 as char))?;
    let lo = hex_nib(c2).ok_or_else(|| format!("hex: invalid char {:?}", c2 as char))?;
    Ok(match (hi, lo) {
        (None, None) => HexToken::Class {
            mask: 0x00,
            val: 0x00,
        },
        (None, Some(l)) => HexToken::Class { mask: 0x0F, val: l },
        (Some(h), None) => HexToken::Class {
            mask: 0xF0,
            val: h << 4,
        },
        (Some(h), Some(l)) => HexToken::Class {
            mask: 0xFF,
            val: (h << 4) | l,
        },
    })
}

/// Max alternation nesting in a hex string — bounds parser recursion (and the
/// regex it builds) against pathological `(((…)))` nesting. Far above any real
/// rule (deepest observed in a CAPE corpus is 3); matches the DSL condition cap
/// for one consistent nesting limit across the engine.
const HEX_MAX_DEPTH: usize = 64;

/// Parse a YARA-style hex string into tokens. Bytes are two adjacent nibble
/// characters (hex digit or `?`); jumps are `[..]`; alternations are `( a | b )`
/// whose branches are themselves full hex sub-sequences (may contain jumps,
/// wildcards, and nested alternations); whitespace separates tokens.
fn parse_hex(spec: &str) -> Result<Vec<HexToken>, String> {
    let b = spec.as_bytes();
    let mut i = 0;
    let toks = parse_hex_seq(b, &mut i, 0)?;
    // A leftover at the top level is an unmatched ')' or stray '|'.
    if i < b.len() {
        return Err(format!("hex: unexpected '{}'", b[i] as char));
    }
    if toks.is_empty() {
        return Err("hex: empty pattern".into());
    }
    if matches!(toks.first(), Some(HexToken::Jump { .. }))
        || matches!(toks.last(), Some(HexToken::Jump { .. }))
    {
        return Err("hex: pattern must not start or end with a jump".into());
    }
    Ok(toks)
}

/// Parse a hex token sequence from `b` starting at `*i`, stopping (without
/// consuming) at end-of-input or a branch delimiter (`|` / `)`). Alternation
/// branches recurse through here, so a branch is a full sub-sequence — jumps,
/// wildcards, and nested `( a | b )` are all allowed. `depth` bounds nesting.
fn parse_hex_seq(b: &[u8], i: &mut usize, depth: usize) -> Result<Vec<HexToken>, String> {
    if depth > HEX_MAX_DEPTH {
        return Err("hex: alternation nested too deeply".into());
    }
    let mut toks = Vec::new();
    while *i < b.len() {
        let c = b[*i];
        if c.is_ascii_whitespace() {
            *i += 1;
            continue;
        }
        match c {
            // End of this sequence/branch — the caller consumes the delimiter.
            b'|' | b')' => break,
            b'[' => {
                let rest = &b[*i + 1..];
                let end = rest
                    .iter()
                    .position(|&x| x == b']')
                    .ok_or_else(|| "hex: unterminated jump '['".to_string())?;
                let inner =
                    std::str::from_utf8(&rest[..end]).map_err(|_| "hex: bad jump".to_string())?;
                toks.push(parse_jump(inner.trim())?);
                *i += end + 2; // past "[ … ]"
            }
            b'(' => {
                *i += 1; // consume '('
                let mut branches = Vec::new();
                loop {
                    let branch = parse_hex_seq(b, i, depth + 1)?;
                    if branch.is_empty() {
                        return Err("hex: empty alternation branch".into());
                    }
                    branches.push(branch);
                    match b.get(*i) {
                        Some(b'|') => *i += 1, // next branch
                        Some(b')') => {
                            *i += 1;
                            break;
                        }
                        _ => return Err("hex: unterminated alternation '('".into()),
                    }
                }
                toks.push(HexToken::Alt(branches));
            }
            // a byte = two adjacent nibble characters.
            _ => {
                let c2 = *b
                    .get(*i + 1)
                    .ok_or_else(|| "hex: dangling nibble".to_string())?;
                toks.push(hex_byte_token(c, c2)?);
                *i += 2;
            }
        }
    }
    Ok(toks)
}

/// Parse the inside of a `[..]` jump (`n` / `n-m` / `n-` / `-m` / `-`), capped.
fn parse_jump(s: &str) -> Result<HexToken, String> {
    let num = |x: &str| -> Result<usize, String> {
        x.trim()
            .parse::<usize>()
            .map_err(|_| format!("hex: bad jump bound {x:?}"))
    };
    let (mut min, mut max) = if let Some((a, b)) = s.split_once('-') {
        let lo = if a.trim().is_empty() { 0 } else { num(a)? };
        let hi = if b.trim().is_empty() {
            HEX_JUMP_CAP
        } else {
            num(b)?
        };
        (lo, hi)
    } else {
        let n = num(s)?;
        (n, n)
    };
    max = max.min(HEX_JUMP_CAP);
    min = min.min(max);
    Ok(HexToken::Jump { min, max })
}

/// Build a byte-mode regex pattern from hex tokens (compiled with `unicode(false)`).
fn hex_regex(tokens: &[HexToken]) -> String {
    let mut p = String::new();
    for t in tokens {
        match t {
            HexToken::Class { mask, val } => p.push_str(&hex_byte_class(*mask, *val)),
            HexToken::Jump { min, max } => {
                p.push_str("[\\x00-\\xff]");
                if min == max {
                    p.push_str(&format!("{{{min}}}"));
                } else {
                    p.push_str(&format!("{{{min},{max}}}"));
                }
            }
            HexToken::Alt(branches) => {
                p.push_str("(?:");
                for (k, branch) in branches.iter().enumerate() {
                    if k > 0 {
                        p.push('|');
                    }
                    p.push_str(&hex_regex(branch));
                }
                p.push(')');
            }
        }
    }
    p
}

/// Regex fragment matching the byte class `(b & mask) == val`.
fn hex_byte_class(mask: u8, val: u8) -> String {
    if mask == 0xFF {
        return format!("\\x{val:02x}");
    }
    if mask == 0x00 {
        return "[\\x00-\\xff]".to_string();
    }
    let mut s = String::from("[");
    for b in 0u16..=255 {
        let b = b as u8;
        if b & mask == val {
            s.push_str(&format!("\\x{b:02x}"));
        }
    }
    s.push(']');
    s
}

/// The longest run of ≥2 consecutive fixed bytes — a sound MPM atom (empty if
/// no such run exists, making the hex pattern always-evaluated).
fn hex_atom(tokens: &[HexToken]) -> Vec<u8> {
    let mut best: Vec<u8> = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    for t in tokens {
        if let HexToken::Class { mask: 0xFF, val } = t {
            cur.push(*val);
        } else {
            if cur.len() > best.len() {
                best.clone_from(&cur);
            }
            cur.clear();
        }
    }
    if cur.len() > best.len() {
        best = cur;
    }
    if best.len() >= 2 {
        best
    } else {
        Vec::new()
    }
}

/// The three byte-alignment base64 encodings of `data` that survive being
/// embedded at any offset (the YARA `base64` technique). For alignment `i` the
/// data is shifted by `i` zero bytes, encoded without padding, then the leading
/// chars contaminated by the shift (`[0, 2, 3][i]`) and the trailing char
/// contaminated by following bytes (`1` unless the total length is a multiple of
/// 3) are stripped, leaving the substring guaranteed to appear in real encoded
/// output. Never returns the raw bytes; a needle too short to leave a stable
/// substring falls back to its untrimmed alignment-0 encoding.
fn base64_alignments(data: &[u8], alpha: &[u8; 64]) -> Vec<Vec<u8>> {
    const LEFT: [usize; 3] = [0, 2, 3];
    let mut out: Vec<Vec<u8>> = Vec::new();
    for (i, &left) in LEFT.iter().enumerate() {
        let mut buf = vec![0u8; i];
        buf.extend_from_slice(data);
        let enc = base64_encode_no_pad(&buf, alpha);
        let total = i + data.len();
        let right = if total.is_multiple_of(3) { 0 } else { 1 };
        if enc.len() > left + right {
            let slice = &enc[left..enc.len() - right];
            if !slice.is_empty() {
                out.push(slice.to_vec());
            }
        }
    }
    if out.is_empty() {
        // needle too short for a stable alignment substring — alignment 0, as-is.
        out.push(base64_encode_no_pad(data, alpha));
    }
    out
}

/// base64 over `alpha` (the standard `A-Za-z0-9+/` unless overridden) without `=`
/// padding: the last group emits only the chars covering real data bits
/// (`ceil(4*len/3)` chars total).
fn base64_encode_no_pad(data: &[u8], alpha: &[u8; 64]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(alpha[((n >> 18) & 63) as usize]);
        out.push(alpha[((n >> 12) & 63) as usize]);
        if chunk.len() > 1 {
            out.push(alpha[((n >> 6) & 63) as usize]);
        }
        if chunk.len() > 2 {
            out.push(alpha[(n & 63) as usize]);
        }
    }
    out
}

/// UTF-16LE-style widening: interleave each byte with a 0x00.
fn widen(needle: &[u8]) -> Vec<u8> {
    let mut w = Vec::with_capacity(needle.len() * 2);
    for &b in needle {
        w.push(b);
        w.push(0);
    }
    w
}

#[derive(Debug, Clone)]
pub enum Matcher {
    /// Literal byte/substring match.
    /// Literal match. `variants` are the byte-forms to search (ascii/wide/xor
    /// derived from a base needle); a match against ANY variant counts.
    /// `fullword` (YARA) requires each variant to be bounded by a non-word byte
    /// (or buffer edge) on both sides — a Stage-2 refinement that does not change
    /// the atom (the literal is still a required substring).
    Content {
        /// Precompiled byte-forms (each with a reusable `memmem::Finder`; see
        /// [`ContentVariant`]).
        variants: Vec<ContentVariant>,
        nocase: bool,
        fullword: bool,
    },
    /// Suricata/Snort-style ordered content chain over ONE buffer: each literal
    /// step is matched relative to where the previous step matched
    /// (`distance`/`within`), with absolute `offset`/`depth` on the first step;
    /// `byte_jump` steps reposition the shared cursor from a value read out of the
    /// buffer. The first usable literal step seeds the MPM prefilter.
    ContentChain { steps: Vec<ChainStep> },
    /// Linear-time regular expression over the value's bytes. `atoms` holds the
    /// required-prefix literals extracted from the pattern (for the MPM
    /// prefilter); empty if the pattern has no reliable literal.
    Regex {
        engine: RegexEngine,
        atoms: Vec<Vec<u8>>,
        /// YARA `fullword`: each match must be bounded by a non-word byte (or buffer
        /// edge) on both sides — a post-match boundary check (libyara's approach),
        /// engine-agnostic and exact (unlike a `\b` translation, which is wrong for
        /// matches whose edges are non-word characters).
        fullword: bool,
        /// The pattern was widened (UTF-16LE), so `fullword` uses the 2-byte stride
        /// boundary. Set by the `wide` build path.
        wide: bool,
    },
    /// YARA-style hex string: a sequence of fixed bytes, full (`??`) / nibble
    /// (`?a`/`a?`) wildcards, and bounded jumps (`[n-m]`/`[n-]`/`[n]`). Compiled
    /// to a byte-mode linear `regex` (bounded jumps → `{n,m}` repetitions, so no
    /// backtracking blowup). `atom` is the longest run of ≥2 consecutive *fixed*
    /// bytes (a sound MPM anchor — every match contains it), empty if none.
    Hex {
        matcher: regex::bytes::Regex,
        atom: Vec<u8>,
    },
    /// Numeric/string comparison against a structured scalar field.
    Compare { op: CmpOp, rhs: CmpVal },
    /// Set membership: the node value equals ANY of `values` (string or numeric
    /// equality, via [`compare`] with `Eq`). A disjunction — so every string
    /// member is a *candidate* atom (any one present ⇒ candidate), confirmed
    /// exactly in Stage 2. DSL `"in": ["a","b"]` / `[1,2]`. Lowers in store
    /// pushdown to per-member equality/range anchors (→ `terms`/`$in`-class set
    /// queries).
    InSet { values: Vec<CmpVal> },
    /// True when the selected node exists (presence test).
    Exists,
    /// Suricata `byte_test`: read `num_bytes` at `offset` (absolute, from buffer
    /// start) as an integer (`endian`), optionally normalize through `bitmask`
    /// (`(v & m) >> trailing_zeros(m)`), then compare via `op` to `value`
    /// (`negate` inverts). No literal atom → always-eval.
    ByteTest {
        num_bytes: usize,
        op: ByteOp,
        value: u64,
        offset: usize,
        endian: Endian,
        bitmask: Option<u64>,
        negate: bool,
    },
    /// Suricata `isdataat` (absolute): match if there is data at `offset`
    /// (`offset < buffer.len()`); `negate` asserts there is NOT.
    IsDataAt { offset: usize, negate: bool },
    /// Balanced-pair extraction (Lua `%b`, YARA-style pair iteration): carve the
    /// buffer into top-level balanced spans delimited by `open`/`close` (nesting
    /// of the same pair tracked via a depth stack), then run `inner` over each
    /// span's content. Matches when ANY span matches `inner` — and `inner` may
    /// itself be `Balanced`, giving recursive descent into nested structure.
    /// `open` (when ≥2 bytes) is a sound prefilter anchor: a span can't exist
    /// without it. Caps bound depth, span count, and span length.
    Balanced {
        open: Vec<u8>,
        close: Vec<u8>,
        include_delims: bool,
        max_depth: usize,
        max_spans: usize,
        max_span_len: usize,
        inner: Box<Matcher>,
    },
    /// Perceptual-hash match: the node's stored hex hash is within `max` Hamming
    /// distance of `reference`. `flat_size` is set for non-square hashes
    /// (colorhash, restored via `hex_to_flathash`). This is the standout
    /// capability — perceptual *similarity* as a first-class rule predicate,
    /// backed by `rosetta-squint-hash` (byte-exact with the phash/colorhash the
    /// upstream engines emit).
    Hamming {
        reference: rosetta_squint_hash::Hash,
        max: usize,
        flat_size: Option<usize>,
    },
    /// Shannon-entropy gate: match when the node's bytes have entropy (bits per
    /// byte, 0.0–8.0) within the inclusive `[min, max]` band. No literal atom →
    /// Stage-2-only confirm (never anchors, like `byte_test`); a high `min` flags
    /// packed/encrypted/compressed payloads, a low `max` flags suspiciously
    /// uniform ones.
    Entropy { min: f64, max: f64 },
    /// MinHash set-similarity: match when the node's stored hex MinHash signature is
    /// at least `min_similarity` (estimated Jaccard, 0.0–1.0) similar to `reference`.
    /// The signature comes from upstream (e.g. MCRIT/SMDA over code functions, or a
    /// generic shingler — see [`crate::minhash`]). No literal atom → Stage-2-only
    /// confirm (never anchors), like `Entropy`/`Hamming`. The set-similarity companion
    /// to the perceptual-hash `Hamming` predicate.
    MinHash {
        reference: Vec<u64>,
        min_similarity: f64,
    },
    /// TLSH fuzzy-hash similarity: match when the node's stored TLSH hash is within
    /// `max_distance` of `reference` (0 = identical; ~30–70 typical). Whole-artifact
    /// locality-sensitive similarity (Trend Micro TLSH) — the malware-clustering
    /// companion to `MinHash` (set) and `Hamming` (perceptual). Stage-2-only.
    Tlsh {
        reference: crate::tlsh::Tlsh,
        max_distance: usize,
    },
}

/// A precompiled content byte-form: the needle plus a reusable `memmem::Finder`
/// (Two-Way/SIMD searcher tables built ONCE at rule-compile time, not rebuilt per
/// scan), and — for `nocase` — a second finder over the lowercased needle so a scan
/// searches a once-lowered haystack. `wide` = UTF-16LE stride (`fullword` looks back
/// 2 bytes). Reusing the finder + lowering the haystack once per node (not once per
/// needle) is the content hot-path win.
#[derive(Debug, Clone)]
pub struct ContentVariant {
    bytes: Vec<u8>,
    wide: bool,
    finder: memchr::memmem::Finder<'static>,
    lowered_finder: Option<memchr::memmem::Finder<'static>>,
}

impl ContentVariant {
    fn new(bytes: Vec<u8>, wide: bool, nocase: bool) -> Self {
        let finder = memchr::memmem::Finder::new(&bytes).into_owned();
        let lowered_finder =
            nocase.then(|| memchr::memmem::Finder::new(&lower(&bytes)).into_owned());
        ContentVariant {
            bytes,
            wide,
            finder,
            lowered_finder,
        }
    }

    /// Next match offset at/after `start`. `low` is the once-lowered haystack (`Some`
    /// only for a nocase content); when present it is searched with the lowered
    /// finder, and offsets map back to the original (same length under ASCII fold).
    fn find(&self, hay: &[u8], low: Option<&[u8]>, start: usize) -> Option<usize> {
        match (&self.lowered_finder, low) {
            (Some(lf), Some(lh)) => {
                if start > lh.len() {
                    return None;
                }
                lf.find(&lh[start..]).map(|p| start + p)
            }
            _ => {
                if start > hay.len() {
                    return None;
                }
                self.finder.find(&hay[start..]).map(|p| start + p)
            }
        }
    }

    /// Whether this variant occurs in `hay` (honoring `fullword`).
    fn hit(&self, hay: &[u8], low: Option<&[u8]>, fullword: bool) -> bool {
        if self.bytes.is_empty() {
            return true;
        }
        let mut start = 0;
        while let Some(p) = self.find(hay, low, start) {
            if !fullword || fullword_bounded(hay, p, p + self.bytes.len(), self.wide) {
                return true;
            }
            start = p + 1;
        }
        false
    }

    /// Count of (overlapping) occurrences honoring `fullword`. Empty needle = 0.
    fn count(&self, hay: &[u8], low: Option<&[u8]>, fullword: bool) -> usize {
        if self.bytes.is_empty() {
            return 0;
        }
        let mut count = 0;
        let mut start = 0;
        while let Some(p) = self.find(hay, low, start) {
            if !fullword || fullword_bounded(hay, p, p + self.bytes.len(), self.wide) {
                count += 1;
            }
            start = p + 1;
        }
        count
    }

    /// Push `(offset, len)` for each occurrence honoring `fullword`.
    fn spans(&self, hay: &[u8], low: Option<&[u8]>, fullword: bool, out: &mut Vec<(usize, usize)>) {
        if self.bytes.is_empty() {
            return;
        }
        let mut start = 0;
        while let Some(p) = self.find(hay, low, start) {
            if !fullword || fullword_bounded(hay, p, p + self.bytes.len(), self.wide) {
                out.push((p, self.bytes.len()));
            }
            start = p + 1;
        }
    }
}

impl Matcher {
    pub fn content(needle: impl Into<Vec<u8>>) -> Self {
        Matcher::Content {
            variants: vec![ContentVariant::new(needle.into(), false, false)],
            nocase: false,
            fullword: false,
        }
    }

    pub fn content_nocase(needle: impl Into<Vec<u8>>) -> Self {
        Matcher::Content {
            variants: vec![ContentVariant::new(needle.into(), false, true)],
            nocase: true,
            fullword: false,
        }
    }

    /// Literal content with modifiers (`ascii`/`wide`/`xor`/`nocase`/`fullword`).
    pub fn content_modified(needle: &[u8], mods: &ContentMods) -> Self {
        Matcher::Content {
            variants: mods.variants(needle),
            nocase: mods.nocase,
            fullword: mods.fullword,
        }
    }

    /// Compile a regex matcher, cascading linear -> fancy-regex -> PCRE2 (the
    /// pyre2 model). See [`Matcher::regex_with`] to pin a specific engine.
    pub fn regex(pattern: &str) -> Result<Self, String> {
        Self::regex_with(pattern, RegexPref::Auto, Pcre2Config::default())
    }

    /// Compile a regex matcher with an explicit engine preference. Use
    /// `RegexPref::Pcre` when you need guaranteed PCRE2 semantics rather than
    /// fancy-regex's subset. Atom extraction (for the MPM prefilter) is attempted
    /// regardless of which engine ends up running the pattern.
    pub fn regex_with(pattern: &str, pref: RegexPref, pcre2: Pcre2Config) -> Result<Self, String> {
        Self::regex_full(pattern, pref, pcre2, false, false)
    }

    /// As [`regex_with`](Self::regex_with), with the YARA `fullword` boundary check
    /// (each match must be bounded by a non-word byte / buffer edge on both sides).
    ///
    /// `wide` marks an already-widened (UTF-16LE) pattern: it excludes the
    /// non-byte-exact fancy engine from the cascade (linear/pcre2 only) AND makes the
    /// `fullword` boundary check use the 2-byte stride. The caller is responsible for
    /// having already widened `pattern`.
    pub fn regex_full(
        pattern: &str,
        pref: RegexPref,
        pcre2: Pcre2Config,
        fullword: bool,
        wide: bool,
    ) -> Result<Self, String> {
        // The linear engine needs an explicit byte-mode prefix for YARA-style
        // byte escapes. Each backend interprets the pattern it actually compiled.
        let effective = byte_mode_pattern(pattern);
        let engine = build_regex_engine(&effective, pref, pcre2, wide)?;
        let atoms = match &engine {
            RegexEngine::Linear(re) => linear_regex_atoms(re.as_str()),
            RegexEngine::Fancy(re) => fancy_regex_atoms(re.as_str()),
            // PCRE2's byte mode, extended mode, escapes and control flow can differ
            // from Rust regex syntax. The wrapper exposes no required-literal proof.
            #[cfg(not(no_pcre2))]
            RegexEngine::Pcre(_) => Vec::new(),
        };
        Ok(Matcher::Regex {
            engine,
            atoms,
            fullword,
            wide,
        })
    }

    /// Compile a YARA-style hex string (`"4D 5A ?? 90 [2-4] C3"`). See
    /// [`Matcher::Hex`]. Open-ended jumps are capped at [`HEX_JUMP_CAP`] bytes.
    pub fn hex(spec: &str) -> Result<Self, String> {
        let tokens = parse_hex(spec)?;
        let pattern = hex_regex(&tokens);
        let matcher = regex::bytes::RegexBuilder::new(&pattern)
            .unicode(false)
            .build()
            .map_err(|e| format!("hex {spec:?} failed to compile: {e}"))?;
        let atom = hex_atom(&tokens);
        Ok(Matcher::Hex { matcher, atom })
    }

    pub fn compare(op: CmpOp, rhs: CmpVal) -> Self {
        Matcher::Compare { op, rhs }
    }

    pub fn in_set(values: Vec<CmpVal>) -> Self {
        Matcher::InSet { values }
    }

    pub fn exists() -> Self {
        Matcher::Exists
    }

    /// Shannon-entropy gate over the inclusive band `[min, max]` (bits/byte, 0–8).
    pub fn entropy(min: f64, max: f64) -> Self {
        Matcher::Entropy { min, max }
    }

    /// MinHash set-similarity predicate: match a node's hex signature within
    /// `min_similarity` (0.0–1.0 Jaccard) of `reference_hex`.
    pub fn minhash(reference_hex: &str, min_similarity: f64) -> Result<Self, String> {
        let reference = crate::minhash::from_hex(reference_hex)?;
        if !(0.0..=1.0).contains(&min_similarity) {
            return Err(format!(
                "minhash min_similarity must be within 0.0..=1.0, got {min_similarity}"
            ));
        }
        Ok(Matcher::MinHash {
            reference,
            min_similarity,
        })
    }

    /// TLSH fuzzy-hash predicate: match a node's hex TLSH hash within `max_distance`
    /// of `reference_hex`.
    pub fn tlsh(reference_hex: &str, max_distance: usize) -> Result<Self, String> {
        Ok(Matcher::Tlsh {
            reference: crate::tlsh::parse(reference_hex)?,
            max_distance,
        })
    }

    pub fn content_chain(steps: Vec<ChainStep>) -> Self {
        Matcher::ContentChain { steps }
    }

    /// Suricata `byte_test`: read `num_bytes` at the absolute `offset` as an
    /// integer (`endian`), optionally normalize through `bitmask`, then compare
    /// to `value` via `op`. `negate` inverts the result.
    #[allow(clippy::too_many_arguments)]
    pub fn byte_test(
        num_bytes: usize,
        op: ByteOp,
        value: u64,
        offset: usize,
        endian: Endian,
        bitmask: Option<u64>,
        negate: bool,
    ) -> Self {
        Matcher::ByteTest {
            num_bytes,
            op,
            value,
            offset,
            endian,
            bitmask,
            negate,
        }
    }

    /// Suricata `isdataat` (absolute): match when there is data at `offset`;
    /// `negate` asserts there is NOT.
    pub fn is_data_at(offset: usize, negate: bool) -> Self {
        Matcher::IsDataAt { offset, negate }
    }

    /// Balanced-pair extractor: match when any top-level `open`/`close` span's
    /// content matches `inner`. See [`Matcher::Balanced`].
    #[allow(clippy::too_many_arguments)]
    pub fn balanced(
        open: impl Into<Vec<u8>>,
        close: impl Into<Vec<u8>>,
        include_delims: bool,
        max_depth: usize,
        max_spans: usize,
        max_span_len: usize,
        inner: Matcher,
    ) -> Self {
        Matcher::Balanced {
            open: open.into(),
            close: close.into(),
            include_delims,
            max_depth,
            max_spans,
            max_span_len,
            inner: Box::new(inner),
        }
    }

    /// Perceptual-hash predicate for a square hash (phash/dhash/whash): matches
    /// when a node's stored hex hash is within `max` Hamming distance of the
    /// reference hex.
    pub fn hamming(reference_hex: &str, max: usize) -> Result<Self, String> {
        let reference = rosetta_squint_hash::hex_to_hash(reference_hex)
            .map_err(|e| format!("bad hamming reference hash {reference_hex:?}: {e:?}"))?;
        Ok(Matcher::Hamming {
            reference,
            max,
            flat_size: None,
        })
    }

    /// Perceptual-hash predicate for a non-square hash (colorhash); `binbits` is
    /// the colorhash bin size (the hash is `14 x binbits`).
    pub fn hamming_flat(reference_hex: &str, max: usize, binbits: usize) -> Result<Self, String> {
        let reference = rosetta_squint_hash::hex_to_flathash(reference_hex, binbits)
            .map_err(|e| format!("bad hamming reference colorhash {reference_hex:?}: {e:?}"))?;
        Ok(Matcher::Hamming {
            reference,
            max,
            flat_size: Some(binbits),
        })
    }

    /// Required literal atoms to seed the MPM prefilter. May be several (e.g. a
    /// regex alternation, once atom extraction lands). Empty means this matcher
    /// is not literal-prefilterable (case-insensitive content, regex pending
    /// extraction, compare, exists, hamming) — such predicates rely on another
    /// positive anchor in their clause, else the rule is always-evaluated.
    pub fn atoms(&self) -> Vec<Vec<u8>> {
        match self {
            // Prefilterable only if NOT nocase and EVERY variant has a usable
            // atom — otherwise a match via a short variant could be missed.
            Matcher::Content {
                variants, nocase, ..
            } if !*nocase && variants.iter().all(|cv| cv.bytes.len() >= 2) => {
                variants.iter().map(|cv| cv.bytes.clone()).collect()
            }
            Matcher::Regex { atoms, .. } => atoms.clone(),
            // Set membership is a disjunction: ANY member present makes the node a
            // candidate, so ALL members must be usable atoms or none are (a value
            // equal to a short/numeric member would otherwise be dropped). Numeric
            // members are not byte atoms → confirm-only in-process (the store
            // pushdown still narrows them via per-member equality/range anchors).
            Matcher::InSet { values }
                if !values.is_empty()
                    && values
                        .iter()
                        .all(|m| matches!(m, CmpVal::Str(s) if s.len() >= 2)) =>
            {
                values
                    .iter()
                    .filter_map(|m| match m {
                        CmpVal::Str(s) => Some(s.clone().into_bytes()),
                        _ => None,
                    })
                    .collect()
            }
            // The longest run of ≥2 fixed bytes is a sound anchor for a hex match.
            Matcher::Hex { atom, .. } if atom.len() >= 2 => vec![atom.clone()],
            // Every literal step must match, so the first usable one is a sound
            // required anchor (byte_jump steps contribute no literal).
            Matcher::ContentChain { steps } => steps
                .iter()
                .find_map(|s| match s {
                    ChainStep::Content(c) if !c.nocase && c.needle.len() >= 2 => {
                        Some(vec![c.needle.clone()])
                    }
                    _ => None,
                })
                .unwrap_or_default(),
            // A span can't exist without `open`, so it's a required anchor; when
            // `open` is too short to be reliable, fall back to the inner
            // matcher's atoms (also required — they must appear inside a span,
            // hence in the buffer).
            Matcher::Balanced { open, inner, .. } => {
                if open.len() >= 2 {
                    vec![open.clone()]
                } else {
                    inner.atoms()
                }
            }
            _ => Vec::new(),
        }
    }

    /// Named capture groups this matcher produces as `cap:<name>` derived
    /// buffers (regex only; empty for every other matcher).
    pub fn produced_captures(&self) -> Vec<String> {
        match self {
            Matcher::Regex { engine, .. } => engine.capture_group_names(),
            _ => Vec::new(),
        }
    }

    /// Append this regex's named captures as (group name, bytes). Fancy uses
    /// the UTF-8 bytes of the decoded text, including replacement characters
    /// for malformed source bytes. Linear and PCRE2 use source bytes directly.
    pub fn collect_captures(&self, v: &Value, names: &[String], out: &mut Vec<(String, Vec<u8>)>) {
        if let Matcher::Regex { engine, .. } = self {
            engine.collect_captures(v, names, out);
        }
    }

    /// If this is a `Hamming` matcher, return `(reference, max, flat_size)` so it
    /// can anchor the Stage-1 hash prefilter (a BK-tree) instead of forcing the
    /// rule to be always-evaluated. Every other matcher returns `None`.
    pub fn hash_anchor(&self) -> Option<(rosetta_squint_hash::Hash, usize, Option<usize>)> {
        match self {
            Matcher::Hamming {
                reference,
                max,
                flat_size,
            } => Some((reference.clone(), *max, *flat_size)),
            _ => None,
        }
    }

    pub fn is_match(&self, v: &Value) -> bool {
        match self {
            Matcher::Content {
                variants,
                nocase,
                fullword,
            } => match v.as_bytes() {
                Some(b) => {
                    // Lower the haystack ONCE per node (not once per needle) for nocase.
                    let low = nocase.then(|| lower(b));
                    variants
                        .iter()
                        .any(|cv| cv.hit(b, low.as_deref(), *fullword))
                }
                None => false,
            },
            Matcher::Regex {
                engine,
                fullword,
                wide,
                ..
            } => {
                if *fullword {
                    !regex_fullword_spans(engine, v, *wide).is_empty()
                } else {
                    engine.is_match(v)
                }
            }
            Matcher::Hex { matcher, .. } => v.as_bytes().is_some_and(|b| matcher.is_match(b)),
            Matcher::Compare { op, rhs } => compare(v, *op, rhs),
            Matcher::InSet { values } => values.iter().any(|m| compare(v, CmpOp::Eq, m)),
            Matcher::Exists => true,
            Matcher::ContentChain { steps } => match v.as_bytes() {
                Some(b) => chain_match(b, steps),
                None => false,
            },
            Matcher::ByteTest {
                num_bytes,
                op,
                value,
                offset,
                endian,
                bitmask,
                negate,
            } => {
                let r = match v.as_bytes() {
                    Some(b) => {
                        byte_test_eval(b, *num_bytes, *op, *value, *offset, *endian, *bitmask)
                    }
                    None => false,
                };
                r ^ *negate
            }
            Matcher::IsDataAt { offset, negate } => {
                let present = v.as_bytes().is_some_and(|b| *offset < b.len());
                present ^ *negate
            }
            Matcher::Balanced {
                open,
                close,
                include_delims,
                max_depth,
                max_spans,
                max_span_len,
                inner,
            } => match v.as_bytes() {
                Some(b) => {
                    let spans = extract_balanced(
                        b,
                        open,
                        close,
                        *include_delims,
                        *max_depth,
                        *max_spans,
                        *max_span_len,
                    );
                    spans.into_iter().any(|s| inner.is_match(&Value::Bytes(s)))
                }
                None => false,
            },
            Matcher::Hamming {
                reference,
                max,
                flat_size,
            } => {
                let hex = match v.as_str() {
                    Some(s) => s,
                    None => return false,
                };
                let candidate = match flat_size {
                    Some(n) => rosetta_squint_hash::hex_to_flathash(hex, *n),
                    None => rosetta_squint_hash::hex_to_hash(hex),
                };
                match candidate {
                    Ok(h) => reference.subtract(&h).map(|d| d <= *max).unwrap_or(false),
                    Err(_) => false,
                }
            }
            Matcher::Entropy { min, max } => match v.as_bytes() {
                Some(b) => {
                    let h = shannon_entropy(b);
                    h >= *min && h <= *max
                }
                None => false,
            },
            Matcher::MinHash {
                reference,
                min_similarity,
            } => match v.as_str() {
                // The node's value is a hex MinHash signature; unparseable or a
                // different length (incompatible signature) is not a match.
                Some(s) => match crate::minhash::from_hex(s) {
                    Ok(sig) => crate::minhash::jaccard(&sig, reference) >= *min_similarity,
                    Err(_) => false,
                },
                None => false,
            },
            Matcher::Tlsh {
                reference,
                max_distance,
            } => match v.as_str() {
                // The node's value is a TLSH hex hash; unparseable → no match.
                Some(s) => match crate::tlsh::parse(s) {
                    Ok(h) => crate::tlsh::distance(&h, reference) <= *max_distance,
                    Err(_) => false,
                },
                None => false,
            },
        }
    }

    /// Number of matches in `v`, for `#pred` occurrence counts. Occurrence-based
    /// string matchers (Content/Regex/Hex) return the count of matches; every
    /// other (per-node boolean) matcher returns 1 if it matches, else 0. The
    /// scanner sums this across all selected nodes to get the predicate's total.
    pub fn count_in(&self, v: &Value) -> usize {
        match self {
            Matcher::Content {
                variants,
                nocase,
                fullword,
            } => match v.as_bytes() {
                Some(b) => {
                    let low = nocase.then(|| lower(b));
                    variants
                        .iter()
                        .map(|cv| cv.count(b, low.as_deref(), *fullword))
                        .sum()
                }
                None => 0,
            },
            Matcher::Regex {
                engine,
                fullword,
                wide,
                ..
            } => {
                if *fullword {
                    regex_fullword_spans(engine, v, *wide).len()
                } else {
                    engine.count(v)
                }
            }
            Matcher::Hex { matcher, .. } => {
                v.as_bytes().map_or(0, |b| matcher.find_iter(b).count())
            }
            _ => usize::from(self.is_match(v)),
        }
    }

    /// Match spans `(offset, length)` within `v`, for `@`/`!`/`at` terms. Defined
    /// for the occurrence-based string matchers (Content/Regex/Hex), ascending by
    /// offset; empty for the others (`@`/`!` aren't meaningful there). Offsets are
    /// within the node's bytes (the scanner concatenates spans across nodes).
    pub fn match_spans(&self, v: &Value) -> Vec<(usize, usize)> {
        match self {
            Matcher::Content {
                variants,
                nocase,
                fullword,
            } => match v.as_bytes() {
                Some(b) => {
                    let low = nocase.then(|| lower(b));
                    let mut spans = Vec::new();
                    for cv in variants {
                        cv.spans(b, low.as_deref(), *fullword, &mut spans);
                    }
                    spans.sort_unstable();
                    spans
                }
                None => Vec::new(),
            },
            Matcher::Regex {
                engine,
                fullword,
                wide,
                ..
            } => {
                if *fullword {
                    regex_fullword_spans(engine, v, *wide)
                } else {
                    engine.spans(v)
                }
            }
            Matcher::Hex { matcher, .. } => v.as_bytes().map_or(Vec::new(), |b| {
                matcher.find_iter(b).map(|m| (m.start(), m.len())).collect()
            }),
            _ => Vec::new(),
        }
    }
}

/// Shannon entropy of `data` in bits per byte (0.0 for empty or single-symbol
/// data, up to 8.0 for a uniform distribution over all 256 byte values).
fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut h = 0.0;
    for &c in counts.iter() {
        if c > 0 {
            let p = c as f64 / len;
            h -= p * p.log2();
        }
    }
    h
}

fn compare(v: &Value, op: CmpOp, rhs: &CmpVal) -> bool {
    use std::cmp::Ordering;
    let ord: Option<Ordering> = match (v, rhs) {
        (Value::Int(a), CmpVal::Int(b)) => Some(a.cmp(b)),
        (Value::Int(a), CmpVal::Float(b)) => (*a as f64).partial_cmp(b),
        (Value::Float(a), CmpVal::Float(b)) => a.partial_cmp(b),
        (Value::Float(a), CmpVal::Int(b)) => a.partial_cmp(&(*b as f64)),
        (Value::Str(a), CmpVal::Str(b)) => Some(a.as_str().cmp(b.as_str())),
        (Value::Bool(a), CmpVal::Bool(b)) => Some(a.cmp(b)),
        _ => None,
    };
    match ord {
        Some(o) => match op {
            CmpOp::Eq => o == Ordering::Equal,
            CmpOp::Ne => o != Ordering::Equal,
            CmpOp::Gt => o == Ordering::Greater,
            CmpOp::Ge => o != Ordering::Less,
            CmpOp::Lt => o == Ordering::Less,
            CmpOp::Le => o != Ordering::Greater,
        },
        None => false,
    }
}

/// Evaluate a Suricata `byte_test`: read `num_bytes` (1..=8) at the absolute
/// `offset` as an integer in `endian` order, optionally normalize through
/// `bitmask` (`(extracted & m) >> trailing_zeros(m)`), then compare to `value`
/// via `op`. Returns false (rather than panicking) when the read runs past the
/// buffer or `num_bytes` is out of range.
#[allow(clippy::too_many_arguments)]
fn byte_test_eval(
    buf: &[u8],
    num_bytes: usize,
    op: ByteOp,
    value: u64,
    offset: usize,
    endian: Endian,
    bitmask: Option<u64>,
) -> bool {
    if num_bytes == 0 || num_bytes > 8 {
        return false;
    }
    let end = match offset.checked_add(num_bytes) {
        Some(e) => e,
        None => return false,
    };
    if end > buf.len() {
        return false;
    }
    let mut extracted = read_uint(&buf[offset..end], endian);
    if let Some(m) = bitmask {
        extracted = if m == 0 {
            0
        } else {
            (extracted & m) >> m.trailing_zeros()
        };
    }
    match op {
        ByteOp::Lt => extracted < value,
        ByteOp::Le => extracted <= value,
        ByteOp::Gt => extracted > value,
        ByteOp::Ge => extracted >= value,
        ByteOp::Eq => extracted == value,
        ByteOp::Ne => extracted != value,
        ByteOp::BitAnd => extracted & value != 0,
    }
}

/// Test-only re-export of [`byte_test_eval`] so integration tests can exercise
/// the endianness/bitmask logic directly. Not part of the stable API.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn byte_test_eval_for_test(
    buf: &[u8],
    num_bytes: usize,
    op: ByteOp,
    value: u64,
    offset: usize,
    endian: Endian,
    bitmask: Option<u64>,
) -> bool {
    byte_test_eval(buf, num_bytes, op, value, offset, endian, bitmask)
}

fn linear_regex_atoms(pattern: &str) -> Vec<Vec<u8>> {
    // The same syntax as the byte-regex backend, including patterns allowed to
    // match invalid UTF-8.
    regex_syntax::ParserBuilder::new()
        .utf8(false)
        .build()
        .parse(pattern)
        .map_or_else(|_| Vec::new(), |hir| regex_prefix_atoms(&hir))
}

fn fancy_regex_atoms(pattern: &str) -> Vec<Vec<u8>> {
    let Ok(tree) = fancy_regex::Expr::parse_tree(pattern) else {
        return Vec::new();
    };
    let Some(hir) = fancy_atom_hir(&tree.expr) else {
        return Vec::new();
    };
    let atoms = regex_prefix_atoms(&hir);
    // A projected U+FFFD need not occur in the source. Extraction can also
    // truncate a multibyte literal, so require complete UTF-8 in each atom.
    if atoms.iter().all(|atom| {
        std::str::from_utf8(atom).is_ok_and(|text| !text.contains(char::REPLACEMENT_CHARACTER))
    }) {
        atoms
    } else {
        Vec::new()
    }
}

/// Lower the Fancy parser's AST to a superset language for prefix extraction.
/// Unknown control flow, including an early successful exit, invalidates the
/// proof. Preserve literal bytes only when Fancy parsed a case-sensitive literal.
fn fancy_atom_hir(expr: &fancy_regex::Expr) -> Option<regex_syntax::hir::Hir> {
    use fancy_regex::Expr;
    use regex_syntax::hir::{Dot, Hir, Repetition};

    Some(match expr {
        Expr::Literal { val, casei: false } => Hir::literal(val.as_bytes()),
        Expr::Empty | Expr::Assertion(_) | Expr::ContinueFromPreviousMatchEnd => Hir::empty(),
        Expr::LookAround(child, _) => {
            fancy_atom_hir(child)?;
            Hir::empty()
        }
        Expr::Group(child) => fancy_atom_hir(child)?,
        Expr::AtomicGroup(child) => fancy_atom_hir(child)?,
        Expr::Concat(children) => {
            Hir::concat(children.iter().map(fancy_atom_hir).collect::<Option<_>>()?)
        }
        Expr::Alt(children) => {
            Hir::alternation(children.iter().map(fancy_atom_hir).collect::<Option<_>>()?)
        }
        Expr::Repeat {
            child,
            lo,
            hi,
            greedy,
        } => Hir::repetition(Repetition {
            min: u32::try_from(*lo).ok()?,
            max: u32::try_from(*hi).ok(),
            greedy: *greedy,
            sub: Box::new(fancy_atom_hir(child)?),
        }),
        Expr::Any { .. } | Expr::Delegate { .. } => Hir::dot(Dot::AnyChar),
        Expr::Literal { casei: true, .. }
        | Expr::GeneralNewline { .. }
        | Expr::Backref { .. }
        | Expr::BackrefWithRelativeRecursionLevel { .. } => Hir::repetition(Repetition {
            min: 0,
            max: None,
            greedy: true,
            sub: Box::new(Hir::dot(Dot::AnyChar)),
        }),
        _ => return None,
    })
}

/// All possible required prefixes, or an empty set when any alternative has
/// no sufficiently long literal.
fn regex_prefix_atoms(hir: &regex_syntax::hir::Hir) -> Vec<Vec<u8>> {
    use regex_syntax::hir::literal::{ExtractKind, Extractor};

    let mut extractor = Extractor::new();
    extractor.kind(ExtractKind::Prefix);
    let prefixes = extractor.extract(hir);
    let Some(literals) = prefixes.literals() else {
        return Vec::new();
    };
    if literals.iter().any(|lit| lit.as_bytes().len() < 2) {
        return Vec::new();
    }
    literals.iter().map(|lit| lit.as_bytes().to_vec()).collect()
}

/// Read up to 8 bytes as an unsigned integer in the given byte order.
fn read_uint(bytes: &[u8], endian: Endian) -> u64 {
    let mut v: u64 = 0;
    match endian {
        Endian::Big => {
            for &b in bytes {
                v = (v << 8) | b as u64;
            }
        }
        Endian::Little => {
            for &b in bytes.iter().rev() {
                v = (v << 8) | b as u64;
            }
        }
    }
    v
}

/// Advance the set of reachable cursors one step at a time. The remaining steps
/// depend only on the cursor, so paths that reach the same position share work.
fn chain_match(hay: &[u8], steps: &[ChainStep]) -> bool {
    let mut cursors = vec![0];
    let mut next = Vec::new();
    let mut lower_hay = None;
    for (index, step) in steps.iter().enumerate() {
        match step {
            ChainStep::Content(c) => {
                // The earliest cursor suffices if the following step ignores
                // the cursor or has an unbounded search starting from it.
                let first_only = match steps.get(index + 1) {
                    None => true,
                    Some(ChainStep::Content(next)) => next.within.is_none(),
                    Some(ChainStep::ByteJump(next)) => !next.relative,
                };
                let search_hay = if c.nocase {
                    lower_hay.get_or_insert_with(|| lower(hay)).as_slice()
                } else {
                    hay
                };
                let needle = if c.nocase {
                    Cow::Owned(lower(&c.needle))
                } else {
                    Cow::Borrowed(c.needle.as_slice())
                };
                let finder = memchr::memmem::Finder::new(&needle);
                let mut windows = cursors
                    .iter()
                    .filter_map(|&cursor| chain_start_window(hay.len(), c, cursor, index == 0))
                    .peekable();

                // Windows list allowed starts, after accounting for needle length.
                // They are ordered by both ends, so merging overlaps cannot admit
                // a match that only fits by crossing between two search windows.
                'windows: while let Some((mut start, mut last_start)) = windows.next() {
                    while let Some(&(following_start, following_end)) = windows.peek() {
                        if following_start > last_start.saturating_add(1) {
                            break;
                        }
                        last_start = following_end;
                        windows.next();
                    }
                    while start <= last_start {
                        let region_end = last_start + needle.len();
                        let Some(offset) = finder.find(&search_hay[start..region_end]) else {
                            break;
                        };
                        let pos = start + offset;
                        next.push(pos + needle.len());
                        if first_only {
                            break 'windows;
                        }
                        start = pos + 1; // keep overlapping occurrences
                    }
                }
            }
            ChainStep::ByteJump(jump) => {
                if jump.relative {
                    next.extend(
                        cursors
                            .iter()
                            .filter_map(|&pos| byte_jump_eval(hay, jump, pos)),
                    );
                    next.sort_unstable();
                    next.dedup();
                } else if let Some(pos) = byte_jump_eval(hay, jump, 0) {
                    next.push(pos); // independent of the incoming cursor
                }
            }
        }
        if next.is_empty() {
            return false;
        }
        std::mem::swap(&mut cursors, &mut next);
        next.clear();
    }
    true
}

/// Inclusive range of starting positions at which the entire literal can fit.
fn chain_start_window(
    hay_len: usize,
    step: &ContentStep,
    cursor: usize,
    first: bool,
) -> Option<(usize, usize)> {
    let (start, end) = if first {
        (step.offset.unwrap_or(0), step.depth.unwrap_or(hay_len))
    } else {
        let relative = cursor as i128 + i128::from(step.distance.unwrap_or(0));
        let start = usize::try_from(relative.max(0)).ok()?;
        let end = step.within.map_or(hay_len, |w| start.saturating_add(w));
        (start, end)
    };
    let last_start = end.min(hay_len).checked_sub(step.needle.len())?;
    (start <= last_start).then_some((start, last_start))
}

/// Evaluate a `byte_jump` step against `hay` at the current `cursor`, returning
/// the new cursor or `None` when the read is out of range or the destination
/// falls outside `0..=hay.len()`.
fn byte_jump_eval(hay: &[u8], bj: &ByteJump, cursor: usize) -> Option<usize> {
    if bj.num_bytes == 0 || bj.num_bytes > 8 {
        return None;
    }
    let base = if bj.relative { cursor as i64 } else { 0 };
    let read_pos = base.checked_add(bj.offset)?;
    if read_pos < 0 {
        return None;
    }
    let read_pos = read_pos as usize;
    let end = read_pos.checked_add(bj.num_bytes)?;
    if end > hay.len() {
        return None;
    }
    let raw = read_uint(&hay[read_pos..end], bj.endian) as i128;
    let mut jump = raw * bj.multiplier as i128 + bj.post_offset as i128;
    if bj.align > 1 {
        let a = bj.align as i128;
        jump = (jump + a - 1).div_euclid(a) * a;
    }
    let dest: i128 = match bj.from {
        JumpFrom::Field => end as i128 + jump,
        JumpFrom::Beginning => jump,
        JumpFrom::End => hay.len() as i128 + jump,
    };
    if dest < 0 || dest > hay.len() as i128 {
        return None;
    }
    Some(dest as usize)
}

/// Extract top-level balanced spans delimited by `open`/`close` and return their
/// contents (delimiters included only when `include_delims`). When `open` and
/// `close` differ, nesting of the same pair is tracked with a stack of open
/// positions and a span is recorded each time the stack returns to empty (the
/// Lua `%b` / tag-pair model). When `open == close` (e.g. quotes), there is no
/// nesting, so delimiters are paired sequentially. Caps bound nesting depth,
/// span count, and per-span length; exceeding them just yields fewer spans.
fn extract_balanced(
    hay: &[u8],
    open: &[u8],
    close: &[u8],
    include_delims: bool,
    max_depth: usize,
    max_spans: usize,
    max_span_len: usize,
) -> Vec<Vec<u8>> {
    let mut spans: Vec<Vec<u8>> = Vec::new();
    if open.is_empty() || close.is_empty() || hay.is_empty() {
        return spans;
    }
    let report_caps = MATCHER_DIAGNOSTICS.with(|counts| counts.get().is_some());

    // open == close: no nesting; pair occurrences sequentially.
    if open == close {
        let mut i = 0;
        while report_caps || spans.len() < max_spans {
            let a = match memchr::memmem::find(&hay[i..], open) {
                Some(p) => i + p,
                None => break,
            };
            let bstart = a + open.len();
            if bstart > hay.len() {
                break;
            }
            let b = match memchr::memmem::find(&hay[bstart..], close) {
                Some(p) => bstart + p,
                None => break,
            };
            if !record_balanced_span(
                hay,
                a,
                b,
                open,
                close,
                include_delims,
                max_spans,
                max_span_len,
                &mut spans,
            ) {
                break;
            }
            i = b + close.len();
        }
        return spans;
    }

    // open != close: track nesting with a stack of open-start positions.
    let mut i = 0;
    let mut stack: Vec<usize> = Vec::new();
    while i < hay.len() {
        if spans.len() >= max_spans && !report_caps {
            break;
        }
        if hay[i..].starts_with(open) {
            if stack.len() >= max_depth {
                record_matcher_issue(|counts| &mut counts.balanced_extracts_capped);
                break; // depth cap — stop rather than grow unbounded
            }
            stack.push(i);
            i += open.len();
            continue;
        }
        if hay[i..].starts_with(close) {
            if let Some(astart) = stack.pop() {
                if stack.is_empty()
                    && !record_balanced_span(
                        hay,
                        astart,
                        i,
                        open,
                        close,
                        include_delims,
                        max_spans,
                        max_span_len,
                        &mut spans,
                    )
                {
                    break;
                }
            }
            i += close.len();
            continue;
        }
        i += 1;
    }
    spans
}

/// Record one balanced span `[astart, bstart]` (open at `astart`, close at
/// `bstart`) into `spans`. Return false when all further spans exceed the count cap.
#[allow(clippy::too_many_arguments)]
fn record_balanced_span(
    hay: &[u8],
    astart: usize,
    bstart: usize,
    open: &[u8],
    close: &[u8],
    include_delims: bool,
    max_spans: usize,
    max_span_len: usize,
    spans: &mut Vec<Vec<u8>>,
) -> bool {
    let (s, e) = if include_delims {
        (astart, bstart + close.len())
    } else {
        (astart + open.len(), bstart)
    };
    if e < s {
        return true;
    }
    if e - s > max_span_len {
        record_matcher_issue(|counts| &mut counts.balanced_extracts_capped);
        return true;
    }
    if spans.len() == max_spans {
        record_matcher_issue(|counts| &mut counts.balanced_extracts_capped);
        return false;
    }
    spans.push(hay[s..e].to_vec());
    true
}

/// Lowercase a byte slice (ASCII fold) — for a one-shot nocase haystack/needle.
fn lower(b: &[u8]) -> Vec<u8> {
    b.iter().map(|c| c.to_ascii_lowercase()).collect()
}

/// ASCII word byte for `fullword`: `[A-Za-z0-9_]`.
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// YARA `fullword` boundary test for a match at `[off, end)` in `hay`: both
/// neighbors must be a non-word byte (or a buffer edge). With `wide` (UTF-16LE
/// stride) the left neighbor's significant byte is 2 back — `hay[off-1]` is the
/// inserted `\x00` (always non-word), so a per-byte check would wrongly pass and
/// match a wide substring of a larger wide word. The right neighbor is at `end`
/// either way (the match ends right after the last code unit's `\x00`).
fn fullword_bounded(hay: &[u8], off: usize, end: usize, wide: bool) -> bool {
    let back = if wide { 2 } else { 1 };
    let left_ok = off < back || !is_word_byte(hay[off - back]);
    let right_ok = end >= hay.len() || !is_word_byte(hay[end]);
    left_ok && right_ok
}

/// Regex match spans `(offset, length)` over `v`, keeping only those that satisfy the
/// YARA `fullword` boundary (engine-agnostic; mirrors libyara). `wide` patterns use
/// the 2-byte stride boundary.
fn regex_fullword_spans(engine: &RegexEngine, v: &Value, wide: bool) -> Vec<(usize, usize)> {
    let Some(b) = v.as_bytes() else {
        return Vec::new();
    };
    engine
        .spans(v)
        .into_iter()
        .filter(|&(off, len)| fullword_bounded(b, off, off + len, wide))
        .collect()
}
