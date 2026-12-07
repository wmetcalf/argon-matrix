//! Borrowed-byte C entry points for the standalone match primitives.
//!
//! Callers must provide live handles and readable buffers for the duration of
//! a call, with writable locations for match offsets where required.

use crate::byte_regex::{ByteRegex, ByteRegexEngine};
use crate::Pcre2Config;

/// A reusable existence test over any of several exact byte sequences.
#[derive(Debug)]
pub(crate) struct LiteralSet(aho_corasick::AhoCorasick);

impl LiteralSet {
    /// Compile nonempty literals for a case-sensitive byte search.
    pub fn new(literals: &[impl AsRef<[u8]>]) -> Result<Self, String> {
        if literals.is_empty() || literals.iter().any(|literal| literal.as_ref().is_empty()) {
            return Err("a literal set needs at least one nonempty pattern".into());
        }
        aho_corasick::AhoCorasick::builder()
            .match_kind(aho_corasick::MatchKind::LeftmostFirst)
            .build(literals)
            .map(Self)
            .map_err(|error| error.to_string())
    }

    /// Test a borrowed buffer without building a document or collecting matches.
    pub fn is_match(&self, bytes: &[u8]) -> bool {
        self.0.is_match(bytes)
    }

    /// Return the earliest match as (pattern index, start, exclusive end).
    /// At the same start, an earlier pattern in the input list takes precedence.
    pub fn find_at(&self, bytes: &[u8], start: usize) -> Option<(usize, usize, usize)> {
        if start > bytes.len() {
            return None;
        }
        self.0
            .find(aho_corasick::Input::new(bytes).range(start..))
            .map(|hit| (hit.pattern().as_usize(), hit.start(), hit.end()))
    }
}
use aho_corasick::{AhoCorasick, MatchKind};
use std::ffi::{c_char, c_int, CStr};
use std::panic::{catch_unwind, UnwindSafe};
use std::{ptr, slice};

#[repr(C)]
struct ByteSlice {
    data: *const u8,
    len: usize,
}

unsafe fn bytes<'a>(data: *const u8, len: usize) -> Option<&'a [u8]> {
    if len == 0 {
        Some(&[])
    } else if data.is_null() || len > isize::MAX as usize {
        None
    } else {
        Some(unsafe { slice::from_raw_parts(data, len) })
    }
}

fn build<T>(build: impl FnOnce() -> Option<T> + UnwindSafe) -> *mut T {
    catch_unwind(build)
        .ok()
        .flatten()
        .map_or(ptr::null_mut(), |result| Box::into_raw(Box::new(result)))
}

#[no_mangle]
unsafe extern "C" fn argon_matrix_literal_set_compile(
    patterns: *const ByteSlice,
    count: usize,
    require_unique: c_int,
) -> *mut LiteralSet {
    build(|| {
        if patterns.is_null() || count == 0 || count > isize::MAX as usize / size_of::<ByteSlice>()
        {
            return None;
        }
        let views = unsafe { slice::from_raw_parts(patterns, count) };
        let patterns = views
            .iter()
            .map(|view| unsafe { bytes(view.data, view.len) })
            .collect::<Option<Vec<_>>>()?;
        if require_unique != 0 {
            let mut seen = std::collections::HashSet::with_capacity(count);
            if !patterns.iter().all(|pattern| seen.insert(*pattern)) {
                return None;
            }
        }
        LiteralSet::new(&patterns).ok()
    })
}

#[no_mangle]
unsafe extern "C" fn argon_matrix_literal_set_find(
    handle: *const LiteralSet,
    data: *const u8,
    len: usize,
    start: usize,
    pattern: *mut usize,
    match_start: *mut usize,
    match_end: *mut usize,
) -> c_int {
    catch_unwind(|| {
        let handle = unsafe { handle.as_ref() }?;
        let data = unsafe { bytes(data, len) }?;
        if start > len || pattern.is_null() || match_start.is_null() || match_end.is_null() {
            return None;
        }
        let hit = handle.find_at(data, start);
        if let Some((id, first, end)) = hit {
            unsafe {
                pattern.write(id);
                match_start.write(first);
                match_end.write(end);
            }
        }
        Some(c_int::from(hit.is_some()))
    })
    .ok()
    .flatten()
    .unwrap_or(-1)
}

#[no_mangle]
unsafe extern "C" fn argon_matrix_literal_set_is_match(
    handle: *const LiteralSet,
    data: *const u8,
    len: usize,
) -> c_int {
    catch_unwind(|| {
        let handle = unsafe { handle.as_ref() }?;
        let data = unsafe { bytes(data, len) }?;
        Some(c_int::from(handle.is_match(data)))
    })
    .ok()
    .flatten()
    .unwrap_or(-1)
}

#[no_mangle]
unsafe extern "C" fn argon_matrix_literal_set_free(handle: *mut LiteralSet) {
    if !handle.is_null() {
        let _ = catch_unwind(|| drop(unsafe { Box::from_raw(handle) }));
    }
}

#[no_mangle]
unsafe extern "C" fn argon_matrix_literal_presence_compile(
    patterns: *const ByteSlice,
    count: usize,
    ascii_nocase: c_int,
) -> *mut AhoCorasick {
    build(|| {
        if patterns.is_null() || count == 0 || count > isize::MAX as usize / size_of::<ByteSlice>()
        {
            return None;
        }
        let mut inputs = Vec::new();
        inputs.try_reserve_exact(count).ok()?;
        for view in unsafe { slice::from_raw_parts(patterns, count) } {
            let input = unsafe { bytes(view.data, view.len) }?;
            if input.is_empty() {
                return None;
            }
            inputs.push(input);
        }
        AhoCorasick::builder()
            .match_kind(MatchKind::Standard)
            .ascii_case_insensitive(ascii_nocase != 0)
            .build(inputs)
            .ok()
    })
}

#[no_mangle]
unsafe extern "C" fn argon_matrix_literal_presence_scan(
    handle: *const AhoCorasick,
    data: *const u8,
    len: usize,
    slots: *mut u8,
    count: usize,
) -> c_int {
    catch_unwind(|| {
        let handle = unsafe { handle.as_ref() }?;
        let data = unsafe { bytes(data, len) }?;
        if slots.is_null() || count != handle.patterns_len() {
            return None;
        }
        let slots = unsafe { slice::from_raw_parts_mut(slots, count) };
        slots.fill(0);
        let mut remaining = count;
        for hit in handle.find_overlapping_iter(data) {
            let slot = &mut slots[hit.pattern().as_usize()];
            if *slot == 0 {
                *slot = 1;
                remaining -= 1;
                if remaining == 0 {
                    break;
                }
            }
        }
        Some(0)
    })
    .ok()
    .flatten()
    .unwrap_or(-1)
}

#[no_mangle]
unsafe extern "C" fn argon_matrix_literal_presence_memory(handle: *const AhoCorasick) -> usize {
    unsafe { handle.as_ref() }.map_or(0, AhoCorasick::memory_usage)
}

#[no_mangle]
unsafe extern "C" fn argon_matrix_literal_presence_free(handle: *mut AhoCorasick) {
    if !handle.is_null() {
        let _ = catch_unwind(|| drop(unsafe { Box::from_raw(handle) }));
    }
}

struct LiteralPositions {
    matcher: AhoCorasick,
    offsets: Box<[u32]>,
    displacements: Box<[i32]>,
}

#[no_mangle]
unsafe extern "C" fn argon_matrix_literal_positions_compile(
    patterns: *const ByteSlice,
    count: usize,
    offsets: *const u32,
    displacements: *const i32,
) -> *mut LiteralPositions {
    build(|| {
        if offsets.is_null() || count == 0 || count >= isize::MAX as usize / size_of::<u32>() {
            return None;
        }
        let offsets = unsafe { slice::from_raw_parts(offsets, count + 1) };
        let displacement_count = *offsets.last()? as usize;
        if offsets[0] != 0
            || displacement_count > isize::MAX as usize / size_of::<i32>()
            || offsets.windows(2).any(|pair| pair[0] > pair[1])
        {
            return None;
        }
        let mut saved_offsets = Vec::new();
        saved_offsets.try_reserve_exact(count + 1).ok()?;
        saved_offsets.extend_from_slice(offsets);
        let mut saved_displacements = Vec::new();
        saved_displacements
            .try_reserve_exact(displacement_count)
            .ok()?;
        if displacement_count != 0 {
            if displacements.is_null() {
                return None;
            }
            saved_displacements.extend_from_slice(unsafe {
                slice::from_raw_parts(displacements, displacement_count)
            });
        }
        let matcher = unsafe { argon_matrix_literal_presence_compile(patterns, count, 1) };
        if matcher.is_null() {
            return None;
        }
        Some(LiteralPositions {
            matcher: *unsafe { Box::from_raw(matcher) },
            offsets: saved_offsets.into_boxed_slice(),
            displacements: saved_displacements.into_boxed_slice(),
        })
    })
}

#[no_mangle]
unsafe extern "C" fn argon_matrix_literal_positions_scan(
    handle: *const LiteralPositions,
    data: *const u8,
    len: usize,
    markers: *mut u8,
) -> c_int {
    catch_unwind(|| {
        let handle = unsafe { handle.as_ref() }?;
        let data = unsafe { bytes(data, len) }?;
        if len == 0 {
            return Some(0);
        }
        if markers.is_null() {
            return None;
        }
        let markers = unsafe { slice::from_raw_parts_mut(markers, len) };
        markers.fill(0);
        for hit in handle.matcher.find_overlapping_iter(data) {
            let index = hit.pattern().as_usize();
            let first = handle.offsets[index] as usize;
            let end = handle.offsets[index + 1] as usize;
            for &delta in &handle.displacements[first..end] {
                if let Some(position) = hit.start().checked_add_signed(delta as isize) {
                    if let Some(marker) = markers.get_mut(position) {
                        *marker = 1;
                    }
                }
            }
        }
        Some(0)
    })
    .ok()
    .flatten()
    .unwrap_or(-1)
}

#[no_mangle]
unsafe extern "C" fn argon_matrix_literal_positions_free(handle: *mut LiteralPositions) {
    if !handle.is_null() {
        let _ = catch_unwind(|| drop(unsafe { Box::from_raw(handle) }));
    }
}

#[no_mangle]
unsafe extern "C" fn argon_matrix_byte_regex_compile(
    pattern: *const c_char,
    engine: c_int,
    match_limit: u32,
    depth_limit: u32,
) -> *mut ByteRegex {
    build(|| {
        if pattern.is_null() {
            return None;
        }
        let source = unsafe { CStr::from_ptr(pattern) }.to_str().ok()?;
        let pref = match engine {
            0 => ByteRegexEngine::Linear,
            1 => ByteRegexEngine::Re2,
            2 | 3 => ByteRegexEngine::Pcre,
            4 => ByteRegexEngine::Fancy,
            _ => return None,
        };
        let config = Pcre2Config {
            jit: engine == 2,
            match_limit: (match_limit != 0).then_some(match_limit),
            depth_limit: (depth_limit != 0).then_some(depth_limit),
            ..Pcre2Config::default()
        };
        ByteRegex::new(source, pref, config).ok()
    })
}

#[no_mangle]
unsafe extern "C" fn argon_matrix_byte_regex_find(
    handle: *const ByteRegex,
    data: *const u8,
    len: usize,
    start: usize,
    match_start: *mut usize,
    match_end: *mut usize,
) -> c_int {
    catch_unwind(|| {
        let handle = unsafe { handle.as_ref() }?;
        let data = unsafe { bytes(data, len) }?;
        if match_start.is_null() || match_end.is_null() {
            return None;
        }
        let result = handle.find_at(data, start).ok()?;
        if let Some((first, end)) = result {
            unsafe {
                match_start.write(first);
                match_end.write(end);
            }
        }
        Some(c_int::from(result.is_some()))
    })
    .ok()
    .flatten()
    .unwrap_or(-1)
}

#[no_mangle]
unsafe extern "C" fn argon_matrix_byte_regex_free(handle: *mut ByteRegex) {
    if !handle.is_null() {
        let _ = catch_unwind(|| drop(unsafe { Box::from_raw(handle) }));
    }
}

/// Shared subset whose consuming byte literals can be parsed with Rust's HIR
/// for PCRE2 proofs. Class syntax and escapes differ between the engines.
fn shared_pcre_atom_syntax(pattern: &[u8]) -> bool {
    let mut at = 0;
    let mut in_class = false;
    while let Some(&b) = pattern.get(at) {
        let next = pattern.get(at + 1).copied();
        match b {
            b'\\' => {
                at += 1;
                match next {
                    Some(b'x') => {
                        if !pattern
                            .get(at + 1..at + 3)
                            .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
                        {
                            return false;
                        }
                        at += 2;
                    }
                    Some(
                        b't' | b'n' | b'r' | b'f' | b'a' | b'd' | b'D' | b's' | b'S' | b'w' | b'W',
                    ) => {}
                    Some(ch) if ch.is_ascii_punctuation() => {}
                    _ => return false,
                }
            }
            b'[' => {
                let negated = next == Some(b'^');
                let first = pattern.get(at + 1 + usize::from(negated));
                // A leading closing bracket is a literal in a PCRE2 class.
                // Keep this syntax outside the shared subset.
                if in_class || first == Some(&b']') {
                    return false;
                }
                in_class = true;
            }
            b']' => in_class = false,
            b'&' | b'~' | b'-' if in_class && next == Some(b) => return false,
            b'(' if !in_class && next == Some(b'*') => return false,
            b'(' if !in_class && next == Some(b'?') => {
                if pattern.get(at + 2) != Some(&b':') {
                    return false;
                }
                at += 2;
            }
            b'*' | b'+' | b'?' | b'}' if !in_class && next == Some(b'+') => return false,
            0x20..=0x7e => {}
            _ => return false,
        }
        at += 1;
    }
    !in_class
}

/// Certify the raw expression for the PCRE2/Vectorscan byte-language overlap.
/// This is intentionally narrower than the atom extractor, which can ignore
/// syntax whose byte semantics are irrelevant to the required literal.
#[no_mangle]
unsafe extern "C" fn argon_matrix_pcre_vectorscan_syntax(
    expression: *const c_char,
    ascii_caseless: c_int,
) -> c_int {
    catch_unwind(|| {
        if expression.is_null() {
            return false;
        }
        let Ok(source) = unsafe { CStr::from_ptr(expression) }.to_str() else {
            return false;
        };
        let pattern = source.as_bytes();
        if pattern.is_empty() || pattern.len() > 4096 || !shared_pcre_atom_syntax(pattern) {
            return false;
        }

        let mut at = 0;
        let mut in_class = false;
        while let Some(&byte) = pattern.get(at) {
            match byte {
                b'\\' => {
                    at += 1;
                    match pattern[at] {
                        b'x' => {
                            if ascii_caseless != 0 && pattern[at + 1].to_ascii_lowercase() >= b'8' {
                                return false;
                            }
                            at += 2;
                        }
                        b't' | b'n' | b'r' | b'f' | b'a' => {}
                        byte if byte.is_ascii_punctuation() => {}
                        _ => return false,
                    }
                }
                b'[' => {
                    in_class = true;
                    let negated = pattern.get(at + 1) == Some(&b'^');
                    if ascii_caseless != 0 && negated {
                        return false;
                    }
                }
                b']' if in_class => in_class = false,
                b'^' | b'$' | b']' | b'}' if !in_class => return false,
                b'{' if !in_class => {
                    // Avoid backend-specific treatment of malformed or spaced
                    // repeat bounds as literals. Only {n}, {n,} and {n,m} pass.
                    let first = at + 1;
                    at = first;
                    while pattern.get(at).is_some_and(u8::is_ascii_digit) {
                        at += 1;
                    }
                    if at == first {
                        return false;
                    }
                    if pattern.get(at) == Some(&b',') {
                        at += 1;
                        while pattern.get(at).is_some_and(u8::is_ascii_digit) {
                            at += 1;
                        }
                    }
                    if pattern.get(at) != Some(&b'}') {
                        return false;
                    }
                }
                _ => {}
            }
            at += 1;
        }

        regex_syntax::ParserBuilder::new()
            .utf8(false)
            .unicode(false)
            .build()
            .parse(source)
            .ok()
            .and_then(|hir| hir.properties().minimum_len())
            .is_some_and(|minimum| minimum > 0)
    })
    .map(c_int::from)
    .unwrap_or(0)
}

const MAX_REQUIRED_ATOMS: usize = 64;

fn strongest_atoms(groups: impl IntoIterator<Item = Vec<Vec<u8>>>) -> Vec<Vec<u8>> {
    groups
        .into_iter()
        .max_by_key(|group| {
            (
                group.iter().map(Vec::len).min().unwrap_or(0),
                std::cmp::Reverse(group.len()),
            )
        })
        .unwrap_or_default()
}

fn atom(bytes: &[u8]) -> Vec<Vec<u8>> {
    if bytes.len() >= 2 {
        vec![bytes.to_vec()]
    } else {
        Vec::new()
    }
}

/// An alternative with no known literal means the union cannot filter this
/// expression. A cap bounds the filter size without dropping any alternatives.
fn alternative_atoms(groups: impl IntoIterator<Item = Vec<Vec<u8>>>) -> Vec<Vec<u8>> {
    let mut result = Vec::new();
    for group in groups {
        if group.is_empty() || result.len() + group.len() > MAX_REQUIRED_ATOMS {
            return Vec::new();
        }
        result.extend(group);
    }
    result.sort_unstable();
    result.dedup();
    result
}

fn required_hir_atoms(hir: &regex_syntax::hir::Hir) -> Vec<Vec<u8>> {
    use regex_syntax::hir::HirKind;
    match hir.kind() {
        HirKind::Literal(literal) => atom(&literal.0),
        HirKind::Capture(capture) => required_hir_atoms(&capture.sub),
        HirKind::Repetition(rep) if rep.min > 0 => required_hir_atoms(&rep.sub),
        HirKind::Concat(children) => strongest_atoms(children.iter().map(required_hir_atoms)),
        HirKind::Alternation(children) => {
            alternative_atoms(children.iter().map(required_hir_atoms))
        }
        _ => Vec::new(),
    }
}

fn pcre_required_atoms(source: &str) -> Vec<Vec<u8>> {
    if !shared_pcre_atom_syntax(source.as_bytes()) {
        return Vec::new();
    }
    let Ok(hir) = regex_syntax::ParserBuilder::new()
        .utf8(false)
        .unicode(false)
        // Any native dot consumes at most one byte. Treat it as any byte when
        // proving a necessary literal, including under PCRE2 DOTALL.
        .dot_matches_new_line(true)
        .build()
        .parse(source)
    else {
        return Vec::new();
    };
    let mut atoms = required_hir_atoms(&hir);
    if !atoms.iter().all(|atom| atom.len() >= 4) {
        return Vec::new();
    }
    for atom in &mut atoms {
        atom.truncate(32);
        // Use a caseless superset for all eligible patterns. ClamAV's byte
        // PCRE2 uses the default ASCII case tables, without custom tables.
        atom.make_ascii_lowercase();
    }
    atoms
}

struct PcreAtomGate {
    automaton: aho_corasick::AhoCorasick,
    pattern_slots: Vec<Vec<usize>>,
    initial_slots: Vec<u8>,
    covered: usize,
}

#[no_mangle]
unsafe extern "C" fn argon_matrix_pcre_atom_gate_compile(
    expressions: *const *const c_char,
    count: usize,
    covered: *mut usize,
) -> *mut PcreAtomGate {
    build(|| {
        if expressions.is_null()
            || count == 0
            || count > isize::MAX as usize / size_of::<*const c_char>()
        {
            return None;
        }
        let mut mapping = std::collections::BTreeMap::<Vec<u8>, Vec<usize>>::new();
        let mut initial_slots = vec![1; count];
        let mut covered_count = 0;
        for (slot, &expression) in unsafe { slice::from_raw_parts(expressions, count) }
            .iter()
            .enumerate()
        {
            if expression.is_null() {
                continue;
            }
            let Ok(pattern) = unsafe { CStr::from_ptr(expression) }.to_str() else {
                // The HIR parser needs UTF-8. This slot remains a candidate.
                continue;
            };
            let atoms = pcre_required_atoms(pattern);
            if !atoms.is_empty() {
                initial_slots[slot] = 0;
                covered_count += 1;
                for atom in atoms {
                    mapping.entry(atom).or_default().push(slot);
                }
            }
        }
        if mapping.is_empty() {
            return None;
        }
        let automaton = aho_corasick::AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(mapping.keys())
            .ok()?;
        if !covered.is_null() {
            unsafe { covered.write(covered_count) };
        }
        Some(PcreAtomGate {
            automaton,
            pattern_slots: mapping.into_values().collect(),
            initial_slots,
            covered: covered_count,
        })
    })
}

#[no_mangle]
unsafe extern "C" fn argon_matrix_pcre_atom_gate_candidates(
    gate: *const PcreAtomGate,
    data: *const u8,
    len: usize,
    slots: *mut u8,
    count: usize,
) -> c_int {
    catch_unwind(|| {
        let gate = unsafe { gate.as_ref() }?;
        let haystack = unsafe { bytes(data, len) }?;
        if slots.is_null() || count != gate.initial_slots.len() {
            return None;
        }
        let slots = unsafe { slice::from_raw_parts_mut(slots, count) };
        slots.copy_from_slice(&gate.initial_slots);
        let mut remaining = gate.covered;
        for hit in gate.automaton.find_overlapping_iter(haystack) {
            for &slot in &gate.pattern_slots[hit.pattern().as_usize()] {
                if slots[slot] == 0 {
                    slots[slot] = 1;
                    remaining -= 1;
                }
            }
            if remaining == 0 {
                break;
            }
        }
        Some(0)
    })
    .ok()
    .flatten()
    .unwrap_or(-1)
}

#[no_mangle]
unsafe extern "C" fn argon_matrix_pcre_atom_gate_free(gate: *mut PcreAtomGate) {
    if !gate.is_null() {
        let _ = catch_unwind(|| drop(unsafe { Box::from_raw(gate) }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_positions_keep_overlaps_and_clip_displaced_hits() {
        let patterns = [b"aba".as_slice(), b"ba"];
        let views = patterns.map(|p| ByteSlice {
            data: p.as_ptr(),
            len: p.len(),
        });
        let offsets = [0, 3, 4];
        let deltas = [-1, 0, 1000, 4];
        let handle = unsafe {
            argon_matrix_literal_positions_compile(
                views.as_ptr(),
                views.len(),
                offsets.as_ptr(),
                deltas.as_ptr(),
            )
        };
        assert!(!handle.is_null());
        let input = b"ABABA__";
        let mut markers = [255; 7];
        assert_eq!(
            unsafe {
                argon_matrix_literal_positions_scan(
                    handle,
                    input.as_ptr(),
                    input.len(),
                    markers.as_mut_ptr(),
                )
            },
            0
        );
        assert_eq!(markers, [1, 1, 1, 0, 0, 1, 0]);
        unsafe { argon_matrix_literal_positions_free(handle) };
    }

    #[test]
    fn literal_positions_allow_empty_adjacency_lists() {
        let patterns = [b"abc".as_slice(), b"bcd"];
        let views = patterns.map(|pattern| ByteSlice {
            data: pattern.as_ptr(),
            len: pattern.len(),
        });
        let data = b"abcd";
        let delta = [0];
        for (offsets, displacements, expected) in [
            ([0, 0, 1], delta.as_ptr(), [0, 1, 0, 0]),
            ([0, 0, 0], std::ptr::null(), [0, 0, 0, 0]),
        ] {
            let handle = unsafe {
                argon_matrix_literal_positions_compile(
                    views.as_ptr(),
                    views.len(),
                    offsets.as_ptr(),
                    displacements,
                )
            };
            assert!(!handle.is_null());
            let mut markers = [255; 4];
            assert_eq!(
                unsafe {
                    argon_matrix_literal_positions_scan(
                        handle,
                        data.as_ptr(),
                        data.len(),
                        markers.as_mut_ptr(),
                    )
                },
                0
            );
            assert_eq!(markers, expected);
            unsafe { argon_matrix_literal_positions_free(handle) };
        }
    }

    #[test]
    fn literal_presence_marks_nested_overlapping_and_case_folded_atoms() {
        let patterns = [b"abc".as_slice(), b"bc", b"bcd", b"absent"];
        let views = patterns.map(|p| ByteSlice {
            data: p.as_ptr(),
            len: p.len(),
        });
        let input = b"ABCD";
        for (nocase, expected) in [(0, [0, 0, 0, 0]), (1, [1, 1, 1, 0])] {
            let handle = unsafe {
                argon_matrix_literal_presence_compile(views.as_ptr(), views.len(), nocase)
            };
            assert!(!handle.is_null());
            let mut slots = [255; 4];
            assert_eq!(
                unsafe {
                    argon_matrix_literal_presence_scan(
                        handle,
                        input.as_ptr(),
                        input.len(),
                        slots.as_mut_ptr(),
                        slots.len(),
                    )
                },
                0
            );
            assert_eq!(slots, expected);
            unsafe { argon_matrix_literal_presence_free(handle) };
        }
    }

    #[test]
    fn pcre_prefilter_uses_only_unambiguous_class_syntax() {
        assert!(shared_pcre_atom_syntax(b"[ab]Marker"));
        assert!(shared_pcre_atom_syntax(b"[^ab]Marker"));
        assert!(!shared_pcre_atom_syntax(b"[]a]Marker"));
        assert!(!shared_pcre_atom_syntax(b"[^]a]Marker"));
    }

    #[test]
    fn pcre_prefilter_preserves_uncovered_slots_for_raw_bytes() {
        let raw = CStr::from_bytes_with_nul(b"Raw\xffMarker\0").unwrap();
        let patterns = [raw.as_ptr(), cr"OrdinaryMarker".as_ptr()];
        let mut covered = 0;
        let gate = unsafe {
            argon_matrix_pcre_atom_gate_compile(patterns.as_ptr(), patterns.len(), &mut covered)
        };
        assert!(!gate.is_null());
        assert_eq!(covered, 1);
        let data = b"Plain text";
        let mut slots = [255; 2];
        assert_eq!(
            unsafe {
                argon_matrix_pcre_atom_gate_candidates(
                    gate,
                    data.as_ptr(),
                    data.len(),
                    slots.as_mut_ptr(),
                    slots.len(),
                )
            },
            0
        );
        assert_eq!(slots, [1, 0]);
        unsafe { argon_matrix_pcre_atom_gate_free(gate) };
    }

    #[test]
    fn pcre_atom_gate_keeps_all_alternatives_and_defaults_to_candidates() {
        let patterns = [
            cr"(?:LongMarker[0-9]|OtherMarker\d)",
            c"(?:OtherMarker|.)",
            c"(?<=START)LongMarker",
            c"optional(?:REQUIRED)?",
            cr"(?:LeftMarker|RightMarker)\x00",
        ];
        let patterns = patterns.map(|p| p.as_ptr());
        let mut covered = 0;
        let gate = unsafe {
            argon_matrix_pcre_atom_gate_compile(patterns.as_ptr(), patterns.len(), &mut covered)
        };
        assert!(!gate.is_null());
        assert_eq!(covered, 3);
        for (payload, expected) in [
            (&b"noise"[..], [0, 1, 1, 0, 0]),
            (&b"LONGMARKER7\x00 rightmarker\x00"[..], [1, 1, 1, 0, 1]),
            (&b"othermarker9 OPTIONAL"[..], [1, 1, 1, 1, 0]),
        ] {
            let mut slots = [255u8; 5];
            let status = unsafe {
                argon_matrix_pcre_atom_gate_candidates(
                    gate,
                    payload.as_ptr(),
                    payload.len(),
                    slots.as_mut_ptr(),
                    slots.len(),
                )
            };
            assert_eq!(status, 0);
            assert_eq!(slots, expected);
        }
        unsafe { argon_matrix_pcre_atom_gate_free(gate) };
    }
}
