//! The multi-pattern matcher (MPM) prefilter backend — Stage 1 of the scan.
//!
//! Given all rules' literal atoms, the MPM reports which atoms occur across a
//! document's buffers so only the corresponding rules get full Stage-2
//! evaluation. The default backend is `aho-corasick` (pure Rust, sound, handles
//! arbitrary bytes). The `vectorscan` cargo feature swaps in Vectorscan
//! (SIMD, high-throughput) where it earns its place.

use crate::config::{MpmBackend, MpmStrategy};

/// A compiled multi-pattern matcher (Stage 1). The `aho-corasick` backend carries
/// the [`MpmStrategy`] that decides how its un-prefiltered overlapping enumerator
/// is fed (whole-buffer, behind an existence gate, or windowed). The `vectorscan`
/// backend self-prefilters and ignores the strategy.
#[derive(Debug)]
pub(crate) struct Mpm {
    kind: MpmKind,
}

#[derive(Debug)]
enum MpmKind {
    /// No atoms registered — every rule is always-evaluated.
    Empty,
    /// Aho-corasick enumeration (sound), driven by an [`MpmStrategy`].
    Aho(AhoMpm),
    #[cfg(feature = "vectorscan")]
    Vectorscan {
        database: vectorscan_rs::BlockDatabase,
        atom_count: usize,
    },
}

/// The pure-Rust aho-corasick MPM and its enumeration strategy.
#[derive(Debug)]
struct AhoMpm {
    /// `Standard` match kind — enumerates *all* atom occurrences, including
    /// overlapping ones (required for sound candidacy). It has NO SIMD prefilter,
    /// so on its own it is slow on no-match / sparse buffers; `seed` accelerates it.
    full: aho_corasick::AhoCorasick,
    /// `LeftmostFirst` automaton — the crate enables its SIMD prefilter
    /// (Teddy/memchr) for leftmost match kinds but NOT for `Standard`, so this
    /// scans ~8x faster. Used as a fast existence check ([`MpmStrategy::Gate`],
    /// `is_match`) or a fast position-finder ([`MpmStrategy::Windowed`],
    /// `find_iter`). `None` for [`MpmStrategy::Full`].
    seed: Option<aho_corasick::AhoCorasick>,
    strategy: MpmStrategy,
    /// Longest atom byte length. The windowed strategy's right margin is
    /// `max_atom_len - 1` so a candidate window always covers the longest atom's
    /// tail (see [`MpmStrategy::Windowed`]).
    max_atom_len: usize,
}

impl Mpm {
    pub(crate) fn build(
        atoms: &[Vec<u8>],
        backend: MpmBackend,
        strategy: MpmStrategy,
    ) -> Result<Self, String> {
        if atoms.is_empty() {
            return Ok(Mpm {
                kind: MpmKind::Empty,
            });
        }
        let kind = match backend {
            MpmBackend::AhoCorasick => MpmKind::Aho(AhoMpm::build(atoms, strategy)?),
            // Use the portable backend when the native compiler rejects a
            // particular table, such as atoms above its expression size limit.
            MpmBackend::Vectorscan => match build_vectorscan(atoms) {
                Ok(kind) => kind,
                Err(_) if cfg!(feature = "vectorscan") => {
                    MpmKind::Aho(AhoMpm::build(atoms, strategy)?)
                }
                Err(error) => return Err(error),
            },
        };
        Ok(Mpm { kind })
    }

    /// Invoke `hit(atom_index)` for atom occurrences across `buffers`; stop early
    /// (across all buffers) as soon as `hit` returns `false`. Candidacy only needs
    /// each pattern's *first* occurrence, so the caller returns `false` once every
    /// pattern has been seen — turning the all-occurrences overlapping scan into a
    /// first-hit scan (the fast_pattern early-exit). The Vectorscan backend reuses
    /// a single scanner (scratch) across buffers.
    pub(crate) fn scan_buffers(&self, buffers: &[&[u8]], hit: &mut dyn FnMut(usize) -> bool) {
        match &self.kind {
            MpmKind::Empty => {}
            MpmKind::Aho(a) => {
                for buf in buffers {
                    if !a.scan_one(buf, hit) {
                        return;
                    }
                }
            }
            #[cfg(feature = "vectorscan")]
            MpmKind::Vectorscan {
                database,
                atom_count,
            } => {
                scan_or_admit_all(*atom_count, hit, |hit| {
                    try_vectorscan(database, buffers, hit)
                });
            }
        }
    }
}

#[cfg(feature = "vectorscan")]
fn scan_or_admit_all(
    atom_count: usize,
    hit: &mut dyn FnMut(usize) -> bool,
    scan: impl FnOnce(&mut dyn FnMut(usize) -> bool) -> bool,
) {
    if !scan(hit) {
        // Any atom may have been present in the unprocessed input.
        for id in 0..atom_count {
            if !hit(id) {
                break;
            }
        }
    }
}

#[cfg(feature = "vectorscan")]
pub(crate) fn try_vectorscan(
    database: &vectorscan_rs::BlockDatabase,
    buffers: &[&[u8]],
    hit: &mut dyn FnMut(usize) -> bool,
) -> bool {
    use vectorscan_rs::Scan;
    let Ok(mut scanner) = database.create_scanner() else {
        return false;
    };
    for buf in buffers {
        // The block scanner would silently truncate a length larger than u32.
        if u32::try_from(buf.len()).is_err() {
            return false;
        }
        match scanner.scan(buf, |id, _, _, _| {
            if hit(id as usize) {
                Scan::Continue
            } else {
                Scan::Terminate
            }
        }) {
            Ok(Scan::Continue) => {}
            Ok(Scan::Terminate) => return true,
            Err(_) => return false,
        }
    }
    true
}

impl AhoMpm {
    fn build(atoms: &[Vec<u8>], strategy: MpmStrategy) -> Result<Self, String> {
        let full = aho_corasick::AhoCorasick::builder()
            .match_kind(aho_corasick::MatchKind::Standard)
            .build(atoms)
            .map_err(|e| format!("aho-corasick MPM build failed: {e}"))?;
        // Gate and Windowed need the SIMD-prefiltered LeftmostFirst automaton.
        let seed = match strategy {
            MpmStrategy::Full => None,
            MpmStrategy::Gate | MpmStrategy::Windowed => Some(
                aho_corasick::AhoCorasick::builder()
                    .match_kind(aho_corasick::MatchKind::LeftmostFirst)
                    .build(atoms)
                    .map_err(|e| format!("aho-corasick seed build failed: {e}"))?,
            ),
        };
        Ok(Self {
            full,
            seed,
            strategy,
            max_atom_len: atoms.iter().map(Vec::len).max().unwrap_or(0),
        })
    }

    /// Enumerate atom occurrences in `buf` per the strategy, invoking `hit`.
    /// Returns `false` if `hit` asked to stop (so the caller halts across the
    /// remaining buffers). Every strategy is sound: it reports a superset of the
    /// true atom occurrences (Stage 2 confirms the full pattern).
    fn scan_one(&self, buf: &[u8], hit: &mut dyn FnMut(usize) -> bool) -> bool {
        match self.strategy {
            MpmStrategy::Full => self.enum_overlapping(buf, hit),
            MpmStrategy::Gate => {
                // SIMD existence check; skip the un-prefiltered overlapping scan on
                // buffers with no atom at all. `is_match` is exact, so this drops no
                // candidacy. A missing seed (shouldn't happen for Gate) admits all.
                if self.seed.as_ref().is_none_or(|g| g.is_match(buf)) {
                    self.enum_overlapping(buf, hit)
                } else {
                    true
                }
            }
            MpmStrategy::Windowed => self.scan_windowed(buf, hit),
        }
    }

    /// Run the `Standard` overlapping enumerator over `buf`, reporting each match's
    /// pattern id. Pattern ids are global to the automaton, so running over a
    /// sub-slice reports the same ids as a whole-buffer scan. Returns `false` on
    /// early-exit.
    fn enum_overlapping(&self, buf: &[u8], hit: &mut dyn FnMut(usize) -> bool) -> bool {
        for m in self.full.find_overlapping_iter(buf) {
            if !hit(m.pattern().as_usize()) {
                return false;
            }
        }
        true
    }

    /// Windowed strategy: a SIMD-prefiltered `LeftmostFirst` pass finds candidate
    /// positions, then the overlapping enumerator runs only inside small margined
    /// windows around them.
    ///
    /// Soundness: `find_iter` returns non-overlapping leftmost matches; at every
    /// position in a *gap* between (or before/after) those matches, NO pattern
    /// matches — otherwise the leftmost iterator would have reported it there. So
    /// every atom occurrence's start position lies inside some leftmost-match span
    /// `[m.start, m.end)`. An atom of length `L ≤ max_atom_len` starting at
    /// `p ≤ m.end-1` ends at `p+L ≤ m.end + max_atom_len - 1`, which the right
    /// margin covers; the left margin covers atoms whose start precedes `m.start`.
    /// Thus every true occurrence is fully contained in some window. Windows are
    /// merged so each region is enumerated at most once.
    fn scan_windowed(&self, buf: &[u8], hit: &mut dyn FnMut(usize) -> bool) -> bool {
        let Some(seed) = self.seed.as_ref() else {
            // Defensive: no seed → whole-buffer overlapping enum (sound).
            return self.enum_overlapping(buf, hit);
        };
        let margin = self.max_atom_len.saturating_sub(1);
        let mut win: Option<(usize, usize)> = None;
        for m in seed.find_iter(buf) {
            let s = m.start().saturating_sub(margin);
            let e = (m.end() + margin).min(buf.len());
            match win {
                // Overlapping/adjacent window (find_iter yields increasing starts,
                // so `s` is monotonic) → extend.
                Some((_, we)) if s <= we => win.as_mut().unwrap().1 = we.max(e),
                Some((ws, we)) => {
                    if !self.enum_overlapping(&buf[ws..we], hit) {
                        return false;
                    }
                    win = Some((s, e));
                }
                None => win = Some((s, e)),
            }
        }
        if let Some((ws, we)) = win {
            if !self.enum_overlapping(&buf[ws..we], hit) {
                return false;
            }
        }
        true
    }
}

#[cfg(feature = "vectorscan")]
fn build_vectorscan(atoms: &[Vec<u8>]) -> Result<MpmKind, String> {
    use vectorscan_rs::{BlockDatabase, Flag, Pattern};
    u32::try_from(atoms.len()).map_err(|_| "too many Vectorscan atoms".to_string())?;
    // Preserve compact ASCII and encode binary bytes as regex literals.
    let patterns: Vec<Pattern> = atoms
        .iter()
        .enumerate()
        .map(|(i, a)| Pattern::new(regex_escape_bytes(a), Flag::SINGLEMATCH, Some(i as u32)))
        .collect();
    BlockDatabase::new(patterns)
        .map(|database| MpmKind::Vectorscan {
            database,
            atom_count: atoms.len(),
        })
        .map_err(|e| format!("vectorscan MPM build failed: {e:?}"))
}

#[cfg(not(feature = "vectorscan"))]
fn build_vectorscan(_atoms: &[Vec<u8>]) -> Result<MpmKind, String> {
    Err(
        "vectorscan MPM backend selected but the `vectorscan` cargo feature is not enabled"
            .to_string(),
    )
}

#[cfg(feature = "vectorscan")]
fn regex_escape_bytes(atom: &[u8]) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = Vec::with_capacity(atom.len());
    for &b in atom {
        if b == 0 || !b.is_ascii() {
            out.extend_from_slice(&[
                b'\\',
                b'x',
                HEX[usize::from(b >> 4)],
                HEX[usize::from(b & 15)],
            ]);
        } else {
            if br"\^$.|?*+()[]{}".contains(&b) {
                out.push(b'\\');
            }
            out.push(b);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[cfg(feature = "vectorscan")]
    #[test]
    fn vectorscan_admits_binary_atoms_including_nul() {
        let atoms = [b"\0\xff+".to_vec(), b"\0\xfe+".to_vec()];
        let mpm = Mpm::build(&atoms, MpmBackend::Vectorscan, MpmStrategy::Full).unwrap();
        let mut matches = Vec::new();
        mpm.scan_buffers(&[b"prefix\0\xff+suffix"], &mut |id| {
            matches.push(id);
            true
        });
        assert_eq!(matches, [0]);
    }

    #[cfg(feature = "vectorscan")]
    #[test]
    fn vectorscan_handles_long_ascii_atoms_without_expanding_every_byte() {
        let atom = vec![b'a'; 4_001];
        let mpm = Mpm::build(&[atom.clone()], MpmBackend::Vectorscan, MpmStrategy::Full).unwrap();
        assert!(matches!(mpm.kind, MpmKind::Vectorscan { .. }));
        let mut hits = Vec::new();
        mpm.scan_buffers(&[&atom], &mut |id| {
            hits.push(id);
            true
        });
        assert_eq!(hits, [0]);
    }

    #[cfg(feature = "vectorscan")]
    #[test]
    fn native_compile_limit_uses_aho_corasick() {
        let atom = vec![b'z'; 16_001];
        let mpm = Mpm::build(&[atom.clone()], MpmBackend::Vectorscan, MpmStrategy::Full).unwrap();
        assert!(matches!(mpm.kind, MpmKind::Aho(_)));
        let mut hits = Vec::new();
        mpm.scan_buffers(&[&atom], &mut |id| {
            hits.push(id);
            true
        });
        assert_eq!(hits, [0]);
    }

    #[cfg(feature = "vectorscan")]
    #[test]
    fn failed_native_prefilter_admits_all_atoms() {
        let mut matches = BTreeSet::new();
        scan_or_admit_all(
            3,
            &mut |id| {
                matches.insert(id);
                true
            },
            |hit| {
                hit(1);
                false
            },
        );
        assert_eq!(matches, BTreeSet::from([0, 1, 2]));

        let mut stopped = Vec::new();
        scan_or_admit_all(
            3,
            &mut |id| {
                stopped.push(id);
                false
            },
            |hit| {
                assert!(!hit(1));
                true // try_vectorscan treats caller termination as success.
            },
        );
        assert_eq!(stopped, [1]);
    }

    /// The full set of pattern ids reported as candidates by `strategy` over one
    /// buffer (no early-exit, so this is the complete candidacy set).
    fn candidacy(atoms: &[Vec<u8>], strategy: MpmStrategy, buf: &[u8]) -> BTreeSet<usize> {
        let mpm = Mpm::build(atoms, MpmBackend::AhoCorasick, strategy).unwrap();
        let mut set = BTreeSet::new();
        mpm.scan_buffers(&[buf], &mut |id| {
            set.insert(id);
            true
        });
        set
    }

    /// GOLDEN soundness test: the windowed (and gated) strategies must report the
    /// EXACT same candidacy set as the un-prefiltered whole-buffer overlapping scan
    /// (`Full`), for every randomized (atoms, buffer). The small alphabet — with
    /// repeats, a NUL, and short atoms — densely produces the overlap, containment,
    /// duplicate, and gap cases the windowing math must get right. A mismatch is a
    /// dropped candidate, i.e. a false negative. Deterministic xorshift so a
    /// failure reproduces.
    #[test]
    fn windowed_and_gate_candidacy_match_full_randomized() {
        const ALPHABET: &[u8] = b"abMZ\x00\x01";
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut rng = || {
            let mut x = state;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            state = x;
            x
        };
        for _ in 0..8_000 {
            let n_atoms = (rng() % 6 + 1) as usize;
            let atoms: Vec<Vec<u8>> = (0..n_atoms)
                .map(|_| {
                    let len = (rng() % 4 + 1) as usize;
                    (0..len)
                        .map(|_| ALPHABET[rng() as usize % ALPHABET.len()])
                        .collect()
                })
                .collect();
            let buf_len = (rng() % 41) as usize;
            let buf: Vec<u8> = (0..buf_len)
                .map(|_| ALPHABET[rng() as usize % ALPHABET.len()])
                .collect();

            let full = candidacy(&atoms, MpmStrategy::Full, &buf);
            let gate = candidacy(&atoms, MpmStrategy::Gate, &buf);
            let windowed = candidacy(&atoms, MpmStrategy::Windowed, &buf);
            assert_eq!(full, gate, "gate != full\natoms={atoms:?}\nbuf={buf:?}");
            assert_eq!(
                full, windowed,
                "windowed != full\natoms={atoms:?}\nbuf={buf:?}"
            );
        }
    }
}
