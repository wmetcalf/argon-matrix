//! MinHash set-similarity — the matching primitive behind code-similarity toolkits
//! like MCRIT (function-level MinHash over disassembly "shingles"). MinHash estimates
//! the Jaccard similarity of two sets from fixed-length signatures: the fraction of
//! equal signature positions approximates `|A∩B| / |A∪B|`.
//!
//! argon-matrix uses this two ways:
//!   * **Consume** signatures produced upstream (e.g. MCRIT/SMDA over code functions,
//!     or an import-set / string-set shingler) — a document node carries a hex
//!     signature and a `minhash` rule matches when its reference is similar enough.
//!   * **Compute** a signature over raw bytes via n-gram shingles ([`signature`]) so
//!     generic whole-artifact / token-set similarity works without an external tool.
//!
//! The comparison ([`jaccard`]) is the exact confirm; [`LshIndex`] is the sound LSH
//! candidacy index for scalable similarity SEARCH over a corpus (the MCRIT
//! family-attribution use case), like the BK-tree for perceptual hashes.

/// A 64-bit mix (splitmix64 finalizer) — the base hash for a shingle.
fn mix64(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d049bb133111eb);
    x ^ (x >> 31)
}

/// FNV-1a of a byte shingle → the value fed through the per-permutation mixers.
fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Compute a `num_perms`-position MinHash signature over the `ngram`-byte shingles of
/// `data` (universal-hashing permutations: position `i` takes the min of
/// `mix64(base ^ seed_i)` across all shingles). Two artifacts sharing many shingles
/// share many signature positions; [`jaccard`] estimates their overlap.
///
/// Returns an all-`u64::MAX` signature for input shorter than one shingle (empty set).
pub fn signature(data: &[u8], num_perms: usize, ngram: usize) -> Vec<u64> {
    let mut sig = vec![u64::MAX; num_perms];
    let ngram = ngram.max(1);
    if data.len() < ngram {
        return sig;
    }
    // Distinct per-permutation seeds; odd multipliers keep the mix well-distributed.
    for w in data.windows(ngram) {
        let base = fnv1a(w);
        for (i, s) in sig.iter_mut().enumerate() {
            let h = mix64(base ^ (i as u64).wrapping_mul(0x9e3779b97f4a7c15).wrapping_add(1));
            if h < *s {
                *s = h;
            }
        }
    }
    sig
}

/// Estimated Jaccard similarity in `[0, 1]` — the fraction of equal positions. Returns
/// 0.0 for empty or length-mismatched signatures (incompatible → not similar).
pub fn jaccard(a: &[u64], b: &[u64]) -> f64 {
    if a.is_empty() || a.len() != b.len() {
        return 0.0;
    }
    let eq = a.iter().zip(b).filter(|(x, y)| x == y).count();
    eq as f64 / a.len() as f64
}

/// Encode a signature as lowercase hex (each `u64` big-endian, 16 hex chars).
pub fn to_hex(sig: &[u64]) -> String {
    let mut s = String::with_capacity(sig.len() * 16);
    for &v in sig {
        use std::fmt::Write;
        let _ = write!(s, "{v:016x}");
    }
    s
}

/// Parse a hex MinHash signature (produced by [`to_hex`] or a compatible tool). `Err`
/// on non-hex input or a length that is not a whole number of `u64`s.
pub fn from_hex(hex: &str) -> Result<Vec<u64>, String> {
    let hex = hex.trim();
    if hex.is_empty() || !hex.len().is_multiple_of(16) {
        return Err(format!(
            "minhash signature must be a non-empty multiple of 16 hex chars, got {}",
            hex.len()
        ));
    }
    let mut out = Vec::with_capacity(hex.len() / 16);
    for chunk in hex.as_bytes().chunks(16) {
        let s = std::str::from_utf8(chunk).map_err(|_| "minhash: non-utf8 hex".to_string())?;
        let v = u64::from_str_radix(s, 16).map_err(|e| format!("minhash: bad hex ({e})"))?;
        out.push(v);
    }
    Ok(out)
}

/// A MinHash LSH candidacy index for scalable similarity SEARCH over a corpus of
/// signatures (the MCRIT use case: "which known families does this sample's code
/// resemble?"). Indexes each signature by every `(length, position, value)` — one row
/// per band — so [`query`](LshIndex::query) returns a **sound superset** of all
/// indexed ids with positive Jaccard similarity to the query: a true match shares at
/// least one equal position, so it is never missed. The caller confirms candidates
/// with [`jaccard`] against the threshold. Signatures of different length never
/// cross-match (their Jaccard is 0 anyway).
#[derive(Debug, Default)]
pub struct LshIndex {
    buckets: std::collections::HashMap<(usize, usize, u64), Vec<usize>>,
}

impl LshIndex {
    pub fn new() -> Self {
        Self::default()
    }

    /// Index signature `sig` under `id`.
    pub fn insert(&mut self, id: usize, sig: &[u64]) {
        for (pos, &v) in sig.iter().enumerate() {
            self.buckets
                .entry((sig.len(), pos, v))
                .or_default()
                .push(id);
        }
    }

    /// Candidate ids sharing ≥ 1 `(position, value)` with `sig` — a superset of every
    /// indexed id with Jaccard > 0 to `sig`. Deduped; order is first-seen.
    pub fn query(&self, sig: &[u64]) -> Vec<usize> {
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for (pos, &v) in sig.iter().enumerate() {
            if let Some(ids) = self.buckets.get(&(sig.len(), pos, v)) {
                for &id in ids {
                    if seen.insert(id) {
                        out.push(id);
                    }
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lsh_index_returns_similar_candidates_soundly() {
        // A small corpus + a query similar to one entry, unrelated to the rest.
        let corpus: Vec<Vec<u64>> = [
            &b"the quick brown fox jumps over the lazy dog and keeps on running"[..],
            &b"completely unrelated content alpha beta gamma delta epsilon zeta"[..],
            &b"another distinct string with no overlap lorem ipsum dolor sit amet"[..],
        ]
        .iter()
        .map(|d| signature(d, 128, 4))
        .collect();
        let mut idx = LshIndex::new();
        for (i, s) in corpus.iter().enumerate() {
            idx.insert(i, s);
        }

        let query = signature(
            b"the quick brown fox jumps over the lazy dog and keeps on walking",
            128,
            4,
        );
        let candidates = idx.query(&query);
        assert!(
            candidates.contains(&0),
            "the near-duplicate must be a candidate"
        );

        // Soundness: EVERY corpus entry with positive Jaccard to the query is returned.
        for (i, s) in corpus.iter().enumerate() {
            if jaccard(&query, s) > 0.0 {
                assert!(
                    candidates.contains(&i),
                    "id {i} (jaccard>0) must be a candidate"
                );
            }
        }
        // Confirm step: only id 0 clears a real threshold.
        let confirmed: Vec<usize> = candidates
            .iter()
            .copied()
            .filter(|&i| jaccard(&query, &corpus[i]) >= 0.4)
            .collect();
        assert_eq!(confirmed, vec![0]);
    }

    #[test]
    fn identical_data_is_fully_similar() {
        let a = signature(b"the quick brown fox jumps over the lazy dog", 64, 4);
        let b = signature(b"the quick brown fox jumps over the lazy dog", 64, 4);
        assert_eq!(jaccard(&a, &b), 1.0);
    }

    #[test]
    fn similar_data_scores_high_dissimilar_low() {
        let base = b"the quick brown fox jumps over the lazy dog and runs away quickly";
        let near = b"the quick brown fox jumps over the lazy dog and walks away slowly";
        let far = b"completely different content with no shared shingles whatsoever!!";
        let sb = signature(base, 128, 4);
        let hi = jaccard(&sb, &signature(near, 128, 4));
        let lo = jaccard(&sb, &signature(far, 128, 4));
        assert!(hi > 0.5, "near-duplicate should score high, got {hi}");
        assert!(lo < 0.2, "unrelated should score low, got {lo}");
        assert!(hi > lo);
    }

    #[test]
    fn hex_round_trips() {
        let sig = signature(b"hello world minhash round trip", 32, 3);
        let hex = to_hex(&sig);
        assert_eq!(hex.len(), 32 * 16);
        assert_eq!(from_hex(&hex).unwrap(), sig);
    }

    #[test]
    fn bad_hex_and_shape_mismatch() {
        assert!(from_hex("").is_err());
        assert!(from_hex("abc").is_err()); // not a multiple of 16
        assert_eq!(jaccard(&[1, 2, 3], &[1, 2]), 0.0); // length mismatch
    }
}
