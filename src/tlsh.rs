//! TLSH fuzzy hashing — whole-artifact locality-sensitive similarity (Trend Micro
//! TLSH). The malware-clustering companion to the set-similarity (`minhash`) and
//! perceptual (`hamming`) predicates: a `tlsh` rule matches when a node's stored TLSH
//! hash is within `max_distance` of the reference. Distance grows with dissimilarity
//! (0 = identical; a "similar" threshold is typically ~30–70).
//!
//! argon both CONSUMES stored TLSH hashes (a node value) and COMPUTES them from bytes
//! ([`hash`]) — TLSH needs at least 50 bytes with some variance, else `None`.

pub use tlsh_fixed::Tlsh;
use tlsh_fixed::{BucketKind, ChecksumKind, TlshBuilder, Version};

/// Compute a TLSH hash string of `data`, or `None` if it is too short / too uniform
/// for TLSH (needs >= 50 bytes with enough byte diversity).
pub fn hash(data: &[u8]) -> Option<String> {
    let mut b = TlshBuilder::new(
        BucketKind::Bucket128,
        ChecksumKind::OneByte,
        Version::Version4,
    );
    b.update(data);
    b.build().ok().map(|t| t.hash())
}

/// Parse a TLSH hex hash string into a comparable [`Tlsh`].
pub fn parse(hex: &str) -> Result<Tlsh, String> {
    use std::str::FromStr;
    Tlsh::from_str(hex).map_err(|e| format!("bad TLSH hash: {e}"))
}

/// Length-aware distance between two TLSH hashes (0 = identical).
pub fn distance(a: &Tlsh, b: &Tlsh) -> usize {
    a.diff(b, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Deterministic ~1 KiB buffers with tunable divergence for TLSH (needs >= 50 B).
    fn buf(seed: u8, flip: usize) -> Vec<u8> {
        let mut v: Vec<u8> = (0..1024u32)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
            .collect();
        let n = v.len();
        for i in 0..flip {
            v[i % n] ^= 0xff;
        }
        v
    }

    #[test]
    fn similar_bytes_are_close_dissimilar_far() {
        let base = hash(&buf(0, 0)).expect("tlsh of base");
        let near = hash(&buf(0, 8)).expect("tlsh of near");
        let far = hash(&buf(200, 400)).expect("tlsh of far");
        let (b, n, f) = (
            parse(&base).unwrap(),
            parse(&near).unwrap(),
            parse(&far).unwrap(),
        );
        let d_near = distance(&b, &n);
        let d_far = distance(&b, &f);
        assert_eq!(distance(&b, &b), 0, "identical hashes have distance 0");
        assert!(
            d_near < d_far,
            "near ({d_near}) should be closer than far ({d_far})"
        );
    }

    #[test]
    fn too_short_input_has_no_hash() {
        assert!(hash(b"tiny").is_none());
        assert!(parse("not a tlsh hash").is_err());
    }
}
