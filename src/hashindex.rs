//! Stage-1 perceptual-hash prefilter: a per-shape BK-tree index over the
//! reference hashes of positive `hamming` predicates.
//!
//! Hamming distance is a true metric on equal-shape perceptual hashes (it obeys
//! the triangle inequality), so a Burkhard-Keller tree gives a pruned
//! within-radius lookup instead of comparing every reference. Each distinct hash
//! **shape** gets its own tree, because [`Hash::subtract`] is only defined
//! between equal shapes; trees are keyed by a parser selector (`flat_size`:
//! `None` = square `hex_to_hash`, `Some(binbits)` = colorhash
//! `hex_to_flathash`) and further partitioned by `subtract`-compatibility so two
//! square hashes of different bit-lengths never share a tree.
//!
//! This is what lets `hamming` rules participate in the candidate prefilter
//! rather than being always-evaluated: a document hash queries the index and
//! only the rules whose reference is within their own `max` distance become
//! candidates. Stage 2 still does the exact per-rule check, so the index only
//! ever needs to avoid false negatives — which the radius bound guarantees.

use rosetta_squint_hash::{hex_to_flathash, hex_to_hash, Hash};

/// A hamming anchor harvested from a rule's positive `hamming` predicate. The
/// `reference`/`max`/`flat_size` mirror [`crate::matcher::Matcher::Hamming`];
/// `rule` is the index of the owning rule in the compiled set.
#[derive(Debug, Clone)]
pub(crate) struct HashAnchor {
    pub reference: Hash,
    pub max: usize,
    pub flat_size: Option<usize>,
    pub rule: usize,
}

#[derive(Debug)]
struct BkNode {
    hash: Hash,
    /// Rules anchored on this exact reference hash: `(rule index, max distance)`.
    payload: Vec<(usize, usize)>,
    /// `(edge distance, child node index)` into the arena. Branching factor is
    /// bounded by `bit_count + 1`, so a linear scan is fine.
    children: Vec<(usize, usize)>,
}

#[derive(Debug)]
struct BkTree {
    /// Parser selector for document strings: `None` = square (`hex_to_hash`),
    /// `Some(binbits)` = colorhash (`hex_to_flathash`).
    flat_size: Option<usize>,
    /// Arena; `nodes[0]` is the root when non-empty.
    nodes: Vec<BkNode>,
    /// Largest acceptance radius (`max`) across the whole tree — the query radius.
    max_radius: usize,
}

impl BkTree {
    fn new(flat_size: Option<usize>) -> Self {
        BkTree {
            flat_size,
            nodes: Vec::new(),
            max_radius: 0,
        }
    }

    fn insert(&mut self, hash: Hash, rule: usize, max: usize) {
        self.max_radius = self.max_radius.max(max);
        if self.nodes.is_empty() {
            self.nodes.push(BkNode {
                hash,
                payload: vec![(rule, max)],
                children: Vec::new(),
            });
            return;
        }
        let mut cur = 0usize;
        loop {
            // Within a shape-bucketed tree subtract always succeeds; if a caller
            // ever mixes shapes, drop the anchor rather than panic.
            let d = match self.nodes[cur].hash.subtract(&hash) {
                Ok(d) => d,
                Err(_) => return,
            };
            if d == 0 {
                self.nodes[cur].payload.push((rule, max));
                return;
            }
            match self.nodes[cur].children.iter().find(|(e, _)| *e == d) {
                Some(&(_, next)) => cur = next,
                None => {
                    let idx = self.nodes.len();
                    self.nodes.push(BkNode {
                        hash,
                        payload: vec![(rule, max)],
                        children: Vec::new(),
                    });
                    self.nodes[cur].children.push((d, idx));
                    return;
                }
            }
        }
    }

    /// Push the rule indices whose reference is within their own `max` distance
    /// of `q` into `out`. `q` must already be parsed in this tree's shape. `cap`
    /// (if set) bounds the effective radius — both the visited band and per-rule
    /// acceptance — so a huge rule `max` can't degenerate the search into a full-tree
    /// scan; matches beyond `cap` are then NOT reported (returns `true` if it clamped).
    fn query(&self, q: &Hash, cap: Option<usize>, out: &mut Vec<usize>) -> bool {
        if self.nodes.is_empty() {
            return false;
        }
        let clamped = cap.is_some_and(|c| self.max_radius > c);
        let acc_cap = cap.unwrap_or(usize::MAX);
        // Visited band: the smaller of the index's natural radius and the cap.
        let r = self.max_radius.min(acc_cap);
        let mut stack = vec![0usize];
        while let Some(cur) = stack.pop() {
            let node = &self.nodes[cur];
            // Shape mismatch (q parsed but a different bit-length than this tree)
            // → the whole tree is incompatible; skip it.
            let d = match node.hash.subtract(q) {
                Ok(d) => d,
                Err(_) => continue,
            };
            for &(rule, max) in &node.payload {
                if d <= max.min(acc_cap) {
                    out.push(rule);
                }
            }
            // Saturating on BOTH ends: a large rule-supplied `max` (→ large radius)
            // must widen the visited band, never overflow it. `d + r` could wrap in
            // release (pruning valid children → Stage-1 false negatives) or panic in
            // an overflow-checked build.
            let lo = d.saturating_sub(r);
            let hi = d.saturating_add(r);
            for &(e, child) in &node.children {
                if e >= lo && e <= hi {
                    stack.push(child);
                }
            }
        }
        clamped
    }
}

/// A collection of per-shape BK-trees over all rules' hamming anchors.
#[derive(Debug, Default)]
pub(crate) struct HashIndex {
    trees: Vec<BkTree>,
}

impl HashIndex {
    pub fn is_empty(&self) -> bool {
        self.trees.is_empty()
    }

    /// Insert a hamming anchor into the matching shape-bucket (or start one).
    pub fn insert(&mut self, a: HashAnchor) {
        for t in &mut self.trees {
            if t.flat_size != a.flat_size {
                continue;
            }
            match t.nodes.first() {
                Some(root) if root.hash.subtract(&a.reference).is_ok() => {
                    t.insert(a.reference, a.rule, a.max);
                    return;
                }
                None => {
                    t.insert(a.reference, a.rule, a.max);
                    return;
                }
                _ => {} // same flat_size but incompatible shape — try next tree
            }
        }
        let mut t = BkTree::new(a.flat_size);
        t.insert(a.reference, a.rule, a.max);
        self.trees.push(t);
    }

    /// Query a candidate document string against every tree, pushing the matched
    /// rule indices into `out`. Non-hash strings simply fail to parse and are
    /// skipped, so it is safe to feed every string-valued node here. `cap` bounds the
    /// search radius (see [`BkTree::query`]); returns the number of tree-queries whose
    /// radius was clamped by it.
    pub fn query_str(&self, s: &str, cap: Option<usize>, out: &mut Vec<usize>) -> usize {
        let mut clamped = 0;
        for t in &self.trees {
            let parsed = match t.flat_size {
                None => hex_to_hash(s).ok(),
                Some(b) => hex_to_flathash(s, b).ok(),
            };
            if let Some(h) = parsed {
                if t.query(&h, cap, out) {
                    clamped += 1;
                }
            }
        }
        clamped
    }
}

#[cfg(test)]
mod tests {
    use super::{HashAnchor, HashIndex};
    use rosetta_squint_hash::hex_to_hash;

    // A rule-supplied `max` near usize::MAX must not overflow the query radius
    // (panic in debug / wrap-and-drop-candidates in release). The anchor must still
    // be returned as a candidate (huge radius ⇒ everything is within range).
    #[test]
    fn huge_max_distance_does_not_overflow_query() {
        let mut idx = HashIndex::default();
        idx.insert(HashAnchor {
            reference: hex_to_hash("ffffffffffffffff").unwrap(),
            max: usize::MAX,
            flat_size: None,
            rule: 7,
        });
        let mut out = Vec::new();
        // A different hash; with an effectively infinite radius it is still a candidate.
        let clamped = idx.query_str("0000000000000000", None, &mut out);
        assert!(
            out.contains(&7),
            "huge-radius anchor should still be a candidate"
        );
        assert_eq!(clamped, 0, "no cap → no clamp");
    }

    // `max_hash_radius` caps the effective radius: a distant anchor (whose rule `max`
    // would otherwise accept it) is no longer a candidate, and the clamp is surfaced.
    #[test]
    fn radius_cap_clamps_and_drops_distant_matches() {
        let mut idx = HashIndex::default();
        idx.insert(HashAnchor {
            reference: hex_to_hash("ffffffffffffffff").unwrap(),
            max: usize::MAX, // rule wants to match anything
            flat_size: None,
            rule: 7,
        });
        // The query hash is 64 bits away (all bits differ) from the reference.
        let mut out = Vec::new();
        let clamped = idx.query_str("0000000000000000", Some(8), &mut out);
        assert!(
            !out.contains(&7),
            "a match at distance 64 must be dropped under a radius cap of 8"
        );
        assert_eq!(clamped, 1, "the clamp is surfaced");

        // Within the cap it is still found.
        let mut near = Vec::new();
        // one bit different from the all-ones reference → distance 1.
        let _ = idx.query_str("fffffffffffffffe", Some(8), &mut near);
        assert!(near.contains(&7), "a distance-1 match is within the cap");
    }
}
