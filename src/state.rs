//! Correlation state — the keyed, time-aware flag store behind
//! `isset`/`count`/`set`/`unset`.
//!
//! This is the flowbits/xbits generalization, made GENERIC: state is partitioned
//! by a **key** the rule author chooses (a tuple of selector values — the engine
//! has no idea it's a "job id" or an "ip"), and flags are set/cleared and queried
//! within that key. A `ts` (any numeric value the data carries, or the scan's
//! ingest sequence) orders events, bounds `isset(flag, within)`, and powers
//! windowed counting `count(flag, within) <op> N` (e.g. ">= 5 logins in 60s").
//!
//! Each (key, flag) keeps a timestamp **history** so counts over a window are
//! exact; an optional **TTL** prunes entries older than the window so memory
//! stays bounded on a long stream. [`MemoryState`] is the in-process default; the
//! trait is the seam for a persistent backend (Postgres / the ArtifactGraph),
//! where the same set/count-in-window becomes a row write and a windowed query.

use std::collections::BTreeMap;

/// Pluggable persistence for keyed correlation flags. Keys and flags are opaque
/// strings (a key tuple is pre-joined by the scanner); `ts` / `within` / `now`
/// are in whatever unit the rule's `ts` selector yields (or the scan sequence).
pub trait StateStore {
    /// Record that `flag` was set for `key`, stamped at `ts`.
    fn set(&mut self, key: &str, flag: &str, ts: u64);
    /// Clear `flag` for `key` (drops its whole history; no-op if unset).
    fn unset(&mut self, key: &str, flag: &str);
    /// How many times `flag` was set for `key` at-or-before `now`, restricted to a
    /// `within`-unit look-back when given (and to the store's TTL, if any).
    fn count(&self, key: &str, flag: &str, within: Option<u64>, now: u64) -> u64;
    /// Monotonic ingest counter — the fallback `ts` when a rule declares no `ts`
    /// selector. One value is drawn per [`scan_stateful`](crate::RuleSet::scan_stateful)
    /// call so all rules in one event share a timestamp.
    fn next_seq(&mut self) -> u64;

    /// The current ingest counter WITHOUT advancing it — the non-mutating `now` the
    /// explainer uses for a ts-less rule. Default `0`.
    fn peek_seq(&self) -> u64 {
        0
    }

    /// Whether activity for one key can be omitted without changing another key's state.
    /// A replay with explicit timestamps may advance sequence ticks for omitted
    /// events after it has applied all retained events.
    fn supports_key_candidacy(&self) -> bool {
        false
    }

    /// Whether the replay starts with no retained flag writes. Window-count
    /// candidacy can only establish a lower bound using events from this replay.
    fn starts_without_flag_history(&self) -> bool {
        false
    }

    /// Whether `flag` is set for `key` (≥ 1 in-window occurrence). Default = `count
    /// >= 1`; backends need only implement [`count`](Self::count).
    fn isset(&self, key: &str, flag: &str, within: Option<u64>, now: u64) -> bool {
        self.count(key, flag, within, now) >= 1
    }
}

/// In-memory [`StateStore`] backed by `key -> flag -> sorted ts history`
/// (deterministic `BTreeMap` order). An optional TTL prunes history older than the
/// newest set, bounding per-flag memory on a long stream.
#[derive(Debug, Default)]
pub struct MemoryState {
    flags: BTreeMap<String, BTreeMap<String, Vec<u64>>>,
    seq: u64,
    /// Drop history entries older than `newest_ts - ttl` (and exclude them from
    /// counts). `None` = unbounded retention.
    ttl: Option<u64>,
    /// Evict the least-recently-written key when the live key count would exceed
    /// this. `None` = unbounded number of keys.
    max_keys: Option<usize>,
    /// Per-key last-write recency stamp (for LRU eviction).
    touched: BTreeMap<String, u64>,
    /// Monotonic write counter feeding `touched`.
    touch: u64,
}

impl MemoryState {
    /// Unbounded-retention store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Store that retains only the last `ttl` time-units of history per (key, flag)
    /// — older sets are pruned on write and never counted. Use to bound memory and
    /// to make stale state stop firing on a long stream.
    pub fn with_ttl(ttl: u64) -> Self {
        MemoryState {
            ttl: Some(ttl),
            ..Self::default()
        }
    }

    /// Bound the number of distinct keys: when a NEW key would push the live count
    /// past `n`, the least-recently-written key is evicted (LRU). TTL bounds memory
    /// per flag; this bounds it across keys (untouched keys can't accumulate
    /// forever). Builder-style, composes with [`with_ttl`](Self::with_ttl).
    pub fn max_keys(mut self, n: usize) -> Self {
        self.max_keys = Some(n);
        self
    }

    /// Keys currently carrying at least one flag with live history (tests/introspection).
    pub fn key_count(&self) -> usize {
        self.flags
            .values()
            .filter(|m| m.values().any(|h| !h.is_empty()))
            .count()
    }
}

impl StateStore for MemoryState {
    fn set(&mut self, key: &str, flag: &str, ts: u64) {
        let hist = self
            .flags
            .entry(key.to_string())
            .or_default()
            .entry(flag.to_string())
            .or_default();
        // Keep the history sorted (ts is usually monotonic, but a `ts` field can
        // arrive out of order — insert at the right place).
        let at = hist.partition_point(|&t| t <= ts);
        hist.insert(at, ts);
        // Prune entries older than the TTL window relative to the newest set.
        if let Some(ttl) = self.ttl {
            let newest = *hist.last().unwrap_or(&ts);
            let cutoff = newest.saturating_sub(ttl);
            hist.retain(|&t| t >= cutoff);
        }
        // Record write recency and enforce the key-count cap (LRU eviction).
        self.touched.insert(key.to_string(), self.touch);
        self.touch += 1;
        if let Some(max) = self.max_keys {
            while self.flags.len() > max {
                let Some(lru) = self
                    .touched
                    .iter()
                    .min_by_key(|(_, t)| **t)
                    .map(|(k, _)| k.clone())
                else {
                    break;
                };
                self.flags.remove(&lru);
                self.touched.remove(&lru);
            }
        }
    }

    fn unset(&mut self, key: &str, flag: &str) {
        if let Some(m) = self.flags.get_mut(key) {
            m.remove(flag);
            // Drop a now-empty key so it doesn't occupy a capacity slot.
            if m.is_empty() {
                self.flags.remove(key);
                self.touched.remove(key);
            }
        }
    }

    fn count(&self, key: &str, flag: &str, within: Option<u64>, now: u64) -> u64 {
        let Some(hist) = self.flags.get(key).and_then(|m| m.get(flag)) else {
            return 0;
        };
        hist.iter()
            .filter(|&&t| {
                // Only past-or-now events; a future set (out-of-order) doesn't
                // satisfy a look-back. Honor both the query `within` and the TTL.
                t <= now
                    && within.is_none_or(|w| now - t <= w)
                    && self.ttl.is_none_or(|ttl| now - t <= ttl)
            })
            .count() as u64
    }

    fn next_seq(&mut self) -> u64 {
        let s = self.seq;
        self.seq += 1;
        s
    }

    fn peek_seq(&self) -> u64 {
        self.seq
    }

    fn supports_key_candidacy(&self) -> bool {
        self.max_keys.is_none()
    }

    fn starts_without_flag_history(&self) -> bool {
        self.flags.is_empty()
    }
}

/// Lets a boxed store be used where a `&mut dyn StateStore` is expected.
impl StateStore for Box<dyn StateStore> {
    fn set(&mut self, key: &str, flag: &str, ts: u64) {
        (**self).set(key, flag, ts);
    }
    fn unset(&mut self, key: &str, flag: &str) {
        (**self).unset(key, flag);
    }
    fn count(&self, key: &str, flag: &str, within: Option<u64>, now: u64) -> u64 {
        (**self).count(key, flag, within, now)
    }
    fn next_seq(&mut self) -> u64 {
        (**self).next_seq()
    }
    fn peek_seq(&self) -> u64 {
        (**self).peek_seq()
    }
    fn supports_key_candidacy(&self) -> bool {
        (**self).supports_key_candidacy()
    }
    fn starts_without_flag_history(&self) -> bool {
        (**self).starts_without_flag_history()
    }
}
