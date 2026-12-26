//! Engine-wide configuration: stage-backend toggles + per-engine knobs.
//!
//! A [`Config`] is set once and threaded through rule compilation. Global
//! defaults here can be overridden per pattern in the DSL (e.g. a regex
//! predicate's `engine` and `jit_stack_size`). Each pipeline stage has a backend
//! toggle even where only one backend exists today, so selection is explicit and
//! new backends slot in without API churn.

use crate::matcher::RegexPref;

/// Multi-pattern prefilter (MPM) backend — Stage 1 (candidacy).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MpmBackend {
    /// `aho-corasick` (pure Rust, Teddy SIMD prefilter). The default.
    #[default]
    AhoCorasick,
    /// Vectorscan (requires the `vectorscan` cargo feature).
    Vectorscan,
}

/// Stage-1 enumeration strategy for the `aho-corasick` MPM backend.
///
/// All three are *sound* (they report a superset of true atom occurrences;
/// Stage 2 confirms). They differ only in how the un-prefiltered `Standard`
/// overlapping enumerator — which has no SIMD fast path — is fed:
///
/// * [`Full`](MpmStrategy::Full): run the overlapping enumerator over the whole
///   buffer, every buffer. Simplest; slowest on no-match buffers.
/// * [`Gate`](MpmStrategy::Gate): front the enumerator with a SIMD-prefiltered
///   `LeftmostFirst` *existence* check (`is_match`) and skip the overlapping scan
///   entirely on buffers with no atom. A large win when most buffers match
///   nothing; a redundant extra pass when nearly every buffer matches.
/// * [`Windowed`](MpmStrategy::Windowed): run the SIMD-prefiltered `LeftmostFirst`
///   automaton to find candidate *positions*, then run the overlapping enumerator
///   only inside small margined windows around them. Sound because every atom
///   occurrence's start lies within some leftmost-match span (a gap would imply
///   `find_iter` missed a match), and the right margin of `Lmax-1` bytes covers
///   the longest atom's tail. Aims to give the dense/match-heavy case a SIMD fast
///   path that [`Gate`](MpmStrategy::Gate) cannot (the gate still pays a full
///   un-prefiltered overlapping pass once a buffer is admitted).
///
/// Only [`MpmBackend::AhoCorasick`] honors this; [`MpmBackend::Vectorscan`] has
/// its own SIMD prefilter and always self-prefilters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MpmStrategy {
    /// Whole-buffer overlapping enumeration, no prefilter.
    Full,
    /// SIMD existence gate, then whole-buffer overlapping enumeration on admit.
    #[default]
    Gate,
    /// SIMD leftmost position-finder, then overlapping enumeration in margined
    /// windows around each candidate position.
    Windowed,
}

/// Single-pattern positional matcher (SPM) backend — Stage 2 content search.
/// Only `Memmem` is implemented today; the toggle exists for future backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SpmBackend {
    /// `memchr::memmem` — SIMD Two-Way/Boyer-Moore-class.
    #[default]
    Memmem,
}

/// PCRE2-specific knobs. Global defaults; `jit_stack_size` is overridable per
/// pattern in the DSL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pcre2Config {
    /// Try JIT compilation (falls back to the interpreter if unavailable).
    pub jit: bool,
    /// JIT stack size in bytes; `None` = PCRE2 default (32 KiB). Larger stacks
    /// help big/deep patterns. Per-pattern override: DSL `jit_stack_size`.
    pub jit_stack_size: Option<usize>,
    /// Cap on PCRE2 match steps, applied as a leading `(*LIMIT_MATCH=N)` verb. Bounds
    /// catastrophic backtracking on adversarial pattern/input pairs: exceeding it makes
    /// PCRE2 return an error, which the engine maps to NO MATCH (fail-safe, like the
    /// fancy-regex backtrack budget). `None` = PCRE2's own default (10M). Default 1M,
    /// matching [`crate::matcher::REGEX_BACKTRACK_LIMIT`].
    pub match_limit: Option<u32>,
    /// Cap on PCRE2 backtracking depth, applied as a leading `(*LIMIT_DEPTH=N)` verb
    /// (bounds recursion/stack for deeply nested patterns). `None` = PCRE2 default.
    pub depth_limit: Option<u32>,
}

impl Default for Pcre2Config {
    fn default() -> Self {
        Pcre2Config {
            jit: true,
            jit_stack_size: None,
            match_limit: Some(1_000_000),
            depth_limit: Some(1_000_000),
        }
    }
}

/// Regex layer: the engine-cascade default + per-engine knobs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RegexConfig {
    /// Global default engine preference; a rule's `engine` overrides it.
    pub default_pref: RegexPref,
    pub pcre2: Pcre2Config,
}

/// Fail-safe scan resource caps for adversarial / pathological input. All `None`
/// by default, so default behavior is unchanged. When a cap is hit the engine
/// *skips* the offending work (records nothing) rather than hanging — a deliberate
/// recall trade-off under abuse, not a correctness change at the defaults. Applied
/// in [`crate::RuleSet::scan`] only; [`crate::Predicate::eval`] stays uncapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ScanLimits {
    /// Skip matching any node whose value is longer than this many bytes (caps the
    /// per-node haystack for content/regex/hex). `None` = unlimited.
    pub max_node_bytes: Option<usize>,
    /// Cap on the total derived `cap:` / balanced nodes accumulated per rule (stop
    /// producing beyond it). `None` = unlimited.
    pub max_derived_nodes: Option<usize>,
    /// Cap on `for i in (lo..hi)` integer-range iterations per loop. Runtime-computed
    /// bounds (e.g. via `byte_extract`) could otherwise force attacker-controlled CPU;
    /// a clamp bounds it (counted in [`ScanDiagnostics`]). `None` = unlimited.
    pub max_for_iterations: Option<usize>,
    /// Cap on the size of each resolved enrichment input, including context and
    /// bound tool inputs. An input above the cap or with an unavailable size
    /// suppresses the associated request and increments
    /// `ScanOutcome::enrich_inputs_skipped`. `None` = unlimited.
    pub max_enrich_input_bytes: Option<usize>,
    /// Cap on the perceptual-hash BK-tree search radius (Hamming distance). A rule's
    /// `max` distance is the query radius; an excessively large one (e.g. > 24 on a
    /// 64-bit hash) makes the BK-tree degenerate into a near-full-tree scan. This caps
    /// the effective radius — both the pruning band and per-rule acceptance — so a
    /// distant phash match beyond the cap is NOT reported (a recall trade-off, counted
    /// in [`ScanDiagnostics::hash_radius_clamped`]). `None` = unlimited (use the rule's
    /// own `max`).
    pub max_hash_radius: Option<usize>,
}

/// Counts of fail-safe caps and matcher errors during a scan — surfaced by
/// [`crate::RuleSet::scan_with_diagnostics`] so a host can see when a document was
/// only PARTIALLY processed (a cap hit reads as "incomplete", not "clean coverage")
/// and log it / record it in a Safety Label, rather than a silent truncation. All
/// zero on an unbounded / within-limits scan.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct ScanDiagnostics {
    /// Sub-trees cut at the structured-flatten depth cap (from the document build;
    /// see [`crate::Document::flatten_truncations`]).
    pub flatten_truncations: usize,
    /// Distinct nodes skipped from matching because they exceed `max_node_bytes`
    /// (Stage-1 prefilter, Stage-2, and same-group eval all honor the cap).
    pub nodes_over_max_bytes: usize,
    /// Derived capture nodes lost to the per-rule count or node byte caps.
    pub derived_nodes_omitted: usize,
    /// Regex evaluations that returned an engine error, such as a match limit.
    pub regex_errors: usize,
    /// Balanced extraction work skipped by a span count, length, or depth cap.
    pub balanced_extracts_capped: usize,
    /// `for`-loop integer-range iterations clamped at `max_for_iterations`.
    pub for_iterations_clamped: usize,
    /// Perceptual-hash BK-tree queries whose radius was clamped at `max_hash_radius`
    /// (matches beyond the cap may be missed).
    pub hash_radius_clamped: usize,
}

impl ScanDiagnostics {
    /// Whether a fail-safe cap or engine error prevented a complete scan.
    pub fn any_capped(&self) -> bool {
        let ScanDiagnostics {
            flatten_truncations,
            nodes_over_max_bytes,
            derived_nodes_omitted,
            regex_errors,
            balanced_extracts_capped,
            for_iterations_clamped,
            hash_radius_clamped,
        } = self;
        *flatten_truncations > 0
            || *nodes_over_max_bytes > 0
            || *derived_nodes_omitted > 0
            || *regex_errors > 0
            || *balanced_extracts_capped > 0
            || *for_iterations_clamped > 0
            || *hash_radius_clamped > 0
    }
}

/// Engine-wide configuration. All defaults are the per-type defaults
/// ([`MpmBackend::AhoCorasick`], [`MpmStrategy::Gate`], no caps).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Config {
    pub mpm: MpmBackend,
    pub spm: SpmBackend,
    pub regex: RegexConfig,
    pub limits: ScanLimits,
    /// Optional cap on the byte length of each Stage-1 MPM atom (Snort/Suricata-
    /// style fast-pattern truncation). `None` = use the full extracted atom
    /// (default). `Some(n)` truncates every atom to its first `n` bytes before it
    /// enters the multi-pattern matcher: a prefix of a required substring is still
    /// required, so candidacy stays recall-complete (Stage 2 confirms the full
    /// pattern). Shorter, more uniform atoms can keep the MPM on its SIMD fast
    /// path; the trade-off is lower selectivity (more candidates). A tuning knob.
    pub mpm_atom_max_len: Option<usize>,
    /// Stage-1 enumeration strategy for the `aho-corasick` backend (default
    /// [`MpmStrategy::Gate`]). See [`MpmStrategy`] for the trade-offs. Ignored by
    /// the `vectorscan` backend (it self-prefilters). Sound for every value.
    pub mpm_strategy: MpmStrategy,
    /// Test eligible weakly anchored rules with grouped Vectorscan regexes.
    /// Requires the `vectorscan` feature. Hits still use the original matcher,
    /// and an unavailable prefilter admits the rule for exact evaluation.
    pub grouped_regex_prefilter: bool,
}
