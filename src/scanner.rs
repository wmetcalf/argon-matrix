//! Compilation + the two-stage scan loop.
//!
//! Stage 1 — MPM prefilter: every rule's literal atoms go into one shared
//! Aho-Corasick automaton; scanning a document's node bytes yields the set of
//! *candidate* rules (plus rules that have no usable atom, which are always
//! candidates). Stage 2 — full eval: each candidate's predicates + boolean
//! condition are evaluated, and a [`Detection`] is emitted on a match.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{self, Read};

use crate::config::Config;
use crate::dsl::{parse_ruleset_with, DslError};
use crate::hashindex::{HashAnchor, HashIndex};
use crate::matcher::{CmpOp, Matcher, RegexEngine};
use crate::model::{Document, Node, Selector, Value};
use crate::mpm::Mpm;
#[cfg(feature = "vectorscan")]
use crate::regex_gate::RegexGate;
use crate::rule::{
    Condition, Detection, ForBinding, ForQuant, IntExpr, Level, OnMissing, Predicate, Quant, Rule,
    SameGroup, Scope, StateOp,
};
use crate::state::StateStore;

#[derive(Debug, thiserror::Error)]
pub enum CompileError {
    #[error("MPM build failed: {0}")]
    Mpm(String),
    #[error("capture graph: {0}")]
    Captures(String),
    #[error("invalid rule: {0}")]
    InvalidRule(String),
    #[error("cross-rule reference: {0}")]
    RuleRefs(String),
    #[error("duplicate rule id '{0}' (rule ids must be unique)")]
    DuplicateId(String),
}

/// Error from the one-shot [`RuleSet::from_json`] / [`RuleSet::from_json_with`].
#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    #[error("rule parse: {0}")]
    Dsl(#[from] DslError),
    #[error("compile: {0}")]
    Compile(#[from] CompileError),
}

/// A compiled set of rules ready to scan documents.
#[derive(Debug)]
pub struct RuleSet {
    rules: Vec<Rule>,
    /// MPM over atoms from `Selector::Any`/`Path` predicates — scanned against
    /// every node. `any_atom_rule` maps each unique atom to its subscribers.
    any_mpm: Mpm,
    any_atom_rule: AtomSubscribers,
    /// Per-named-buffer MPMs: a `Selector::Name(target)` atom is only scanned
    /// against nodes named `target`, so a rule isn't a candidate when its atom
    /// appears solely in some other buffer. Each carries its own atom→rule map.
    target_mpm: BTreeMap<String, (Mpm, AtomSubscribers)>,
    #[cfg(feature = "vectorscan")]
    any_regex_gate: Option<(RegexGate, AtomSubscribers)>,
    #[cfg(feature = "vectorscan")]
    target_regex_gates: BTreeMap<String, (RegexGate, AtomSubscribers)>,
    /// Stage-1 perceptual-hash prefilter (BK-tree) over `hamming` anchors.
    hash_index: HashIndex,
    /// Rules with no usable anchor at all — always candidates (Stage 2 always runs).
    no_atom_rules: Vec<usize>,
    /// Per-rule predicate evaluation order (topological over `cap:` producer →
    /// consumer dependencies; identity order for rules without captures).
    eval_order: Vec<Vec<usize>>,
    /// Per-rule set of predicate names referenced by a `#count` term — the scanner
    /// computes occurrence counts only for these (empty for the common case, so
    /// counting adds nothing when no rule uses `#`).
    counted: Vec<std::collections::BTreeSet<String>>,
    /// Per-rule set of predicate names referenced by an `@`/`!`/`at` term — the
    /// scanner computes match spans only for these.
    spanned: Vec<std::collections::BTreeSet<String>>,
    /// Rule id → index, for resolving [`Condition::RuleRef`] at scan time.
    rule_index: BTreeMap<String, usize>,
    /// Rule evaluation order — topological over cross-rule `RuleRef` edges (a
    /// referent is evaluated before its referrer) so a ref's verdict is known.
    /// Identity order when no rule references another.
    rule_order: Vec<usize>,
    /// Fail-safe scan resource caps (default: unlimited).
    limits: crate::config::ScanLimits,
}

#[derive(Debug)]
struct AtomSubscribers {
    rules: Vec<usize>,
    /// Empty when every atom has just one subscriber, which needs only the direct map.
    ends: Vec<usize>,
}

enum Subscribers {
    One(usize),
    Shared(Vec<usize>),
}

impl Subscribers {
    fn len(&self) -> usize {
        match self {
            Self::One(_) => 1,
            Self::Shared(rules) => rules.len(),
        }
    }

    fn append_to(self, out: &mut Vec<usize>) {
        match self {
            Self::One(rule) => out.push(rule),
            Self::Shared(rules) => out.extend(rules),
        }
    }
}

fn subscribe<K: Ord>(patterns: &mut BTreeMap<K, Subscribers>, pattern: K, rule: usize) {
    // Rules are added in index order, so repeated subscriptions to one atom
    // within a rule are adjacent even if its other atoms are interleaved.
    patterns
        .entry(pattern)
        .and_modify(|subscribers| match subscribers {
            Subscribers::One(first) if *first != rule => {
                *subscribers = Subscribers::Shared(vec![*first, rule]);
            }
            Subscribers::Shared(rules) if rules.last() != Some(&rule) => rules.push(rule),
            _ => {}
        })
        .or_insert(Subscribers::One(rule));
}

impl AtomSubscribers {
    fn from_lists(lists: Vec<Subscribers>) -> Self {
        let single = lists
            .iter()
            .all(|rules| matches!(rules, Subscribers::One(_)));
        let mut rules = Vec::with_capacity(lists.iter().map(Subscribers::len).sum());
        let mut ends = if single {
            Vec::new()
        } else {
            Vec::with_capacity(lists.len())
        };
        for list in lists {
            list.append_to(&mut rules);
            if !single {
                ends.push(rules.len());
            }
        }
        Self { rules, ends }
    }

    fn len(&self) -> usize {
        if self.ends.is_empty() {
            self.rules.len()
        } else {
            self.ends.len()
        }
    }

    fn for_atom(&self, atom: usize) -> &[usize] {
        if self.ends.is_empty() {
            &self.rules[atom..atom + 1]
        } else {
            let start = atom.checked_sub(1).map_or(0, |prev| self.ends[prev]);
            &self.rules[start..self.ends[atom]]
        }
    }
}

type LiteralAtoms = BTreeMap<Vec<u8>, Subscribers>;

#[cfg(feature = "vectorscan")]
type RegexExpressions = BTreeMap<String, Subscribers>;

fn build_literal_group(
    atoms: LiteralAtoms,
    config: &Config,
) -> Result<(Mpm, AtomSubscribers), CompileError> {
    let (patterns, lists): (Vec<_>, Vec<_>) = atoms.into_iter().unzip();
    let mpm = Mpm::build(&patterns, config.mpm, config.mpm_strategy).map_err(CompileError::Mpm)?;
    Ok((mpm, AtomSubscribers::from_lists(lists)))
}

fn scan_literal_group(
    mpm: &Mpm,
    subscribers: &AtomSubscribers,
    buffers: &[&[u8]],
    seen: &mut Vec<bool>,
    candidates: &mut [bool],
) {
    let mut unseen = subscribers.len();
    if unseen == 0 || buffers.is_empty() {
        return;
    }
    seen.clear();
    seen.resize(unseen, false);
    mpm.scan_buffers(buffers, &mut |atom| {
        if !seen[atom] {
            seen[atom] = true;
            for &rule in subscribers.for_atom(atom) {
                candidates[rule] = true;
            }
            unseen -= 1;
        }
        unseen > 0
    });
}

#[cfg(feature = "vectorscan")]
fn build_regex_group(
    expressions: RegexExpressions,
    always_evaluate: &mut Vec<usize>,
) -> Option<(RegexGate, AtomSubscribers)> {
    if expressions.is_empty() {
        return None;
    }
    let (patterns, lists): (Vec<_>, Vec<_>) = expressions.into_iter().unzip();
    if let Some(gate) = RegexGate::build(&patterns) {
        Some((gate, AtomSubscribers::from_lists(lists)))
    } else {
        for subscribers in lists {
            subscribers.append_to(always_evaluate);
        }
        None
    }
}

#[cfg(feature = "vectorscan")]
fn scan_regex_group(
    gate: &RegexGate,
    subscribers: &AtomSubscribers,
    buffers: &[&[u8]],
    candidates: &mut [bool],
) {
    if !buffers.is_empty()
        && !gate.scan_buffers(buffers, &mut |id| {
            for &rule in subscribers.for_atom(id) {
                candidates[rule] = true;
            }
        })
    {
        for &rule in &subscribers.rules {
            candidates[rule] = true;
        }
    }
}

/// Reusable scratch for [`RuleSet::scan_with`] — currently the Stage-1 candidacy
/// bitset, the one per-scan allocation that is independent of the document. Reuse
/// a single instance across a stream of documents to avoid re-allocating it each
/// call (a measurable win for large rulesets). Document-borrowing buffers cannot
/// outlive a single call and so are not pooled here.
#[derive(Debug, Default)]
pub struct ScanScratch {
    is_cand: Vec<bool>,
    /// Per-MPM "pattern already seen" set, reused across MPM scans within one
    /// document so candidacy can early-exit after each pattern's first hit.
    seen: Vec<bool>,
    /// `for`-loop iterations clamped at `max_for_iterations` during the last scan
    /// (read by [`RuleSet::scan_with_diagnostics`]).
    for_iterations_clamped: usize,
    /// Derived capture nodes omitted during the last scan.
    derived_nodes_omitted: usize,
    /// BK-tree hash queries clamped at `max_hash_radius` during the last scan.
    hash_radius_clamped: usize,
}

thread_local! {
    /// Per-scan count of `for`-range iterations clamped at `max_for_iterations`.
    /// A thread-local avoids threading a counter through the deep `&self` condition-
    /// eval call graph; a scan runs on one thread, so it accumulates correctly and
    /// concurrent scans on other threads are isolated. `scan_impl` resets it at the
    /// start and copies it into the scratch at the end.
    static FOR_CLAMPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static DERIVED_OMITTED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Per-rule profiling counters accumulated across [`RuleSet::scan_profiled`]
/// calls. Create one with [`RuleSet::profile`], scan a corpus, then read
/// [`Profile::rows`] (sorted slowest-first) to find expensive rules — e.g. one
/// whose atoms are so common it is a Stage-1 candidate on nearly every document
/// (poor selectivity), or whose Stage-2 predicates dominate the eval time. The
/// plain [`scan`](RuleSet::scan)/[`scan_with`](RuleSet::scan_with) paths carry no
/// profiling cost (the hooks monomorphize away).
#[derive(Debug, Clone, Default)]
pub struct Profile {
    per_rule: Vec<RuleCounters>,
}

#[derive(Debug, Clone, Copy, Default)]
struct RuleCounters {
    candidates: u64,
    detections: u64,
    eval_nanos: u128,
}

/// One rule's profiling row (from [`Profile::rows`]).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RuleProfile {
    pub rule_id: String,
    /// Times the rule passed Stage 1 (candidate) across scanned documents.
    pub candidates: u64,
    /// Detections emitted by the rule.
    pub detections: u64,
    /// Cumulative Stage-2 evaluation time, nanoseconds.
    pub eval_nanos: u128,
}

impl Profile {
    /// Per-rule rows, sorted by cumulative Stage-2 time (slowest first).
    pub fn rows(&self, rules: &RuleSet) -> Vec<RuleProfile> {
        let mut rows: Vec<RuleProfile> = rules
            .rules
            .iter()
            .zip(&self.per_rule)
            .map(|(r, c)| RuleProfile {
                rule_id: r.id.clone(),
                candidates: c.candidates,
                detections: c.detections,
                eval_nanos: c.eval_nanos,
            })
            .collect();
        rows.sort_by_key(|r| std::cmp::Reverse(r.eval_nanos));
        rows
    }
}

/// Scan-loop hook points. Monomorphized to nothing for [`NoProfile`] (so the
/// normal scan paths keep their original codegen) and to counter updates for
/// [`Profile`] under [`RuleSet::scan_profiled`].
trait Profiler {
    fn on_candidate(&mut self, ri: usize);
    fn start(&self) -> Option<std::time::Instant>;
    fn on_eval(&mut self, ri: usize, start: Option<std::time::Instant>, detections: usize);
}

struct NoProfile;
impl Profiler for NoProfile {
    #[inline(always)]
    fn on_candidate(&mut self, _ri: usize) {}
    #[inline(always)]
    fn start(&self) -> Option<std::time::Instant> {
        None
    }
    #[inline(always)]
    fn on_eval(&mut self, _ri: usize, _start: Option<std::time::Instant>, _detections: usize) {}
}

impl Profiler for Profile {
    fn on_candidate(&mut self, ri: usize) {
        self.per_rule[ri].candidates += 1;
    }
    fn start(&self) -> Option<std::time::Instant> {
        Some(std::time::Instant::now())
    }
    fn on_eval(&mut self, ri: usize, start: Option<std::time::Instant>, detections: usize) {
        let c = &mut self.per_rule[ri];
        if let Some(t) = start {
            c.eval_nanos += t.elapsed().as_nanos();
        }
        c.detections += detections as u64;
    }
}

impl RuleSet {
    /// Parse a JSON ruleset and compile it with the default [`Config`].
    pub fn from_json(json: &str) -> Result<Self, BuildError> {
        Self::from_json_with(json, &Config::default())
    }

    /// Parse + compile a JSON ruleset with an explicit [`Config`] (the same
    /// config governs both regex/matcher compilation and the MPM backend).
    pub fn from_json_with(json: &str, config: &Config) -> Result<Self, BuildError> {
        let rules = parse_ruleset_with(json, config)?;
        Ok(Self::compile_rules(rules, config, false)?)
    }

    /// Parse and enable grouped regex filtering (requires the vectorscan feature).
    pub fn from_json_grouped(json: &str, config: &Config) -> Result<Self, BuildError> {
        let rules = parse_ruleset_with(json, config)?;
        Ok(Self::compile_rules(rules, config, true)?)
    }

    /// Parse a YARA ruleset with explicit engine configuration.
    pub fn from_yara_with(source: &str, config: &Config) -> Result<Self, String> {
        let rules = crate::yara::import_with(source, config)?;
        Self::compile_rules(rules, config, false).map_err(|e| e.to_string())
    }

    /// Parse and enable grouped regex filtering (requires the vectorscan feature).
    pub fn from_yara_grouped(source: &str, config: &Config) -> Result<Self, String> {
        let rules = crate::yara::import_with(source, config)?;
        Self::compile_rules(rules, config, true).map_err(|e| e.to_string())
    }

    /// Parse a Sigma ruleset with explicit engine configuration.
    #[cfg(feature = "sigma")]
    pub fn from_sigma_with(source: &str, config: &Config) -> Result<Self, String> {
        let rules = crate::sigma::import_with(source, config)?;
        Self::compile_rules(rules, config, false).map_err(|e| e.to_string())
    }

    /// Parse and enable grouped regex filtering (requires the vectorscan feature).
    #[cfg(feature = "sigma")]
    pub fn from_sigma_grouped(source: &str, config: &Config) -> Result<Self, String> {
        let rules = crate::sigma::import_with(source, config)?;
        Self::compile_rules(rules, config, true).map_err(|e| e.to_string())
    }

    /// Compile rules with the default [`Config`].
    pub fn compile(rules: Vec<Rule>) -> Result<Self, CompileError> {
        Self::compile_with(rules, &Config::default())
    }

    /// Compile rules, selecting the MPM backend from `config`.
    /// Externally constructed regexes use their original evaluation path because
    /// their builder options can differ from the defaults without changing their
    /// pattern strings. Use a `from_*_grouped` constructor for grouped regexes.
    pub fn compile_with(rules: Vec<Rule>, config: &Config) -> Result<Self, CompileError> {
        Self::compile_rules(rules, config, false)
    }

    fn compile_rules(
        rules: Vec<Rule>,
        config: &Config,
        grouped: bool,
    ) -> Result<Self, CompileError> {
        #[cfg(not(feature = "vectorscan"))]
        if grouped {
            return Err(CompileError::Mpm(
                "grouped regex prefilter requires the `vectorscan` cargo feature".into(),
            ));
        }
        for rule in &rules {
            rule.validate_buffer_contracts()
                .map_err(CompileError::InvalidRule)?;
        }
        // Resolve cross-rule references BEFORE the prefilter is built: a bare
        // condition identifier that names another rule (not a local predicate or
        // same-group) becomes a `Condition::RuleRef`. A genuinely-unknown name is an
        // error here (validate deferred it, since only now is every rule id known).
        let (rules, rule_index, rule_order) = resolve_cross_rule_refs(rules)?;

        // Atoms partitioned by target: `Selector::Name(buf)` → that buffer's MPM
        // (scanned only against same-named nodes); `Any`/`Path` → the shared MPM.
        let mut any_atoms = LiteralAtoms::new();
        let mut by_target: BTreeMap<String, LiteralAtoms> = BTreeMap::new();
        #[cfg(feature = "vectorscan")]
        let mut any_regex = RegexExpressions::new();
        #[cfg(feature = "vectorscan")]
        let mut regex_by_target: BTreeMap<String, RegexExpressions> = BTreeMap::new();
        let mut hash_index = HashIndex::default();
        let mut no_atom_rules: Vec<usize> = Vec::new();

        for (ri, rule) in rules.iter().enumerate() {
            let anchors = rule.prefilter_anchors();
            #[cfg(feature = "vectorscan")]
            {
                // Keep selective literals and hash anchors on their existing path.
                let weak = anchors.as_ref().is_none_or(|a| {
                    a.hashes.is_empty() && a.atoms.iter().all(|(_, atom)| atom.len() <= 3)
                });
                if let Some(gates) = (grouped && weak)
                    .then(|| rule.regex_gate_anchors())
                    .flatten()
                {
                    for (buffer, expression) in gates {
                        let expressions = match buffer {
                            Some(name) => regex_by_target.entry(name).or_default(),
                            None => &mut any_regex,
                        };
                        subscribe(expressions, expression, ri);
                    }
                    continue;
                }
            }
            match anchors {
                Some(anchors) if !anchors.atoms.is_empty() || !anchors.hashes.is_empty() => {
                    for (selector, atom) in anchors.atoms {
                        // Optional fast-pattern truncation: a prefix of a required
                        // substring is still required, so this stays recall-complete
                        // (Stage 2 confirms the full pattern).
                        let mut atom = atom;
                        if let Some(n) = config.mpm_atom_max_len {
                            atom.truncate(n.max(1));
                        }
                        let atoms = match selector {
                            // A real (non-derived) named buffer: scan only nodes
                            // with that name. `cap:` buffers are DERIVED at Stage 2
                            // and absent at Stage 1, so their atoms must go to the
                            // Any-MPM — sound because a capture is a substring of
                            // its source node, which IS present and scanned.
                            Selector::Name(buf) if !buf.starts_with("cap:") => {
                                by_target.entry(buf).or_default()
                            }
                            // Any, Path (over-approx; Stage 2 confirms the path),
                            // and derived `cap:` buffers: scanned against all nodes.
                            _ => &mut any_atoms,
                        };
                        subscribe(atoms, atom, ri);
                    }
                    for (reference, max, flat_size) in anchors.hashes {
                        hash_index.insert(HashAnchor {
                            reference,
                            max,
                            flat_size,
                            rule: ri,
                        });
                    }
                }
                // No sound positive anchor → always-evaluate this rule.
                _ => no_atom_rules.push(ri),
            }
        }

        let (any_mpm, any_atom_rule) = build_literal_group(any_atoms, config)?;
        let mut target_mpm = BTreeMap::new();
        for (buf, atoms) in by_target {
            target_mpm.insert(buf, build_literal_group(atoms, config)?);
        }
        #[cfg(feature = "vectorscan")]
        let any_regex_gate = build_regex_group(any_regex, &mut no_atom_rules);
        #[cfg(feature = "vectorscan")]
        let target_regex_gates = regex_by_target
            .into_iter()
            .filter_map(|(buf, expressions)| {
                build_regex_group(expressions, &mut no_atom_rules).map(|gate| (buf, gate))
            })
            .collect();

        let eval_order = rules
            .iter()
            .map(compute_eval_order)
            .collect::<Result<Vec<_>, _>>()
            .map_err(CompileError::Captures)?;

        let counted = rules
            .iter()
            .map(|r| {
                let mut s = std::collections::BTreeSet::new();
                r.condition.counted_preds(&mut s);
                s
            })
            .collect();

        let spanned = rules
            .iter()
            .map(|r| {
                let mut s = std::collections::BTreeSet::new();
                r.condition.spanned_preds(&mut s);
                s
            })
            .collect();

        Ok(RuleSet {
            rules,
            any_mpm,
            any_atom_rule,
            target_mpm,
            #[cfg(feature = "vectorscan")]
            any_regex_gate,
            #[cfg(feature = "vectorscan")]
            target_regex_gates,
            hash_index,
            no_atom_rules,
            eval_order,
            counted,
            spanned,
            rule_index,
            rule_order,
            limits: config.limits,
        })
    }

    /// The compiled rules, in declaration order (read-only). Used by the store
    /// layer to derive each rule's prefilter IR.
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// The distinct enrichment tool ids any rule in this set requires (e.g. `pe`).
    /// Rules with an `enrich` block only match through
    /// [`scan_with_enricher`](Self::scan_with_enricher) /
    /// [`scan_enriched`](Self::scan_enriched) with a host enricher for each tool —
    /// under a plain [`scan`](Self::scan) they silently never fire. Callers should
    /// check this is empty (or that every tool is wired) before a plain scan, so an
    /// imported `pe.` ruleset doesn't quietly under-detect.
    pub fn enrichment_tools(&self) -> std::collections::BTreeSet<&str> {
        self.rules
            .iter()
            .filter_map(|r| r.enrich.as_ref())
            .map(|e| e.tool.as_str())
            .collect()
    }

    /// Whether predicate `p` matches `doc` under the SAME node filtering Stage-2
    /// uses (selector + `max_node_bytes`). Used by content-gated enrichment
    /// ([`crate::enrich`]) to evaluate a rule's gate consistently with `scan` — so
    /// the gate can't fire on an oversized node the detection pass would skip.
    /// Note: it does not see Stage-2 `cap:` derived buffers (the compiler rejects a
    /// `cap:` gate), so `doc` nodes are the complete input for a valid gate.
    pub(crate) fn predicate_matches(&self, p: &Predicate, doc: &Document) -> bool {
        let max = self.limits.max_node_bytes;
        let sel: Vec<&Node> = doc
            .nodes
            .iter()
            .filter(|n| p.selector.matches(n) && !node_over_limit(n, max))
            .collect();
        p.eval_nodes(&sel).0
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// A reusable scratch buffer for [`RuleSet::scan_with`].
    pub fn scratch(&self) -> ScanScratch {
        ScanScratch::default()
    }

    /// The configured scan resource caps (for the enrich module's input-size guard).
    pub(crate) fn limits(&self) -> crate::config::ScanLimits {
        self.limits
    }

    /// Scan a document, returning all Detections. Convenience wrapper that
    /// allocates a fresh scratch; use [`RuleSet::scan_with`] to amortize the
    /// candidacy allocation when scanning many documents.
    pub fn scan(&self, doc: &Document) -> Vec<Detection> {
        self.scan_with(doc, &mut ScanScratch::default())
    }

    /// Scan a document, reusing `scratch` (the candidacy bitset) across calls.
    /// Equivalent to [`RuleSet::scan`] for any single document; reusing one
    /// scratch across a stream of documents avoids re-allocating the bitset each
    /// time (a win for large rulesets).
    pub fn scan_with(&self, doc: &Document, scratch: &mut ScanScratch) -> Vec<Detection> {
        self.scan_impl(doc, scratch, &mut NoProfile)
    }

    /// Scan many documents in parallel (rayon), returning one detection list per
    /// document IN INPUT ORDER. Each worker thread reuses one [`ScanScratch`] across
    /// the documents it handles (via `map_init`), so the per-scan bitset/state
    /// allocation is amortized just like the single-threaded streaming path — the
    /// bulk-corpus throughput lever. Requires the `parallel` feature.
    #[cfg(feature = "parallel")]
    pub fn scan_many(&self, docs: &[Document]) -> Vec<Vec<Detection>> {
        use rayon::prelude::*;
        docs.par_iter()
            .map_init(ScanScratch::default, |scratch, doc| {
                self.scan_with(doc, scratch)
            })
            .collect()
    }

    /// Scan a byte stream and return the set of matching rule IDs.
    ///
    /// Simple existence rules with no positional or boundary requirements run in
    /// overlapping windows. Set `overlap` to cover the longest expected match
    /// that could straddle a window boundary. Overlap is capped at `chunk_size`.
    ///
    /// Rules that need whole-input context, such as whole-word matches,
    /// anchored regexes, or occurrence counts, buffer the complete input and
    /// scan it once. With `max_node_bytes` configured, that path returns an
    /// error if the input exceeds the limit. Windowed scans return an error if
    /// any window including its overlap exceeds the limit.
    pub fn scan_reader<R: Read>(
        &self,
        name: &str,
        mut reader: R,
        chunk_size: usize,
        overlap: usize,
    ) -> io::Result<std::collections::BTreeSet<String>> {
        if !self.rules.iter().all(window_safe_rule) {
            let mut data = Vec::new();
            if let Some(max) = self.limits.max_node_bytes {
                (&mut reader)
                    .take((max as u64).saturating_add(1))
                    .read_to_end(&mut data)?;
                if data.len() > max {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "input exceeds max_node_bytes for whole-input matching",
                    ));
                }
            } else {
                reader.read_to_end(&mut data)?;
            }
            return Ok(self
                .scan(&Document::from_bytes(name, data))
                .into_iter()
                .map(|detection| detection.rule_id)
                .collect());
        }

        let chunk = chunk_size.max(1);
        let ov = overlap.min(chunk);
        let mut fired = std::collections::BTreeSet::new();
        let mut scratch = ScanScratch::default();
        let mut carry: Vec<u8> = Vec::new();
        let mut buf = vec![0u8; chunk];
        loop {
            let n = read_up_to(&mut reader, &mut buf)?;
            if n == 0 && carry.is_empty() {
                break;
            }
            let mut window = std::mem::take(&mut carry);
            window.extend_from_slice(&buf[..n]);
            if self
                .limits
                .max_node_bytes
                .is_some_and(|max| window.len() > max)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "scan window exceeds max_node_bytes",
                ));
            }
            let doc = Document::from_bytes(name, window.clone());
            for d in self.scan_with(&doc, &mut scratch) {
                fired.insert(d.rule_id);
            }
            if n < chunk {
                break; // short read => EOF
            }
            let keep = ov.min(window.len());
            carry = window[window.len() - keep..].to_vec();
        }
        Ok(fired)
    }

    /// Scan, also returning [`ScanDiagnostics`] — caps and matcher errors, so a
    /// host can tell a within-limits scan from one where the document was only
    /// PARTIALLY processed (flatten truncation, skipped nodes, omitted derived
    /// buffers, or clamped `for` loops) and surface that incomplete result.
    /// `scan` itself stays the zero-overhead hot path.
    pub fn scan_with_diagnostics(
        &self,
        doc: &Document,
    ) -> (Vec<Detection>, crate::config::ScanDiagnostics) {
        let mut scratch = ScanScratch::default();
        let (detections, matcher) =
            crate::matcher::with_matcher_diagnostics(|| self.scan_with(doc, &mut scratch));
        let nodes_over_max_bytes = match self.limits.max_node_bytes {
            Some(_) => doc
                .nodes
                .iter()
                .filter(|n| node_over_limit(n, self.limits.max_node_bytes))
                .count(),
            None => 0,
        };
        let diagnostics = crate::config::ScanDiagnostics {
            flatten_truncations: doc.flatten_truncations(),
            nodes_over_max_bytes,
            derived_nodes_omitted: scratch.derived_nodes_omitted,
            regex_errors: matcher.regex_errors,
            balanced_extracts_capped: matcher.balanced_extracts_capped,
            for_iterations_clamped: scratch.for_iterations_clamped,
            hash_radius_clamped: scratch.hash_radius_clamped,
        };
        (detections, diagnostics)
    }

    /// Run a stateless scan and return [`IncompleteScan`] if structured
    /// flattening cut any subtree. The error carries the detections from the
    /// nodes that were available.
    ///
    /// For the other runtime scan limits, use [`Self::scan_with_diagnostics`].
    pub fn scan_checked(&self, doc: &Document) -> Result<Vec<Detection>, IncompleteScan> {
        let detections = self.scan(doc);
        incomplete_if_truncated(doc, detections)
    }
}

/// `Ok(detections)` for a fully-walked document; [`IncompleteScan`] when its flatten
/// walk was cut. Shared by every checked entry point (plain, enriched, stateful).
pub(crate) fn incomplete_if_truncated(
    doc: &Document,
    detections: Vec<Detection>,
) -> Result<Vec<Detection>, IncompleteScan> {
    match doc.flatten_truncations() {
        0 => Ok(detections),
        n => Err(IncompleteScan {
            detections,
            flatten_truncations: n,
        }),
    }
}

/// A scan that covered only the part of the document reached by structured
/// flattening. The error contains provisional detections and the number of
/// subtrees omitted at the depth cap. Omitted fields can change rule outcomes,
/// including matches that depend on an exclusion. Checked stateful scans stop
/// before evaluation, so their error contains no detections.
#[derive(Debug, Clone, thiserror::Error)]
#[error(
    "scan incomplete: {flatten_truncations} sub-tree(s) nested deeper than the flatten \
     depth cap were not scanned"
)]
pub struct IncompleteScan {
    pub detections: Vec<Detection>,
    pub flatten_truncations: usize,
}

impl RuleSet {
    /// Create a [`Profile`] sized for this ruleset (use with
    /// [`scan_profiled`](Self::scan_profiled)).
    pub fn profile(&self) -> Profile {
        Profile {
            per_rule: vec![RuleCounters::default(); self.rules.len()],
        }
    }

    /// Like [`scan_with`](Self::scan_with) but accumulates per-rule profiling
    /// counters (Stage-1 candidacy, detections, Stage-2 nanoseconds) into
    /// `profile`. Reuse one `profile` across a corpus, then call
    /// [`Profile::rows`]. The non-profiled paths are unaffected.
    pub fn scan_profiled(
        &self,
        doc: &Document,
        scratch: &mut ScanScratch,
        profile: &mut Profile,
    ) -> Vec<Detection> {
        profile
            .per_rule
            .resize(self.rules.len(), RuleCounters::default());
        self.scan_impl(doc, scratch, profile)
    }

    fn scan_impl<P: Profiler>(
        &self,
        doc: &Document,
        scratch: &mut ScanScratch,
        prof: &mut P,
    ) -> Vec<Detection> {
        FOR_CLAMPS.with(|c| c.set(0)); // reset the per-scan for-clamp counter
        DERIVED_OMITTED.with(|count| count.set(0));
        self.mark_candidates(doc, scratch);
        // Stage 2: full evaluation of each candidate, in cross-rule dependency order
        // (a referent before its referrer) so `Condition::RuleRef` reads a known
        // verdict. `rule_order` is identity when no rule references another.
        let mut fired = vec![false; self.rules.len()];
        let mut tagged: Vec<(usize, Vec<Detection>)> = Vec::new();
        for &ri in &self.rule_order {
            if !scratch.is_cand[ri] {
                continue;
            }
            prof.on_candidate(ri);
            let prof_t0 = prof.start();
            let dets = self.eval_rule(ri, doc, &[], &[], &fired);
            fired[ri] = !dets.is_empty();
            prof.on_eval(ri, prof_t0, dets.len());
            // A silent rule's verdict is recorded in `fired` (for `RuleRef`) but it
            // never contributes detections to the output.
            if !self.rules[ri].silent {
                tagged.push((ri, dets));
            }
        }
        // Restore declaration order for output (eval ran in dependency order).
        tagged.sort_by_key(|(ri, _)| *ri);
        scratch.for_iterations_clamped = FOR_CLAMPS.with(|c| c.get());
        scratch.derived_nodes_omitted = DERIVED_OMITTED.with(|count| count.get());
        tagged.into_iter().flat_map(|(_, dets)| dets).collect()
    }

    /// Stage 1: fill `scratch.is_cand` with the candidate rule set for `doc` — the
    /// MPM literal prefilter (shared + per-buffer) plus the perceptual-hash index,
    /// unioned with the always-candidate no-atom rules. Recall-complete: a rule that
    /// could match is always a candidate.
    fn mark_candidates(&self, doc: &Document, scratch: &mut ScanScratch) {
        // A bitset over rule indices (cheaper than a BTreeSet of inserts; iterated
        // ascending so detection order is stable). Reused from `scratch`.
        let ScanScratch {
            is_cand,
            seen,
            hash_radius_clamped,
            ..
        } = scratch;
        is_cand.clear();
        is_cand.resize(self.rules.len(), false);
        *hash_radius_clamped = 0;
        for &ri in &self.no_atom_rules {
            is_cand[ri] = true;
        }
        // Stage 1a: literal MPM prefilter. The Any-MPM scans every node's bytes;
        // each per-target MPM scans only the nodes named for that target — so a
        // `buffer:"x"` atom can only make its rule a candidate via an `x` node.
        // Over-`max_node_bytes` nodes are skipped HERE too (not just in Stage 2), so
        // a giant hostile node can't force an unbounded prefilter scan.
        let max = self.limits.max_node_bytes;
        let scan_any = self.any_atom_rule.len() != 0;
        #[cfg(feature = "vectorscan")]
        let scan_any = scan_any || self.any_regex_gate.is_some();
        let mut all_buffers = Vec::new();
        let mut named_buffers: BTreeMap<&str, Vec<&[u8]>> = BTreeMap::new();
        for node in &doc.nodes {
            let Some(bytes) = node
                .value
                .as_bytes()
                .filter(|_| !node_over_limit(node, max))
            else {
                continue;
            };
            if scan_any {
                all_buffers.push(bytes);
            }
            let scan_named = self.target_mpm.contains_key(&node.name);
            #[cfg(feature = "vectorscan")]
            let scan_named = scan_named || self.target_regex_gates.contains_key(&node.name);
            if scan_named {
                named_buffers.entry(&node.name).or_default().push(bytes);
            }
        }
        scan_literal_group(
            &self.any_mpm,
            &self.any_atom_rule,
            &all_buffers,
            seen,
            is_cand,
        );
        #[cfg(feature = "vectorscan")]
        if let Some((gate, subscribers)) = &self.any_regex_gate {
            scan_regex_group(gate, subscribers, &all_buffers, is_cand);
        }
        for (target, buffers) in named_buffers {
            if let Some((mpm, subscribers)) = self.target_mpm.get(target) {
                scan_literal_group(mpm, subscribers, &buffers, seen, is_cand);
            }
            #[cfg(feature = "vectorscan")]
            if let Some((gate, subscribers)) = self.target_regex_gates.get(target) {
                scan_regex_group(gate, subscribers, &buffers, is_cand);
            }
        }
        // Stage 1b: perceptual-hash prefilter — query every string node against
        // the BK-tree index (non-hash strings just fail to parse and are skipped).
        if !self.hash_index.is_empty() {
            let cap = self.limits.max_hash_radius;
            let mut hits = Vec::new();
            for n in &doc.nodes {
                if node_over_limit(n, max) {
                    continue;
                }
                if let Some(s) = n.value.as_str() {
                    *hash_radius_clamped += self.hash_index.query_str(s, cap, &mut hits);
                }
            }
            for ri in hits {
                is_cand[ri] = true;
            }
        }
    }

    /// Scan a stateful event after checking its structured walk completed.
    /// An incomplete document returns an error with no detections and leaves
    /// the store untouched.
    pub fn scan_stateful_checked(
        &self,
        doc: &Document,
        store: &mut dyn StateStore,
    ) -> Result<Vec<Detection>, IncompleteScan> {
        incomplete_if_truncated(doc, Vec::new())?;
        Ok(self.scan_stateful(doc, store))
    }

    /// Stateful streaming scan: evaluate `doc` as one event in a correlation
    /// stream. `isset(...)` terms resolve against `store`, partitioned by each
    /// rule's `key`; a fired rule's `state` ops (`set`/`unset`) write back to the
    /// key's partition. Plain (non-correlation) rules behave exactly as in
    /// [`scan`](Self::scan). Call once per event, threading the same `store` across
    /// the stream — the engine never assumes what the key or timestamp *mean*.
    ///
    /// A rule that declares `key` selectors but whose key can't be resolved for
    /// this event does not participate (no key to scope state to). Stage-1
    /// candidacy is unchanged (whole-doc, recall-complete); `isset` is confirmed in
    /// Stage 2.
    pub fn scan_stateful(&self, doc: &Document, store: &mut dyn StateStore) -> Vec<Detection> {
        let mut scratch = ScanScratch::default();
        self.mark_candidates(doc, &mut scratch);
        // One sequence value per event so all rules share a timestamp fallback.
        let seq = store.next_seq();
        // Evaluate in cross-rule dependency order (a referent before its referrer)
        // so `Condition::RuleRef` reads a known verdict here too — not just in the
        // plain `scan` path. `rule_order` is identity when no rule references
        // another, so non-ref rulesets behave exactly as before.
        let mut fired = vec![false; self.rules.len()];
        let mut tagged: Vec<(usize, Vec<Detection>)> = Vec::new();
        for &ri in &self.rule_order {
            if !scratch.is_cand[ri] {
                continue;
            }
            let rule = &self.rules[ri];
            let correlated = rule.is_correlated();
            let dets;
            if !correlated {
                dets = self.eval_rule(ri, doc, &[], &[], &fired);
            } else {
                let Some(key) = self.event_key(rule, doc) else {
                    continue; // declared a key selector that didn't resolve → skip
                };
                let ts = self.event_ts(rule, doc, seq);
                // Resolve isset/count terms BEFORE eval (store borrowed immutably),
                // then apply state writes AFTER (mutable) — keeps the borrows disjoint.
                let mut iterms: Vec<(String, Option<u64>)> = Vec::new();
                rule.condition.collect_issets(&mut iterms);
                let issets: Vec<(String, Option<u64>, bool)> = iterms
                    .into_iter()
                    .map(|(flag, within)| {
                        let b = store.isset(&key, &flag, within, ts);
                        (flag, within, b)
                    })
                    .collect();
                let mut cterms: Vec<(String, Option<u64>)> = Vec::new();
                rule.condition.collect_state_counts(&mut cterms);
                let state_counts: Vec<(String, Option<u64>, u64)> = cterms
                    .into_iter()
                    .map(|(flag, within)| {
                        let c = store.count(&key, &flag, within, ts);
                        (flag, within, c)
                    })
                    .collect();
                dets = self.eval_rule(ri, doc, &issets, &state_counts, &fired);
                if !dets.is_empty() {
                    for op in &rule.state {
                        match op {
                            StateOp::Set(flag) => store.set(&key, flag, ts),
                            StateOp::Unset(flag) => store.unset(&key, flag),
                        }
                    }
                }
            }
            fired[ri] = !dets.is_empty();
            // A silent rule still set state (above) and recorded its `fired` verdict
            // for `RuleRef`, but contributes no detections to the output.
            if !dets.is_empty() && !rule.silent {
                tagged.push((ri, dets));
            }
        }
        // Restore declaration order for output (eval ran in dependency order).
        tagged.sort_by_key(|(ri, _)| *ri);
        tagged.into_iter().flat_map(|(_, dets)| dets).collect()
    }

    /// Run a whole ordered stream of events through [`scan_stateful`](Self::scan_stateful),
    /// threading one `store`, and collect every detection. The stream MUST yield
    /// events in the order they should be correlated — ts-ascending (a store does
    /// this with `ORDER BY ts`; the in-memory [`EventBatch::sorted_by_ts`] sorts for
    /// you). This is the generic driver behind store pushdown: the source can be an
    /// in-memory batch or a database cursor that streams rows without loading the
    /// whole corpus into memory. Use [`Self::try_scan_stream`] for sources that
    /// can fail while reading.
    pub fn scan_stream<S: EventStream>(
        &self,
        stream: &mut S,
        store: &mut dyn StateStore,
    ) -> Vec<Detection> {
        let mut out = Vec::new();
        while let Some(doc) = stream.next_event() {
            out.extend(self.scan_stateful(&doc, store));
        }
        out
    }

    /// Scan ordered events and report source failures separately from exhaustion.
    /// The supplied state reflects the events already consumed if the source
    /// fails. Start with a fresh stream and state to retry from the beginning.
    pub fn try_scan_stream<S: EventStream>(
        &self,
        stream: &mut S,
        store: &mut dyn StateStore,
    ) -> Result<Vec<Detection>, String> {
        let mut out = Vec::new();
        while let Some(doc) = stream.try_next_event()? {
            out.extend(self.scan_stateful(&doc, store));
        }
        Ok(out)
    }

    /// The correlation key for one event: the joined tuple of the rule's `key`
    /// selector values (doc-level — first match per selector). `None` if a declared
    /// selector resolves to no node. Empty `key` ⇒ the single global partition.
    fn event_key(&self, rule: &Rule, doc: &Document) -> Option<String> {
        correlation_key(&rule.key, doc)
    }

    /// The event timestamp: the rule's `ts` selector value (first match) parsed as
    /// a number, else the scan sequence `seq`.
    fn event_ts(&self, rule: &Rule, doc: &Document, seq: u64) -> u64 {
        match &rule.ts {
            None => seq,
            Some(sel) => doc
                .select(sel)
                .into_iter()
                .next()
                .and_then(|n| value_u64(&n.value))
                .unwrap_or(seq),
        }
    }

    /// Full Stage-2 evaluation of one candidate rule, applying its `scope`
    /// localization (none / container / anchored). `issets` carries any precomputed
    /// `isset` results for a correlation scan (`&[]` for a plain scan). Returns the
    /// rule's detection(s).
    fn eval_rule(
        &self,
        ri: usize,
        doc: &Document,
        issets: &[(String, Option<u64>, bool)],
        state_counts: &[(String, Option<u64>, u64)],
        fired: &[bool],
    ) -> Vec<Detection> {
        let mut out = Vec::new();
        match &self.rules[ri].scope {
            // Depth-agnostic (default): evaluate over the whole document.
            None => {
                out.extend(self.eval_candidate(ri, doc, None, None, issets, state_counts, fired))
            }
            // Container form: fire iff SOME instance of the container satisfies the
            // whole condition with predicates scoped under it (first match wins).
            Some(Scope::Container(container)) => {
                for inst in instances_of(doc, container) {
                    let dets = self.eval_candidate(
                        ri,
                        doc,
                        Some(NodeScope::prefix(&inst)),
                        None,
                        issets,
                        state_counts,
                        fired,
                    );
                    if !dets.is_empty() {
                        out.extend(dets);
                        break;
                    }
                }
            }
            // Anchored form: each node matched by `from` is a candidate anchor; walk
            // up to `back`, evaluate the condition within that subtree (first anchor
            // that satisfies the condition wins). Distinct resolved scopes are
            // evaluated once. With `distinct`, the anchor's own record is excluded
            // and `from` is forced satisfied.
            Some(Scope::Anchored(a)) => {
                let force = a.distinct.then_some(a.from.as_str());
                let mut seen = std::collections::HashSet::new();
                'anchors: for ap in self.anchor_paths(ri, &a.from, doc) {
                    let exclude = a.distinct.then(|| nearest_record(&ap).map(str::to_string));
                    let exclude = exclude.flatten();
                    let dets = match resolve_scope(&ap, &a.back, a.on_missing) {
                        Resolved::Skip => continue 'anchors,
                        Resolved::Root => {
                            if !seen.insert((None, exclude.clone())) {
                                continue 'anchors;
                            }
                            // Whole-doc scope; only materialize a NodeScope when
                            // `distinct` needs to carry the record exclusion (else
                            // `None` keeps same-groups working at root).
                            let ns = exclude.as_deref().map(|e| NodeScope {
                                prefix: "",
                                max_forward: a.forward,
                                exclude: Some(e),
                            });
                            self.eval_candidate(ri, doc, ns, force, issets, state_counts, fired)
                        }
                        Resolved::Prefix(s) => {
                            if !seen.insert((Some(s.clone()), exclude.clone())) {
                                continue 'anchors;
                            }
                            self.eval_candidate(
                                ri,
                                doc,
                                Some(NodeScope {
                                    prefix: &s,
                                    max_forward: a.forward,
                                    exclude: exclude.as_deref(),
                                }),
                                force,
                                issets,
                                state_counts,
                                fired,
                            )
                        }
                    };
                    if !dets.is_empty() {
                        out.extend(dets);
                        break 'anchors;
                    }
                }
            }
        }
        out
    }

    /// Evaluate one candidate rule, optionally restricted to nodes under `scope`
    /// (a container-instance prefix) for `scope` localization. `force` names a
    /// predicate whose boolean result is set true regardless (the `distinct`
    /// anchor, already established outside the scope). Returns the rule's
    /// detection(s): 0, 1, or — with `iterate` — several. The unscoped path calls
    /// this with `scope == None, force == None`, so default behavior is unchanged.
    #[allow(clippy::too_many_arguments)]
    fn eval_candidate(
        &self,
        ri: usize,
        doc: &Document,
        scope: Option<NodeScope>,
        force: Option<&str>,
        issets: &[(String, Option<u64>, bool)],
        state_counts: &[(String, Option<u64>, u64)],
        fired: &[bool],
    ) -> Vec<Detection> {
        let rule = &self.rules[ri];
        let counted = &self.counted[ri];
        let spanned = &self.spanned[ri];
        let mut results: Vec<(&str, bool)> = Vec::with_capacity(rule.predicates.len());
        let mut counts: Vec<(&str, u64)> = Vec::new();
        let mut spans: Vec<(&str, Vec<(usize, usize)>)> = Vec::new();
        let mut evidence: Vec<String> = Vec::new();
        let mut iterate_paths: Vec<String> = Vec::new();
        let mut derived: Vec<Node> = Vec::new();
        for &pi in &self.eval_order[ri] {
            let p = &rule.predicates[pi];
            let max_bytes = self.limits.max_node_bytes;
            let (ok, ev, produced, iter_paths, cnt, spn) =
                {
                    // For `scope`, doc nodes are restricted to the scoped instance; the
                    // rule-local derived (`cap:`) nodes are always visible.
                    let sel: Vec<&Node> =
                        doc.nodes
                            .iter()
                            .filter(|n| {
                                p.selector.matches(n)
                                    && !node_over_limit(n, max_bytes)
                                    && scope.is_none_or(|s| s.contains(&n.path))
                            })
                            .chain(derived.iter().filter(|n| {
                                p.selector.matches(n) && !node_over_limit(n, max_bytes)
                            }))
                            .collect();
                    let (ok, ev) = p.eval_nodes(&sel);
                    let iter_paths = match &rule.iterate {
                        Some(name) if *name == p.name => p.match_paths(&sel),
                        _ => Vec::new(),
                    };
                    let cnt = if counted.contains(p.name.as_str()) {
                        Some(
                            sel.iter()
                                .map(|n| p.matcher.count_in(&n.value) as u64)
                                .sum::<u64>(),
                        )
                    } else {
                        None
                    };
                    let spn = if spanned.contains(p.name.as_str()) {
                        let mut v = Vec::new();
                        for n in &sel {
                            v.extend(p.matcher.match_spans(&n.value));
                        }
                        Some(v)
                    } else {
                        None
                    };
                    let names = p.matcher.produced_captures();
                    let mut produced: Vec<Node> = Vec::new();
                    if !names.is_empty() {
                        let mut caps: Vec<(String, Vec<u8>)> = Vec::new();
                        for n in &sel {
                            p.matcher.collect_captures(&n.value, &names, &mut caps);
                        }
                        produced.reserve(caps.len());
                        for (name, bytes) in caps {
                            let buf = format!("cap:{name}");
                            produced.push(Node {
                                path: buf.clone(),
                                depth: 0,
                                name: buf,
                                value: Value::Bytes(bytes),
                            });
                        }
                    }
                    (ok, ev, produced, iter_paths, cnt, spn)
                };
            if ok {
                evidence.extend(ev);
            }
            // `distinct` forces the anchor predicate true (it matched at the anchor,
            // which lives in the excluded record); evidence still reflects real hits.
            let stored = ok || force == Some(p.name.as_str());
            results.push((p.name.as_str(), stored));
            if let Some(c) = cnt {
                counts.push((p.name.as_str(), c));
            }
            if let Some(s) = spn {
                spans.push((p.name.as_str(), s));
            }
            let mut produced = produced;
            if let Some(cap) = self.limits.max_derived_nodes {
                let remaining = cap.saturating_sub(derived.len());
                let omitted = produced.len().saturating_sub(remaining);
                if omitted > 0 {
                    DERIVED_OMITTED.with(|count| count.set(count.get().saturating_add(omitted)));
                    produced.truncate(remaining);
                }
            }
            if self.limits.max_node_bytes.is_some() {
                let oversized = produced
                    .iter()
                    .filter(|node| node_over_limit(node, self.limits.max_node_bytes))
                    .count();
                if oversized > 0 {
                    DERIVED_OMITTED.with(|count| count.set(count.get().saturating_add(oversized)));
                }
            }
            derived.extend(produced);
            if !iter_paths.is_empty() {
                iterate_paths = iter_paths;
            }
        }
        for g in &rule.same {
            // Same-groups honor the scope PREFIX (sound: restricts to the instance);
            // the `forward` depth cap is not applied here, which only ever loosens
            // (over-matches) — recall-complete by construction.
            let outer = scope.map(|s| s.prefix);
            let max_bytes = self.limits.max_node_bytes;
            let (ok, inst) = match group_match_under(g, rule, doc, &derived, outer, max_bytes) {
                Some(i) => (true, i),
                None => (false, String::new()),
            };
            if ok {
                evidence.push(inst);
            }
            results.push((g.name.as_str(), ok));
        }
        let buffer_facts = BufferFacts {
            doc,
            scope,
            results: &results,
            derived: &derived,
            selections: RefCell::new(HashMap::new()),
        };
        // Resolver for computed-offset numeric comparisons (NumCmp), evaluated
        // existentially over the buffers available to this scope.
        let numcmp = |lhs: &IntExpr, op: CmpOp, rhs: &IntExpr| {
            self.numcmp_holds(&buffer_facts, rule, lhs, op, rhs)
        };
        // Evaluate each buffer-scoped node within a single in-scope buffer.
        let eval_buf = |node: &Condition| self.eval_buf_existential(&buffer_facts, rule, node);
        // Resolver for `Condition::RuleRef`: did the referenced rule fire on this
        // document? `fired` is indexed by rule; an unknown id / out-of-range ⇒ false.
        let rule_fired = |name: &str| {
            self.rule_index
                .get(name)
                .is_some_and(|&j| fired.get(j).copied().unwrap_or(false))
        };
        let facts = crate::rule::CondFacts {
            results: &results,
            counts: &counts,
            spans: &spans,
            issets,
            state_counts,
            numcmp: Some(&numcmp),
            eval_buf: Some(&eval_buf),
            rule_fired: Some(&rule_fired),
        };
        let mut out = Vec::new();
        if rule.condition.eval(&facts) {
            if rule.iterate.is_some() && !iterate_paths.is_empty() {
                for path in iterate_paths {
                    out.push(Detection::from_rule(rule, vec![path]));
                }
            } else {
                evidence.sort();
                evidence.dedup();
                out.push(Detection::from_rule(rule, evidence));
            }
        }
        out
    }

    /// Paths of the nodes matched by predicate `from` — the candidate anchors for
    /// an [`Anchored`] scope. Computed over the WHOLE document (the anchor defines
    /// the scope, so it must not itself be scoped); recall-complete.
    pub(crate) fn anchor_paths(&self, ri: usize, from: &str, doc: &Document) -> Vec<String> {
        let rule = &self.rules[ri];
        let Some(p) = rule.predicates.iter().find(|p| p.name == from) else {
            return Vec::new();
        };
        let max_bytes = self.limits.max_node_bytes;
        let sel: Vec<&Node> = doc
            .nodes
            .iter()
            .filter(|n| p.selector.matches(n) && !node_over_limit(n, max_bytes))
            .collect();
        p.match_paths(&sel)
    }

    /// Explain-only: per-scope-instance breakdown of a localized rule against
    /// `doc` — for each candidate scope instance, which predicates match *under
    /// that instance* and whether the rule's condition is satisfied there. `None`
    /// for an unscoped rule. Reuses [`eval_candidate`] for the `fired` verdict so
    /// it cannot drift from matching. (Per-predicate hits use the document nodes
    /// only — derived `cap:` buffers aren't reflected, consistent with `explain`.)
    pub(crate) fn scope_trace(&self, ri: usize, doc: &Document) -> Option<ScopeTrace> {
        let rule = &self.rules[ri];
        match &rule.scope {
            None => None,
            Some(Scope::Container(c)) => {
                let instances = instances_of(doc, c)
                    .into_iter()
                    .map(|inst| {
                        let ns = NodeScope::prefix(&inst);
                        ScopeInstanceTrace {
                            pred_hits: self.pred_hits(ri, doc, Some(ns), None),
                            fired: !self
                                .eval_candidate(ri, doc, Some(ns), None, &[], &[], &[])
                                .is_empty(),
                            label: inst,
                        }
                    })
                    .collect();
                Some(ScopeTrace {
                    description: format!("container '{c}' — localized to each instance"),
                    instances,
                })
            }
            Some(Scope::Anchored(a)) => {
                let force = a.distinct.then_some(a.from.as_str());
                let mut instances = Vec::new();
                let mut seen = std::collections::HashSet::new();
                for ap in self.anchor_paths(ri, &a.from, doc) {
                    let exclude = a
                        .distinct
                        .then(|| nearest_record(&ap).map(str::to_string))
                        .flatten();
                    match resolve_scope(&ap, &a.back, a.on_missing) {
                        Resolved::Skip => instances.push(ScopeInstanceTrace {
                            label: format!("anchor {ap} → (unreachable, on_missing=no_match)"),
                            pred_hits: Vec::new(),
                            fired: false,
                        }),
                        Resolved::Root => {
                            let ns = exclude.as_deref().map(|e| NodeScope {
                                prefix: "",
                                max_forward: a.forward,
                                exclude: Some(e),
                            });
                            instances.push(ScopeInstanceTrace {
                                label: format!("anchor {ap} → (clamped to whole document)"),
                                pred_hits: self.pred_hits(ri, doc, ns, force),
                                fired: !self
                                    .eval_candidate(ri, doc, ns, force, &[], &[], &[])
                                    .is_empty(),
                            });
                        }
                        Resolved::Prefix(s) => {
                            if !seen.insert((s.clone(), exclude.clone())) {
                                continue;
                            }
                            let ns = NodeScope {
                                prefix: &s,
                                max_forward: a.forward,
                                exclude: exclude.as_deref(),
                            };
                            instances.push(ScopeInstanceTrace {
                                label: format!("anchor {ap} → scope {s}"),
                                pred_hits: self.pred_hits(ri, doc, Some(ns), force),
                                fired: !self
                                    .eval_candidate(ri, doc, Some(ns), force, &[], &[], &[])
                                    .is_empty(),
                            });
                        }
                    }
                }
                let dist = if a.distinct { ", distinct" } else { "" };
                Some(ScopeTrace {
                    description: format!(
                        "anchored — from '{}', back {}{dist}",
                        a.from,
                        level_desc(&a.back)
                    ),
                    instances,
                })
            }
        }
    }

    /// Per-predicate "did it match under this scope" (document nodes only).
    /// `force` (the `distinct` anchor) is reported satisfied like the real eval.
    fn pred_hits(
        &self,
        ri: usize,
        doc: &Document,
        scope: Option<NodeScope>,
        force: Option<&str>,
    ) -> Vec<(String, bool)> {
        let rule = &self.rules[ri];
        let max_bytes = self.limits.max_node_bytes;
        rule.predicates
            .iter()
            .map(|p| {
                let sel: Vec<&Node> = doc
                    .nodes
                    .iter()
                    .filter(|n| {
                        p.selector.matches(n)
                            && !node_over_limit(n, max_bytes)
                            && scope.is_none_or(|s| s.contains(&n.path))
                    })
                    .collect();
                (
                    p.name.clone(),
                    p.eval_nodes(&sel).0 || force == Some(&p.name),
                )
            })
            .collect()
    }

    /// Evaluate a [`Condition::NumCmp`] existentially over the document's buffers:
    /// true iff SOME node-with-bytes satisfies `lhs op rhs`, where `@`/`!`/`#`/`uintN`
    /// are resolved within that node's bytes. Generic byte-read semantics (a buffer
    /// of bytes), no format parsing.
    fn numcmp_holds(
        &self,
        facts: &BufferFacts<'_>,
        rule: &Rule,
        lhs: &IntExpr,
        op: CmpOp,
        rhs: &IntExpr,
    ) -> bool {
        let max_bytes = self.limits.max_node_bytes;
        for n in &facts.doc.nodes {
            let Some(bytes) = n.value.as_bytes() else {
                continue;
            };
            if node_over_limit(n, max_bytes) || facts.scope.is_some_and(|s| !s.contains(&n.path)) {
                continue;
            }
            let spans = buffer_spans(rule, n, facts);
            // Named extractions (byte_extract/byte_math) bound for THIS buffer, in
            // scope as `Var`s for the comparison.
            let vars = extract_vars(rule, bytes, &spans);
            if let (Some(l), Some(r)) = (
                eval_int(lhs, bytes, &spans, &vars),
                eval_int(rhs, bytes, &spans, &vars),
            ) {
                if cmp_i64(l, op, r) {
                    return true;
                }
            }
        }
        false
    }

    /// Evaluate a buffer-scoped node (`for` / `InRangeExpr`) existentially over the
    /// document's buffers: true iff SOME node-with-bytes satisfies it.
    fn eval_buf_existential(
        &self,
        facts: &BufferFacts<'_>,
        rule: &Rule,
        node_cond: &Condition,
    ) -> bool {
        let max_bytes = self.limits.max_node_bytes;
        facts.doc.nodes.iter().any(|n| {
            let Some(bytes) = n.value.as_bytes() else {
                return false;
            };
            if node_over_limit(n, max_bytes) || facts.scope.is_some_and(|s| !s.contains(&n.path)) {
                return false;
            }
            // Seed named extractions for this buffer so `for`/`InRangeExpr` bodies
            // can reference them (loop vars are appended on top during iteration).
            let vars = if rule.extract.is_empty() {
                Vec::new()
            } else {
                extract_vars(rule, bytes, &buffer_spans(rule, n, facts))
            };
            self.eval_cond_buf(node_cond, rule, n, &vars, None, facts) == Some(true)
        })
    }

    /// Recursively evaluate a condition against ONE buffer (`node`'s bytes), with
    /// `for`-loop variable bindings `vars` and the current `for ... of` string
    /// `cur` (`"$"` in the body). Used inside `for` bodies, where `@`/`!`/`#`/`uintN`
    /// are buffer-relative and the loop var/`$` are in scope.
    fn eval_cond_buf(
        &self,
        cond: &Condition,
        rule: &Rule,
        node: &Node,
        vars: &[(String, i64)],
        cur: Option<&str>,
        facts: &BufferFacts<'_>,
    ) -> Option<bool> {
        let bytes = node.value.as_bytes().unwrap_or(&[]);
        let spans_for_node = buffer_spans(rule, node, facts);
        let spans = |name: &str| spans_for_node(if name == "$" { cur.unwrap_or("") } else { name });
        let pred_matches = |name: &str| {
            let name = if name == "$" { cur.unwrap_or("") } else { name };
            let pred = rule.predicates.iter().find(|p| p.name == name)?;
            if pred.selector.matches(node) {
                Some(pred.eval_nodes(&[node]).0)
            } else if matches!(pred.quant, Quant::None) {
                // On other buffers, an absence test must account for the actual
                // selected buffers rather than assume the current node is clean.
                facts
                    .results
                    .iter()
                    .find_map(|(key, value)| (*key == name).then_some(*value))
            } else if facts.selection_in_scope(pred) {
                None
            } else {
                Some(pred.eval_nodes(&[]).0)
            }
        };
        let eval = |c| self.eval_cond_buf(c, rule, node, vars, cur, facts);
        match cond {
            Condition::Pred(name) => pred_matches(name),
            Condition::And(v) => buffer_threshold(v.len(), v.len(), v.iter().map(eval)),
            Condition::Or(v) => buffer_threshold(v.len(), 1, v.iter().map(eval)),
            Condition::Not(c) => eval(c.as_ref()).map(|value| !value),
            Condition::NOf { need, of } => buffer_threshold(of.len(), *need, of.iter().map(eval)),
            Condition::Count { pred, op, value } => {
                Some(cmp_i64(spans(pred)?.len() as i64, *op, *value as i64))
            }
            Condition::Offset {
                pred,
                index,
                op,
                value,
            } => {
                let i = index.checked_sub(1)?;
                Some(
                    spans(pred)?
                        .get(i)
                        .is_some_and(|&(offset, _)| cmp_i64(offset as i64, *op, *value as i64)),
                )
            }
            Condition::Length {
                pred,
                index,
                op,
                value,
            } => {
                let i = index.checked_sub(1)?;
                Some(
                    spans(pred)?
                        .get(i)
                        .is_some_and(|&(_, len)| cmp_i64(len as i64, *op, *value as i64)),
                )
            }
            Condition::At { pred, offset } => {
                Some(spans(pred)?.iter().any(|(o, _)| *o as u64 == *offset))
            }
            Condition::InRange { pred, lo, hi } => Some(
                spans(pred)?
                    .iter()
                    .any(|(o, _)| *o as u64 >= *lo && *o as u64 <= *hi),
            ),
            Condition::InRangeExpr { pred, lo, hi } => {
                let lo = eval_int(lo, bytes, &spans, vars)?;
                let hi = eval_int(hi, bytes, &spans, vars)?;
                Some(
                    spans(pred)?
                        .iter()
                        .any(|(o, _)| *o as i64 >= lo && *o as i64 <= hi),
                )
            }
            Condition::NumCmp { lhs, op, rhs } => Some(cmp_i64(
                eval_int(lhs, bytes, &spans, vars)?,
                *op,
                eval_int(rhs, bytes, &spans, vars)?,
            )),
            Condition::For {
                quant,
                binding,
                body,
            } => self.eval_for_in_buf(
                quant, binding, body, rule, node, vars, cur, &spans, bytes, facts,
            ),
            // Stateful and cross-rule facts are outside the current buffer.
            Condition::IsSet { .. } | Condition::StateCount { .. } | Condition::RuleRef(_) => {
                Some(false)
            }
        }
    }

    /// Evaluate one `for` binding in a fixed buffer: iterate the binding, evaluate
    /// the body per value (with the new var / `$` in scope), and apply the
    /// quantifier. `spans`/`bytes` are the current buffer's.
    #[allow(clippy::too_many_arguments)]
    fn eval_for_in_buf(
        &self,
        quant: &ForQuant,
        binding: &ForBinding,
        body: &Condition,
        rule: &Rule,
        node: &Node,
        vars: &[(String, i64)],
        cur: Option<&str>,
        spans: &dyn Fn(&str) -> Option<Vec<(usize, usize)>>,
        bytes: &[u8],
        facts: &BufferFacts<'_>,
    ) -> Option<bool> {
        let required = |total: usize| match quant {
            ForQuant::Any => 1,
            ForQuant::All => total,
            ForQuant::AtLeast(n) => *n,
        };
        match binding {
            ForBinding::IntRange { var, lo, hi } => {
                let lo = eval_int(lo, bytes, spans, vars)?;
                let hi = eval_int(hi, bytes, spans, vars)?;
                if lo > hi {
                    return Some(required(0) == 0);
                }
                let cap = self.limits.max_for_iterations;
                let mut hit = 0usize;
                let mut unknown = 0usize;
                for (iters, i) in (lo..=hi).enumerate() {
                    if cap.is_some_and(|c| iters >= c) {
                        FOR_CLAMPS.with(|c| c.set(c.get() + 1));
                        if matches!(quant, ForQuant::All) {
                            // A definite miss would already have returned.
                            return None;
                        }
                        let need = required(0);
                        if hit >= need {
                            return Some(true);
                        }
                        // Include the current unvisited iteration. A full signed
                        // range has more values than fit in a 64-bit integer.
                        let remaining = i128::from(hi) - i128::from(i) + 1;
                        let possible = hit as i128 + unknown as i128 + remaining;
                        return (possible < need as i128).then_some(false);
                    }
                    let mut v = vars.to_vec();
                    v.push((var.clone(), i));
                    match self.eval_cond_buf(body, rule, node, &v, cur, facts) {
                        Some(true) => {
                            hit += 1;
                            if matches!(quant, ForQuant::Any) {
                                return Some(true);
                            }
                        }
                        Some(false) if matches!(quant, ForQuant::All) => return Some(false),
                        Some(false) => {}
                        None => unknown += 1,
                    }
                }
                if matches!(quant, ForQuant::All) {
                    return (unknown == 0).then_some(true);
                }
                let need = required(0);
                if hit >= need {
                    Some(true)
                } else if hit + unknown < need {
                    Some(false)
                } else {
                    None
                }
            }
            ForBinding::StringSet(members) => buffer_threshold(
                members.len(),
                required(members.len()),
                members
                    .iter()
                    .map(|member| self.eval_cond_buf(body, rule, node, vars, Some(member), facts)),
            ),
        }
    }

    /// Explain-only: how a correlation rule evaluates against `store` for `doc` as
    /// one event — the resolved key, the event ts, each `isset`/`count` term with
    /// its observed value + satisfied flag, and the writes a match would apply.
    /// `None` for a non-correlation rule. Read-only: the store is never mutated, so
    /// replay prior events with `scan_stateful`, then explain the event of interest.
    pub(crate) fn correlation_view(
        &self,
        ri: usize,
        doc: &Document,
        store: &dyn StateStore,
    ) -> Option<(CorrelationTrace, bool)> {
        let rule = &self.rules[ri];
        let correlated = rule.is_correlated();
        if !correlated {
            return None;
        }
        let key = self.event_key(rule, doc);
        let ts = self.event_ts(rule, doc, store.peek_seq());
        // Resolve the eval facts (read-only) so we can report the verdict without
        // mutating the store, mirroring `scan_stateful`'s precompute.
        let mut fired = false;
        if let Some(k) = &key {
            let mut iterms = Vec::new();
            rule.condition.collect_issets(&mut iterms);
            let issets: Vec<(String, Option<u64>, bool)> = iterms
                .into_iter()
                .map(|(f, w)| {
                    let b = store.isset(k, &f, w, ts);
                    (f, w, b)
                })
                .collect();
            let mut cterms = Vec::new();
            rule.condition.collect_state_counts(&mut cterms);
            let state_counts: Vec<(String, Option<u64>, u64)> = cterms
                .into_iter()
                .map(|(f, w)| {
                    let c = store.count(k, &f, w, ts);
                    (f, w, c)
                })
                .collect();
            fired = !self
                .eval_rule(ri, doc, &issets, &state_counts, &[])
                .is_empty();
        }
        let mut terms = Vec::new();
        if let Some(k) = &key {
            let mut specs = Vec::new();
            rule.condition.collect_state_terms(&mut specs);
            for spec in specs {
                terms.push(match spec {
                    crate::rule::StateTerm::IsSet { flag, within } => {
                        let satisfied = store.isset(k, &flag, within, ts);
                        StateTermTrace {
                            expr: match within {
                                Some(w) => format!("isset({flag}, {w})"),
                                None => format!("isset({flag})"),
                            },
                            observed: if satisfied {
                                "set".to_string()
                            } else {
                                "not set".to_string()
                            },
                            satisfied,
                        }
                    }
                    crate::rule::StateTerm::Count {
                        flag,
                        within,
                        op,
                        value,
                    } => {
                        let actual = store.count(k, &flag, within, ts);
                        let satisfied = cmp_u64_op(actual, op, value);
                        let win = within.map(|w| format!(", {w}")).unwrap_or_default();
                        StateTermTrace {
                            expr: format!("count({flag}{win}) {} {value}", op_symbol(op)),
                            observed: format!("count={actual}"),
                            satisfied,
                        }
                    }
                });
            }
        }
        let writes = rule
            .state
            .iter()
            .map(|op| match op {
                StateOp::Set(f) => format!("set {f}"),
                StateOp::Unset(f) => format!("unset {f}"),
            })
            .collect();
        Some((
            CorrelationTrace {
                key,
                ts,
                terms,
                writes,
            },
            fired,
        ))
    }
}

/// One scope instance's breakdown in a [`ScopeTrace`].
#[derive(Debug, Clone)]
pub struct ScopeInstanceTrace {
    /// The instance prefix (container form) or `anchor … → scope …` (anchored form).
    pub label: String,
    /// Each predicate name and whether it matched *under this instance*.
    pub pred_hits: Vec<(String, bool)>,
    /// Whether the rule's condition is satisfied within this instance.
    pub fired: bool,
}

/// Explain-only trace of how a localized rule's `scope` evaluated, instance by
/// instance — surfaces the "every part matched but in *different* instances" gap.
#[derive(Debug, Clone)]
pub struct ScopeTrace {
    /// Human description of the scope (container path or anchored walk-up).
    pub description: String,
    /// One entry per candidate scope instance, in evaluation order.
    pub instances: Vec<ScopeInstanceTrace>,
}

/// One `isset`/`count` term in an explained correlation rule.
#[derive(Debug, Clone)]
pub struct StateTermTrace {
    /// The term as written, e.g. `isset(c2_seen)` or `count(login_fail, 60) >= 3`.
    pub expr: String,
    /// What the store reported, e.g. `set` / `not set` / `count=2`.
    pub observed: String,
    /// Whether this term is satisfied for the event's key at its ts.
    pub satisfied: bool,
}

/// Explain-only trace of a correlation rule against the store for one event: the
/// resolved key, the event ts, each state term's observed value, and the writes a
/// match would apply. `key == None` means a declared key selector didn't resolve,
/// so the rule does not participate.
#[derive(Debug, Clone)]
pub struct CorrelationTrace {
    pub key: Option<String>,
    pub ts: u64,
    pub terms: Vec<StateTermTrace>,
    pub writes: Vec<String>,
}

/// An ordered source of events for [`RuleSet::scan_stream`]. Implementations yield
/// documents in the order they should be correlated — **ts-ascending** (so windows
/// and counts see events in time order). A database source fulfils this with an
/// `ORDER BY ts` cursor that streams rows lazily; [`EventBatch`] is the in-memory
/// source. This is the ordered counterpart of [`CorpusBackend`] (whose `fetch` is
/// deliberately unordered, for the stateless scan).
pub trait EventStream {
    /// The next event in order, or `None` at the end of the stream.
    fn next_event(&mut self) -> Option<Document>;

    /// The next event in order, with an explicit error on a read failure.
    /// Infallible sources can use the default implementation.
    fn try_next_event(&mut self) -> Result<Option<Document>, String> {
        Ok(self.next_event())
    }

    /// Whether all remaining events have a usable numeric value for every
    /// selector's first match. Sources without this guarantee return `false` so
    /// correlation can preserve original ingest sequence timestamps.
    fn has_explicit_timestamps(&self, _selectors: &[&Selector]) -> bool {
        false
    }
}

impl EventStream for Box<dyn EventStream> {
    fn next_event(&mut self) -> Option<Document> {
        (**self).next_event()
    }

    fn try_next_event(&mut self) -> Result<Option<Document>, String> {
        (**self).try_next_event()
    }

    fn has_explicit_timestamps(&self, selectors: &[&Selector]) -> bool {
        (**self).has_explicit_timestamps(selectors)
    }
}

/// In-memory [`EventStream`] over a `Vec<Document>`. Use [`EventBatch::new`] when
/// the events are already in order, or [`EventBatch::sorted_by_ts`] to sort them by
/// a timestamp selector first (the in-process stand-in for a store `ORDER BY ts`).
pub struct EventBatch {
    events: std::vec::IntoIter<Document>,
}

impl EventBatch {
    /// Stream `events` in their given order (caller guarantees ts-ascending).
    pub fn new(events: Vec<Document>) -> Self {
        EventBatch {
            events: events.into_iter(),
        }
    }

    /// Sort `events` ascending by the `ts` selector's value (a missing/non-numeric
    /// ts keeps its original position — the sort is stable), then stream them.
    pub fn sorted_by_ts(mut events: Vec<Document>, ts: &Selector) -> Self {
        events.sort_by_key(|doc| {
            doc.select(ts)
                .into_iter()
                .next()
                .and_then(|n| value_u64(&n.value))
                .unwrap_or(0)
        });
        EventBatch::new(events)
    }
}

impl EventStream for EventBatch {
    fn next_event(&mut self) -> Option<Document> {
        self.events.next()
    }

    fn has_explicit_timestamps(&self, selectors: &[&Selector]) -> bool {
        self.events.as_slice().iter().all(|doc| {
            selectors.iter().all(|selector| {
                doc.nodes
                    .iter()
                    .find(|node| selector.matches(node))
                    .and_then(|node| value_u64(&node.value))
                    .is_some()
            })
        })
    }
}

fn window_safe_rule(rule: &Rule) -> bool {
    let [predicate] = rule.predicates.as_slice() else {
        return false;
    };
    if rule.scope.is_some()
        || predicate.quant != Quant::Any
        || !matches!(&rule.condition, Condition::Pred(name) if name == &predicate.name)
    {
        return false;
    }

    match &predicate.matcher {
        Matcher::Content {
            fullword: false, ..
        } => !predicate.matcher.is_match(&Value::Bytes(Vec::new())),
        Matcher::Hex { matcher, .. }
        | Matcher::Regex {
            engine: RegexEngine::Linear(matcher),
            fullword: false,
            ..
        } => {
            !matcher.is_match(b"")
                && regex_syntax::ParserBuilder::new()
                    .utf8(false)
                    .build()
                    .parse(matcher.as_str())
                    .is_ok_and(|hir| hir.properties().look_set().is_empty())
        }
        _ => false,
    }
}

/// The comparison symbol for a [`CmpOp`] (for rendering `count(...) <op> N`).
/// Read up to `buf.len()` bytes, looping over partial reads (a `Read` may return
/// fewer bytes than requested without being at EOF). Returns the count actually read
/// (`< buf.len()` only at EOF).
fn read_up_to<R: std::io::Read>(r: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match r.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

fn op_symbol(op: crate::matcher::CmpOp) -> &'static str {
    use crate::matcher::CmpOp::*;
    match op {
        Eq => "==",
        Ne => "!=",
        Gt => ">",
        Ge => ">=",
        Lt => "<",
        Le => "<=",
    }
}

/// Apply a [`CmpOp`] to two u64s (the explainer's own copy — the rule module's
/// `cmp_u64` is private).
fn cmp_u64_op(lhs: u64, op: crate::matcher::CmpOp, rhs: u64) -> bool {
    use crate::matcher::CmpOp::*;
    match op {
        Eq => lhs == rhs,
        Ne => lhs != rhs,
        Gt => lhs > rhs,
        Ge => lhs >= rhs,
        Lt => lhs < rhs,
        Le => lhs <= rhs,
    }
}

/// Human label for a [`Level`].
fn level_desc(l: &Level) -> String {
    match l {
        Level::Record => "record".to_string(),
        Level::List => "list".to_string(),
        Level::Parent => "parent".to_string(),
        Level::Up(n) => format!("up {n}"),
    }
}

/// A Stage-2 node filter: keep nodes at-or-under `prefix` (empty `prefix` = the
/// whole document), optionally no deeper than `max_forward` structural edges below
/// it, and never under `exclude` (the anchor's own record, for `distinct`). The
/// `scope`-localization view of the document. `Copy` so it threads cheaply.
#[derive(Clone, Copy)]
struct NodeScope<'a> {
    prefix: &'a str,
    max_forward: Option<usize>,
    /// A record prefix to drop (for `distinct`); `None` = nothing excluded.
    exclude: Option<&'a str>,
}

impl<'a> NodeScope<'a> {
    /// Prefix-only scope (no depth cap, no exclusion) — the container form and
    /// same-group reuse.
    fn prefix(prefix: &'a str) -> Self {
        NodeScope {
            prefix,
            max_forward: None,
            exclude: None,
        }
    }

    /// Whether `path` is in scope: under the prefix (or prefix empty = whole doc),
    /// within the forward cap, and not under the excluded record. The forward cap
    /// is relative to a real prefix, so it is skipped for the empty (whole-doc)
    /// prefix.
    fn contains(&self, path: &str) -> bool {
        if self.prefix.is_empty() {
            return !self.exclude.is_some_and(|e| under_instance(path, e));
        }
        under_instance(path, self.prefix)
            && self
                .max_forward
                .is_none_or(|d| depth_below(path, self.prefix).is_some_and(|x| x <= d))
            && !self.exclude.is_some_and(|e| under_instance(path, e))
    }
}

/// Resolution of an anchored scope's walk-up from one anchor node.
pub(crate) enum Resolved {
    /// `on_missing = no_match` and the requested level is unreachable: skip anchor.
    Skip,
    /// Scope is the whole document (clamp ran past every ancestor).
    Root,
    /// Scope is the subtree under this instance prefix.
    Prefix(String),
}

/// Walk up from `anchor_path` to the level named by `back`, honoring `on_missing`
/// when the level is unreachable. Pure path-string arithmetic — array indices
/// `[N]` and key separators `.` delimit the structural levels.
pub(crate) fn resolve_scope(anchor_path: &str, back: &Level, on_missing: OnMissing) -> Resolved {
    let target: Option<&str> = match back {
        Level::Record => nearest_record(anchor_path),
        Level::List => nearest_list(anchor_path),
        Level::Parent => ancestor_prefixes(anchor_path).first().copied(),
        Level::Up(0) => Some(anchor_path),
        Level::Up(n) => ancestor_prefixes(anchor_path).get(*n - 1).copied(),
    };
    match target {
        Some(s) => Resolved::Prefix(s.to_string()),
        None => match on_missing {
            OnMissing::NoMatch => Resolved::Skip,
            // Clamp to the root-most ancestor; if the anchor is itself a root-level
            // node (no ancestors), the whole document.
            OnMissing::Clamp => match ancestor_prefixes(anchor_path).last() {
                Some(top) => Resolved::Prefix(top.to_string()),
                None => Resolved::Root,
            },
        },
    }
}

/// Structural ancestor prefixes of `path`, parent first → root last (excludes the
/// full path itself). A boundary is a `.` (key) or `[` (array index); each marks a
/// tree level, e.g. `a.entries[3].ocr` → `["a.entries[3]", "a.entries", "a"]`.
fn ancestor_prefixes(path: &str) -> Vec<&str> {
    let bytes = path.as_bytes();
    let mut out: Vec<&str> = Vec::new();
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 && (b == b'.' || b == b'[') {
            out.push(&path[..i]);
        }
    }
    out.reverse(); // ascending positions → parent (longest) first
    out
}

/// The nearest enclosing array element of `path` — the path itself if it already
/// ends in `]`, else the longest ancestor ending in `]`. `None` if no array index
/// appears (the anchor isn't inside any list).
fn nearest_record(path: &str) -> Option<&str> {
    std::iter::once(path)
        .chain(ancestor_prefixes(path))
        .find(|p| p.ends_with(']'))
}

/// The array container of `path`'s nearest enclosing element (strip the trailing
/// `[N]` of `nearest_record`), e.g. `host_process_maps[0].value` →
/// `host_process_maps`. `None` if not inside any list.
fn nearest_list(path: &str) -> Option<&str> {
    let rec = nearest_record(path)?;
    let lb = rec.rfind('[')?;
    Some(&rec[..lb])
}

/// Structural edges between `prefix` and `path` (0 when equal). `None` if `path`
/// is not under `prefix`.
fn depth_below(path: &str, prefix: &str) -> Option<usize> {
    let rest = path.strip_prefix(prefix)?;
    if !(rest.is_empty() || rest.starts_with('.') || rest.starts_with('[')) {
        return None; // not a segment-aligned prefix (e.g. "ab" vs prefix "a")
    }
    Some(rest.bytes().filter(|&b| b == b'.' || b == b'[').count())
}

/// Distinct instances of a container path present in the document, e.g.
/// `("network.hosts") -> ["network.hosts[0]", "network.hosts[1]"]`. Used by
/// `scope` localization to enumerate the records a rule may bind to.
fn instances_of(doc: &Document, container: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for n in &doc.nodes {
        if let Some(inst) = container_instance(&n.path, container) {
            if !out.contains(&inst) {
                out.push(inst);
            }
        }
    }
    out
}

/// Recursive same-object match, optionally restricted to nodes under `outer` (an
/// enclosing instance prefix). A `g.of` member may be a predicate name OR another
/// same-group name; a nested group is evaluated restricted to the current outer
/// instance — so e.g. an arg's `name`+`value` bind within ONE argument AND that
/// argument binds within ONE call. Returns the satisfying instance prefix.
fn group_match_under(
    g: &SameGroup,
    rule: &Rule,
    doc: &Document,
    derived: &[Node],
    outer: Option<&str>,
    max_bytes: Option<usize>,
) -> Option<String> {
    // Distinct container instances, restricted to under `outer` when nesting.
    let mut instances: Vec<String> = Vec::new();
    for n in doc.nodes.iter().chain(derived.iter()) {
        if let Some(o) = outer {
            if !under_instance(&n.path, o) {
                continue;
            }
        }
        if let Some(inst) = container_instance(&n.path, &g.container) {
            let in_scope = match outer {
                Some(o) => under_instance(&inst, o),
                None => true,
            };
            if in_scope && !instances.contains(&inst) {
                instances.push(inst);
            }
        }
    }
    for inst in &instances {
        let mut all = true;
        for member in &g.of {
            let ok = if let Some(p) = rule.predicates.iter().find(|p| &p.name == member) {
                let scoped: Vec<&Node> = doc
                    .nodes
                    .iter()
                    .chain(derived.iter())
                    .filter(|n| {
                        p.selector.matches(n)
                            && under_instance(&n.path, inst)
                            && !node_over_limit(n, max_bytes)
                    })
                    .collect();
                p.eval_nodes(&scoped).0
            } else if let Some(sub) = rule.same.iter().find(|s| &s.name == member) {
                // Nested group: must satisfy within an instance under THIS one.
                group_match_under(sub, rule, doc, derived, Some(inst), max_bytes).is_some()
            } else {
                false
            };
            if !ok {
                all = false;
                break;
            }
        }
        if all {
            return Some(inst.clone());
        }
    }
    None
}

/// The instance prefix of `container` that `path` belongs to, e.g.
/// `("a.entries[3].ocr", "entries") -> Some("a.entries[3]")`. Matches the first
/// segment-aligned `container[` occurrence (outermost when nested).
fn container_instance(path: &str, container: &str) -> Option<String> {
    let needle = format!("{container}[");
    let mut from = 0;
    while let Some(rel) = path[from..].find(&needle) {
        let pos = from + rel;
        let boundary = pos == 0 || path.as_bytes()[pos - 1] == b'.';
        if boundary {
            let start = pos + needle.len();
            let close = path[start..].find(']')?;
            return Some(path[..start + close + 1].to_string());
        }
        from = pos + needle.len();
    }
    None
}

/// Whether `path` is at or under the instance `prefix` (prefix, then end / `.` /
/// `[`), so `entries[3]` covers `entries[3]`, `entries[3].ocr`, `entries[3][0]`
/// but not `entries[30]`.
pub(crate) fn under_instance(path: &str, prefix: &str) -> bool {
    match path.strip_prefix(prefix) {
        Some(rest) => rest.is_empty() || rest.starts_with('.') || rest.starts_with('['),
        None => false,
    }
}

/// Whether a node's value exceeds the per-node byte cap (skipped — fail-safe).
/// Non-byte values (Int/Float/Bool/Null) have no haystack and are never skipped.
fn node_over_limit(n: &Node, max: Option<usize>) -> bool {
    match max {
        Some(cap) => n.value.as_bytes().is_some_and(|b| b.len() > cap),
        None => false,
    }
}

/// Threshold over buffer-local conditions. Undefined inputs can leave the
/// threshold unresolved, even when the condition is negated by its caller.
fn buffer_threshold(
    total: usize,
    need: usize,
    values: impl Iterator<Item = Option<bool>>,
) -> Option<bool> {
    if need == 0 {
        return Some(true);
    }
    let mut hits = 0;
    let mut unknown = 0;
    for (index, value) in values.enumerate() {
        match value {
            Some(true) => hits += 1,
            Some(false) => {}
            None => unknown += 1,
        }
        if hits >= need {
            return Some(true);
        }
        if hits + unknown + (total - index - 1) < need {
            return Some(false);
        }
    }
    (hits + unknown < need).then_some(false)
}

/// Record-local facts shared by numeric and loop conditions for one candidate.
struct BufferFacts<'a> {
    doc: &'a Document,
    scope: Option<NodeScope<'a>>,
    results: &'a [(&'a str, bool)],
    derived: &'a [Node],
    selections: RefCell<HashMap<String, bool>>,
}

impl BufferFacts<'_> {
    fn selection_in_scope(&self, p: &Predicate) -> bool {
        if let Some(selected) = self.selections.borrow().get(&p.name).copied() {
            return selected;
        }
        let selected = self.doc.nodes.iter().any(|node| {
            p.selector.matches(node) && self.scope.is_none_or(|scope| scope.contains(&node.path))
        }) || self.derived.iter().any(|node| p.selector.matches(node));
        self.selections
            .borrow_mut()
            .insert(p.name.clone(), selected);
        selected
    }
}

/// Resolve sorted spans within one buffer. A missing selection has zero matches.
/// A selection on another buffer has no value for this buffer.
fn buffer_spans<'a>(
    rule: &'a Rule,
    node: &'a Node,
    facts: &'a BufferFacts<'_>,
) -> impl Fn(&str) -> Option<Vec<(usize, usize)>> + 'a {
    move |name: &str| {
        let p = rule.predicates.iter().find(|p| p.name == name)?;
        if !p.selector.matches(node) {
            return (!facts.selection_in_scope(p)).then(Vec::new);
        }
        let mut spans = p.matcher.match_spans(&node.value);
        spans.sort_by_key(|(offset, _)| *offset);
        Some(spans)
    }
}

/// Evaluate a rule's `extract` bindings for one buffer, returning the resolved
/// `(name, value)` vars. An extraction that can't be read (out-of-bounds, etc.) is
/// omitted, so a `Var` reference to it yields `None` and fails its comparison.
fn extract_vars(
    rule: &Rule,
    bytes: &[u8],
    spans: &dyn Fn(&str) -> Option<Vec<(usize, usize)>>,
) -> Vec<(String, i64)> {
    rule.extract
        .iter()
        .filter_map(|(name, expr)| eval_int(expr, bytes, spans, &[]).map(|v| (name.clone(), v)))
        .collect()
}

/// Evaluate an [`IntExpr`] against one buffer's `bytes`, resolving `@`/`!`/`#` via
/// `spans` (per-buffer match spans by predicate name) and `for`-vars via `vars`.
/// `None` = undefined (out-of-range index, out-of-bounds read, var unbound, or
/// arithmetic overflow) — the enclosing comparison then fails for this buffer.
fn eval_int(
    e: &IntExpr,
    bytes: &[u8],
    spans: &dyn Fn(&str) -> Option<Vec<(usize, usize)>>,
    vars: &[(String, i64)],
) -> Option<i64> {
    match e {
        IntExpr::Const(v) => Some(*v),
        IntExpr::Var(name) => vars.iter().find(|(n, _)| n == name).map(|(_, v)| *v),
        IntExpr::Filesize => i64::try_from(bytes.len()).ok(),
        IntExpr::Count(p) => i64::try_from(spans(p)?.len()).ok(),
        IntExpr::Offset { pred, index } => {
            let i = eval_int(index, bytes, spans, vars)?;
            let idx = usize::try_from(i).ok()?.checked_sub(1)?; // @a[1] = first match
            spans(pred)?.get(idx).map(|(o, _)| *o as i64)
        }
        IntExpr::Length { pred, index } => {
            let i = eval_int(index, bytes, spans, vars)?;
            let idx = usize::try_from(i).ok()?.checked_sub(1)?;
            spans(pred)?.get(idx).map(|(_, l)| *l as i64)
        }
        IntExpr::Uint {
            width,
            be,
            signed,
            addr,
        } => {
            let a = usize::try_from(eval_int(addr, bytes, spans, vars)?).ok()?;
            let w = *width as usize;
            let end = a.checked_add(w)?;
            if end > bytes.len() {
                return None;
            }
            let slice = &bytes[a..end];
            let mut val: u64 = 0;
            if *be {
                for &b in slice {
                    val = (val << 8) | b as u64;
                }
            } else {
                for (k, &b) in slice.iter().enumerate() {
                    val |= (b as u64) << (8 * k);
                }
            }
            if *signed {
                if w == 8 {
                    // int64: reinterpret all 64 bits (handles negative values).
                    Some(val as i64)
                } else {
                    // Sign-extend an `intN` read from its top bit (YARA semantics).
                    let shift = 64 - 8 * w as u32;
                    Some(((val << shift) as i64) >> shift)
                }
            } else {
                // uint8/16/32 always fit i64; a uint64 above i64::MAX is undefined.
                i64::try_from(val).ok()
            }
        }
        IntExpr::Add(a, b) => {
            eval_int(a, bytes, spans, vars)?.checked_add(eval_int(b, bytes, spans, vars)?)
        }
        IntExpr::Sub(a, b) => {
            eval_int(a, bytes, spans, vars)?.checked_sub(eval_int(b, bytes, spans, vars)?)
        }
        IntExpr::Mul(a, b) => {
            eval_int(a, bytes, spans, vars)?.checked_mul(eval_int(b, bytes, spans, vars)?)
        }
        IntExpr::Div(a, b) => {
            let d = eval_int(b, bytes, spans, vars)?;
            (d != 0)
                .then(|| eval_int(a, bytes, spans, vars))
                .flatten()?
                .checked_div(d)
        }
        IntExpr::Mod(a, b) => {
            let d = eval_int(b, bytes, spans, vars)?;
            (d != 0)
                .then(|| eval_int(a, bytes, spans, vars))
                .flatten()?
                .checked_rem(d)
        }
        IntExpr::BitAnd(a, b) => {
            Some(eval_int(a, bytes, spans, vars)? & eval_int(b, bytes, spans, vars)?)
        }
        IntExpr::BitOr(a, b) => {
            Some(eval_int(a, bytes, spans, vars)? | eval_int(b, bytes, spans, vars)?)
        }
        IntExpr::BitXor(a, b) => {
            Some(eval_int(a, bytes, spans, vars)? ^ eval_int(b, bytes, spans, vars)?)
        }
        IntExpr::Shl(a, b) => {
            let s = eval_int(b, bytes, spans, vars)?;
            let s = u32::try_from(s).ok().filter(|&s| s < 64)?;
            eval_int(a, bytes, spans, vars)?.checked_shl(s)
        }
        IntExpr::Shr(a, b) => {
            let s = eval_int(b, bytes, spans, vars)?;
            let s = u32::try_from(s).ok().filter(|&s| s < 64)?;
            eval_int(a, bytes, spans, vars)?.checked_shr(s)
        }
        IntExpr::BitNot(a) => Some(!eval_int(a, bytes, spans, vars)?),
    }
}

/// Apply a [`CmpOp`] to two i64s.
fn cmp_i64(lhs: i64, op: CmpOp, rhs: i64) -> bool {
    use CmpOp::*;
    match op {
        Eq => lhs == rhs,
        Ne => lhs != rhs,
        Gt => lhs > rhs,
        Ge => lhs >= rhs,
        Lt => lhs < rhs,
        Le => lhs <= rhs,
    }
}

/// The correlation key for one event under a tuple of selectors: the `\x1f`-joined
/// values (doc-level, first match per selector). An empty tuple ⇒ the single global
/// partition (`Some("")`). `None` if any selector resolves to no node. Shared by the
/// engine (`event_key`) and the store pushdown so both partition identically.
pub(crate) fn correlation_key(key: &[Selector], doc: &Document) -> Option<String> {
    if key.is_empty() {
        return Some(String::new());
    }
    let mut parts = Vec::with_capacity(key.len());
    for sel in key {
        let n = doc.select(sel).into_iter().next()?;
        parts.push(value_key_string(&n.value));
    }
    // \x1f (unit separator) joins tuple parts unambiguously.
    Some(parts.join("\u{1f}"))
}

/// A scalar value rendered as a correlation-key string (generic — any leaf works).
fn value_key_string(v: &Value) -> String {
    match v {
        Value::Str(s) => s.clone(),
        Value::Int(i) => i.to_string(),
        Value::Float(f) => f.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => String::new(),
        Value::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
    }
}

/// A scalar value as a non-negative u64 timestamp (Int/Float directly; Str/Bytes
/// parsed as integer or float). `None` if it isn't a non-negative number.
pub(crate) fn value_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Int(i) => (*i >= 0).then_some(*i as u64),
        Value::Float(f) => (*f >= 0.0).then_some(*f as u64),
        Value::Str(s) => parse_u64_lenient(s),
        Value::Bytes(b) => std::str::from_utf8(b).ok().and_then(parse_u64_lenient),
        _ => None,
    }
}

/// Parse a trimmed string as a non-negative integer, falling back to a float.
fn parse_u64_lenient(s: &str) -> Option<u64> {
    let s = s.trim();
    s.parse::<u64>().ok().or_else(|| {
        s.parse::<f64>()
            .ok()
            .filter(|x| *x >= 0.0)
            .map(|x| x as u64)
    })
}

/// The `cap:<name>` buffer a predicate consumes via its selector, if any.
fn consumed_cap(sel: &Selector) -> Option<&str> {
    match sel {
        Selector::Name(s) | Selector::Path(s) if s.starts_with("cap:") => Some(s),
        _ => None,
    }
}

/// Topologically order a rule's predicates so every `cap:` producer (a regex
/// with named groups) is evaluated before any predicate that consumes that
/// buffer. Predicates not involved in captures keep their declared (index)
/// order. Returns an error on a dependency cycle.
/// Resolve cross-rule references across a whole ruleset: rewrite each condition's
/// bare `Pred(name)` that names another rule (not a local predicate/same-group)
/// into a [`Condition::RuleRef`], then compute a topological evaluation order so a
/// referenced rule is evaluated before its referrer. Returns the (mutated) rules,
/// the id→index map, and the eval order. Errors on an unknown reference or a cycle.
#[allow(clippy::type_complexity)]
fn resolve_cross_rule_refs(
    mut rules: Vec<Rule>,
) -> Result<(Vec<Rule>, BTreeMap<String, usize>, Vec<usize>), CompileError> {
    // id → index. Ids MUST be unique: a duplicate would make cross-rule references
    // bind to only the first definition (silent mis-binding) and emit two detections
    // under the same id (ambiguous provenance). Reject rather than first-wins.
    let mut rule_index: BTreeMap<String, usize> = BTreeMap::new();
    for (i, r) in rules.iter().enumerate() {
        if rule_index.insert(r.id.clone(), i).is_some() {
            return Err(CompileError::DuplicateId(r.id.clone()));
        }
    }
    let is_rule = |name: &str| rule_index.contains_key(name);
    // Rewrite Pred → RuleRef where a bare name is another rule, not a local symbol.
    for r in rules.iter_mut() {
        let local: std::collections::HashSet<String> = r
            .predicates
            .iter()
            .map(|p| p.name.clone())
            .chain(r.same.iter().map(|g| g.name.clone()))
            .collect();
        let is_local = |name: &str| local.contains(name);
        let id = r.id.clone();
        r.condition
            .resolve_rule_refs(&is_local, &is_rule)
            .map_err(|name| {
                CompileError::RuleRefs(format!(
                    "rule '{id}': condition references unknown predicate or rule '{name}'"
                ))
            })?;
    }
    // Dependency edges (referrer → referent) and a topological order.
    let n = rules.len();
    let mut deps: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (i, r) in rules.iter().enumerate() {
        let mut refs = std::collections::BTreeSet::new();
        r.condition.collect_rule_refs(&mut refs);
        for name in refs {
            if let Some(&j) = rule_index.get(&name) {
                deps[i].push(j);
            }
        }
    }
    let rule_order = topo_order(&deps).map_err(|cyc| {
        CompileError::RuleRefs(format!(
            "cyclic cross-rule references involving rule '{}'",
            rules[cyc].id
        ))
    })?;
    Ok((rules, rule_index, rule_order))
}

/// Post-order DFS topological sort: returns indices with every node's dependencies
/// before it. `Err(i)` if a cycle is found (the index of a node on the cycle).
fn topo_order(deps: &[Vec<usize>]) -> Result<Vec<usize>, usize> {
    let n = deps.len();
    let mut state = vec![0u8; n]; // 0 = unvisited, 1 = on stack, 2 = done
    let mut order = Vec::with_capacity(n);
    for start in 0..n {
        if state[start] != 0 {
            continue;
        }
        state[start] = 1;
        let mut stack: Vec<(usize, usize)> = vec![(start, 0)];
        while let Some(&mut (node, ref mut di)) = stack.last_mut() {
            if *di < deps[node].len() {
                let dep = deps[node][*di];
                *di += 1;
                match state[dep] {
                    0 => {
                        state[dep] = 1;
                        stack.push((dep, 0));
                    }
                    1 => return Err(dep), // back-edge → cycle
                    _ => {}
                }
            } else {
                state[node] = 2;
                order.push(node);
                stack.pop();
            }
        }
    }
    Ok(order)
}

fn compute_eval_order(rule: &Rule) -> Result<Vec<usize>, String> {
    let n = rule.predicates.len();
    // cap-buffer name -> indices of predicates that produce it.
    let mut producers: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, p) in rule.predicates.iter().enumerate() {
        for g in p.matcher.produced_captures() {
            producers.entry(format!("cap:{g}")).or_default().push(i);
        }
    }
    // Edges producer -> consumer.
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut indeg = vec![0usize; n];
    for (j, p) in rule.predicates.iter().enumerate() {
        if let Some(dep) = consumed_cap(&p.selector) {
            if let Some(prods) = producers.get(dep) {
                for &i in prods {
                    if i != j {
                        adj[i].push(j);
                        indeg[j] += 1;
                    }
                }
            }
        }
    }
    // Kahn's algorithm; ties broken by ascending index for determinism.
    let mut queue: VecDeque<usize> = (0..n).filter(|&i| indeg[i] == 0).collect();
    let mut order = Vec::with_capacity(n);
    while let Some(u) = queue.pop_front() {
        order.push(u);
        for &v in &adj[u] {
            indeg[v] -= 1;
            if indeg[v] == 0 {
                queue.push_back(v);
            }
        }
    }
    if order.len() != n {
        return Err(format!(
            "rule '{}': capture dependency cycle among cap: buffers",
            rule.id
        ));
    }
    Ok(order)
}

#[cfg(test)]
mod prefilter_tests {
    use super::*;

    #[cfg(feature = "vectorscan")]
    #[test]
    fn rejected_regex_database_keeps_all_subscribers_for_exact_evaluation() {
        let expressions = RegexExpressions::from([
            ("[".to_string(), Subscribers::Shared(vec![0, 2])),
            ("valid".to_string(), Subscribers::One(1)),
        ]);
        let mut always_evaluate = Vec::new();
        assert!(build_regex_group(expressions, &mut always_evaluate).is_none());
        always_evaluate.sort_unstable();
        assert_eq!(always_evaluate, [0, 1, 2]);
    }

    #[test]
    fn a_shared_atom_reaches_every_subscriber_in_order() {
        let rules = RuleSet::from_json(
            r#"[
                {"id":"one","name":"one","category":"test","severity":1,
                 "strings":{"s":{"content":"shared"}},"condition":"s"},
                {"id":"two","name":"two","category":"test","severity":1,
                 "strings":{"s":{"content":"shared"}},"condition":"s"},
                {"id":"three","name":"three","category":"test","severity":1,
                 "strings":{"s":{"buffer":"other","content":"shared"}},"condition":"s"}
            ]"#,
        )
        .unwrap();
        assert_eq!(rules.any_atom_rule.len(), 1);
        let matches = rules.scan(&Document::from_bytes("data", b"shared".to_vec()));
        let ids: Vec<_> = matches.iter().map(|d| d.rule_id.as_str()).collect();
        assert_eq!(ids, ["one", "two"]);
    }
}
