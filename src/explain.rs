//! Human-readable explanation of why a rule did or didn't match a document.
//!
//! [`explain`] runs each rule's predicates against the document and reports, per
//! predicate, whether it matched and **at which node paths** — plus the rule's
//! overall verdict from a real scan. The most useful thing it surfaces is the gap
//! between "every predicate matched *somewhere*" and "the rule fired": if the parts
//! match in *different* records, a localized/same-object rule won't fire even
//! though each predicate matched — and you can see exactly where each landed. (And
//! the inverse: parts matching across records is why a non-localized rule
//! false-fired.)
//!
//! This is the correctness/explainability sibling of `scan_profiled` (which only
//! measures cost). It never changes matching.

use std::collections::BTreeSet;

use crate::model::{Document, Selector};
use crate::scanner::{CorrelationTrace, RuleSet, ScopeTrace};
use crate::state::StateStore;

/// One concrete match location — the structured evidence an AI/host consumes to
/// explain *why*: which node, at what offset, and a short printable sample of the
/// matched bytes. Populated for occurrence matchers (content/regex/hex); boolean
/// matchers (compare/exists/hamming/entropy/minhash) have no span, so their evidence
/// is the node path alone.
#[derive(Debug, Clone, serde::Serialize)]
pub struct MatchHit {
    pub path: String,
    pub offset: usize,
    pub len: usize,
    pub sample: String,
}

/// Per-predicate detail of an [`explain`] run.
#[derive(Debug, Clone, serde::Serialize)]
pub struct PredicateExplain {
    pub name: String,
    /// Human description of the selector (`buffer:x` / `path:x` / `any`).
    pub selector: String,
    /// How many nodes the selector picked.
    pub selected: usize,
    pub matched: bool,
    /// Paths where it matched (evidence).
    pub evidence: Vec<String>,
    /// Concrete match locations (offset/len/sample) — structured evidence for AI
    /// triage. Empty for boolean matchers (the node path in `evidence` is the record).
    pub matches: Vec<MatchHit>,
    /// Why it didn't match, or a caveat.
    pub note: Option<String>,
}

/// Per-rule explanation: the verdict plus each predicate's detail.
#[derive(Debug, Clone)]
pub struct RuleExplain {
    pub rule_id: String,
    pub fired: bool,
    pub predicates: Vec<PredicateExplain>,
    /// Per-instance scope breakdown for a localized rule (`scope`); `None` for an
    /// unscoped rule. Shows whether any single instance satisfied the condition.
    pub scope: Option<ScopeTrace>,
    /// Correlation breakdown for a stateful rule (`key`/`isset`/`count`/`state`),
    /// populated only by [`explain_stateful`]; `None` otherwise.
    pub correlation: Option<CorrelationTrace>,
    pub notes: Vec<String>,
}

fn selector_desc(s: &Selector) -> String {
    match s {
        Selector::Name(n) => format!("buffer:{n}"),
        Selector::Path(p) => format!("path:{p}"),
        Selector::Any => "any".to_string(),
    }
}

fn is_cap(s: &Selector) -> bool {
    matches!(s, Selector::Name(n) | Selector::Path(n) if n.starts_with("cap:"))
}

/// Concrete match locations for a matched predicate — occurrence matchers
/// (content/regex/hex) yield spans; boolean matchers yield none (their evidence is
/// the node path). Capped so a pathological match count can't blow up the trace.
fn predicate_hits(p: &crate::rule::Predicate, nodes: &[&crate::model::Node]) -> Vec<MatchHit> {
    let mut hits = Vec::new();
    for n in nodes {
        let spans = p.matcher.match_spans(&n.value);
        let bytes = n.value.as_bytes();
        for (off, len) in spans.iter().take(4) {
            let sample = bytes
                .map(|b| short_sample(&b[(*off).min(b.len())..(*off + *len).min(b.len())]))
                .unwrap_or_default();
            hits.push(MatchHit {
                path: n.path.clone(),
                offset: *off,
                len: *len,
                sample,
            });
            if hits.len() >= 20 {
                return hits;
            }
        }
    }
    hits
}

/// A short, printable, escaped sample of matched bytes (non-graphic → `\xNN`).
fn short_sample(b: &[u8]) -> String {
    const MAX: usize = 48;
    let mut s = String::new();
    for &c in b.iter().take(MAX) {
        if c.is_ascii_graphic() || c == b' ' {
            s.push(c as char);
        } else {
            s.push_str(&format!("\\x{c:02x}"));
        }
    }
    if b.len() > MAX {
        s.push('…');
    }
    s
}

impl RuleExplain {
    /// A machine-consumable structured trace (JSON) — the form an AI triage step reads
    /// to explain a verdict (per-predicate matched/selector/evidence + concrete match
    /// spans/samples) without parsing `render()`'s text.
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "rule_id": self.rule_id,
            "fired": self.fired,
            "predicates": self.predicates,
            "scoped": self.scope.is_some(),
            "stateful": self.correlation.is_some(),
            "notes": self.notes,
        })
    }

    /// A plain-text rendering for a terminal / log.
    pub fn render(&self) -> String {
        let mut out = format!(
            "rule {} — {}\n",
            self.rule_id,
            if self.fired { "MATCH" } else { "no match" }
        );
        for p in &self.predicates {
            let mark = if p.matched { '✓' } else { '✗' };
            out.push_str(&format!(
                "  {mark} {} ({}) — {} node(s) selected",
                p.name, p.selector, p.selected
            ));
            if p.matched && !p.evidence.is_empty() {
                let shown: Vec<&str> = p.evidence.iter().take(5).map(String::as_str).collect();
                out.push_str(&format!(", matched at: {}", shown.join(", ")));
                if p.evidence.len() > 5 {
                    out.push_str(&format!(" (+{} more)", p.evidence.len() - 5));
                }
            }
            if let Some(n) = &p.note {
                out.push_str(&format!("  [{n}]"));
            }
            out.push('\n');
        }
        if let Some(st) = &self.scope {
            out.push_str(&format!("  scope: {}\n", st.description));
            if st.instances.is_empty() {
                out.push_str("    (no scope instance present in the document)\n");
            }
            for inst in &st.instances {
                let mark = if inst.fired { '✓' } else { '·' };
                let hits: Vec<String> = inst
                    .pred_hits
                    .iter()
                    .map(|(n, m)| format!("{}{n}", if *m { '✓' } else { '✗' }))
                    .collect();
                out.push_str(&format!("    {mark} {} — {}\n", inst.label, hits.join(" ")));
            }
        }
        if let Some(ct) = &self.correlation {
            match &ct.key {
                Some(k) => {
                    let shown = if k.is_empty() { "(global)" } else { k.as_str() };
                    out.push_str(&format!("  correlation: key={shown} ts={}\n", ct.ts));
                }
                None => {
                    out.push_str("  correlation: key did not resolve — rule does not participate\n")
                }
            }
            for t in &ct.terms {
                let mark = if t.satisfied { '✓' } else { '✗' };
                out.push_str(&format!("    {mark} {} — {}\n", t.expr, t.observed));
            }
            if !ct.writes.is_empty() {
                out.push_str(&format!("    on match: {}\n", ct.writes.join(", ")));
            }
        }
        for n in &self.notes {
            out.push_str(&format!("  note: {n}\n"));
        }
        out
    }
}

/// Explain every rule against `doc` (a plain, stateless scan).
pub fn explain(rs: &RuleSet, doc: &Document) -> Vec<RuleExplain> {
    let fired: BTreeSet<String> = rs.scan(doc).into_iter().map(|d| d.rule_id).collect();
    rs.rules()
        .iter()
        .enumerate()
        .map(|(ri, rule)| explain_one(rs, ri, rule, doc, fired.contains(&rule.id), None))
        .collect()
}

/// Explain every rule against `doc` as one event in a correlation stream, reading
/// `store` (NON-mutating). For a correlation rule, the verdict and the breakdown
/// reflect the current `store` state — replay prior events with
/// [`scan_stateful`](RuleSet::scan_stateful) first, then explain the event of
/// interest. Plain rules read exactly as in [`explain`].
pub fn explain_stateful(rs: &RuleSet, doc: &Document, store: &dyn StateStore) -> Vec<RuleExplain> {
    let fired: BTreeSet<String> = rs.scan(doc).into_iter().map(|d| d.rule_id).collect();
    rs.rules()
        .iter()
        .enumerate()
        .map(|(ri, rule)| {
            // Correlation rules get their verdict from the store-aware view; plain
            // rules from the ordinary scan (identical under scan_stateful).
            match rs.correlation_view(ri, doc, store) {
                Some((trace, fired_rule)) => {
                    explain_one(rs, ri, rule, doc, fired_rule, Some(trace))
                }
                None => explain_one(rs, ri, rule, doc, fired.contains(&rule.id), None),
            }
        })
        .collect()
}

/// Build one rule's explanation given its verdict and optional correlation trace.
fn explain_one(
    rs: &RuleSet,
    ri: usize,
    rule: &crate::rule::Rule,
    doc: &Document,
    fired_rule: bool,
    correlation: Option<CorrelationTrace>,
) -> RuleExplain {
    let mut all_matched = true;
    let predicates: Vec<PredicateExplain> = rule
        .predicates
        .iter()
        .map(|p| {
            let nodes = doc.select(&p.selector);
            let (matched, evidence) = p.eval_nodes(&nodes);
            if !matched {
                all_matched = false;
            }
            let note = if !matched {
                Some(if nodes.is_empty() {
                    "selector matched no nodes".to_string()
                } else {
                    format!(
                        "{} node(s) selected, but the matcher/quantifier wasn't satisfied",
                        nodes.len()
                    )
                })
            } else {
                None
            };
            let matches = if matched {
                predicate_hits(p, &nodes)
            } else {
                Vec::new()
            };
            PredicateExplain {
                name: p.name.clone(),
                selector: selector_desc(&p.selector),
                selected: nodes.len(),
                matched,
                evidence,
                matches,
                note,
            }
        })
        .collect();

    let scope = rs.scope_trace(ri, doc);
    let mut notes = Vec::new();
    let has_same = !rule.same.is_empty();
    let has_cap = rule.predicates.iter().any(|p| is_cap(&p.selector));
    let has_scope = scope.is_some();
    let has_state = correlation.is_some();
    if has_same {
        notes.push(
            "rule uses same-object binding — the predicates above show where each matched \
             INDEPENDENTLY, not the bound same-record result; compare the paths"
                .to_string(),
        );
    }
    if has_cap {
        notes.push(
            "rule uses captures (cap:) — derived buffers aren't reflected per-predicate"
                .to_string(),
        );
    }
    // A scoped rule that didn't fire while every predicate matched somewhere: the
    // scope breakdown above shows it landed in different instances.
    if has_scope && all_matched && !fired_rule {
        notes.push(
            "every predicate matched somewhere, but no single scope instance satisfied the \
             condition — see the scope breakdown (the parts matched in different instances; \
             try a wider `back` level if they should bind)"
                .to_string(),
        );
    }
    // The most useful heuristic for an UNSCOPED, non-correlation rule: parts all
    // matched but it didn't fire, nothing to explain it → a condition/prefilter
    // issue (or a cross-record case a `scope` would fix).
    if all_matched && !fired_rule && !has_same && !has_cap && !has_scope && !has_state {
        notes.push(
            "every predicate matched but the rule did NOT fire — check the condition logic \
             (or, if they matched in different records, that's the cross-record case — a \
             `scope` would localize it)"
                .to_string(),
        );
    }
    RuleExplain {
        rule_id: rule.id.clone(),
        fired: fired_rule,
        predicates,
        scope,
        correlation,
        notes,
    }
}

/// Explain a single rule by id (None if no such rule).
pub fn explain_rule(rs: &RuleSet, rule_id: &str, doc: &Document) -> Option<RuleExplain> {
    explain(rs, doc).into_iter().find(|r| r.rule_id == rule_id)
}

/// Explain a single rule by id against the correlation `store` (None if no such rule).
pub fn explain_rule_stateful(
    rs: &RuleSet,
    rule_id: &str,
    doc: &Document,
    store: &dyn StateStore,
) -> Option<RuleExplain> {
    explain_stateful(rs, doc, store)
        .into_iter()
        .find(|r| r.rule_id == rule_id)
}
