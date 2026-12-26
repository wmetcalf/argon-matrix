//! Rules, predicates, quantifiers, conditions, and the emitted Detection.

use std::collections::HashSet;

use crate::matcher::{CmpOp, CmpVal, Matcher, RegexEngine};
use crate::model::{Document, Node, Selector, Value};

/// How a predicate quantifies over the set of nodes its selector picks out.
/// All variants short-circuit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Quant {
    /// At least one selected node matches (bails on first match).
    Any,
    /// Every selected node matches, and there is at least one (bails on first miss).
    All,
    /// No selected node matches (bails on first match).
    None,
    /// At least `n` selected nodes match (stops at `n`).
    AtLeast(usize),
}

/// A named predicate: a matcher applied to a selected buffer set, quantified.
#[derive(Debug, Clone)]
pub struct Predicate {
    pub name: String,
    pub selector: Selector,
    pub matcher: Matcher,
    pub quant: Quant,
}

impl Predicate {
    /// Evaluate, returning the boolean result and the paths of nodes that
    /// matched (for evidence). For `None`, evidence is empty (absence has no
    /// positive evidence).
    pub fn eval(&self, doc: &Document) -> (bool, Vec<String>) {
        let nodes = doc.select(&self.selector);
        self.eval_nodes(&nodes)
    }

    /// Evaluate the matcher+quantifier over an already-selected node set. The
    /// scanner uses this to select from the document plus any `cap:` derived
    /// buffers produced earlier in the rule's topological eval order.
    pub(crate) fn eval_nodes(&self, nodes: &[&Node]) -> (bool, Vec<String>) {
        match self.quant {
            Quant::Any => {
                for n in nodes {
                    if self.matcher.is_match(&n.value) {
                        return (true, vec![n.path.clone()]);
                    }
                }
                (false, Vec::new())
            }
            Quant::None => {
                for n in nodes {
                    if self.matcher.is_match(&n.value) {
                        return (false, Vec::new());
                    }
                }
                (true, Vec::new())
            }
            Quant::All => {
                if nodes.is_empty() {
                    return (false, Vec::new());
                }
                let mut ev = Vec::new();
                for n in nodes {
                    if self.matcher.is_match(&n.value) {
                        ev.push(n.path.clone());
                    } else {
                        return (false, Vec::new());
                    }
                }
                (true, ev)
            }
            Quant::AtLeast(k) => {
                let mut ev = Vec::new();
                for n in nodes {
                    if self.matcher.is_match(&n.value) {
                        ev.push(n.path.clone());
                        if ev.len() >= k {
                            return (true, ev);
                        }
                    }
                }
                (false, Vec::new())
            }
        }
    }

    /// Every selected node that matches (paths), regardless of quantifier — used
    /// by rule-level `iterate` to emit one Detection per matched element.
    pub(crate) fn match_paths(&self, nodes: &[&Node]) -> Vec<String> {
        nodes
            .iter()
            .filter(|n| self.matcher.is_match(&n.value))
            .map(|n| n.path.clone())
            .collect()
    }
}

/// Boolean condition over named predicate results.
#[derive(Debug, Clone)]
pub enum Condition {
    Pred(String),
    /// A reference to ANOTHER rule by id — true iff that rule fired on the same
    /// document. Bare identifiers that resolve to a rule (not a local predicate) are
    /// rewritten to this at compile time; the scanner evaluates rules in dependency
    /// order so the referent's verdict is known. Carries no document atom, so a rule
    /// using one is always a Stage-1 candidate (Stage 2 confirms via the verdict map).
    RuleRef(String),
    And(Vec<Condition>),
    Or(Vec<Condition>),
    Not(Box<Condition>),
    /// `N of (...)` — satisfied iff at least `need` of `of` are true. `need == 0`
    /// is a tautology; `need == 1` is an OR; `need == of.len()` is an AND.
    NOf {
        need: usize,
        of: Vec<Condition>,
    },
    /// `#pred <op> n` (YARA occurrence count) — true iff the predicate's total
    /// match count satisfies the comparison. The count is occurrences for string
    /// matchers (content/regex/hex) and matching-node count otherwise; see
    /// [`Matcher::count_in`](crate::matcher::Matcher::count_in).
    Count {
        pred: String,
        op: CmpOp,
        value: u64,
    },
    /// `@pred[index] <op> N` (YARA) — the `index`-th match offset (1-indexed;
    /// `@pred` is index 1). Out of range (fewer than `index` matches) ⇒ false.
    Offset {
        pred: String,
        index: usize,
        op: CmpOp,
        value: u64,
    },
    /// `!pred[index] <op> N` (YARA) — the `index`-th match length.
    Length {
        pred: String,
        index: usize,
        op: CmpOp,
        value: u64,
    },
    /// `pred at N` (YARA `$a at N`) — some match starts at absolute offset N.
    At {
        pred: String,
        offset: u64,
    },
    /// `pred in (lo..hi)` (YARA `$a in (lo..hi)`) — a match starts within the
    /// inclusive absolute byte range `[lo, hi]`.
    InRange {
        pred: String,
        lo: u64,
        hi: u64,
    },
    /// `isset(flag)` / `isset(flag, within)` — true iff correlation state `flag`
    /// is set for the current event's key (see [`Rule::key`]), and — when `within`
    /// is given — was set no more than `within` time-units (same unit as the
    /// `ts` selector) before the current event. Resolved against the
    /// [`StateStore`](crate::state::StateStore) at scan time, not the document.
    IsSet {
        flag: String,
        within: Option<u64>,
    },
    /// `count(flag) <op> N` / `count(flag, within) <op> N` — compares how many
    /// times `flag` was set for the current event's key (optionally within a
    /// `within`-unit look-back) against `N`. The windowed-counting/rate primitive
    /// (e.g. `count(login, 60) >= 5`). Resolved against the
    /// [`StateStore`](crate::state::StateStore) at scan time.
    StateCount {
        flag: String,
        within: Option<u64>,
        op: CmpOp,
        value: u64,
    },
    /// A numeric comparison between two [`IntExpr`]s — the computed-offset
    /// primitive: `uint16(0) == 0x5a4d`, `uint32(@a[1] + 4) == 0x4550`,
    /// `@a[1] + 100 < @b[1]`. Evaluated per buffer (a node's bytes): true iff SOME
    /// buffer satisfies it (existential, like a predicate's `any`). The byte reads
    /// (`uintN`) are a generic primitive — the same family as a `byte_test` step,
    /// lifted to condition level — not format parsing.
    NumCmp {
        lhs: IntExpr,
        op: CmpOp,
        rhs: IntExpr,
    },
    /// `$a in (lo..hi)` with COMPUTED [`IntExpr`] bounds — "some match of `pred`
    /// starts within the inclusive byte range". The expr-bound sibling of
    /// [`Condition::InRange`] (whose bounds are literals); used inside `for` bodies
    /// where bounds reference the loop variable. `pred = "$"` = the current string
    /// of an enclosing `for ... of` loop.
    InRangeExpr {
        pred: String,
        lo: IntExpr,
        hi: IntExpr,
    },
    /// `for <quant> <binding> : (<body>)` — YARA iterators. Evaluated per buffer:
    /// the body is evaluated once per binding value (an integer in a range, or a
    /// string in a set), and the quantifier (`any`/`all`/`N`) decides; the whole
    /// `for` is true iff SOME buffer satisfies the quantifier. The body may
    /// reference the loop variable (in [`IntExpr`]) and `$` (the current string).
    For {
        quant: ForQuant,
        binding: ForBinding,
        body: Box<Condition>,
    },
}

/// The quantifier of a [`Condition::For`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForQuant {
    /// `for any …` — at least one binding satisfies the body (∃).
    Any,
    /// `for all …` — every binding satisfies the body (∀; vacuously true if empty).
    All,
    /// `for N …` — at least `N` bindings satisfy the body.
    AtLeast(usize),
}

/// What a [`Condition::For`] iterates over.
#[derive(Debug, Clone)]
pub enum ForBinding {
    /// `for q i in (lo..hi)` — `var` ranges over the inclusive integer range; the
    /// body reads it as [`IntExpr::Var`]. Bounds are [`IntExpr`] (`hi` is often
    /// `#a`, evaluated per buffer).
    IntRange {
        var: String,
        lo: IntExpr,
        hi: IntExpr,
    },
    /// `for q of (set)` — iterate the named strings; in the body `$` (and `@`/`!`/`#`
    /// on `$`) refers to the current member.
    StringSet(Vec<String>),
}

/// An integer expression inside a [`Condition::NumCmp`]. Evaluated against a single
/// buffer (a node's bytes); a sub-term is *undefined* (the whole comparison then
/// fails for that buffer) when a match index is out of range or a `uintN` read
/// runs off the end. `@`/`!`/`#`/`uintN`/`filesize` are buffer-relative.
#[derive(Debug, Clone)]
pub enum IntExpr {
    /// An integer literal.
    Const(i64),
    /// A `for`-loop variable (bound during loop evaluation; undefined otherwise).
    Var(String),
    /// `filesize` — the current buffer's length in bytes.
    Filesize,
    /// `#a` — occurrence count of predicate `a` in the current buffer.
    Count(String),
    /// `@a[idx]` — start offset (0-based, within the buffer) of the `idx`-th
    /// (1-based) match of predicate `a`. Out of range ⇒ undefined.
    Offset {
        pred: String,
        index: Box<IntExpr>,
    },
    /// `!a[idx]` — byte length of the `idx`-th match of predicate `a`.
    Length {
        pred: String,
        index: Box<IntExpr>,
    },
    /// `uintN(addr)` / `intN(addr)` (and `…be`) — read `width` bytes (1/2/4/8) at
    /// `addr` from the buffer, little- or big-endian, as an integer. `signed`
    /// sign-extends the read (YARA `intN`); otherwise it is unsigned. Out of bounds
    /// ⇒ undefined.
    Uint {
        width: u8,
        be: bool,
        signed: bool,
        addr: Box<IntExpr>,
    },
    Add(Box<IntExpr>, Box<IntExpr>),
    Sub(Box<IntExpr>, Box<IntExpr>),
    Mul(Box<IntExpr>, Box<IntExpr>),
    /// Integer division (YARA `\`) and remainder (`%`). Division/remainder by zero
    /// ⇒ undefined (the comparison then fails).
    Div(Box<IntExpr>, Box<IntExpr>),
    Mod(Box<IntExpr>, Box<IntExpr>),
    /// Bitwise `& | ^` and shifts `<< >>` (shift amount outside 0..64 ⇒ undefined).
    BitAnd(Box<IntExpr>, Box<IntExpr>),
    BitOr(Box<IntExpr>, Box<IntExpr>),
    BitXor(Box<IntExpr>, Box<IntExpr>),
    Shl(Box<IntExpr>, Box<IntExpr>),
    Shr(Box<IntExpr>, Box<IntExpr>),
    /// Bitwise NOT (`~`).
    BitNot(Box<IntExpr>),
}

impl IntExpr {
    /// Predicate names this expression references (via `@`/`!`/`#`) — for validation.
    pub(crate) fn pred_refs(&self, out: &mut std::collections::BTreeSet<String>) {
        match self {
            IntExpr::Count(p) => {
                out.insert(p.clone());
            }
            IntExpr::Offset { pred, index } | IntExpr::Length { pred, index } => {
                out.insert(pred.clone());
                index.pred_refs(out);
            }
            IntExpr::Uint { addr, .. } => addr.pred_refs(out),
            IntExpr::Add(a, b)
            | IntExpr::Sub(a, b)
            | IntExpr::Mul(a, b)
            | IntExpr::Div(a, b)
            | IntExpr::Mod(a, b)
            | IntExpr::BitAnd(a, b)
            | IntExpr::BitOr(a, b)
            | IntExpr::BitXor(a, b)
            | IntExpr::Shl(a, b)
            | IntExpr::Shr(a, b) => {
                a.pred_refs(out);
                b.pred_refs(out);
            }
            IntExpr::BitNot(a) => a.pred_refs(out),
            IntExpr::Const(_) | IntExpr::Var(_) | IntExpr::Filesize => {}
        }
    }

    /// Variable names this expression references (`IntExpr::Var`) — for validation
    /// (every condition variable must be a declared `extract` or a `for`-loop var).
    pub(crate) fn collect_vars(&self, out: &mut std::collections::BTreeSet<String>) {
        match self {
            IntExpr::Var(n) => {
                out.insert(n.clone());
            }
            IntExpr::Offset { index, .. } | IntExpr::Length { index, .. } => {
                index.collect_vars(out)
            }
            IntExpr::Uint { addr, .. } => addr.collect_vars(out),
            IntExpr::Add(a, b)
            | IntExpr::Sub(a, b)
            | IntExpr::Mul(a, b)
            | IntExpr::Div(a, b)
            | IntExpr::Mod(a, b)
            | IntExpr::BitAnd(a, b)
            | IntExpr::BitOr(a, b)
            | IntExpr::BitXor(a, b)
            | IntExpr::Shl(a, b)
            | IntExpr::Shr(a, b) => {
                a.collect_vars(out);
                b.collect_vars(out);
            }
            IntExpr::BitNot(a) => a.collect_vars(out),
            IntExpr::Const(_) | IntExpr::Count(_) | IntExpr::Filesize => {}
        }
    }
}

/// Per-predicate facts the scanner precomputes for one candidate, so the condition
/// can be evaluated without recomputation: boolean results (quantifier-aware),
/// `#count` totals, and `@`/`!`/`at` match spans `(offset, length)`.
pub struct CondFacts<'a> {
    pub results: &'a [(&'a str, bool)],
    pub counts: &'a [(&'a str, u64)],
    pub spans: &'a [(&'a str, Vec<(usize, usize)>)],
    /// Precomputed `isset(flag, within)` results for the current event/key — the
    /// scanner resolves each against the [`StateStore`](crate::state::StateStore)
    /// before condition eval. Empty for a non-correlation scan (`isset` ⇒ false).
    pub issets: &'a [(String, Option<u64>, bool)],
    /// Precomputed `count(flag, within)` totals for the current event/key. Empty
    /// for a non-correlation scan (`count` ⇒ 0).
    pub state_counts: &'a [(String, Option<u64>, u64)],
    /// Resolver for [`Condition::NumCmp`] (computed-offset numeric comparisons),
    /// evaluated by the scanner against the document's buffers. `None` ⇒ no NumCmp
    /// in this rule (NumCmp then evaluates false).
    pub numcmp: Option<&'a NumCmpResolver<'a>>,
    /// Resolver for buffer-scoped conditions ([`Condition::For`] /
    /// [`Condition::InRangeExpr`]) — the scanner evaluates the node existentially
    /// over the document's buffers. `None` ⇒ none present (evaluates false).
    pub eval_buf: Option<&'a BufResolver<'a>>,
    /// Resolver for [`Condition::RuleRef`] — whether a referenced rule fired on the
    /// current document. The scanner evaluates rules in dependency order and passes
    /// the accumulated verdict map. `None` (or an unknown id) ⇒ false.
    pub rule_fired: Option<&'a dyn Fn(&str) -> bool>,
}

/// The closure the scanner supplies to evaluate a [`Condition::NumCmp`] against the
/// document's buffers (see [`CondFacts::numcmp`]).
pub type NumCmpResolver<'a> = dyn Fn(&IntExpr, CmpOp, &IntExpr) -> bool + 'a;

/// The closure the scanner supplies to evaluate a buffer-scoped condition node
/// (`for` / `InRangeExpr`) existentially over the document's buffers.
pub type BufResolver<'a> = dyn Fn(&Condition) -> bool + 'a;

impl CondFacts<'_> {
    fn truth(&self, n: &str) -> bool {
        self.results
            .iter()
            .find(|(k, _)| *k == n)
            .map(|(_, b)| *b)
            .unwrap_or(false)
    }
    fn count(&self, n: &str) -> u64 {
        self.counts
            .iter()
            .find(|(k, _)| *k == n)
            .map(|(_, c)| *c)
            .unwrap_or_else(|| u64::from(self.truth(n)))
    }
    fn span(&self, n: &str, index: usize) -> Option<(usize, usize)> {
        let v = self.spans.iter().find(|(k, _)| *k == n).map(|(_, v)| v)?;
        index.checked_sub(1).and_then(|i| v.get(i)).copied()
    }
    fn has_at(&self, n: &str, off: u64) -> bool {
        self.spans
            .iter()
            .find(|(k, _)| *k == n)
            .map(|(_, v)| v.iter().any(|(o, _)| *o as u64 == off))
            .unwrap_or(false)
    }
    fn in_range(&self, n: &str, lo: u64, hi: u64) -> bool {
        self.spans
            .iter()
            .find(|(k, _)| *k == n)
            .map(|(_, v)| {
                v.iter().any(|(o, _)| {
                    let o = *o as u64;
                    o >= lo && o <= hi
                })
            })
            .unwrap_or(false)
    }
    fn isset(&self, flag: &str, within: Option<u64>) -> bool {
        self.issets
            .iter()
            .find(|(f, w, _)| f == flag && *w == within)
            .map(|(_, _, b)| *b)
            .unwrap_or(false)
    }
    fn state_count(&self, flag: &str, within: Option<u64>) -> u64 {
        self.state_counts
            .iter()
            .find(|(f, w, _)| f == flag && *w == within)
            .map(|(_, _, c)| *c)
            .unwrap_or(0)
    }
}

impl Condition {
    /// Evaluate against the precomputed [`CondFacts`].
    pub fn eval(&self, f: &CondFacts) -> bool {
        match self {
            Condition::Pred(n) => f.truth(n),
            Condition::RuleRef(id) => f.rule_fired.is_some_and(|g| g(id)),
            Condition::And(v) => v.iter().all(|c| c.eval(f)),
            Condition::Or(v) => v.iter().any(|c| c.eval(f)),
            Condition::Not(c) => !c.eval(f),
            Condition::NOf { need, of } => {
                if *need == 0 {
                    return true;
                }
                let mut hit = 0usize;
                for m in of {
                    if m.eval(f) {
                        hit += 1;
                        if hit >= *need {
                            return true;
                        }
                    }
                }
                false
            }
            Condition::Count { pred, op, value } => cmp_u64(f.count(pred), *op, *value),
            Condition::Offset {
                pred,
                index,
                op,
                value,
            } => f
                .span(pred, *index)
                .is_some_and(|(o, _)| cmp_u64(o as u64, *op, *value)),
            Condition::Length {
                pred,
                index,
                op,
                value,
            } => f
                .span(pred, *index)
                .is_some_and(|(_, l)| cmp_u64(l as u64, *op, *value)),
            Condition::At { pred, offset } => f.has_at(pred, *offset),
            Condition::InRange { pred, lo, hi } => f.in_range(pred, *lo, *hi),
            Condition::IsSet { flag, within } => f.isset(flag, *within),
            Condition::StateCount {
                flag,
                within,
                op,
                value,
            } => cmp_u64(f.state_count(flag, *within), *op, *value),
            Condition::NumCmp { lhs, op, rhs } => f.numcmp.is_some_and(|g| g(lhs, *op, rhs)),
            // Buffer-scoped nodes evaluated existentially over buffers by the scanner.
            Condition::For { .. } | Condition::InRangeExpr { .. } => {
                f.eval_buf.is_some_and(|g| g(self))
            }
        }
    }

    /// Predicate names referenced by a `#count` term — the scanner computes
    /// occurrence counts only for these (counting is costlier than `is_match`).
    pub(crate) fn counted_preds(&self, out: &mut std::collections::BTreeSet<String>) {
        match self {
            Condition::Count { pred, .. } => {
                out.insert(pred.clone());
            }
            Condition::Pred(_)
            | Condition::RuleRef(_)
            | Condition::Offset { .. }
            | Condition::Length { .. }
            | Condition::At { .. }
            | Condition::InRange { .. }
            | Condition::IsSet { .. }
            | Condition::StateCount { .. }
            | Condition::NumCmp { .. }
            | Condition::InRangeExpr { .. }
            | Condition::For { .. } => {}
            Condition::Not(c) => c.counted_preds(out),
            Condition::And(v) | Condition::Or(v) => v.iter().for_each(|c| c.counted_preds(out)),
            Condition::NOf { of, .. } => of.iter().for_each(|c| c.counted_preds(out)),
        }
    }

    /// Ids of rules referenced via [`Condition::RuleRef`] (after resolution) — used
    /// to build the cross-rule dependency graph (topological eval order + cycles).
    pub(crate) fn collect_rule_refs(&self, out: &mut std::collections::BTreeSet<String>) {
        match self {
            Condition::RuleRef(id) => {
                out.insert(id.clone());
            }
            Condition::Not(c) => c.collect_rule_refs(out),
            Condition::And(v) | Condition::Or(v) => v.iter().for_each(|c| c.collect_rule_refs(out)),
            Condition::NOf { of, .. } => of.iter().for_each(|c| c.collect_rule_refs(out)),
            _ => {}
        }
    }

    /// Collect FREE variable names referenced in the condition — `IntExpr::Var`s
    /// (in `NumCmp`/`InRangeExpr`/`for` bounds/`@`/`!` indices) that are NOT bound by
    /// an enclosing `for` integer loop. Each must be a declared `extract`; validation
    /// rejects the rest (so `somePredicate == 5` isn't silently a never-firing rule).
    pub(crate) fn collect_free_vars(
        &self,
        in_scope: &mut Vec<String>,
        out: &mut std::collections::BTreeSet<String>,
    ) {
        let free =
            |e: &IntExpr, in_scope: &[String], out: &mut std::collections::BTreeSet<String>| {
                let mut all = std::collections::BTreeSet::new();
                e.collect_vars(&mut all);
                for v in all {
                    if !in_scope.contains(&v) {
                        out.insert(v);
                    }
                }
            };
        match self {
            Condition::NumCmp { lhs, rhs, .. } => {
                free(lhs, in_scope, out);
                free(rhs, in_scope, out);
            }
            Condition::InRangeExpr { lo, hi, .. } => {
                free(lo, in_scope, out);
                free(hi, in_scope, out);
            }
            Condition::For { binding, body, .. } => match binding {
                ForBinding::IntRange { var, lo, hi } => {
                    free(lo, in_scope, out);
                    free(hi, in_scope, out);
                    in_scope.push(var.clone());
                    body.collect_free_vars(in_scope, out);
                    in_scope.pop();
                }
                ForBinding::StringSet(_) => body.collect_free_vars(in_scope, out),
            },
            Condition::Not(c) => c.collect_free_vars(in_scope, out),
            Condition::And(v) | Condition::Or(v) => {
                v.iter().for_each(|c| c.collect_free_vars(in_scope, out))
            }
            Condition::NOf { of, .. } => of.iter().for_each(|c| c.collect_free_vars(in_scope, out)),
            _ => {}
        }
    }

    /// Rewrite bare `Pred(name)` nodes that name another rule (not a local predicate
    /// or same-group) into [`Condition::RuleRef`]. `is_local` reports a local
    /// predicate/group name; `is_rule` a known rule id. Returns the first identifier
    /// that is neither (an unknown reference) for the caller to report.
    pub(crate) fn resolve_rule_refs(
        &mut self,
        is_local: &dyn Fn(&str) -> bool,
        is_rule: &dyn Fn(&str) -> bool,
    ) -> Result<(), String> {
        match self {
            Condition::Pred(name) => {
                if is_local(name) {
                    Ok(())
                } else if is_rule(name) {
                    *self = Condition::RuleRef(std::mem::take(name));
                    Ok(())
                } else {
                    Err(name.clone())
                }
            }
            Condition::Not(c) => c.resolve_rule_refs(is_local, is_rule),
            Condition::And(v) | Condition::Or(v) => {
                for c in v {
                    c.resolve_rule_refs(is_local, is_rule)?;
                }
                Ok(())
            }
            Condition::NOf { of, .. } => {
                for c in of {
                    c.resolve_rule_refs(is_local, is_rule)?;
                }
                Ok(())
            }
            // Count/Offset/Length/At/InRange/NumCmp/For/state/RuleRef reference only
            // LOCAL predicates (or nothing) — never another rule.
            _ => Ok(()),
        }
    }

    /// Predicate names referenced by an `@`/`!`/`at` term — the scanner computes
    /// match spans only for these.
    pub(crate) fn spanned_preds(&self, out: &mut std::collections::BTreeSet<String>) {
        match self {
            Condition::Offset { pred, .. }
            | Condition::Length { pred, .. }
            | Condition::At { pred, .. }
            | Condition::InRange { pred, .. } => {
                out.insert(pred.clone());
            }
            Condition::Pred(_)
            | Condition::Count { .. }
            | Condition::IsSet { .. }
            | Condition::StateCount { .. }
            | Condition::NumCmp { .. }
            | Condition::InRangeExpr { .. }
            | Condition::For { .. } => {}
            Condition::RuleRef(_) => {}
            Condition::Not(c) => c.spanned_preds(out),
            Condition::And(v) | Condition::Or(v) => v.iter().for_each(|c| c.spanned_preds(out)),
            Condition::NOf { of, .. } => of.iter().for_each(|c| c.spanned_preds(out)),
        }
    }

    /// Distinct `isset(flag, within)` terms in the condition — the scanner resolves
    /// each against the [`StateStore`](crate::state::StateStore) before eval.
    pub(crate) fn collect_issets(&self, out: &mut Vec<(String, Option<u64>)>) {
        match self {
            Condition::IsSet { flag, within } => {
                let term = (flag.clone(), *within);
                if !out.contains(&term) {
                    out.push(term);
                }
            }
            Condition::Pred(_)
            | Condition::Count { .. }
            | Condition::Offset { .. }
            | Condition::Length { .. }
            | Condition::At { .. }
            | Condition::InRange { .. }
            | Condition::StateCount { .. }
            | Condition::NumCmp { .. }
            | Condition::InRangeExpr { .. }
            | Condition::For { .. } => {}
            Condition::RuleRef(_) => {}
            Condition::Not(c) => c.collect_issets(out),
            Condition::And(v) | Condition::Or(v) => v.iter().for_each(|c| c.collect_issets(out)),
            Condition::NOf { of, .. } => of.iter().for_each(|c| c.collect_issets(out)),
        }
    }

    /// Distinct `count(flag, within)` terms — the scanner resolves each total
    /// against the [`StateStore`](crate::state::StateStore) before eval.
    pub(crate) fn collect_state_counts(&self, out: &mut Vec<(String, Option<u64>)>) {
        match self {
            Condition::StateCount { flag, within, .. } => {
                let term = (flag.clone(), *within);
                if !out.contains(&term) {
                    out.push(term);
                }
            }
            Condition::Pred(_)
            | Condition::Count { .. }
            | Condition::Offset { .. }
            | Condition::Length { .. }
            | Condition::At { .. }
            | Condition::InRange { .. }
            | Condition::IsSet { .. }
            | Condition::NumCmp { .. }
            | Condition::InRangeExpr { .. }
            | Condition::For { .. } => {}
            Condition::RuleRef(_) => {}
            Condition::Not(c) => c.collect_state_counts(out),
            Condition::And(v) | Condition::Or(v) => {
                v.iter().for_each(|c| c.collect_state_counts(out))
            }
            Condition::NOf { of, .. } => of.iter().for_each(|c| c.collect_state_counts(out)),
        }
    }

    /// NECESSARY lower-bound correlation-count requirements — sound to push as store
    /// candidacy. Each `(flag, within, min_count)` means "the rule can fire only if
    /// `flag` was set ≥ `min_count` times within `within`". Collected ONLY from a
    /// conjunctive (top-level / `and`) context, because a term under `or` / `not` /
    /// `N-of` is not a necessary condition (the rule could fire without it) and using
    /// it as a filter would drop true matches. Sources: `count(flag,within) >= N`
    /// (min `N`), `> N` (`N+1`), `== N` (`N`, over-approx), `isset(flag[,within])`
    /// (`1`). `<` / `<=` / `!=` are satisfied by LOW counts → never collected.
    ///
    /// A generic condition helper; the store pushdown is its current caller, so it is
    /// dead-code-allowed in builds without the `store` feature (never gated away).
    #[cfg_attr(not(feature = "store"), allow(dead_code))]
    pub(crate) fn collect_count_lower_bounds(&self, out: &mut Vec<(String, Option<u64>, u64)>) {
        match self {
            Condition::IsSet { flag, within } => out.push((flag.clone(), *within, 1)),
            Condition::StateCount {
                flag,
                within,
                op,
                value,
            } => {
                let min = match op {
                    CmpOp::Ge | CmpOp::Eq => Some(*value),
                    CmpOp::Gt => Some(value.saturating_add(1)),
                    CmpOp::Lt | CmpOp::Le | CmpOp::Ne => None,
                };
                if let Some(m) = min {
                    out.push((flag.clone(), *within, m));
                }
            }
            // Only conjunction preserves necessity; everything else stops the walk.
            Condition::And(v) => v.iter().for_each(|c| c.collect_count_lower_bounds(out)),
            Condition::Pred(_)
            | Condition::Count { .. }
            | Condition::Offset { .. }
            | Condition::Length { .. }
            | Condition::At { .. }
            | Condition::InRange { .. }
            | Condition::NumCmp { .. }
            | Condition::InRangeExpr { .. }
            | Condition::For { .. }
            | Condition::RuleRef(_)
            | Condition::Not(_)
            | Condition::Or(_)
            | Condition::NOf { .. } => {}
        }
    }

    /// Collect local predicate references evaluated within a single buffer.
    /// The current-string placeholder is valid only inside a string loop.
    fn buffer_pred_refs(
        &self,
        in_loop: bool,
        current_string: bool,
        out: &mut std::collections::BTreeSet<String>,
    ) {
        let add_name = |name: &str, out: &mut std::collections::BTreeSet<String>| {
            if !current_string || name != "$" {
                out.insert(name.to_owned());
            }
        };
        let add_expr = |expr: &IntExpr, out: &mut std::collections::BTreeSet<String>| {
            let mut refs = std::collections::BTreeSet::new();
            expr.pred_refs(&mut refs);
            if current_string {
                refs.remove("$");
            }
            out.extend(refs);
        };
        match self {
            Condition::NumCmp { lhs, rhs, .. } => {
                add_expr(lhs, out);
                add_expr(rhs, out);
            }
            Condition::InRangeExpr { pred, lo, hi } => {
                add_name(pred, out);
                add_expr(lo, out);
                add_expr(hi, out);
            }
            Condition::For { binding, body, .. } => match binding {
                ForBinding::IntRange { lo, hi, .. } => {
                    add_expr(lo, out);
                    add_expr(hi, out);
                    body.buffer_pred_refs(true, current_string, out);
                }
                ForBinding::StringSet(names) => {
                    out.extend(names.iter().cloned());
                    body.buffer_pred_refs(true, true, out);
                }
            },
            Condition::Pred(pred)
            | Condition::Count { pred, .. }
            | Condition::Offset { pred, .. }
            | Condition::Length { pred, .. }
            | Condition::At { pred, .. }
            | Condition::InRange { pred, .. }
                if in_loop =>
            {
                add_name(pred, out)
            }
            Condition::Not(c) => c.buffer_pred_refs(in_loop, current_string, out),
            Condition::And(v) | Condition::Or(v) | Condition::NOf { of: v, .. } => v
                .iter()
                .for_each(|c| c.buffer_pred_refs(in_loop, current_string, out)),
            _ => {}
        }
    }

    /// Whether the condition references any correlation state (`isset` / `count`).
    pub(crate) fn references_state(&self) -> bool {
        let (mut a, mut b) = (Vec::new(), Vec::new());
        self.collect_issets(&mut a);
        self.collect_state_counts(&mut b);
        !a.is_empty() || !b.is_empty()
    }

    /// Whether the condition contains a numeric comparison (`NumCmp`). Such a term
    /// asserts the presence of a byte pattern at a computed offset, so a rule whose
    /// only positive is a NumCmp is NOT "purely negative".
    pub(crate) fn has_numcmp(&self) -> bool {
        match self {
            // NumCmp / InRangeExpr / For all assert the presence of a pattern, so a
            // rule resting on one is not "purely negative".
            Condition::NumCmp { .. } | Condition::InRangeExpr { .. } | Condition::For { .. } => {
                true
            }
            Condition::Not(c) => c.has_numcmp(),
            Condition::And(v) | Condition::Or(v) => v.iter().any(|c| c.has_numcmp()),
            Condition::NOf { of, .. } => of.iter().any(|c| c.has_numcmp()),
            _ => false,
        }
    }

    /// Every correlation-state term (`isset`/`count`) in evaluation form — used by
    /// the explainer to render and resolve each against the store.
    pub fn collect_state_terms(&self, out: &mut Vec<StateTerm>) {
        match self {
            Condition::IsSet { flag, within } => out.push(StateTerm::IsSet {
                flag: flag.clone(),
                within: *within,
            }),
            Condition::StateCount {
                flag,
                within,
                op,
                value,
            } => out.push(StateTerm::Count {
                flag: flag.clone(),
                within: *within,
                op: *op,
                value: *value,
            }),
            Condition::Pred(_)
            | Condition::Count { .. }
            | Condition::Offset { .. }
            | Condition::Length { .. }
            | Condition::At { .. }
            | Condition::InRange { .. }
            | Condition::NumCmp { .. }
            | Condition::InRangeExpr { .. }
            | Condition::For { .. } => {}
            Condition::RuleRef(_) => {}
            Condition::Not(c) => c.collect_state_terms(out),
            Condition::And(v) | Condition::Or(v) => {
                v.iter().for_each(|c| c.collect_state_terms(out))
            }
            Condition::NOf { of, .. } => of.iter().for_each(|c| c.collect_state_terms(out)),
        }
    }
}

/// One correlation-state term as it appears in a condition (`isset` or `count`) —
/// the explainer resolves each against the [`StateStore`](crate::state::StateStore).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateTerm {
    IsSet {
        flag: String,
        within: Option<u64>,
    },
    Count {
        flag: String,
        within: Option<u64>,
        op: CmpOp,
        value: u64,
    },
}

/// Compare two unsigned integers (match count / offset / length) against a op.
fn cmp_u64(lhs: u64, op: CmpOp, rhs: u64) -> bool {
    match op {
        CmpOp::Eq => lhs == rhs,
        CmpOp::Ne => lhs != rhs,
        CmpOp::Gt => lhs > rhs,
        CmpOp::Ge => lhs >= rhs,
        CmpOp::Lt => lhs < rhs,
        CmpOp::Le => lhs <= rhs,
    }
}

/// How the host should ingest an enrichment tool's output back into the document
/// (the "data contract" for the result). v1 supports raw bytes; `json`/`lines`
/// are planned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Contract {
    /// The tool's stdout becomes one bytes buffer named [`Enrichment::as_buffer`].
    #[default]
    Bytes,
    /// The tool's stdout is parsed as JSON and flattened into addressable nodes
    /// UNDER the [`as_buffer`](Enrichment::as_buffer) namespace — so a structured
    /// artifact (e.g. a parsed-PE struct) is matched by `path`/`buffer` + `eq`/`in`/
    /// compare/`exists`, with no format parsing in the matcher itself.
    Json,
}

/// Content-gated detection-as-code (the "performance gate"): when the cheap gate
/// predicate [`when`](Self::when) fires, the host runs an external `tool` on the
/// `input` buffer and feeds its output back as the derived buffer
/// [`as_buffer`](Self::as_buffer), which later predicates in the rule match — so
/// the expensive tool runs only on the small fraction that the prefilter admits.
///
/// The matcher itself NEVER executes the tool: [`RuleSet::scan_enriched`] emits an
/// [`EnrichmentRequest`](crate::enrich::EnrichmentRequest) and the host (an
/// [`Enricher`](crate::enrich::Enricher) — in-process for trusted/light tools, a
/// blastbox job for heavy/untrusted ones) runs it and re-scans. See `enrich`.
#[derive(Debug, Clone)]
pub struct Enrichment {
    /// Gate: the name of the predicate that must fire to trigger enrichment.
    pub when: String,
    /// Opaque tool id the host resolves to an executor.
    pub tool: String,
    /// What is fed to the tool. See [`InputSpec`].
    pub input: InputSpec,
    /// Buffer name the tool's output is injected under (matched by later predicates).
    pub as_buffer: String,
    /// How to ingest the tool output.
    pub contract: Contract,
    /// Additional labeled inputs sent ALONGSIDE [`input`](Self::input) in one call —
    /// e.g. a ClippyShot screenshot paired with the decoded QR URL so a multimodal
    /// model judges both. Empty for a single-input callout. Each is resolved like
    /// `input`; an enricher that ignores extra inputs simply uses `input`.
    pub context: Vec<ContextInput>,
    /// Tools a model-driven (agentic) enrichment may REQUEST. Each binds to an
    /// existing enrich tool-id ([`ToolDef::run_tool`]) that the host broker executes
    /// LOCALLY when the model calls it, feeding the result back. Pure data — the
    /// model proposes a call, the broker executes (the "propose ≠ execute" boundary).
    /// Empty ⇒ a single-shot callout with no tool calling.
    pub tools: Vec<ToolDef>,
    /// Extra buffers projected from the tool's JSON envelope in the SAME callout, so
    /// one engine run (e.g. ClippyShot → screenshot + OCR + QR) yields several typed
    /// buffers instead of one run per buffer. Requires the primary `contract` to be
    /// `json`. The primary `as` still injects the whole envelope; each projection
    /// selects a sub-path and injects its own buffer. Empty ⇒ single output.
    pub outputs: Vec<OutputProjection>,
}

/// One extra buffer projected from an enrichment's JSON envelope (see
/// [`Enrichment::outputs`]): select `path` from the parsed output and inject it under
/// `as_buffer`, optionally [`Decode`]-ing a string first (a base64 screenshot → raw
/// image bytes).
#[derive(Debug, Clone, PartialEq)]
pub struct OutputProjection {
    /// Buffer name to inject the selected sub-value under.
    pub as_buffer: String,
    /// Dotted/indexed path into the envelope (e.g. `qr_codes[0]`, `meta.url`).
    pub path: String,
    /// Optional transform applied to a selected STRING before injection.
    pub decode: Decode,
}

/// How a projected string sub-value is transformed before becoming a buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decode {
    /// Inject the selected sub-value as-is (string/number/array → structured buffer).
    None,
    /// base64-decode the selected string into a raw BYTES buffer (e.g. a screenshot).
    Base64,
}

/// A declarative tool offered to a model-driven enrichment (see [`Enrichment::tools`]).
/// The schema (`name`/`description`/`parameters`) is sent to the model; on a tool
/// call the broker runs the bound engine `run_tool` on `run_input` (or the model's
/// call arguments when `run_input` is `None`) and returns its output.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolDef {
    /// Tool name the model calls.
    pub name: String,
    /// What the tool does (the model reads this to decide whether to call it).
    pub description: String,
    /// JSON-Schema of the tool's parameters, sent to the model verbatim.
    pub parameters: serde_json::Value,
    /// Enrich tool-id the host broker dispatches to when the model calls this tool.
    pub run_tool: String,
    /// What to feed the bound engine, resolved like [`Enrichment::input`]. `None` ⇒
    /// feed the model's call arguments (for tools the model parameterizes itself).
    pub run_input: Option<InputSpec>,
    /// How the bound engine's output is rendered into the tool-result message.
    pub run_contract: Contract,
}

/// One extra, labeled input for a multi-input enrichment (see
/// [`Enrichment::context`]). The `label` annotates the part for the tool (a
/// multimodal LLM prefixes a text part with it; an image part ignores it).
#[derive(Debug, Clone, PartialEq)]
pub struct ContextInput {
    /// Human label for the part (e.g. "screenshot", "qr_url").
    pub label: String,
    /// What is fed for this part. Resolved exactly like [`Enrichment::input`].
    pub input: InputSpec,
}

/// What an enrichment callout is fed. The simple forms select a value from the
/// document; the relative forms ([`Capture`](InputSpec::Capture),
/// [`SelfNode`](InputSpec::SelfNode), [`Adjacent`](InputSpec::Adjacent)) are
/// resolved against the node the `when` gate matched, so a callout can operate on
/// an extracted slice or an adjacent field rather than the whole artifact.
#[derive(Debug, Clone, PartialEq)]
pub enum InputSpec {
    /// A buffer by NAME (depth-agnostic, first match) or by EXACT path; the special
    /// names `*`/`any` mean the raw primary bytes (the whole scanned artifact).
    Buffer(String),
    /// A named regex capture produced by the `when` gate predicate (`cap:<name>`):
    /// feed only the extracted slice (a URL, a base64 blob) to the tool.
    Capture(String),
    /// The single node the `when` gate matched (its bytes) — the firing instance.
    SelfNode,
    /// The buffer named `buffer`, resolved WITHIN the gate node's `scope`
    /// (record/list/parent/up) — an adjacent/sibling value in the same record.
    Adjacent { buffer: String, scope: Level },
    /// The whole scoped SUB-RECORD around the gate node (its `scope`
    /// record/list/parent), serialized as a JSON object of relative-path → value.
    /// The localization defines exactly what the callout receives — e.g. an
    /// AI-analysis enricher gets the matched sub-record (scoped/normalized
    /// evidence), not the raw artifact.
    Record { scope: Level },
}

impl InputSpec {
    /// The buffer name this input names (for the `as != input` collision check);
    /// `None` for the capture/self forms, which have no document buffer name.
    pub fn buffer_name(&self) -> Option<&str> {
        match self {
            InputSpec::Buffer(s) | InputSpec::Adjacent { buffer: s, .. } => Some(s),
            InputSpec::Capture(_) | InputSpec::SelfNode | InputSpec::Record { .. } => None,
        }
    }
}

/// A compiled rule.
#[derive(Debug, Clone)]
pub struct Rule {
    /// Stable, author-facing id — namespaced, e.g. `phish:branded_cred`.
    pub id: String,
    pub name: String,
    pub category: String,
    pub severity: u8,
    pub confidence: f64,
    pub predicates: Vec<Predicate>,
    pub condition: Condition,
    /// When set to a predicate name, emit one [`Detection`] per matched node of
    /// that predicate (each with its own single-path evidence) instead of one
    /// aggregate Detection — rule-level multiplicity. `None` = one Detection.
    pub iterate: Option<String>,
    /// Same-object correlation groups: each is a virtual predicate (referenced by
    /// `name` in the condition) that is true iff some single container instance
    /// satisfies all of its bound predicates. Empty = no binding.
    pub same: Vec<SameGroup>,
    /// Content-gated enrichment: run an external tool when a gate fires and match
    /// its output. `None` = a pure in-document rule. See [`Enrichment`].
    pub enrich: Option<Enrichment>,
    /// Structural localization. `None` = depth-agnostic (predicates may match
    /// anywhere in the document, the default). See [`Scope`]. Distinct from the
    /// byte-position `within`/`distance` of a content `chain` step.
    pub scope: Option<Scope>,
    /// Correlation key: a tuple of selectors whose extracted values partition the
    /// [`StateStore`](crate::state::StateStore) — `set`/`isset` are scoped to one
    /// key. Empty = the rule is not keyed. Generic: the engine has no idea the key
    /// "is a job id"; it's whatever value(s) the selectors point at. See
    /// [`RuleSet::scan_stateful`](crate::RuleSet::scan_stateful).
    pub key: Vec<Selector>,
    /// Optional selector for an event timestamp (any numeric/parsable value) used
    /// to order events and to bound `isset(flag, within)`. `None` = use the scan's
    /// monotonic ingest sequence.
    pub ts: Option<Selector>,
    /// State mutations applied when the rule fires: set/unset flags in the
    /// key-scoped [`StateStore`](crate::state::StateStore). Empty = a pure reader.
    pub state: Vec<StateOp>,
    /// Named integer extractions (Suricata `byte_extract`/`byte_math`): each is an
    /// [`IntExpr`] evaluated PER BUFFER and bound as an [`IntExpr::Var`] in scope
    /// for the condition's `NumCmp`/`for` terms — so a value read once (`uint32(0)`)
    /// or computed (`uint32(0) + 8`) can be reused. Empty for the common case.
    pub extract: Vec<(String, IntExpr)>,
    /// Analyst metadata (YARA `meta:`): description, author, references, MITRE/TTP,
    /// data-structure expectations, etc. Order-preserving and duplicate-key-tolerant
    /// (YARA allows repeated `reference =`). Carried onto each [`Detection`]. Empty
    /// when the rule declares none.
    pub meta: Vec<(String, MetaValue)>,
    /// A *silent* state-setter: the rule still matches, evaluates its condition,
    /// applies its `state` writes, and exposes its firing verdict to a
    /// [`Condition::RuleRef`] — but it never raises a [`Detection`]. The standard
    /// correlation model where building-block events maintain state without alerting;
    /// only consumer rules alert. Lets the store pushdown prune keys whose sole
    /// activity is silent state-setting. Default `false` (a normal emitting rule).
    pub silent: bool,
}

/// A YARA-style metadata value: string, integer, or boolean.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum MetaValue {
    Str(String),
    Int(i64),
    Bool(bool),
}

/// A correlation-state mutation applied (to the current event's key) when a rule
/// fires — the write half of the flowbits/xbits generalization (`isset` is the
/// read half, in [`Condition::IsSet`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateOp {
    /// Set `flag` for the current key, stamped with the event's `ts`.
    Set(String),
    /// Clear `flag` for the current key.
    Unset(String),
}

/// How a rule's evaluation is localized within a document's tree.
///
/// - [`Scope::Container`] — the simple, whole-rule form: fire iff some single
///   instance of a named container satisfies the WHOLE `condition` with every
///   predicate scoped to nodes under that instance. Good for "this rule is about
///   one record." It enumerates instances at *element* granularity, so it cannot
///   bind two SIBLING records of one list (see [`Scope::Anchored`]).
/// - [`Scope::Anchored`] — the relative form: anchor at a node matched by a `from`
///   predicate, walk UP the tree to a shared enclosing level, then evaluate the
///   rest of the condition within that subtree. This is the structured-data analog
///   of Suricata `distance`/`within`/`depth`, and the way to bind sibling records
///   (two key/value pairs in one list) whose only relationship is a common parent.
#[derive(Debug, Clone)]
pub enum Scope {
    /// `scope: "host_process_maps"` — localize the whole rule to one instance of
    /// this container path.
    Container(String),
    /// `scope: { from, back, forward?, on_missing? }` — localize relative to a match.
    Anchored(Anchored),
}

/// The anchored (relative) localization form. Each node matched by the `from`
/// predicate is a candidate anchor; from it the engine walks up to `back` and
/// evaluates the whole condition within that subtree (first anchor that satisfies
/// the condition fires).
#[derive(Debug, Clone)]
pub struct Anchored {
    /// Predicate name to anchor on. Need not appear in `condition`.
    pub from: String,
    /// How far up the path tree to walk from the anchor to form the scope.
    pub back: Level,
    /// Optional max depth (structural edges) a node may sit BELOW the resolved
    /// scope and still count — the `depth` analog. `None` = unbounded. (Set this
    /// >= the anchor's own depth below the scope, or the anchor itself is excluded.)
    pub forward: Option<usize>,
    /// What to do when `back` cannot reach the requested level.
    pub on_missing: OnMissing,
    /// When `true`, the rest of the condition must be satisfied in the scope
    /// EXCLUDING the anchor's own record (`record` level of the anchor) — the
    /// matched sibling must be a DIFFERENT record than the anchor. The `from`
    /// predicate is counted as satisfied by the anchor itself. Use for "two
    /// distinct entries" patterns (e.g. two pairs sharing a key); leave `false`
    /// (default) when the parts naturally differ. (Boolean use of `from` only —
    /// `#`/`@`/`!` terms on the `from` predicate aren't forced.)
    pub distinct: bool,
}

/// A walk-up target, resolved from the anchor node's path string (no contract
/// needed — array indices `[N]` and key separators `.` mark the tree levels).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Level {
    /// Nearest enclosing array element: `a.entries[3].ocr` → `a.entries[3]`.
    Record,
    /// The array holding the nearest enclosing element: `a.entries[3].ocr` →
    /// `a.entries`. Its subtree spans the sibling records — use this to bind
    /// siblings.
    List,
    /// Exactly one structural edge up (drop the last path segment).
    Parent,
    /// Exactly `n` structural edges up.
    Up(usize),
}

/// What [`Anchored`] does when the `back` walk cannot reach the requested level
/// (e.g. `List` but the anchor isn't inside any array, or `Up(7)` with only 1
/// level above the anchor).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnMissing {
    /// Contribute no scope from this anchor — skip it (default). Never widens the
    /// scope, so it can't reintroduce a cross-record match.
    NoMatch,
    /// Clamp to as far up as the path allows (the root-most ancestor, ultimately
    /// the whole document) — "up to N": match at 1 if only 1 level exists.
    Clamp,
}

/// A same-object binding: the predicates in `of` must all match within ONE
/// instance of `container` (an array, identified by a `container[N]` path
/// prefix), rather than independently anywhere in the document. Referenced in the
/// rule condition by `name`.
#[derive(Debug, Clone)]
pub struct SameGroup {
    pub name: String,
    pub container: String,
    pub of: Vec<String>,
}

/// One required literal in the prefilter IR, paired with the buffer it must
/// appear in. The field-aware counterpart of a bare [`Matcher::atoms`] entry —
/// an external store needs to know *which field* to probe, which the flat atom
/// set in [`Rule::prefilter_anchors`] discards.
#[derive(Debug, Clone, PartialEq)]
pub struct AnchorLiteral {
    pub field: Selector,
    pub bytes: Vec<u8>,
    /// `true` only for case-insensitive content. `Matcher::atoms` never yields a
    /// nocase literal today, so this is reserved for a future best-effort
    /// case-folded probe; emitters MUST treat a `nocase` literal as confirm-only.
    pub nocase: bool,
}

/// A whole-value equality anchor from a `Compare { Eq, Str }` predicate. Because
/// the predicate requires the field to *equal* this value (not merely contain it),
/// it is sound to push as an exact `term`/`=`/`$eq` on a keyword field (an index
/// seek) — or, looser but still sound, as a substring probe on an analyzed/text
/// field (equality ⊆ contains). See [ADR 001].
#[derive(Debug, Clone, PartialEq)]
pub struct EqAnchor {
    pub field: Selector,
    pub value: Vec<u8>,
}

/// A numeric range/equality anchor from a `Compare { <op>, Int|Float }` predicate.
/// Sound to push as a range (or `=`) on a numeric store field; not expressible on
/// non-numeric fields, where it is confirm-only. `op` is never `Ne` (an inequality
/// selects nearly everything — no useful narrowing). `value` is always
/// `CmpVal::Int`/`CmpVal::Float`.
#[derive(Debug, Clone, PartialEq)]
pub struct RangeAnchor {
    pub field: Selector,
    pub op: CmpOp,
    pub value: CmpVal,
}

/// The anchors from ONE positive predicate — alternatives, so a candidate matches
/// the group if ANY anchor is present (the predicate's content variants, `in`
/// members, or regex required-prefixes are alternatives; an equality/range/exists
/// predicate yields a single anchor). A group is the OR unit; the [`AnchorClause`]
/// ANDs its groups.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AnchorGroup {
    /// Literal substrings (Content/Regex/Chain/Balanced atoms).
    pub literals: Vec<AnchorLiteral>,
    /// Whole-value equality anchors (`Compare { Eq, Str }` / `in`).
    pub equals: Vec<EqAnchor>,
    /// Numeric range/equality anchors (`Compare { <op>, Int|Float }` / `in`).
    pub ranges: Vec<RangeAnchor>,
    /// Presence anchors (an `Exists` predicate) — the field must be present.
    pub exists: Vec<Selector>,
    /// Perceptual-hash anchors `(reference, max_distance, flat_size)`.
    pub hashes: Vec<(rosetta_squint_hash::Hash, usize, Option<usize>)>,
}

impl AnchorGroup {
    /// True when the group carries no anchor (a non-prefilterable predicate). Such
    /// groups are dropped — never AND-ed — so they don't over-constrain the clause.
    pub fn is_empty(&self) -> bool {
        self.literals.is_empty()
            && self.equals.is_empty()
            && self.ranges.is_empty()
            && self.exists.is_empty()
            && self.hashes.is_empty()
    }
}

/// One DNF clause of a rule's prefilter — a **conjunction** of per-predicate
/// [`AnchorGroup`]s (since [`to_dnf`] expands every `or`/`N of` into separate
/// clauses, a clause is a pure AND). A document is a clause candidate only if
/// EVERY group has an anchor present (AND of groups, OR within a group) — tighter
/// than OR-ing all anchors, while staying recall-complete: a true match satisfies
/// every conjunct, so each group's predicate matched and one of its anchors is
/// present. A non-anchorable predicate contributes no group (confirmed in Stage 2);
/// a clause with no groups is not soundly pushable.
#[derive(Debug, Clone)]
pub struct AnchorClause {
    pub groups: Vec<AnchorGroup>,
}

/// A rule's prefilter as a field-aware DNF (OR of [`AnchorClause`]s) — the
/// backend-agnostic seam an external-store query compiler lowers from. Mirrors
/// the soundness gate of [`Rule::prefilter_anchors`]: produced (via
/// [`Rule::prefilter_ir`]) only when **every** clause has a positive anchor, so
/// "rule matches ⇒ some anchor is present" holds and the store query is
/// recall-complete.
#[derive(Debug, Clone)]
pub struct RulePrefilterIr {
    pub rule_id: String,
    pub clauses: Vec<AnchorClause>,
}

impl Rule {
    /// True when the rule participates in correlation state — it declares a key,
    /// writes state, or reads state (`isset`/`count`). Mirrors the inline test in
    /// `scan_stateful`; extracted so the store pushdown's IR uses the identical
    /// definition.
    pub(crate) fn is_correlated(&self) -> bool {
        !self.key.is_empty() || !self.state.is_empty() || self.condition.references_state()
    }

    /// The predicates whose atoms anchor a condition name: the predicate itself,
    /// or — for a same-group name — all of the group's bound predicates (each is
    /// required, hence each is a sound anchor). Unknown names yield nothing.
    fn anchor_predicates(&self, name: &str) -> Vec<&Predicate> {
        if let Some(p) = self.predicates.iter().find(|p| p.name == name) {
            return vec![p];
        }
        if let Some(g) = self.same.iter().find(|g| g.name == name) {
            return g
                .of
                .iter()
                .filter_map(|pn| self.predicates.iter().find(|p| &p.name == pn))
                .collect();
        }
        Vec::new()
    }

    /// Captures backed by Fancy's lossy UTF-8 projection can contain bytes
    /// absent from the document. Follow capture producers that can read them:
    /// even a byte-preserving capture can inherit projected bytes.
    fn projected_captures(&self) -> Vec<Node> {
        let mut names = HashSet::new();
        let mut add_captures = |captures: Vec<String>, projected: &mut Vec<Node>| {
            projected.extend(captures.into_iter().filter_map(|name| {
                let buffer = format!("cap:{name}");
                names.insert(buffer.clone()).then(|| Node {
                    path: buffer.clone(),
                    name: buffer,
                    depth: 0,
                    value: Value::Null,
                })
            }));
        };
        let mut projected = Vec::new();
        let mut other_producers = Vec::new();
        for p in &self.predicates {
            let captures = p.matcher.produced_captures();
            if matches!(
                p.matcher,
                Matcher::Regex {
                    engine: RegexEngine::Fancy(_),
                    ..
                }
            ) {
                add_captures(captures, &mut projected);
            } else if !captures.is_empty() {
                other_producers.push((&p.selector, captures));
            }
        }

        let mut index = 0;
        while index < projected.len() {
            for (selector, captures) in &mut other_producers {
                if !captures.is_empty() && selector.matches(&projected[index]) {
                    add_captures(std::mem::take(captures), &mut projected);
                }
            }
            index += 1;
        }
        projected
    }

    /// A predicate can anchor on its presence only if a true result requires a
    /// matching node and the node's bytes can be found in the original document.
    fn can_anchor(p: &Predicate, projected_captures: &[Node]) -> bool {
        !matches!(p.quant, Quant::None)
            && !projected_captures
                .iter()
                .any(|node| p.selector.matches(node))
    }

    /// Sound Stage-1 anchors for this rule: literal atoms (→ the MPM prefilter)
    /// and perceptual-hash references (→ the BK-tree hash index).
    ///
    /// Returns `Some(..)` only if **every** DNF clause of the condition has at
    /// least one *positive* anchor of either kind — so "rule matches ⇒ some
    /// anchor fires", which is what makes the prefilter sound. Returns `None`
    /// when the rule must be always-evaluated: a clause whose only positive
    /// predicates are non-anchorable (nocase/regex-without-literal/compare), or —
    /// critically — a clause with no positive anchor at all (a negated/absence
    /// branch). A negated predicate never anchors.
    ///
    /// Per clause a literal atom is preferred (a tighter prefilter, since the
    /// clause requires it anyway); the clause's hamming references are used only
    /// when it has no literal anchor. Mixing stays sound: a real match satisfies
    /// some clause fully, so that clause's chosen anchor is present and fires.
    ///
    /// **fast_pattern**: every positive predicate in a clause is required, so any
    /// ONE of them suffices as the clause's prefilter anchor. We pick the single
    /// most selective predicate (the one whose *shortest* atom is longest) and
    /// seed only its atoms, rather than every predicate's — fewer MPM patterns and
    /// fewer false candidates, still recall-complete (the chosen predicate matched
    /// ⇒ one of its variant atoms is present). All variants of the chosen
    /// predicate are kept (a match may be via any one).
    pub(crate) fn prefilter_anchors(&self) -> Option<RuleAnchors> {
        // `None` = the DNF is too wide to enumerate → no sound anchor set →
        // always-evaluate the rule (recall-safe). Empty = unsatisfiable.
        let clauses = to_dnf(&self.condition, false)?;
        if clauses.is_empty() {
            return None; // condition is unsatisfiable / always-false
        }
        let projected_captures = self.projected_captures();
        let mut atoms = Vec::new();
        let mut hashes = Vec::new();
        for clause in &clauses {
            // One atom-group per atom-bearing positive predicate; pick the best.
            let mut groups: Vec<Vec<(Selector, Vec<u8>)>> = Vec::new();
            let mut clause_hashes = Vec::new();
            for (name, positive) in clause {
                if !*positive {
                    continue; // negated predicates never anchor
                }
                // A name resolves to a predicate, or to a same-group (whose bound
                // predicates are ALL required, so each is a sound anchor). Each
                // atom is tagged with its predicate's selector so the MPM can be
                // partitioned per target buffer.
                for p in self.anchor_predicates(name) {
                    if !Self::can_anchor(p, &projected_captures) {
                        continue;
                    }
                    let group: Vec<(Selector, Vec<u8>)> = p
                        .matcher
                        .atoms()
                        .into_iter()
                        .map(|atom| (p.selector.clone(), atom))
                        .collect();
                    if !group.is_empty() {
                        groups.push(group);
                    }
                    if let Some(h) = p.matcher.hash_anchor() {
                        clause_hashes.push(h);
                    }
                }
            }
            // fast_pattern: the predicate whose shortest atom is longest (rarest).
            let best = groups
                .into_iter()
                .max_by_key(|g| g.iter().map(|(_, a)| a.len()).min().unwrap_or(0));
            if let Some(best) = best {
                atoms.extend(best); // tighter — ignore this clause's hashes
            } else if !clause_hashes.is_empty() {
                hashes.extend(clause_hashes);
            } else {
                return None; // this clause can fire with no anchor present
            }
        }
        Some(RuleAnchors { atoms, hashes })
    }

    /// Each disjunct must require at least one supported regex on an original
    /// buffer. Passing any one prefilter is sufficient for exact rule evaluation.
    #[cfg(feature = "vectorscan")]
    pub(crate) fn regex_gate_anchors(&self) -> Option<Vec<(Option<String>, String)>> {
        use crate::matcher::RegexEngine;
        use crate::regex_gate::canonical_regex;

        let clauses = to_dnf(&self.condition, false)?;
        if clauses.is_empty() {
            return None;
        }
        let has_derived_buffers = self
            .predicates
            .iter()
            .any(|p| !p.matcher.produced_captures().is_empty());
        let projected_captures = self.projected_captures();
        let anchor = |predicate: &Predicate| {
            if !Self::can_anchor(predicate, &projected_captures) {
                return None;
            }
            let buffer = match &predicate.selector {
                Selector::Name(name) if !name.starts_with("cap:") => Some(name),
                Selector::Any | Selector::Path(_) if !has_derived_buffers => None,
                _ => return None,
            };
            let Matcher::Regex { engine, .. } = &predicate.matcher else {
                return None;
            };
            let expression = match engine {
                RegexEngine::Linear(re) => canonical_regex(re.as_str(), false),
                #[cfg(not(no_pcre2))]
                RegexEngine::Pcre(re) => canonical_regex(re.as_str(), true),
                RegexEngine::Fancy(_) => None,
            }?;
            Some((buffer.cloned(), expression))
        };
        clauses
            .iter()
            .map(|clause| {
                clause
                    .iter()
                    .filter(|(_, positive)| *positive)
                    .flat_map(|(name, _)| self.anchor_predicates(name))
                    .find_map(anchor)
            })
            .collect()
    }

    /// Field-aware prefilter IR for compiling this rule into an external-store
    /// candidate query (see [`RulePrefilterIr`]). Same DNF walk and Some/None
    /// soundness gate as [`prefilter_anchors`](Self::prefilter_anchors) — a clause
    /// with no positive anchor of any kind makes the whole rule un-pushable
    /// (`None`) — but it keeps the `(selector, literal)` pairing that the flat
    /// atom set throws away, and records `Exists`/`Hamming` anchors per clause.
    /// Unlike `prefilter_anchors` it does NOT drop a clause's hash/exists anchors
    /// when literals are present: an external query may need any of them.
    pub fn prefilter_ir(&self) -> Option<RulePrefilterIr> {
        // `None` (too-wide DNF) → un-pushable (full-window scan); recall-safe.
        let clauses = to_dnf(&self.condition, false)?;
        if clauses.is_empty() {
            return None; // condition is unsatisfiable / always-false
        }
        let projected_captures = self.projected_captures();
        let mut out = Vec::with_capacity(clauses.len());
        for clause in &clauses {
            // One AnchorGroup per positive predicate (its anchors are alternatives,
            // OR-ed); the groups are AND-ed (the clause is a conjunction). A group
            // with no anchor (non-prefilterable predicate) is dropped — never AND-ed.
            let mut groups: Vec<AnchorGroup> = Vec::new();
            for (name, positive) in clause {
                if !*positive {
                    continue; // negation NEVER anchors a store query (would drop true matches)
                }
                for p in self.anchor_predicates(name) {
                    if !Self::can_anchor(p, &projected_captures) {
                        continue;
                    }
                    let mut g = AnchorGroup::default();
                    let nocase = matches!(p.matcher, Matcher::Content { nocase: true, .. });
                    // A `cap:<name>` buffer is a Stage-2 DERIVED node (a regex
                    // capture) that does NOT exist in the stored document at Stage 1.
                    // Its matched bytes are a substring of a source node when it can anchor,
                    // so route the predicate's literal atoms to `Any` ("appears
                    // somewhere") — mirroring the in-process Any-MPM routing in
                    // `scanner.rs`. Without this, the new AND-of-groups would require
                    // a forever-absent `cap:` group and drop a true match. The
                    // field-aware exact anchors (equals/range/exists/hash) below
                    // can't probe a derived buffer, so they are skipped for cap:
                    // (confirmed in Stage 2).
                    // Mirror the scanner's `consumed_cap`: a `cap:` buffer can be
                    // selected by Name OR Path (the DSL `"path":"cap:u"` form).
                    let is_cap = matches!(
                        &p.selector,
                        Selector::Name(n) | Selector::Path(n) if n.starts_with("cap:")
                    );
                    let field = if is_cap {
                        Selector::Any
                    } else {
                        p.selector.clone()
                    };
                    // `InSet` is lowered below to exact equality/range anchors
                    // (term/$in-class), which subsume — and are tighter than — its
                    // substring atom-literals; emitting both would add redundant,
                    // looser `*member*` wildcards. So skip its atoms here — EXCEPT
                    // for a cap: buffer, which has no exact-anchor path and so uses
                    // its (Any-routed) atoms.
                    if is_cap || !matches!(p.matcher, Matcher::InSet { .. }) {
                        for atom in p.matcher.atoms() {
                            g.literals.push(AnchorLiteral {
                                field: field.clone(),
                                bytes: atom,
                                nocase,
                            });
                        }
                    }
                    if is_cap {
                        // No sound exact/range/exists/hash probe for a derived buffer.
                        if !g.is_empty() {
                            groups.push(g);
                        }
                        continue;
                    }
                    if let Some(h) = p.matcher.hash_anchor() {
                        g.hashes.push(h);
                    }
                    if matches!(p.matcher, Matcher::Exists) {
                        g.exists.push(p.selector.clone());
                    }
                    // Equality/numeric anchors: a `Compare` predicate requires the
                    // field to equal / satisfy a bound, which a store can serve from
                    // an index (term/range) — a tighter, sound narrowing than the
                    // substring literals. (`Compare` yields no `atoms()`, so without
                    // this such a clause would be un-pushable.)
                    if let Matcher::Compare { op, rhs } = &p.matcher {
                        match (op, rhs) {
                            (CmpOp::Eq, CmpVal::Str(s)) => g.equals.push(EqAnchor {
                                field: p.selector.clone(),
                                value: s.clone().into_bytes(),
                            }),
                            (
                                CmpOp::Eq | CmpOp::Gt | CmpOp::Ge | CmpOp::Lt | CmpOp::Le,
                                CmpVal::Int(_) | CmpVal::Float(_),
                            ) => g.ranges.push(RangeAnchor {
                                field: p.selector.clone(),
                                op: *op,
                                value: rhs.clone(),
                            }),
                            // `Ne`, or a non-`Eq` op on a string → no sound narrowing.
                            _ => {}
                        }
                    }
                    // Set membership lowers to per-member equality/range anchors
                    // (OR-ed WITHIN this group → a `terms`/`$in`-class set query). A
                    // disjunction, so this is sound: a true match equals some member,
                    // whose anchor is present.
                    if let Matcher::InSet { values } = &p.matcher {
                        // There is no boolean anchor. Narrowing only the other
                        // members would exclude a valid match of this predicate.
                        if values.iter().any(|m| matches!(m, CmpVal::Bool(_))) {
                            continue;
                        }
                        for m in values {
                            match m {
                                CmpVal::Str(s) => g.equals.push(EqAnchor {
                                    field: p.selector.clone(),
                                    value: s.clone().into_bytes(),
                                }),
                                CmpVal::Int(_) | CmpVal::Float(_) => g.ranges.push(RangeAnchor {
                                    field: p.selector.clone(),
                                    op: CmpOp::Eq,
                                    value: m.clone(),
                                }),
                                CmpVal::Bool(_) => {}
                            }
                        }
                    }
                    if !g.is_empty() {
                        groups.push(g);
                    }
                }
            }
            if groups.is_empty() {
                return None; // clause has no positive anchor → un-pushable
            }
            out.push(AnchorClause { groups });
        }
        Some(RulePrefilterIr {
            rule_id: self.id.clone(),
            clauses: out,
        })
    }

    /// Validate the rule. Rejects:
    /// - **purely-negative** rules — any DNF clause with no positive anchor
    ///   ("what's the point"; a rule must assert the presence of something);
    /// - conditions referencing an unknown predicate;
    /// - unsatisfiable conditions.
    pub fn validate(&self) -> Result<(), String> {
        let pred_names: HashSet<&str> = self.predicates.iter().map(|p| p.name.as_str()).collect();
        let group_names: HashSet<&str> = self.same.iter().map(|g| g.name.as_str()).collect();
        // Validate same-groups, then fold their virtual names into the namespace.
        for g in &self.same {
            if pred_names.contains(g.name.as_str()) {
                return Err(format!(
                    "rule '{}': same-group name '{}' collides with a predicate",
                    self.id, g.name
                ));
            }
            if g.container.is_empty() {
                return Err(format!(
                    "rule '{}': same-group '{}' needs a container",
                    self.id, g.name
                ));
            }
            if g.of.is_empty() {
                return Err(format!(
                    "rule '{}': same-group '{}' needs at least one predicate in 'of'",
                    self.id, g.name
                ));
            }
            for pn in &g.of {
                // `of` members may be predicates OR other same-groups (nesting).
                if !pred_names.contains(pn.as_str()) && !group_names.contains(pn.as_str()) {
                    return Err(format!(
                        "rule '{}': same-group '{}' references unknown predicate/group '{}'",
                        self.id, g.name, pn
                    ));
                }
                if pn == &g.name {
                    return Err(format!(
                        "rule '{}': same-group '{}' references itself",
                        self.id, g.name
                    ));
                }
            }
        }
        if let Some(cyc) = detect_same_cycle(&self.same) {
            return Err(format!(
                "rule '{}': cyclic same-group nesting involving '{}'",
                self.id, cyc
            ));
        }
        // `isset`/`count` (state) and `NumCmp` (a byte pattern at a computed offset)
        // are presence terms, so a rule resting on one is not "purely negative" even
        // though it contributes no document atom anchor.
        let has_state = self.condition.references_state() || self.condition.has_numcmp();
        // `None` = the DNF is too wide to enumerate (a very broad condition); skip
        // the unsatisfiable / purely-negative checks rather than expand it (those are
        // soundness niceties, not correctness — such a rule is positive in practice).
        // NOTE: unknown condition identifiers are NOT rejected here — a bare name may
        // be a CROSS-RULE reference, resolvable only once every rule id is known;
        // `RuleSet::compile` rewrites such refs and rejects genuinely-unknown names.
        if let Some(clauses) = to_dnf(&self.condition, false) {
            if clauses.is_empty() {
                return Err(format!("rule '{}': condition is unsatisfiable", self.id));
            }
            for clause in &clauses {
                if !has_state && !clause.iter().any(|(_, positive)| *positive) {
                    return Err(format!(
                        "rule '{}': purely-negative branch (no positive anchor) — a rule must match the presence of something",
                        self.id
                    ));
                }
            }
        }
        if let Some(itname) = &self.iterate {
            if !pred_names.contains(itname.as_str()) {
                return Err(format!(
                    "rule '{}': iterate references unknown predicate '{}'",
                    self.id, itname
                ));
            }
        }
        // `#count` / `@`/`!`/`at` predicate names (a non-anchoring term produces an
        // empty DNF clause, so the clause loop wouldn't catch a typo). These always
        // name a LOCAL predicate/group (never another rule), so check them here.
        let mut names = pred_names.clone();
        for g in &self.same {
            names.insert(g.name.as_str());
        }
        // Every condition variable must be a declared `extract` or a `for`-loop var
        // — otherwise a bare `somePredicate == 5` silently lowers to a never-firing
        // `NumCmp(Var, …)`. (For-loop-bound vars are excluded by the scoped walk.)
        let mut free_vars = std::collections::BTreeSet::new();
        self.condition
            .collect_free_vars(&mut Vec::new(), &mut free_vars);
        let extract_names: HashSet<&str> = self.extract.iter().map(|(n, _)| n.as_str()).collect();
        for v in &free_vars {
            if !extract_names.contains(v.as_str()) {
                return Err(format!(
                    "rule '{}': condition references unknown variable '{}' (not an `extract` binding or a `for` loop variable)",
                    self.id, v
                ));
            }
        }
        let mut dynamic = std::collections::BTreeSet::new();
        self.condition.counted_preds(&mut dynamic);
        self.condition.spanned_preds(&mut dynamic);
        // `extract` expressions may reference predicates via `@`/`!`/`#` too.
        for (_, e) in &self.extract {
            e.pred_refs(&mut dynamic);
        }
        for n in &dynamic {
            if !names.contains(n.as_str()) {
                return Err(format!(
                    "rule '{}': #/@/!/at term references unknown predicate '{}'",
                    self.id, n
                ));
            }
        }
        self.validate_buffer_contracts()?;
        match &self.scope {
            Some(Scope::Container(c)) if c.is_empty() => {
                return Err(format!("rule '{}': scope container path is empty", self.id));
            }
            Some(Scope::Anchored(a)) if !pred_names.contains(a.from.as_str()) => {
                return Err(format!(
                    "rule '{}': scope.from references unknown predicate '{}'",
                    self.id, a.from
                ));
            }
            _ => {}
        }
        for op in &self.state {
            let flag = match op {
                StateOp::Set(f) | StateOp::Unset(f) => f,
            };
            if flag.is_empty() {
                return Err(format!(
                    "rule '{}': state op has an empty flag name",
                    self.id
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn validate_buffer_contracts(&self) -> Result<(), String> {
        let mut buffered = std::collections::BTreeSet::new();
        self.condition.buffer_pred_refs(false, false, &mut buffered);
        for name in &buffered {
            if !self
                .predicates
                .iter()
                .any(|predicate| predicate.name == *name)
            {
                return Err(format!(
                    "rule '{}': buffer-scoped condition references unknown predicate '{}'",
                    self.id, name
                ));
            }
        }
        if let Some(enrichment) = &self.enrich {
            if !enrichment.outputs.is_empty() && enrichment.contract != Contract::Json {
                return Err(format!(
                    "rule '{}': enrich.outputs requires contract \"json\"",
                    self.id
                ));
            }
        }
        Ok(())
    }
}

/// Stage-1 anchors for a rule: literal atoms (MPM) plus hamming references
/// (BK-tree hash index), as produced by [`Rule::prefilter_anchors`].
pub(crate) struct RuleAnchors {
    /// `(selector, atom)` — the selector partitions atoms into per-target MPMs.
    pub atoms: Vec<(Selector, Vec<u8>)>,
    /// `(reference, max, flat_size)` for each anchoring hamming predicate.
    pub hashes: Vec<(rosetta_squint_hash::Hash, usize, Option<usize>)>,
}

/// Detect a cycle in nested same-group references (`of` entries that name other
/// groups). Returns the name of a group on a cycle, or `None` if acyclic.
fn detect_same_cycle(same: &[SameGroup]) -> Option<String> {
    use std::collections::HashMap;
    let names: HashSet<&str> = same.iter().map(|g| g.name.as_str()).collect();
    let adj: HashMap<&str, Vec<&str>> = same
        .iter()
        .map(|g| {
            let edges =
                g.of.iter()
                    .map(String::as_str)
                    .filter(|m| names.contains(m))
                    .collect();
            (g.name.as_str(), edges)
        })
        .collect();
    // 0 = unvisited, 1 = on the current DFS stack, 2 = fully explored.
    fn visit<'a>(
        n: &'a str,
        adj: &HashMap<&'a str, Vec<&'a str>>,
        color: &mut HashMap<&'a str, u8>,
    ) -> bool {
        color.insert(n, 1);
        for &m in adj.get(n).into_iter().flatten() {
            match color.get(m).copied().unwrap_or(0) {
                1 => return true,
                0 if visit(m, adj, color) => return true,
                _ => {}
            }
        }
        color.insert(n, 2);
        false
    }
    let mut color: HashMap<&str, u8> = HashMap::new();
    for g in same {
        if color.get(g.name.as_str()).copied().unwrap_or(0) == 0
            && visit(g.name.as_str(), &adj, &mut color)
        {
            return Some(g.name.clone());
        }
    }
    None
}

/// A DNF clause: a conjunction of `(predicate name, is_positive)` literals.
type Clause = Vec<(String, bool)>;

/// Convert a condition to disjunctive normal form (a list of clauses, OR-ed),
/// in negation normal form (NOTs pushed to the literals), applying De Morgan.
/// Cap on the DNF clause count. A shallow but WIDE condition
/// (`(a or b) and (c or d) and …`) expands exponentially under the cartesian
/// product; beyond this cap `to_dnf` returns `None` ("too complex to enumerate"),
/// which every caller degrades to a recall-safe fallback (always-candidate /
/// un-pushable / skip-validation) rather than hang or OOM at compile time.
const MAX_DNF_CLAUSES: usize = 4096;

/// Union (OR) of the children's DNFs, short-circuiting to `None` past the cap.
fn dnf_union(children: &[Condition], negate: bool) -> Option<Vec<Clause>> {
    let mut out = Vec::new();
    for ch in children {
        out.extend(to_dnf(ch, negate)?);
        if out.len() > MAX_DNF_CLAUSES {
            return None;
        }
    }
    Some(out)
}

/// Each child's DNF (the factors of a product); `None` if any child exceeds the cap.
fn dnf_each(children: &[Condition], negate: bool) -> Option<Vec<Vec<Clause>>> {
    children.iter().map(|ch| to_dnf(ch, negate)).collect()
}

/// Lower a condition to disjunctive normal form (OR of AND-clauses). `None` when
/// the expansion would exceed [`MAX_DNF_CLAUSES`] (see that constant).
fn to_dnf(c: &Condition, negate: bool) -> Option<Vec<Clause>> {
    let clauses = match c {
        Condition::Pred(n) => vec![vec![(n.clone(), !negate)]],
        Condition::Not(inner) => return to_dnf(inner, !negate),
        Condition::And(children) => {
            if negate {
                // ¬(A ∧ B …) = ¬A ∨ ¬B …  → union of clauses
                dnf_union(children, true)?
            } else {
                // A ∧ B …  → cartesian product of the children's DNFs
                product(dnf_each(children, false)?)?
            }
        }
        Condition::Or(children) => {
            if negate {
                // ¬(A ∨ B …) = ¬A ∧ ¬B …  → product
                product(dnf_each(children, true)?)?
            } else {
                dnf_union(children, false)?
            }
        }
        Condition::NOf { need, of } => {
            if negate || *need == 0 {
                // A negated count (or `0 of …`, a tautology) imposes no positive
                // anchor — one empty clause = always a candidate, confirmed in
                // Stage 2. Recall-safe (over-selects, never drops a match).
                vec![Vec::new()]
            } else {
                // need ≥ 1: a match needs ≥ 1 member true, so the candidacy floor
                // is the OR of the members' anchors (Stage 2 enforces the count).
                dnf_union(of, false)?
            }
        }
        Condition::Count { pred, op, value } => {
            // A count term may anchor on the predicate ONLY when it can hold solely
            // if the predicate matched ≥ 1 time (e.g. `#a > 0`, `#a >= 3`); then a
            // matching doc must contain the predicate's atoms. Otherwise (e.g.
            // `#a < 3`, satisfiable at count 0) it imposes no positive anchor — one
            // empty clause = always a candidate, count confirmed in Stage 2.
            // Recall-safe (over-selects, never drops a match).
            if !negate && count_requires_present(*op, *value) {
                vec![vec![(pred.clone(), true)]]
            } else {
                vec![Vec::new()]
            }
        }
        // `@a[i]`/`!a[i]`/`a at N` can only hold when `a` matched (≥ i times / at N),
        // so they always anchor on the predicate's atoms (recall-safe). Under
        // negation they impose no positive anchor (one empty, always-candidate).
        Condition::Offset { pred, .. }
        | Condition::Length { pred, .. }
        | Condition::At { pred, .. }
        | Condition::InRange { pred, .. } => {
            if negate {
                vec![Vec::new()]
            } else {
                vec![vec![(pred.clone(), true)]]
            }
        }
        // `isset`/`count` query correlation STATE, not the document — no document
        // atom to anchor on. One empty clause = always a candidate, confirmed in
        // Stage 2. Recall-safe (over-selects, never drops a match).
        Condition::IsSet { .. } | Condition::StateCount { .. } => vec![Vec::new()],
        // A numeric comparison (`uintN`/`@`/arith) has no literal atom of its own —
        // even when it references a predicate, the read is verified in Stage 2. One
        // empty clause = always a candidate (recall-safe; a real rule pairs it with
        // an anchored predicate in the same AND, which still narrows).
        Condition::NumCmp { .. } => vec![Vec::new()],
        // `for` / `InRangeExpr` are buffer-scoped and Stage-2 confirmed. A `for all`
        // over an empty range/set is vacuously true (so anchoring on its strings
        // would be UNSOUND) — one empty clause = always a candidate (recall-safe).
        Condition::For { .. } | Condition::InRangeExpr { .. } => vec![Vec::new()],
        // A cross-rule reference carries no document atom of its own — the referent's
        // verdict is independent of this rule's bytes. One empty clause = always a
        // candidate, confirmed in Stage 2 against the verdict map (recall-safe).
        Condition::RuleRef(_) => vec![Vec::new()],
    };
    if clauses.len() > MAX_DNF_CLAUSES {
        return None;
    }
    Some(clauses)
}

/// Whether `#pred <op> value` can hold *only* when the predicate matched at least
/// once (count ≥ 1). Only then may a count term anchor Stage-1 on the predicate's
/// atoms; otherwise a doc with count 0 could satisfy it, so anchoring would drop
/// true matches (unsound).
fn count_requires_present(op: CmpOp, value: u64) -> bool {
    match op {
        CmpOp::Gt => true,       // > v (v ≥ 0) ⇒ count ≥ 1
        CmpOp::Ge => value >= 1, // ≥ v requires presence iff v ≥ 1
        CmpOp::Eq => value >= 1, // == v requires presence iff v ≥ 1
        CmpOp::Ne => value == 0, // ≠ 0 ⇒ count ≥ 1
        CmpOp::Lt | CmpOp::Le => false,
    }
}

/// Cartesian product of clause-lists (the AND of several DNFs). `None` when the
/// running product would exceed [`MAX_DNF_CLAUSES`] (prevents exponential blow-up).
fn product(lists: Vec<Vec<Clause>>) -> Option<Vec<Clause>> {
    let mut acc: Vec<Clause> = vec![Vec::new()]; // one empty clause = TRUE
    for list in lists {
        if list.is_empty() {
            return Some(Vec::new()); // a FALSE factor makes the whole product false
        }
        if acc.len().saturating_mul(list.len()) > MAX_DNF_CLAUSES {
            return None;
        }
        let mut next = Vec::with_capacity(acc.len() * list.len());
        for existing in &acc {
            for clause in &list {
                let mut merged = existing.clone();
                merged.extend(clause.iter().cloned());
                next.push(merged);
            }
        }
        acc = next;
    }
    Some(acc)
}

/// A finding emitted when a rule matches — maps onto Loadout's
/// `detection.schema.json`.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Detection {
    pub rule_id: String,
    pub name: String,
    pub category: String,
    pub severity: u8,
    pub confidence: f64,
    pub risk_score: u8,
    pub source_tool: String,
    pub evidence: Vec<String>,
    /// Correlation subject (e.g. sample sha256 / Run id) — set when ingested
    /// into a [`crate::correlation::Correlator`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// The engine run that produced this finding — set on ingest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<String>,
    /// The rule's analyst metadata (description, author, references, MITRE/TTP, …),
    /// copied from the firing rule. Empty (and omitted from JSON) when none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub meta: Vec<(String, MetaValue)>,
}

impl Detection {
    pub(crate) fn from_rule(rule: &Rule, evidence: Vec<String>) -> Self {
        let risk = (rule.severity as f64 * rule.confidence).round();
        Detection {
            rule_id: rule.id.clone(),
            name: rule.name.clone(),
            category: rule.category.clone(),
            severity: rule.severity,
            confidence: rule.confidence,
            risk_score: risk.clamp(0.0, 100.0) as u8,
            source_tool: "argon-matrix".to_string(),
            evidence,
            subject: None,
            run: None,
            meta: rule.meta.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::dsl::parse_ruleset;

    // fast_pattern: an AND clause seeds only the most selective predicate's atom.
    #[test]
    fn fast_pattern_picks_most_selective_predicate() {
        let rules = parse_ruleset(
            r#"[{"id":"x","name":"n","category":"c","severity":10,
            "strings":{"a":{"buffer":"*","content":"xx"},
                       "b":{"buffer":"*","content":"longneedle"}},
            "condition":"a and b"}]"#,
        )
        .unwrap();
        let anchors = rules[0].prefilter_anchors().unwrap();
        let bytes: Vec<&[u8]> = anchors.atoms.iter().map(|(_, a)| a.as_slice()).collect();
        assert!(bytes.contains(&b"longneedle".as_slice()));
        assert!(
            !bytes.contains(&b"xx".as_slice()),
            "the common short literal should not be the prefilter anchor"
        );
    }

    // An OR still seeds both branches (each DNF clause picks its own anchor).
    #[test]
    fn or_seeds_each_clause() {
        let rules = parse_ruleset(
            r#"[{"id":"x","name":"n","category":"c","severity":10,
            "strings":{"a":{"buffer":"*","content":"alpha"},
                       "b":{"buffer":"*","content":"bravo"}},
            "condition":"a or b"}]"#,
        )
        .unwrap();
        let anchors = rules[0].prefilter_anchors().unwrap();
        let bytes: Vec<&[u8]> = anchors.atoms.iter().map(|(_, a)| a.as_slice()).collect();
        assert!(bytes.contains(&b"alpha".as_slice()));
        assert!(bytes.contains(&b"bravo".as_slice()));
    }

    // `N of (...)` (need >= 1) seeds EVERY member's atom — candidacy is the OR of
    // members (recall-complete; Stage 2 enforces the count). Dropping any member
    // would lose a true match.
    #[test]
    fn nof_seeds_each_member() {
        let rules = parse_ruleset(
            r#"[{"id":"x","name":"n","category":"c","severity":10,
            "strings":{"a":{"buffer":"*","content":"alpha"},
                       "b":{"buffer":"*","content":"bravo"},
                       "c":{"buffer":"*","content":"charlie"}},
            "condition":"2 of (a, b, c)"}]"#,
        )
        .unwrap();
        let anchors = rules[0].prefilter_anchors().unwrap();
        let bytes: Vec<&[u8]> = anchors.atoms.iter().map(|(_, a)| a.as_slice()).collect();
        for needle in [
            b"alpha".as_slice(),
            b"bravo".as_slice(),
            b"charlie".as_slice(),
        ] {
            assert!(
                bytes.contains(&needle),
                "N-of must seed every member's atom"
            );
        }
    }

    // A gate AND a negated N-of: the gate's atom anchors; the negated count adds
    // no positive anchor and must not make the rule un-pushable/purely-negative.
    #[test]
    fn negated_nof_keeps_gate_anchor() {
        let rules = parse_ruleset(
            r#"[{"id":"x","name":"n","category":"c","severity":10,
            "strings":{"g":{"buffer":"*","content":"GATEWORD"},
                       "a":{"buffer":"*","content":"aa"},
                       "b":{"buffer":"*","content":"bb"}},
            "condition":"g and not (2 of (a, b))"}]"#,
        )
        .unwrap();
        let anchors = rules[0].prefilter_anchors().unwrap();
        let bytes: Vec<&[u8]> = anchors.atoms.iter().map(|(_, a)| a.as_slice()).collect();
        assert!(bytes.contains(&b"GATEWORD".as_slice()));
    }
}
