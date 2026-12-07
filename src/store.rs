//! Store-backed detection: run a compiled [`RuleSet`] over an external corpus by
//! lowering Stage 1 (candidacy) into a store-native query and confirming with the
//! unchanged Stage 2 ([`RuleSet::scan`]). Behind the `store` cargo feature.
//!
//! **The store replaces Stage 1, never Stage 2.** A [`CorpusBackend`] returns a
//! *recall-complete* candidate set for the pushable rules' [`RulePrefilterIr`]s
//! (false positives are fine — Stage 2 rejects them — but a real match must never
//! be omitted); rules that cannot be pushed are confirmed over the full window.
//! Either way the verdict is decided by the same evaluator the in-process path
//! uses, so a store-backed run and a full in-memory scan emit identical
//! detections for the objects they both see.
//!
//! [`MemoryCorpusBackend`] is a dependency-free reference/test backend; Postgres
//! and OpenSearch backends implement the same trait (see DESIGN.md §11.2).

use std::collections::{BTreeMap, BTreeSet};

use crate::matcher::{CmpOp, CmpVal};
use crate::model::{Document, Selector};
use crate::rule::{
    AnchorClause, AnchorGroup, Detection, EqAnchor, RangeAnchor, Rule, RulePrefilterIr, StateOp,
};
use crate::scanner::{correlation_key, value_u64, EventBatch, EventStream, RuleSet};
use crate::state::StateStore;

/// A corpus of stored documents that can return a recall-complete candidate set
/// for a batch of rule prefilter IRs, then fetch the candidates for confirmation.
pub trait CorpusBackend {
    /// Ids of documents that *might* satisfy any of the pushable rule IRs — a
    /// recall-complete over-approximation. A real match must never be omitted;
    /// over-selection is expected and rejected by Stage 2.
    fn candidates(&self, irs: &[&RulePrefilterIr]) -> Vec<String>;
    /// Fetch documents by id (any order; unknown ids skipped).
    fn fetch(&self, ids: &[String]) -> Vec<(String, Document)>;
    /// Every document id — used to confirm un-pushable rules over the full window.
    fn all_ids(&self) -> Vec<String>;

    /// **Native methodology (optional).** Run the *full, authoritative* engine
    /// inside the datastore — e.g. a SQLite UDF, a stored procedure, a pushdown
    /// plugin — and return the complete detection set directly, with no candidacy
    /// approximation and no document egress.
    ///
    /// Returns `None` (the default) when this backend has no in-store engine
    /// integration; [`StoreScanner`] then uses the *generic* methodology
    /// (candidacy query → fetch → Stage-2 confirm). A `Some(_)` result MUST be
    /// recall-identical to a full in-process [`RuleSet::scan`] over the same rows
    /// — it is the authoritative path, not an over-approximation, so unlike
    /// `candidates` it may not over- *or* under-select.
    fn detections(&self, _rs: &RuleSet) -> Option<Vec<Detection>> {
        None
    }
}

impl CorpusBackend for Box<dyn CorpusBackend> {
    fn candidates(&self, irs: &[&RulePrefilterIr]) -> Vec<String> {
        (**self).candidates(irs)
    }
    fn fetch(&self, ids: &[String]) -> Vec<(String, Document)> {
        (**self).fetch(ids)
    }
    fn all_ids(&self) -> Vec<String> {
        (**self).all_ids()
    }
    fn detections(&self, rs: &RuleSet) -> Option<Vec<Detection>> {
        (**self).detections(rs)
    }
}

/// Which pushdown methodology [`StoreScanner`] uses against a [`CorpusBackend`].
///
/// Both methodologies are recall-identical to a full in-process scan — this is a
/// performance/egress preference, never a correctness one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Methodology {
    /// Native if the backend has an in-store engine ([`CorpusBackend::detections`]
    /// returns `Some`), otherwise generic. The default.
    #[default]
    Auto,
    /// Prefer the native in-store engine. Falls back to the generic path (which is
    /// sound and produces the identical result) when the backend has none; check
    /// [`StoreScanner::native_detections`] beforehand to assert native was used.
    Native,
    /// Always the generic candidacy → fetch → Stage-2 path, even when a native
    /// engine is available.
    Generic,
}

/// How a store field should be probed — drives an emitter's choice of operator
/// (e.g. analyzed full-text `match_phrase` vs an exact `wildcard`/`term`/range).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FieldKind {
    /// Analyzed/tokenized text (full-text phrase probes).
    #[default]
    Text,
    /// Whole-value string indexed without analysis, normalization, or omission.
    /// For OpenSearch, this attests that root queries see the whole value on the
    /// parent document. Use `Text` for nested-only values.
    Keyword,
    /// Numeric field (range/equality).
    Numeric,
}

/// The store field(s) a argon-matrix [`Selector`] resolves to. `fell_back` is true when a
/// named buffer had no mapping and was widened to the catch-all `any_field` —
/// recall-safe, but flagged so operators can add a precise mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    pub fields: Vec<String>,
    pub fell_back: bool,
}

/// Sigma-style mapping from argon-matrix's canonical buffer names to concrete store
/// fields. `Selector::Name` fans out to one or more fields; `Selector::Path`
/// resolves to a configured field or itself (identity); `Selector::Any` and any
/// unmapped name widen to `any_field`. Resolution NEVER yields zero fields, so an
/// emitter can never produce an empty (under-selecting) query.
#[derive(Debug, Clone)]
pub struct FieldMapping {
    pub name_to_fields: BTreeMap<String, Vec<String>>,
    pub path_to_field: BTreeMap<String, String>,
    pub any_field: String,
    pub field_kind: BTreeMap<String, FieldKind>,
}

impl FieldMapping {
    /// A mapping with no overrides: every named buffer falls back to `any_field`
    /// (recall-safe) and every path resolves to itself.
    pub fn identity(any_field: impl Into<String>) -> Self {
        FieldMapping {
            name_to_fields: BTreeMap::new(),
            path_to_field: BTreeMap::new(),
            any_field: any_field.into(),
            field_kind: BTreeMap::new(),
        }
    }

    /// Map a canonical buffer name to one or more concrete store fields.
    pub fn map_name(
        mut self,
        buffer: impl Into<String>,
        fields: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.name_to_fields
            .insert(buffer.into(), fields.into_iter().map(Into::into).collect());
        self
    }

    /// Map an exact node path to a concrete store field.
    pub fn map_path(mut self, path: impl Into<String>, field: impl Into<String>) -> Self {
        self.path_to_field.insert(path.into(), field.into());
        self
    }

    /// Declare a field's kind (defaults to [`FieldKind::Text`]).
    pub fn set_kind(mut self, field: impl Into<String>, kind: FieldKind) -> Self {
        self.field_kind.insert(field.into(), kind);
        self
    }

    /// Resolve a selector to store field(s). Always non-empty.
    pub fn resolve(&self, sel: &Selector) -> Resolved {
        match sel {
            Selector::Name(b) => match self.name_to_fields.get(b) {
                Some(fields) if !fields.is_empty() => Resolved {
                    fields: fields.clone(),
                    fell_back: false,
                },
                _ => Resolved {
                    fields: vec![self.any_field.clone()],
                    fell_back: true,
                },
            },
            // An explicit mapping wins; otherwise a wildcard (`[*]`) path can't
            // resolve to one concrete field, so widen to `any_field` (recall-safe,
            // flagged) rather than emit a literal `…[*]…` field that matches nothing.
            Selector::Path(p) => match self.path_to_field.get(p) {
                Some(f) => Resolved {
                    fields: vec![f.clone()],
                    fell_back: false,
                },
                None if p.contains("[*]") => Resolved {
                    fields: vec![self.any_field.clone()],
                    fell_back: true,
                },
                None => Resolved {
                    fields: vec![p.clone()],
                    fell_back: false,
                },
            },
            Selector::Any => Resolved {
                fields: vec![self.any_field.clone()],
                fell_back: false,
            },
        }
    }

    /// The declared kind of a field (defaults to `Text`).
    pub fn kind(&self, field: &str) -> FieldKind {
        self.field_kind.get(field).copied().unwrap_or_default()
    }
}

/// What a [`RuleSet`] does and does not lower into a store query — surfaced so a
/// degraded query is never silent. `unpushable` rules are confirmed over the full
/// window; `unmapped` named buffers (in pushable rules) widened to `any_field`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CompileReport {
    pub unpushable: Vec<String>,
    pub unmapped: Vec<String>,
}

/// Lowers a rule prefilter IR into a PostgreSQL `WHERE` predicate over a `corpus`
/// table whose row exposes a `doc jsonb` column plus a generated `doc_text`
/// all-scalars column for trigram (`gin (doc_text gin_trgm_ops)`); the catch-all
/// field is the mapping's `any_field` (typically `doc_text`).
///
/// **Pure string emitter — no database client** (the live backend is deferred).
/// The predicate is a recall-complete over-approximation: literal anchors become
/// case-insensitive `ILIKE` substring probes (OR-ed within a clause; clauses
/// OR-ed), `Exists` becomes a `jsonb @?` presence test. It NEVER emits `NOT LIKE`
/// (negation is confirmed in-engine), drops nocase / sub-3-byte / non-text
/// literals (trigram needs ≥3 bytes; those are confirmed in Stage 2), and returns
/// `None` for a rule whose any clause cannot be expressed — that rule must be
/// run over the full window rather than silently narrowed.
pub struct PostgresEmitter {
    mapping: FieldMapping,
}

impl PostgresEmitter {
    pub fn new(mapping: FieldMapping) -> Self {
        PostgresEmitter { mapping }
    }

    /// The `WHERE` predicate for one rule, or `None` if it cannot be soundly
    /// narrowed (any clause has no expressible anchor → confirm over full window).
    pub fn where_clause(&self, ir: &RulePrefilterIr) -> Option<String> {
        lower_dnf(ir, |group| self.pg_group(group))
    }

    /// Render one anchor group as an OR of its expressible alternatives, or `None` if
    /// the group can't be FULLY expressed (a partial group is dropped by `lower_dnf`,
    /// never AND-ed — recall-safe). Groups are OR-ed internally; clauses AND them.
    fn pg_group(&self, group: &AnchorGroup) -> Option<String> {
        let mut terms: Vec<String> = Vec::new();
        let mut complete = true;
        for lit in &group.literals {
            // nocase / <3-byte (trigram floor) / non-text literals can't be expressed
            // → this alternative is dropped → group incomplete.
            if lit.nocase || lit.bytes.len() < 3 {
                complete = false;
                continue;
            }
            let Some(s) = std::str::from_utf8(&lit.bytes).ok().filter(|s| {
                // NUL can't live in a `text`/jsonpath string.
                !s.as_bytes().contains(&0)
            }) else {
                complete = false;
                continue;
            };
            let any = &self.mapping.any_field;
            let ors: Vec<String> = self
                .mapping
                .resolve(&lit.field)
                .fields
                .iter()
                .map(|f| {
                    if f == any {
                        let pat = like_pattern(lit.bytes.as_slice()).unwrap_or_default();
                        format!("{} ILIKE {}", f, sql_str(&pat))
                    } else {
                        // substring at any depth / through arrays
                        jsonpath_exists(
                            f,
                            &format!("@ like_regex {}", jsonpath_str(&regex_escape(s))),
                        )
                    }
                })
                .collect();
            push_or(&mut terms, ors);
        }
        for eq in &group.equals {
            complete &= self.pg_equals(eq, &mut terms);
        }
        for r in &group.ranges {
            complete &= self.pg_range(r, &mut terms);
        }
        for sel in &group.exists {
            terms.push(exists_term(sel));
        }
        if complete {
            or_join(terms)
        } else {
            None
        }
    }

    /// A whole-value equality anchor → exact jsonpath `@ == v` on a mapped field
    /// (lax mode → matches a scalar, a scalar array element, or a value reached
    /// through an array of objects), or a substring `ILIKE` on the catch-all
    /// `any_field` text column. Non-UTF-8 values are confirm-only. Returns `false`
    /// if not fully expressible (caller drops the group).
    fn pg_equals(&self, eq: &EqAnchor, out: &mut Vec<String>) -> bool {
        let Ok(s) = std::str::from_utf8(&eq.value) else {
            return false;
        };
        let any = &self.mapping.any_field;
        let mut ors: Vec<String> = Vec::new();
        for f in self.mapping.resolve(&eq.field).fields {
            let term = if &f == any {
                // Catch-all concatenated text column: equality isn't whole-value →
                // substring (None when the value can't be a text pattern).
                match like_pattern(&eq.value) {
                    Some(pat) => format!("{} ILIKE {}", field_ref(&f, any), sql_str(&pat)),
                    None => return false,
                }
            } else {
                jsonpath_exists(&f, &format!("@ == {}", jsonpath_str(s)))
            };
            ors.push(term);
        }
        push_or(out, ors);
        true
    }

    /// A numeric range/equality anchor → `(field)::numeric <op> n` on a field
    /// declared [`FieldKind::Numeric`] (the cast is gated on the declaration to
    /// avoid a runtime cast error that would fail the whole query). Not expressible
    /// on the catch-all column or undeclared fields (confirm-only). `Ne` never
    /// reaches here.
    fn pg_range(&self, r: &RangeAnchor, out: &mut Vec<String>) -> bool {
        let Some(lit) = cmpval_sql(&r.value) else {
            return false;
        };
        // jsonpath comparison ops (`=` → `==`); lax mode unwraps arrays.
        let op = match r.op {
            CmpOp::Eq => "==",
            CmpOp::Gt => ">",
            CmpOp::Ge => ">=",
            CmpOp::Lt => "<",
            CmpOp::Le => "<=",
            CmpOp::Ne => return false,
        };
        let any = &self.mapping.any_field;
        let fields = self.mapping.resolve(&r.field).fields;
        // All-or-nothing: a range is sound only on numeric fields. If a buffer fans
        // out to several store fields and ANY is non-numeric (or the catch-all), the
        // anchor is inexpressible → emit nothing (→ confirm-only / full-window),
        // rather than emitting for the numeric ones and silently dropping a doc that
        // matches via a skipped field.
        if fields.is_empty()
            || !fields
                .iter()
                .all(|f| f != any && self.mapping.kind(f) == FieldKind::Numeric)
        {
            return false;
        }
        let ors: Vec<String> = fields
            .iter()
            .map(|f| jsonpath_exists(f, &format!("@ {op} {lit}")))
            .collect();
        push_or(out, ors);
        true
    }

    /// One combined `WHERE` for several rules (their predicates OR-ed). Returns
    /// `None` if no rule could be narrowed (caller then scans the full window).
    /// Rules that individually return `None` are omitted — they need a full-window
    /// pass; surface them via [`StoreScanner::compile_report`].
    pub fn where_union<'a>(
        &self,
        irs: impl IntoIterator<Item = &'a RulePrefilterIr>,
    ) -> Option<String> {
        let parts: Vec<String> = irs
            .into_iter()
            .filter_map(|ir| self.where_clause(ir))
            .map(|w| format!("({w})"))
            .collect();
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(" OR "))
        }
    }
}

/// A field reference: the catch-all column verbatim, else a JSONB text extraction
/// of a dotted path (`a.b` → `(doc #>> '{a,b}')`).
fn field_ref(field: &str, any_field: &str) -> String {
    if field == any_field {
        field.to_string()
    } else {
        let path = field.split('.').collect::<Vec<_>>().join(",");
        format!("(doc #>> '{{{path}}}')")
    }
}

/// Build a LIKE pattern `%needle%` from a literal, LIKE-escaping `\ % _`. Returns
/// `None` for a literal that cannot be a text pattern (non-UTF-8, or contains a
/// NUL — e.g. a `wide` variant — which Postgres `text` cannot hold): those are
/// confirm-only.
fn like_pattern(bytes: &[u8]) -> Option<String> {
    if bytes.contains(&0) {
        return None;
    }
    let s = std::str::from_utf8(bytes).ok()?;
    let mut p = String::with_capacity(s.len() + 2);
    p.push('%');
    for c in s.chars() {
        match c {
            '\\' => p.push_str("\\\\"),
            '%' => p.push_str("\\%"),
            '_' => p.push_str("\\_"),
            _ => p.push(c),
        }
    }
    p.push('%');
    Some(p)
}

/// Push one OR-joined SQL term for a set of per-field alternatives (nothing if the
/// set is empty — the anchor was inexpressible, i.e. confirm-only).
fn push_or(out: &mut Vec<String>, ors: Vec<String>) {
    match ors.len() {
        0 => {}
        1 => out.push(ors.into_iter().next().unwrap()),
        _ => out.push(format!("({})", ors.join(" OR "))),
    }
}

/// OR-join a group's alternatives into one term (mirrors [`push_or`]): `None` if
/// empty, the lone term if one, else `(a OR b OR …)`.
pub(crate) fn or_join(ors: Vec<String>) -> Option<String> {
    match ors.len() {
        0 => None,
        1 => Some(ors.into_iter().next().unwrap()),
        _ => Some(format!("({})", ors.join(" OR "))),
    }
}

/// The SQL DNF lowering shared by the Postgres and SQLite emitters — the
/// soundness-critical walk lives here once. Per clause, AND the groups that render
/// (`render_group` returns `None` for a group that can't be fully expressed → dropped,
/// never AND-ed as a partial, which would over-constrain = recall-safe); a clause with
/// no expressible group → `None` (the rule confirms over the full window); the clauses
/// are OR-ed. Only the per-dialect leaf rendering differs between backends.
pub(crate) fn lower_dnf(
    ir: &RulePrefilterIr,
    mut render_group: impl FnMut(&AnchorGroup) -> Option<String>,
) -> Option<String> {
    let mut clause_sqls = Vec::with_capacity(ir.clauses.len());
    for clause in &ir.clauses {
        let groups: Vec<String> = clause.groups.iter().filter_map(&mut render_group).collect();
        if groups.is_empty() {
            return None;
        }
        clause_sqls.push(if groups.len() == 1 {
            groups.into_iter().next().unwrap()
        } else {
            format!("({})", groups.join(" AND "))
        });
    }
    Some(clause_sqls.join(" OR "))
}

/// A `CmpVal` numeric as a SQL numeric literal; `None` for a string or a
/// non-finite float.
fn cmpval_sql(v: &CmpVal) -> Option<String> {
    match v {
        CmpVal::Int(i) => Some(i.to_string()),
        CmpVal::Float(f) if f.is_finite() => Some(format!("{f}")),
        _ => None,
    }
}

/// A jsonb presence test for an anchor's selector.
fn exists_term(sel: &Selector) -> String {
    match sel {
        // Presence-anywhere is always true — recall-safe (Stage 2 confirms).
        Selector::Any => "TRUE".to_string(),
        Selector::Name(b) => format!(
            "doc @? {}",
            sql_str(&format!("$.**.{}", jsonpath_member(b)))
        ),
        // A flattened path with brackets can represent an array index or a
        // literal member name. Let the engine resolve either representation.
        Selector::Path(p) if p.contains('[') => "TRUE".to_string(),
        Selector::Path(p) => {
            let path: String = p
                .split('.')
                .map(|e| format!(".{}", jsonpath_member(e)))
                .collect();
            format!("doc @? {}", sql_str(&format!("${path}")))
        }
    }
}

/// Quote a jsonpath member name (`"name"`, escaping `\` and `"`).
fn jsonpath_member(name: &str) -> String {
    format!("\"{}\"", name.replace('\\', "\\\\").replace('"', "\\\""))
}

/// `$."a"."b"` from a dotted field path.
fn jsonpath_path(field: &str) -> String {
    let mut p = String::from("$");
    for member in field.split('.') {
        p.push('.');
        p.push_str(&jsonpath_member(member));
    }
    p
}

/// A jsonpath double-quoted string literal (escape `\` then `"`).
fn jsonpath_str(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// `jsonb_path_exists(doc, '<path> ? (<pred>)')`. **Lax mode** auto-unwraps arrays
/// at any level of the path, so it matches a scalar field, a scalar array element,
/// OR a field reached *through* an array of objects — unlike `@>`/`(doc #>> path)`,
/// which silently miss those. The whole jsonpath is SQL-string-escaped.
fn jsonpath_exists(field: &str, pred: &str) -> String {
    // Quoting a flattened array path as a JSON member drops real array nodes.
    // Interpreting brackets only as indices would drop literal member names.
    if field.contains('[') {
        return "TRUE".to_string();
    }
    let jp = format!("{} ? ({pred})", jsonpath_path(field));
    format!("jsonb_path_exists(doc, {})", sql_str(&jp))
}

/// Escape POSIX-ERE metacharacters so a literal matches literally in `like_regex`.
fn regex_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if r".^$*+?()[]{}|\".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Wrap a string as a single-quoted SQL literal, escaping embedded quotes.
fn sql_str(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Lowers a rule prefilter IR into a MongoDB `find` filter (a `serde_json::Value`).
///
/// **Pure emitter — no Mongo client.** A recall-complete over-approximation:
/// literal anchors become `{field: {"$regex": "<escaped>"}}` substring probes
/// (case-sensitive, matching argon-matrix `content`); `Exists` becomes
/// `{field: {"$exists": true}}`. Within a clause terms are `$or`-ed; clauses are
/// `$or`-ed. Negation is NEVER emitted, and a literal/anchor that resolves only to
/// the catch-all `any_field` is dropped (Mongo has no "any field" probe without a
/// text index) — if that empties a clause the rule returns `None` (full-window).
///
/// Mongo can additionally express same-object binding precisely via `$elemMatch`;
/// this MVP keeps members independent (recall-safe over-select) and lets Stage 2
/// enforce co-occurrence, consistent with the other backends.
pub struct MongoEmitter {
    mapping: FieldMapping,
}

impl MongoEmitter {
    pub fn new(mapping: FieldMapping) -> Self {
        MongoEmitter { mapping }
    }

    /// The `find` filter for one rule, or `None` if it cannot be soundly narrowed
    /// (any clause has no expressible anchor → confirm over the full collection).
    pub fn filter(&self, ir: &RulePrefilterIr) -> Option<serde_json::Value> {
        let mut clauses: Vec<serde_json::Value> = Vec::new();
        for clause in &ir.clauses {
            // OR within each group, AND across groups (the clause is a conjunction);
            // a group with no expressible term is dropped (recall-safe), not AND-ed.
            let mut group_qs: Vec<serde_json::Value> = Vec::new();
            for group in &clause.groups {
                let mut terms: Vec<serde_json::Value> = Vec::new();
                // A group is AND-ed only if EVERY alternative is expressible (see
                // OpenSearchEmitter::query) — a partial group is dropped, not AND-ed.
                let mut complete = true;
                for lit in &group.literals {
                    let rx = (!lit.nocase).then(|| mongo_regex(&lit.bytes)).flatten();
                    let fields = self.real_fields(&lit.field);
                    match rx {
                        Some(rx) if !fields.is_empty() => {
                            for f in fields {
                                terms.push(field_cond(&f, serde_json::json!({ "$regex": rx })));
                            }
                        }
                        _ => complete = false,
                    }
                }
                for eq in &group.equals {
                    complete &= self.mongo_equals(eq, &mut terms);
                }
                for r in &group.ranges {
                    complete &= self.mongo_range(r, &mut terms);
                }
                for sel in &group.exists {
                    let fields = self.real_fields(sel);
                    if fields.is_empty() {
                        complete = false;
                    }
                    for f in fields {
                        terms.push(field_cond(&f, serde_json::json!({ "$exists": true })));
                    }
                }
                if complete && !terms.is_empty() {
                    group_qs.push(or_or_single(terms));
                }
            }
            if group_qs.is_empty() {
                return None;
            }
            clauses.push(and_or_single(group_qs));
        }
        Some(or_or_single(clauses))
    }

    /// A whole-value equality anchor → exact `$eq` on a keyword/numeric field, or a
    /// substring `$regex` on an analyzed text field (looser but sound). Non-UTF-8
    /// values are confirm-only.
    /// Returns `false` if not fully expressible (caller drops the group).
    fn mongo_equals(&self, eq: &EqAnchor, out: &mut Vec<serde_json::Value>) -> bool {
        let Ok(s) = std::str::from_utf8(&eq.value) else {
            return false;
        };
        let fields = self.real_fields(&eq.field);
        if fields.is_empty() {
            return false;
        }
        for f in fields {
            match self.mapping.kind(&f) {
                FieldKind::Text => match mongo_regex(&eq.value) {
                    Some(rx) => out.push(field_cond(&f, serde_json::json!({ "$regex": rx }))),
                    None => return false,
                },
                _ => out.push(field_cond(&f, serde_json::json!({ "$eq": s }))),
            }
        }
        true
    }

    /// A numeric range/equality anchor → `$gt`/`$lt`/… on a numeric field. Returns
    /// `false` (drop the group) for a non-numeric field. `Ne` never reaches here.
    fn mongo_range(&self, r: &RangeAnchor, out: &mut Vec<serde_json::Value>) -> bool {
        let Some(n) = cmpval_number(&r.value) else {
            return false;
        };
        let fields = self.real_fields(&r.field);
        if fields.is_empty()
            || !fields
                .iter()
                .all(|f| self.mapping.kind(f) == FieldKind::Numeric)
        {
            return false;
        }
        for f in fields {
            let cond = match r.op {
                CmpOp::Eq => serde_json::json!({ "$eq": n.clone() }),
                CmpOp::Gt => serde_json::json!({ "$gt": n.clone() }),
                CmpOp::Ge => serde_json::json!({ "$gte": n.clone() }),
                CmpOp::Lt => serde_json::json!({ "$lt": n.clone() }),
                CmpOp::Le => serde_json::json!({ "$lte": n.clone() }),
                CmpOp::Ne => continue,
            };
            out.push(field_cond(&f, cond));
        }
        true
    }

    /// Combined filter for several rules (`$or` of their filters); `None` if none
    /// could be narrowed.
    pub fn filter_union<'a>(
        &self,
        irs: impl IntoIterator<Item = &'a RulePrefilterIr>,
    ) -> Option<serde_json::Value> {
        let parts: Vec<serde_json::Value> =
            irs.into_iter().filter_map(|ir| self.filter(ir)).collect();
        if parts.is_empty() {
            None
        } else {
            Some(or_or_single(parts))
        }
    }

    /// Resolved store fields that are real Mongo fields (the catch-all `any_field`
    /// is dropped — Mongo cannot probe "any field" without a text index).
    fn real_fields(&self, sel: &Selector) -> Vec<String> {
        self.mapping
            .resolve(sel)
            .fields
            .into_iter()
            .filter(|f| *f != self.mapping.any_field)
            .collect()
    }
}

/// `{ field: cond }` as a JSON object (variable key → built manually).
fn field_cond(field: &str, cond: serde_json::Value) -> serde_json::Value {
    let mut m = serde_json::Map::new();
    m.insert(field.to_string(), cond);
    serde_json::Value::Object(m)
}

/// A single term, or `{ "$or": [terms] }` for several.
fn or_or_single(mut terms: Vec<serde_json::Value>) -> serde_json::Value {
    if terms.len() == 1 {
        terms.pop().unwrap()
    } else {
        serde_json::json!({ "$or": terms })
    }
}

/// A single term, or `{ "$and": [terms] }` for several.
fn and_or_single(mut terms: Vec<serde_json::Value>) -> serde_json::Value {
    if terms.len() == 1 {
        terms.pop().unwrap()
    } else {
        serde_json::json!({ "$and": terms })
    }
}

/// Escape a literal into a PCRE substring pattern for Mongo `$regex` (anchorless
/// = contains). `None` for non-UTF-8 or NUL-bearing literals (confirm-only).
fn mongo_regex(bytes: &[u8]) -> Option<String> {
    if bytes.contains(&0) {
        return None;
    }
    let s = std::str::from_utf8(bytes).ok()?;
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if r".^$*+?()[]{}|\".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    Some(out)
}

/// Lowers a rule prefilter IR into an OpenSearch / Elasticsearch query DSL
/// (`serde_json::Value`). Pure emitter — no client.
///
/// Literal anchors become substring wildcard probes only on fields declared
/// whole-value strings. Wildcards match terms, so applying one to analyzed text
/// can lose matches across token boundaries. If a predicate group cannot be
/// expressed for every alternative, omit that group. If a clause then has no
/// groups, return `None` so the caller scans the full window.
pub struct OpenSearchEmitter {
    mapping: FieldMapping,
}

impl OpenSearchEmitter {
    pub fn new(mapping: FieldMapping) -> Self {
        OpenSearchEmitter { mapping }
    }

    /// The query DSL for one rule when indexed values faithfully represent source
    /// presence and number semantics. For general `_source` scans use [`Self::source_query`].
    pub fn query(&self, ir: &RulePrefilterIr) -> Option<serde_json::Value> {
        self.query_impl(ir, false)
    }

    fn query_impl(&self, ir: &RulePrefilterIr, conservative: bool) -> Option<serde_json::Value> {
        let mut clauses: Vec<serde_json::Value> = Vec::new();
        for clause in &ir.clauses {
            // `should` (OR) within each group, `must` (AND) across groups — the
            // clause is a conjunction. A group with no expressible term is dropped
            // (recall-safe), not AND-ed.
            let mut group_qs: Vec<serde_json::Value> = Vec::new();
            for group in &clause.groups {
                // For complete source scans, indexed presence is insufficient
                // (null and other source values may be omitted), and native
                // numeric ranges can round differently from Argon. Omit the
                // whole OR group so other alternatives cannot narrow it.
                if conservative && (!group.exists.is_empty() || !group.ranges.is_empty()) {
                    continue;
                }
                let mut terms: Vec<serde_json::Value> = Vec::new();
                // A group is AND-ed only if EVERY alternative is expressible; a
                // partial group (some alternative dropped — e.g. a NUL-bearing wide
                // variant, a numeric `in` member on a text field) would under-select
                // as a mandatory conjunct, so the whole group is dropped instead.
                let mut complete = true;
                for lit in &group.literals {
                    let pat = (!lit.nocase)
                        .then(|| os_wildcard_pattern(&lit.bytes))
                        .flatten();
                    let fields = self.real_fields(&lit.field, conservative);
                    match pat {
                        Some(pat)
                            if !fields.is_empty()
                                && fields.iter().all(|field| {
                                    self.mapping.kind(field) == FieldKind::Keyword
                                }) =>
                        {
                            for f in fields {
                                terms.push(os_wildcard(&f, &pat));
                            }
                        }
                        _ => complete = false,
                    }
                }
                for eq in &group.equals {
                    complete &= self.os_equals(eq, &mut terms, conservative);
                }
                for r in &group.ranges {
                    complete &= self.os_range(r, &mut terms);
                }
                for sel in &group.exists {
                    let fields = self.real_fields(sel, conservative);
                    if fields.is_empty() {
                        complete = false;
                    }
                    for f in fields {
                        terms.push(serde_json::json!({ "exists": { "field": f } }));
                    }
                }
                if complete && !terms.is_empty() {
                    group_qs.push(os_bool_should(terms));
                }
            }
            if group_qs.is_empty() {
                return None;
            }
            clauses.push(os_bool_must(group_qs));
        }
        Some(os_bool_should(clauses))
    }

    /// A whole-value equality anchor can use a term query on an exact field.
    /// An analyzed field cannot represent the original value as a single term.
    fn os_equals(
        &self,
        eq: &EqAnchor,
        out: &mut Vec<serde_json::Value>,
        conservative: bool,
    ) -> bool {
        let Ok(s) = std::str::from_utf8(&eq.value) else {
            return false;
        };
        let fields = self.real_fields(&eq.field, conservative);
        if fields.is_empty()
            || fields.iter().any(|field| match self.mapping.kind(field) {
                FieldKind::Text => true,
                FieldKind::Numeric => conservative,
                FieldKind::Keyword => false,
            })
        {
            return false;
        }
        out.extend(
            fields
                .into_iter()
                .map(|field| os_term(&field, serde_json::Value::String(s.to_string()))),
        );
        true
    }

    /// A numeric range/equality anchor → `range`/`term` on a numeric field. Returns
    /// `false` (not expressible → drop the group) for a non-numeric field. `Ne`
    /// never reaches here.
    fn os_range(&self, r: &RangeAnchor, out: &mut Vec<serde_json::Value>) -> bool {
        let Some(n) = cmpval_number(&r.value) else {
            return false;
        };
        let fields = self.real_fields(&r.field, false);
        if fields.is_empty()
            || !fields
                .iter()
                .all(|f| self.mapping.kind(f) == FieldKind::Numeric)
        {
            return false;
        }
        for f in fields {
            match r.op {
                CmpOp::Eq => out.push(os_term(&f, n.clone())),
                CmpOp::Gt => out.push(os_range_q(&f, "gt", n.clone())),
                CmpOp::Ge => out.push(os_range_q(&f, "gte", n.clone())),
                CmpOp::Lt => out.push(os_range_q(&f, "lt", n.clone())),
                CmpOp::Le => out.push(os_range_q(&f, "lte", n.clone())),
                CmpOp::Ne => {}
            }
        }
        true
    }

    /// One combined query for several rules (`bool.should` of their queries);
    /// `None` for an empty ruleset or if any rule cannot be narrowed.
    pub fn query_union<'a>(
        &self,
        irs: impl IntoIterator<Item = &'a RulePrefilterIr>,
    ) -> Option<serde_json::Value> {
        self.query_union_impl(irs, false)
    }

    /// A conservative prefilter for scanning `_source` using root-queryable keyword fields.
    pub fn source_query(&self, ir: &RulePrefilterIr) -> Option<serde_json::Value> {
        self.query_impl(ir, true)
    }

    /// Combine source prefilters, or return `None` when a rule needs a full scan.
    pub fn source_query_union<'a>(
        &self,
        irs: impl IntoIterator<Item = &'a RulePrefilterIr>,
    ) -> Option<serde_json::Value> {
        self.query_union_impl(irs, true)
    }

    fn query_union_impl<'a>(
        &self,
        irs: impl IntoIterator<Item = &'a RulePrefilterIr>,
        conservative: bool,
    ) -> Option<serde_json::Value> {
        let parts = irs
            .into_iter()
            .map(|ir| self.query_impl(ir, conservative))
            .collect::<Option<Vec<_>>>()?;
        if parts.is_empty() {
            None
        } else {
            Some(os_bool_should(parts))
        }
    }

    fn real_fields(&self, sel: &Selector, conservative: bool) -> Vec<String> {
        // Explicit array paths can select children indexed as nested documents.
        if conservative && matches!(sel, Selector::Path(path) if path.contains('[')) {
            return Vec::new();
        }
        let resolved = self.mapping.resolve(sel);
        // OpenSearch has no catch-all probe. Omitting only that alternative
        // would exclude documents that match exclusively through it.
        if resolved
            .fields
            .iter()
            .any(|field| field == &self.mapping.any_field)
        {
            return Vec::new();
        }
        resolved.fields
    }
}

/// `{ "wildcard": { field: { "value": pat } } }`.
fn os_wildcard(field: &str, pat: &str) -> serde_json::Value {
    let mut fmap = serde_json::Map::new();
    fmap.insert(field.to_string(), serde_json::json!({ "value": pat }));
    serde_json::json!({ "wildcard": serde_json::Value::Object(fmap) })
}

/// `{ "term": { field: value } }` (variable key → built manually).
fn os_term(field: &str, value: serde_json::Value) -> serde_json::Value {
    let mut fmap = serde_json::Map::new();
    fmap.insert(field.to_string(), value);
    serde_json::json!({ "term": serde_json::Value::Object(fmap) })
}

/// `{ "range": { field: { op: n } } }` (`op` ∈ gt/gte/lt/lte).
fn os_range_q(field: &str, op: &str, n: serde_json::Value) -> serde_json::Value {
    let mut inner = serde_json::Map::new();
    inner.insert(op.to_string(), n);
    let mut fmap = serde_json::Map::new();
    fmap.insert(field.to_string(), serde_json::Value::Object(inner));
    serde_json::json!({ "range": serde_json::Value::Object(fmap) })
}

/// A `CmpVal` numeric as a JSON number; `None` for a string (not a numeric anchor)
/// or a non-finite float (which JSON can't represent).
fn cmpval_number(v: &CmpVal) -> Option<serde_json::Value> {
    match v {
        CmpVal::Int(i) => Some(serde_json::json!(i)),
        CmpVal::Float(f) => serde_json::Number::from_f64(*f).map(serde_json::Value::Number),
        CmpVal::Str(_) | CmpVal::Bool(_) => None,
    }
}

/// A single term, or a `bool.should` (minimum_should_match 1) over several.
fn os_bool_should(mut items: Vec<serde_json::Value>) -> serde_json::Value {
    if items.len() == 1 {
        items.pop().unwrap()
    } else {
        serde_json::json!({ "bool": { "should": items, "minimum_should_match": 1 } })
    }
}

/// A single term, or a `bool.must` (conjunction) over several.
fn os_bool_must(mut items: Vec<serde_json::Value>) -> serde_json::Value {
    if items.len() == 1 {
        items.pop().unwrap()
    } else {
        serde_json::json!({ "bool": { "must": items } })
    }
}

/// `*<escaped>*` wildcard pattern (escape `* ? \`). `None` for non-UTF-8 or
/// NUL-bearing literals (confirm-only).
fn os_wildcard_pattern(bytes: &[u8]) -> Option<String> {
    if bytes.contains(&0) {
        return None;
    }
    let s = std::str::from_utf8(bytes).ok()?;
    let mut p = String::with_capacity(s.len() + 2);
    p.push('*');
    for c in s.chars() {
        if matches!(c, '*' | '?' | '\\') {
            p.push('\\');
        }
        p.push(c);
    }
    p.push('*');
    Some(p)
}

/// Runs a [`RuleSet`] over a [`CorpusBackend`]: query candidates for the pushable
/// rules, confirm with the full engine, and full-scan for the un-pushable ones.
pub struct StoreScanner {
    rules: RuleSet,
    /// Per-rule prefilter IR, parallel to `rules.rules()`; `None` = un-pushable.
    ir: Vec<Option<RulePrefilterIr>>,
}

impl StoreScanner {
    pub fn new(rules: RuleSet) -> Self {
        let ir = rules.rules().iter().map(|r| r.prefilter_ir()).collect();
        StoreScanner { rules, ir }
    }

    /// Ids of rules that could not be pushed down (no sound positive anchor in
    /// some DNF clause) and are therefore confirmed over the full corpus window.
    /// Surface this — never let the set silently narrow a query.
    pub fn unpushable(&self) -> Vec<&str> {
        self.rules
            .rules()
            .iter()
            .zip(&self.ir)
            .filter(|(_, ir)| ir.is_none())
            .map(|(r, _)| r.id.as_str())
            .collect()
    }

    /// True if any rule is un-pushable (so a full-window pass is required).
    fn needs_full_window(&self) -> bool {
        self.ir.iter().any(Option::is_none)
    }

    /// Report what this ruleset cannot push down precisely under `mapping`:
    /// `unpushable` rules (no sound anchor → full-window) and `unmapped` named
    /// buffers referenced by pushable rules (widened to `any_field`). Both are
    /// recall-safe; surface them so a degraded query is never silent.
    pub fn compile_report(&self, mapping: &FieldMapping) -> CompileReport {
        let unpushable = self.unpushable().iter().map(|s| s.to_string()).collect();
        let mut unmapped: BTreeSet<String> = BTreeSet::new();
        let mut flag = |sel: &Selector| {
            if let Selector::Name(b) = sel {
                if !mapping.name_to_fields.contains_key(b) {
                    unmapped.insert(b.clone());
                }
            }
        };
        for ir in self.ir.iter().flatten() {
            for clause in &ir.clauses {
                for group in &clause.groups {
                    for lit in &group.literals {
                        flag(&lit.field);
                    }
                    for eq in &group.equals {
                        flag(&eq.field);
                    }
                    for r in &group.ranges {
                        flag(&r.field);
                    }
                    for sel in &group.exists {
                        flag(sel);
                    }
                }
            }
        }
        CompileReport {
            unpushable,
            unmapped: unmapped.into_iter().collect(),
        }
    }

    /// Scan the corpus with the default [`Methodology::Auto`]: use the backend's
    /// native in-store engine if it has one, else the generic candidacy → fetch →
    /// Stage-2 path. Returns every detection a full in-memory scan over the same
    /// documents would produce — the store only decides which documents are looked
    /// at, never whether a rule fires.
    pub fn scan<B: CorpusBackend + ?Sized>(&self, backend: &B) -> Vec<Detection> {
        self.scan_with(backend, Methodology::Auto)
    }

    /// Scan under an explicit [`Methodology`]. Both methodologies are
    /// recall-identical to a full in-process scan; the choice only affects where
    /// the matching runs (in the store vs. centrally) and how much is fetched.
    pub fn scan_with<B: CorpusBackend + ?Sized>(
        &self,
        backend: &B,
        methodology: Methodology,
    ) -> Vec<Detection> {
        match methodology {
            Methodology::Generic => self.scan_generic(backend),
            // Native and Auto both prefer the in-store engine; Native documents the
            // intent to use it, but a backend without one still degrades to the
            // (identical, sound) generic path rather than failing.
            Methodology::Auto | Methodology::Native => self
                .native_detections(backend)
                .unwrap_or_else(|| self.scan_generic(backend)),
        }
    }

    /// Run the backend's native in-store engine, if it has one. `Some` is the
    /// authoritative detection set (recall-identical to a full scan); `None` means
    /// the backend has no native methodology and the caller must use the generic
    /// path. Lets a caller assert the native path was actually taken.
    pub fn native_detections<B: CorpusBackend + ?Sized>(
        &self,
        backend: &B,
    ) -> Option<Vec<Detection>> {
        backend.detections(&self.rules)
    }

    /// The generic methodology: query the store for candidates, fetch them, and
    /// confirm with the unchanged Stage-2 evaluator.
    fn scan_generic<B: CorpusBackend + ?Sized>(&self, backend: &B) -> Vec<Detection> {
        let pushable: Vec<&RulePrefilterIr> = self.ir.iter().flatten().collect();
        let mut ids: BTreeSet<String> = backend.candidates(&pushable).into_iter().collect();
        // Un-pushable rules have no narrowing query — they must see every object.
        if self.needs_full_window() {
            ids.extend(backend.all_ids());
        }
        let id_vec: Vec<String> = ids.into_iter().collect();
        let mut out = Vec::new();
        for (_id, doc) in backend.fetch(&id_vec) {
            out.extend(self.rules.scan(&doc));
        }
        out
    }
}

/// Whether sorted timestamps `ts` contain a trailing window of width `within`
/// (None = the whole series) holding at least `min` entries — the sliding-window
/// count threshold, anchored at each entry (max count in any `[t-within, t]`).
fn window_has_min(ts: &[u64], within: Option<u64>, min: u64) -> bool {
    if min == 0 {
        return true;
    }
    match within {
        None => ts.len() as u64 >= min,
        Some(w) => {
            let mut lo = 0usize;
            for hi in 0..ts.len() {
                while ts[hi] - ts[lo] > w {
                    lo += 1;
                }
                if (hi - lo + 1) as u64 >= min {
                    return true;
                }
            }
            false
        }
    }
}

/// Whether a clause is a candidate in `doc`: EVERY group must be present (AND),
/// where a group is present if ANY of its anchors is (OR). Mirrors the emitters'
/// AND-of-OR and the conjunction a DNF clause encodes. Recall-complete: a true
/// match satisfies every conjunct, so each group's predicate matched and one of its
/// anchors is present. The per-anchor checks are recall-safe supersets (substring
/// for equality, field-present for range), so the reference never under-selects
/// relative to the exact backend queries.
fn clause_anchor_present(c: &AnchorClause, doc: &Document) -> bool {
    c.groups.iter().all(|g| group_present(g, doc))
}

/// Whether ANY anchor in a single group (one predicate's alternatives) is present.
fn group_present(g: &AnchorGroup, doc: &Document) -> bool {
    g.literals
        .iter()
        .any(|lit| literal_present(&lit.field, &lit.bytes, doc))
        // An equality anchor is candidacy-present when the field *contains* the
        // value (a recall-safe superset of equality); Stage 2 confirms equality.
        || g.equals
            .iter()
            .any(|eq| literal_present(&eq.field, &eq.value, doc))
        // A range anchor is candidacy-present whenever the field exists; Stage 2
        // confirms the numeric bound.
        || g.ranges.iter().any(|r| selector_present(&r.field, doc))
        || g.exists.iter().any(|sel| selector_present(sel, doc))
        // A hash anchor is shape-present whenever the doc has any string node;
        // Stage 2 confirms the actual Hamming distance.
        || (!g.hashes.is_empty() && doc.nodes.iter().any(|n| n.value.as_str().is_some()))
}

/// Recall-complete: a doc could match a rule if any of the rule's DNF clauses has
/// an anchor present.
pub(crate) fn ir_could_match(ir: &RulePrefilterIr, doc: &Document) -> bool {
    ir.clauses.iter().any(|c| clause_anchor_present(c, doc))
}

fn literal_present(field: &Selector, needle: &[u8], doc: &Document) -> bool {
    doc.nodes
        .iter()
        .filter(|n| field.matches(n))
        .any(|n| n.value.as_bytes().is_some_and(|b| contains(b, needle)))
}

fn selector_present(field: &Selector, doc: &Document) -> bool {
    doc.nodes.iter().any(|n| field.matches(n))
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    needle.is_empty() || memchr::memmem::find(hay, needle).is_some()
}

/// Correlation Step-2 store pushdown — extends [`RuleSet`] directly (like
/// [`scan_stream`](RuleSet::scan_stream)), distinct from the stateless atom pushdown's
/// [`StoreScanner`] wrapper.
impl RuleSet {
    /// Build the correlation candidacy IR (Phase-1 key pruning). See [`CorrelationIr`].
    /// `prune` is true only when EVERY rule is correlated AND every correlated rule is
    /// pushable (has anchor atoms + a non-empty key); otherwise the driver streams all
    /// events (the recall-safe fallback).
    pub fn correlation_ir(&self) -> CorrelationIr {
        let mut rules = Vec::new();
        let mut prune = true;
        for rule in self.rules() {
            if !rule.is_correlated() {
                // A plain rule fires per-event regardless of key — pruning by key
                // could drop its matches, so don't prune this ruleset.
                prune = false;
                continue;
            }
            // Removing any event also removes an ingest sequence tick. When a
            // rule uses that clock, replay the original sequence across all keys.
            if rule.ts.is_none() {
                prune = false;
            }
            match (rule.prefilter_ir(), rule.key.is_empty()) {
                (Some(ir), false) => rules.push(CorrelationRuleIr {
                    ir,
                    key: rule.key.clone(),
                    silent: rule.silent,
                    windows: self.resolve_windows(rule),
                }),
                // Un-anchorable (no atoms) or global/empty-key → can't prune soundly.
                _ => prune = false,
            }
        }
        if rules.is_empty() {
            prune = false;
        }
        CorrelationIr { rules, prune }
    }

    /// Resolve a consuming rule's necessary window-count lower bounds into pushable
    /// [`WindowCount`]s: for each `(flag, within, min)`, the producers are the rules
    /// that `set` that flag. A term is pushed only when the flag has ≥1 producer AND
    /// every producer is atom-anchorable (else over-counting is unbounded/useless and
    /// the rule falls back to plain key candidacy — still sound).
    fn resolve_windows(&self, rule: &Rule) -> Vec<WindowCount> {
        let mut lbs = Vec::new();
        rule.condition.collect_count_lower_bounds(&mut lbs);
        let mut out = Vec::new();
        for (flag, within, min_count) in lbs {
            if min_count == 0 {
                continue; // The key may satisfy the bound without any producer.
            }
            let producers: Vec<&Rule> = self
                .rules()
                .iter()
                .filter(|r| {
                    r.state
                        .iter()
                        .any(|op| matches!(op, StateOp::Set(f) if f == &flag))
                })
                .collect();
            if producers.is_empty() {
                continue; // unknown flag source → don't push (fall back, recall-safe)
            }
            let mut irs = Vec::with_capacity(producers.len());
            let mut all_anchorable = true;
            for p in &producers {
                match p.prefilter_ir() {
                    Some(ir) => irs.push(ir),
                    None => {
                        all_anchorable = false;
                        break;
                    }
                }
            }
            if all_anchorable {
                // Stores count producer documents, while the engine counts writes.
                // An event can fire several producers, including repeated set actions.
                let max_writes = producers
                    .iter()
                    .flat_map(|rule| &rule.state)
                    .filter(|op| matches!(op, StateOp::Set(f) if f == &flag))
                    .count() as u64;
                out.push(WindowCount {
                    producers: irs,
                    within,
                    min_count: min_count.div_ceil(max_writes),
                });
            }
        }
        out
    }

    /// Correlation pushdown driver: when the ruleset is prunable, ask the backend for
    /// candidate keys (preferring the tighter window-count candidacy when the backend
    /// supports it) and replay only those keys' events; otherwise stream them all.
    /// Window counts require empty flag history, and filtering keys requires
    /// independent per-key state, usable timestamps on the replayed events, and
    /// an exact full event count so later batches can use sequence timestamps.
    /// Both replays evaluate retained documents through [`Self::scan_stateful`].
    /// A successful pushdown run and a full replay emit identical detections.
    ///
    /// Returns `Err` if the backend cannot read the replay completely. Restart
    /// with a fresh stream and state to retry after a read failure. A candidacy
    /// failure uses the full stream.
    pub fn scan_stream_pushdown<B: CorrelationBackend>(
        &self,
        backend: &B,
        store: &mut dyn StateStore,
    ) -> Result<Vec<Detection>, String> {
        let ir = self.correlation_ir();
        let mut selectors = Vec::new();
        for selector in self.rules().iter().filter_map(|rule| rule.ts.as_ref()) {
            if !selectors.contains(&selector) {
                selectors.push(selector);
            }
        }
        let total = if ir.prune && store.supports_key_candidacy() && backend.prunable(&ir) {
            backend.replay_event_count()
        } else {
            None
        };
        if let Some(total) = total {
            let presence = backend.candidate_keys(&ir);
            let keys = if store.starts_without_flag_history()
                && backend.window_clock_matches(&selectors)
            {
                self.retain_state_writers(&ir, backend.candidate_keys_windowed(&ir), presence)
            } else {
                presence
            };
            if let Some(keys) = &keys {
                let mut stream = backend.stream(Some(keys))?;
                if stream.has_explicit_timestamps(&selectors) {
                    let mut remaining = total;
                    let mut detections = Vec::new();
                    while let Some(doc) = stream.try_next_event()? {
                        remaining = remaining.checked_sub(1).ok_or_else(|| {
                            "filtered correlation replay exceeded its full event count".to_string()
                        })?;
                        detections.extend(self.scan_stateful(&doc, store));
                    }
                    // Explicit timestamps make the skipped ticks irrelevant within
                    // this replay. A subsequent replay may need them for fallback.
                    for _ in 0..remaining {
                        store.next_seq();
                    }
                    return Ok(detections);
                }
            }
        }
        self.try_scan_stream(&mut backend.stream(None)?, store)
    }

    fn retain_state_writers(
        &self,
        ir: &CorrelationIr,
        windowed: Option<CandidateKeys>,
        presence: Option<CandidateKeys>,
    ) -> Option<CandidateKeys> {
        let Some(mut windowed) = windowed else {
            return presence;
        };
        let presence = presence?;
        if presence.per_rule.len() != ir.rules.len() || windowed.per_rule.len() != ir.rules.len() {
            return Some(presence);
        }
        // A writer can affect future batches even when no current consumer's
        // window qualifies. Keep both Set and Unset events from presence candidacy.
        let writer_ids: BTreeSet<_> = self
            .rules()
            .iter()
            .filter(|rule| !rule.state.is_empty())
            .map(|rule| rule.id.as_str())
            .collect();
        for ((rule, key_set), present) in ir
            .rules
            .iter()
            .zip(&mut windowed.per_rule)
            .zip(presence.per_rule)
        {
            if writer_ids.contains(rule.ir.rule_id.as_str()) {
                *key_set = present;
            }
        }
        Some(windowed)
    }
}

/// A sound, pushable lower-bound count requirement on a consuming rule: the rule can
/// fire only if some window of width `within` (None = unbounded) contains at least
/// `min_count` events matching ANY of the flag's `producers` (the rules that `set` it),
/// partitioned by the consuming rule's key. Atom over-selection over-counts → `>=`
/// candidacy stays recall-complete.
#[derive(Debug, Clone)]
pub struct WindowCount {
    pub producers: Vec<RulePrefilterIr>,
    pub within: Option<u64>,
    /// Necessary number of producer documents, accounting for multiple writes per document.
    pub min_count: u64,
}

/// One pushable stateful rule's candidacy inputs: its atom prefilter IR, the key
/// selector tuple to partition by, whether it is a silent state-setter (emits no
/// detection → contributes no candidate keys of its own), and any sound window-count
/// lower bounds (Phase-2 tightening).
#[derive(Debug, Clone)]
pub struct CorrelationRuleIr {
    pub ir: RulePrefilterIr,
    pub key: Vec<Selector>,
    pub silent: bool,
    pub windows: Vec<WindowCount>,
}

/// Correlation candidacy IR for a whole ruleset (see [`RuleSet::correlation_ir`]).
/// `prune` is true only when every rule is correlated, pushable, and declares an
/// explicit timestamp selector. Otherwise the driver streams all events.
#[derive(Debug, Clone)]
pub struct CorrelationIr {
    pub rules: Vec<CorrelationRuleIr>,
    pub prune: bool,
}

/// Recall-complete candidate key-sets, one entry per pushable stateful rule:
/// `(key selector tuple, key values with ≥1 atom-matching event)`. Over-selection is
/// expected; the engine confirms in Stage 2.
#[derive(Debug, Clone, Default)]
pub struct CandidateKeys {
    pub per_rule: Vec<(Vec<Selector>, BTreeSet<String>)>,
}

/// A store of correlation events that can return candidate keys for a
/// [`CorrelationIr`] and stream the events for those keys (ts-ordered). The pushdown
/// analog of [`CorpusBackend`]: the store narrows keys, the engine
/// ([`RuleSet::scan_stream`]) decides firing.
pub trait CorrelationBackend {
    /// Candidate keys (recall-complete; Phase-1 = keys with ≥1 atom-matching event).
    /// `None` means the backend could NOT compute candidacy soundly (a transient
    /// store error — a dropped connection, a query timeout, `SQLITE_BUSY` under write
    /// contention); the driver then streams the FULL event set rather than risk an
    /// under-selecting (and therefore unsound) partial result. A backend that can't
    /// *express* a rule should say so via [`prunable`](Self::prunable); `None` here is
    /// for runtime failures only.
    fn candidate_keys(&self, ir: &CorrelationIr) -> Option<CandidateKeys>;
    /// ts-ordered events for `keys`, or ALL events when `keys` is `None` (the
    /// un-prunable fallback). Boxed so the driver is backend-agnostic. `Err` on a
    /// fetch failure (dropped connection, query error): the events are then
    /// INCOMPLETE, so the driver surfaces the error instead of running over a
    /// silently-truncated stream and emitting partial (under-)detections.
    fn stream(&self, keys: Option<&CandidateKeys>) -> Result<Box<dyn EventStream>, String>;
    /// Exact size of the unfiltered, normalized event stream when this backend
    /// can guarantee the same event set across counting, candidacy and replay.
    /// With no count the driver streams all events to preserve sequence ticks.
    fn replay_event_count(&self) -> Option<usize> {
        None
    }
    /// Tighter window-count candidacy (Phase 2): keys meeting each consuming rule's
    /// necessary `count(flag,within) >= N` lower bounds, counting producer-atom
    /// matches per key in a trailing window. `None` = no in-backend windowing OR a
    /// runtime error → the driver falls back to [`candidate_keys`](Self::candidate_keys).
    /// A `Some(_)` result MUST stay recall-complete (over-count is fine).
    fn candidate_keys_windowed(&self, _ir: &CorrelationIr) -> Option<CandidateKeys> {
        None
    }
    /// Whether window candidacy uses the same usable numeric timestamps as the
    /// compiled rules. Backends may prove this before dropping any events.
    fn window_clock_matches(&self, _selectors: &[&Selector]) -> bool {
        false
    }
    /// Per-key TOTAL producer-match count for a window, across THIS backend's sources
    /// (the raw count, NOT thresholded). Used by [`CompositeCorrelationBackend`] to
    /// MERGE counts across stores before applying the threshold: a producer split
    /// across stores would be under-counted if each thresholded independently, so the
    /// composite sums per-store totals then keeps keys `>= min_count`. The total
    /// (ignoring `within`) is a recall-complete over-approximation of the windowed
    /// count. `None` = can't compute (rule inexpressible / runtime error) → the
    /// composite falls back to cross-store-sound key-presence. Default `None`.
    fn window_counts(&self, _w: &WindowCount) -> Option<std::collections::BTreeMap<String, u64>> {
        None
    }
    /// Whether this backend can soundly prune for `ir`. A backend that cannot express
    /// some rule's atoms (so its candidacy would under-select) returns `false`, and
    /// the driver streams the full event set instead (recall-safe). Default `true`
    /// (the in-memory backend always evaluates the IR directly).
    fn prunable(&self, _ir: &CorrelationIr) -> bool {
        true
    }
}

impl CorrelationBackend for Box<dyn CorrelationBackend> {
    fn candidate_keys(&self, ir: &CorrelationIr) -> Option<CandidateKeys> {
        (**self).candidate_keys(ir)
    }
    fn replay_event_count(&self) -> Option<usize> {
        (**self).replay_event_count()
    }
    fn candidate_keys_windowed(&self, ir: &CorrelationIr) -> Option<CandidateKeys> {
        (**self).candidate_keys_windowed(ir)
    }
    fn window_clock_matches(&self, selectors: &[&Selector]) -> bool {
        (**self).window_clock_matches(selectors)
    }
    fn window_counts(&self, w: &WindowCount) -> Option<std::collections::BTreeMap<String, u64>> {
        (**self).window_counts(w)
    }
    fn stream(&self, keys: Option<&CandidateKeys>) -> Result<Box<dyn EventStream>, String> {
        (**self).stream(keys)
    }
    fn prunable(&self, ir: &CorrelationIr) -> bool {
        (**self).prunable(ir)
    }
}

/// Shared candidacy orchestration (so every backend's `candidate_keys` /
/// `candidate_keys_windowed` is identical and the soundness rules live in one place).
/// `atom_keys`/`window_keys` return `None` on a runtime failure, which propagates.
///
/// Key-presence: each rule's own atom keys.
pub(crate) fn presence_candidacy(
    ir: &CorrelationIr,
    mut atom_keys: impl FnMut(&CorrelationRuleIr) -> Option<BTreeSet<String>>,
) -> Option<CandidateKeys> {
    let mut per_rule = Vec::with_capacity(ir.rules.len());
    for r in &ir.rules {
        per_rule.push((r.key.clone(), atom_keys(r)?));
    }
    Some(CandidateKeys { per_rule })
}

/// Window-count tightening: per rule, its own atom keys intersected with each window
/// lower bound. A silent rule with NO window lower bounds is a pure state-setter and
/// contributes no keys (consumers that read its flag cover those keys). A silent rule
/// that DOES read state (has windows) is a consumer/intermediate and MUST contribute
/// its keys, or its events — and the state they set — are dropped from the replay.
pub(crate) fn windowed_candidacy(
    ir: &CorrelationIr,
    mut atom_keys: impl FnMut(&CorrelationRuleIr) -> Option<BTreeSet<String>>,
    mut window_keys: impl FnMut(&CorrelationRuleIr, &WindowCount) -> Option<BTreeSet<String>>,
) -> Option<CandidateKeys> {
    let mut per_rule = Vec::with_capacity(ir.rules.len());
    for r in &ir.rules {
        let keys = if r.windows.is_empty() {
            if r.silent {
                BTreeSet::new()
            } else {
                atom_keys(r)?
            }
        } else {
            // Has window lower bounds (a consumer/intermediate, silent or not): firing
            // needs the rule's own atoms AND every window bound.
            let mut acc = atom_keys(r)?;
            for w in &r.windows {
                acc = acc.intersection(&window_keys(r, w)?).cloned().collect();
            }
            acc
        };
        per_rule.push((r.key.clone(), keys));
    }
    Some(CandidateKeys { per_rule })
}

/// Dependency-free reference [`CorrelationBackend`] (and test rig). A real store
/// (Mongo/PG) translates `candidate_keys` into a semi-join / window query instead of
/// scanning every event here.
#[derive(Debug, Clone)]
pub struct MemoryEventStore {
    events: Vec<Document>,
    ts: Selector,
}

impl MemoryEventStore {
    /// `ts` is the selector used to order streamed events (ascending), matching the
    /// `ORDER BY ts` a real store would do.
    pub fn new(events: Vec<Document>, ts: Selector) -> Self {
        MemoryEventStore { events, ts }
    }

    /// Keys (under `key`) of events whose value matches the atom IR `ir`.
    fn atom_keys(&self, ir: &RulePrefilterIr, key: &[Selector]) -> BTreeSet<String> {
        let mut keys = BTreeSet::new();
        for doc in &self.events {
            if ir_could_match(ir, doc) {
                if let Some(k) = correlation_key(key, doc) {
                    keys.insert(k);
                }
            }
        }
        keys
    }

    /// This event's numeric timestamp under the store's `ts` selector (0 if absent),
    /// mirroring the engine's `event_ts` fallback ordering.
    fn event_ts(&self, doc: &Document) -> u64 {
        doc.select(&self.ts)
            .into_iter()
            .next()
            .and_then(|n| value_u64(&n.value))
            .unwrap_or(0)
    }

    /// Keys whose producer-atom matches reach `w.min_count` within a trailing window
    /// of `w.within` (None = unbounded total) — anchored at each producer event, the
    /// same semantics as Mongo `$setWindowFields range:[-W,0]`. Recall-complete vs the
    /// engine's consumer-anchored `count` (the latest qualifying set's window contains
    /// every set the engine would count).
    fn keys_meeting_window(&self, key: &[Selector], w: &WindowCount) -> BTreeSet<String> {
        let mut per_key: BTreeMap<String, Vec<u64>> = BTreeMap::new();
        for doc in &self.events {
            if w.producers.iter().any(|p| ir_could_match(p, doc)) {
                if let Some(k) = correlation_key(key, doc) {
                    per_key.entry(k).or_default().push(self.event_ts(doc));
                }
            }
        }
        let mut out = BTreeSet::new();
        for (k, mut tss) in per_key {
            tss.sort_unstable();
            if window_has_min(&tss, w.within, w.min_count) {
                out.insert(k);
            }
        }
        out
    }
}

impl CorrelationBackend for MemoryEventStore {
    // In-memory evaluation can't fail at runtime → the closures always return `Some`.
    fn candidate_keys(&self, ir: &CorrelationIr) -> Option<CandidateKeys> {
        presence_candidacy(ir, |r| Some(self.atom_keys(&r.ir, &r.key)))
    }

    fn replay_event_count(&self) -> Option<usize> {
        Some(self.events.len())
    }

    fn candidate_keys_windowed(&self, ir: &CorrelationIr) -> Option<CandidateKeys> {
        windowed_candidacy(
            ir,
            |r| Some(self.atom_keys(&r.ir, &r.key)),
            |r, w| Some(self.keys_meeting_window(&r.key, w)),
        )
    }

    fn window_clock_matches(&self, selectors: &[&Selector]) -> bool {
        selectors.iter().all(|selector| *selector == &self.ts)
            && self.events.iter().all(|doc| {
                doc.nodes
                    .iter()
                    .find(|node| self.ts.matches(node))
                    .and_then(|node| value_u64(&node.value))
                    .is_some()
            })
    }

    fn stream(&self, keys: Option<&CandidateKeys>) -> Result<Box<dyn EventStream>, String> {
        let selected: Vec<Document> = match keys {
            None => self.events.clone(),
            Some(ck) => self
                .events
                .iter()
                .filter(|doc| {
                    ck.per_rule.iter().any(|(sel, set)| {
                        correlation_key(sel, doc).is_some_and(|k| set.contains(&k))
                    })
                })
                .cloned()
                .collect(),
        };
        Ok(Box::new(EventBatch::sorted_by_ts(selected, &self.ts)))
    }
}

/// One source in a cross-collection correlation: raw JSON events plus the dotted
/// paths to this source's join key and timestamp. Different sources name the same
/// logical key/ts differently (`info.id` vs `task_id`); the backend normalizes both
/// onto canonical fields. An array at `join_path` (`_task_ids: [1,2]`) fans the event
/// out to one normalized copy per key value.
#[derive(Debug, Clone)]
pub struct SourceSpec {
    pub events: Vec<serde_json::Value>,
    pub join_path: String,
    pub ts_path: String,
}

impl SourceSpec {
    pub fn new(
        events: Vec<serde_json::Value>,
        join_path: impl Into<String>,
        ts_path: impl Into<String>,
    ) -> Self {
        SourceSpec {
            events,
            join_path: join_path.into(),
            ts_path: ts_path.into(),
        }
    }
}

/// Generic multi-source [`CorrelationBackend`]: ties together events from several
/// sources (collections/tables) joined by a shared key. Each source's join field and
/// timestamp are normalized onto canonical top-level fields (`key_field`/`ts_field`),
/// so one rule keyed on those canonical names correlates uniformly across
/// heterogeneous shapes — the engine never learns which source an event came from.
/// Single-source is the one-`SourceSpec` case. Reuses [`MemoryEventStore`] over the
/// normalized, unioned events.
#[derive(Debug, Clone)]
pub struct MultiSourceEventStore {
    inner: MemoryEventStore,
}

impl MultiSourceEventStore {
    /// Normalize and union `sources` into one event set keyed on `key_field` and
    /// ordered by `ts_field` (the canonical names a rule's `key`/`ts` select on).
    pub fn new(sources: Vec<SourceSpec>, key_field: &str, ts_field: &str) -> Self {
        let mut flat = Vec::new();
        for s in &sources {
            for ev in &s.events {
                normalize_event(ev, &s.join_path, &s.ts_path, key_field, ts_field, &mut flat);
            }
        }
        MultiSourceEventStore {
            inner: MemoryEventStore::new(flat, Selector::Name(ts_field.to_string())),
        }
    }

    /// The normalized, ts-ordered events (handy as the ground truth for a differential
    /// check: `scan_stream` over these must equal `scan_stream_pushdown`). In-memory →
    /// infallible.
    pub fn normalized_stream(&self) -> Box<dyn EventStream> {
        self.inner
            .stream(None)
            .expect("in-memory stream is infallible")
    }
}

impl CorrelationBackend for MultiSourceEventStore {
    fn candidate_keys(&self, ir: &CorrelationIr) -> Option<CandidateKeys> {
        self.inner.candidate_keys(ir)
    }
    fn replay_event_count(&self) -> Option<usize> {
        self.inner.replay_event_count()
    }
    fn candidate_keys_windowed(&self, ir: &CorrelationIr) -> Option<CandidateKeys> {
        self.inner.candidate_keys_windowed(ir)
    }
    fn window_clock_matches(&self, selectors: &[&Selector]) -> bool {
        self.inner.window_clock_matches(selectors)
    }
    fn stream(&self, keys: Option<&CandidateKeys>) -> Result<Box<dyn EventStream>, String> {
        self.inner.stream(keys)
    }
}

/// Cross-store correlation: one rule spanning several [`CorrelationBackend`]s (e.g. a
/// Mongo collection + a Postgres table), joined by a shared canonical key. Candidacy
/// is the per-rule UNION of each child's candidate keys (a firing key has its consumer
/// event in some store → present there → in the union, recall-complete); the stream is
/// the ts-ordered merge of every child's candidate-key events, so the engine sees one
/// ordered cross-store stream and confirms.
///
/// **Window-count candidacy is deliberately not pushed across stores** — a producer
/// whose events are split across stores would be under-counted per store, dropping
/// true matches. The composite therefore uses key-presence candidacy (recall-complete,
/// looser); per-store window pruning still applies when a backend is used directly.
pub struct CompositeCorrelationBackend {
    children: Vec<Box<dyn CorrelationBackend>>,
    ts_field: String,
}

impl CompositeCorrelationBackend {
    /// `children` are the per-store backends; `ts_field` is the canonical timestamp
    /// field every child normalizes onto (the merge order).
    pub fn new(children: Vec<Box<dyn CorrelationBackend>>, ts_field: impl Into<String>) -> Self {
        CompositeCorrelationBackend {
            children,
            ts_field: ts_field.into(),
        }
    }
}

impl CorrelationBackend for CompositeCorrelationBackend {
    fn replay_event_count(&self) -> Option<usize> {
        self.children.iter().try_fold(0usize, |count, child| {
            count.checked_add(child.replay_event_count()?)
        })
    }

    fn candidate_keys(&self, ir: &CorrelationIr) -> Option<CandidateKeys> {
        let mut per_rule: Vec<(Vec<Selector>, BTreeSet<String>)> = ir
            .rules
            .iter()
            .map(|r| (r.key.clone(), BTreeSet::new()))
            .collect();
        for child in &self.children {
            // A child that errored (`None`) makes the union unsound → the whole
            // composite returns `None` so the driver streams everything.
            let ck = child.candidate_keys(ir)?;
            for (i, (_, set)) in ck.per_rule.into_iter().enumerate() {
                if let Some(slot) = per_rule.get_mut(i) {
                    slot.1.extend(set);
                }
            }
        }
        Some(CandidateKeys { per_rule })
    }

    fn window_clock_matches(&self, selectors: &[&Selector]) -> bool {
        self.children
            .iter()
            .all(|child| child.window_clock_matches(selectors))
    }

    fn candidate_keys_windowed(&self, ir: &CorrelationIr) -> Option<CandidateKeys> {
        // Cross-store window-count: MERGE per-store producer counts before applying
        // the threshold, so a producer split across stores isn't under-counted. Mirrors
        // `windowed_candidacy`'s per-rule logic, but each window's keys come from the
        // SUMMED counts. If any child can't supply counts for a window → `None` (the
        // driver falls back to the cross-store-sound key-presence candidacy).
        let presence = self.candidate_keys(ir)?;
        let mut per_rule = Vec::with_capacity(ir.rules.len());
        for (r, (key, atom_set)) in ir.rules.iter().zip(presence.per_rule) {
            let keys = if r.windows.is_empty() {
                // Pure silent state-setter contributes no keys (consumers cover them);
                // a non-silent rule contributes its atom presence.
                if r.silent {
                    BTreeSet::new()
                } else {
                    atom_set
                }
            } else {
                let mut acc = atom_set;
                for w in &r.windows {
                    let mut total: BTreeMap<String, u64> = BTreeMap::new();
                    for child in &self.children {
                        for (k, n) in child.window_counts(w)? {
                            *total.entry(k).or_insert(0) += n;
                        }
                    }
                    let win_keys: BTreeSet<String> = total
                        .into_iter()
                        .filter(|(_, n)| *n >= w.min_count)
                        .map(|(k, _)| k)
                        .collect();
                    acc = acc.intersection(&win_keys).cloned().collect();
                }
                acc
            };
            per_rule.push((key, keys));
        }
        Some(CandidateKeys { per_rule })
    }

    fn stream(&self, keys: Option<&CandidateKeys>) -> Result<Box<dyn EventStream>, String> {
        // A child fetch error propagates — a partial cross-store stream would
        // under-detect. Each child stream is already ts-ordered, so merge them lazily
        // (k-way) by the canonical ts rather than collecting all + re-sorting.
        let mut children = Vec::with_capacity(self.children.len());
        for child in &self.children {
            children.push(child.stream(keys)?);
        }
        Ok(Box::new(MergeStream::new(
            children,
            Selector::Name(self.ts_field.clone()),
        )))
    }

    fn prunable(&self, ir: &CorrelationIr) -> bool {
        self.children.iter().all(|c| c.prunable(ir))
    }
}

/// A lazy k-way merge of several already-ts-ordered [`EventStream`]s into one ordered
/// stream — one buffered head per child (`O(children)` memory), no global re-sort.
struct MergeStream {
    streams: Vec<Box<dyn EventStream>>,
    heads: Vec<Option<(u64, Document)>>,
    primed: bool,
    failure: Option<String>,
    ts: Selector,
}

impl MergeStream {
    fn new(streams: Vec<Box<dyn EventStream>>, ts: Selector) -> Self {
        Self {
            heads: (0..streams.len()).map(|_| None).collect(),
            streams,
            primed: false,
            failure: None,
            ts,
        }
    }

    fn ts_of(&self, doc: &Document) -> u64 {
        doc.select(&self.ts)
            .into_iter()
            .next()
            .and_then(|n| value_u64(&n.value))
            .unwrap_or(0)
    }

    fn prime(&mut self, checked: bool) {
        if !self.primed {
            for i in 0..self.streams.len() {
                self.pull(i, checked);
            }
            self.primed = true;
        }
    }

    fn pull(&mut self, i: usize, checked: bool) {
        let event = if checked {
            match self.streams[i].try_next_event() {
                Ok(event) => event,
                Err(error) => {
                    self.failure.get_or_insert(error);
                    None
                }
            }
        } else {
            self.streams[i].next_event()
        };
        self.heads[i] = event.map(|doc| (self.ts_of(&doc), doc));
    }

    fn next_merged(&mut self, checked: bool) -> Option<Document> {
        // Pick the child whose head has the smallest ts (stable: lowest index wins
        // ties, matching a stable sort of the concatenation).
        let mut best: Option<usize> = None;
        for (i, h) in self.heads.iter().enumerate() {
            if let Some((ts, _)) = h {
                if best.is_none_or(|b| *ts < self.heads[b].as_ref().unwrap().0) {
                    best = Some(i);
                }
            }
        }
        let i = best?;
        let (_, doc) = self.heads[i].take().unwrap();
        self.pull(i, checked);
        Some(doc)
    }
}

impl EventStream for MergeStream {
    fn next_event(&mut self) -> Option<Document> {
        self.prime(false);
        self.next_merged(false)
    }

    fn try_next_event(&mut self) -> Result<Option<Document>, String> {
        self.prime(true);
        if let Some(error) = &self.failure {
            return Err(error.clone());
        }
        Ok(self.next_merged(true))
    }

    fn has_explicit_timestamps(&self, selectors: &[&Selector]) -> bool {
        !self.primed
            && self
                .streams
                .iter()
                .all(|s| s.has_explicit_timestamps(selectors))
    }
}

/// Normalize one raw JSON event onto canonical fields: read its `join_path` key
/// value(s) and `ts_path` timestamp, and push one [`Document`] per key value (an array
/// join fans out) with `key_field`/`ts_field` injected at top level. Shared by the
/// in-memory [`MultiSourceEventStore`] and the live Mongo backend so both normalize
/// identically. Non-object events are skipped.
pub(crate) fn normalize_event(
    ev: &serde_json::Value,
    join_path: &str,
    ts_path: &str,
    key_field: &str,
    ts_field: &str,
    out: &mut Vec<Document>,
) {
    let serde_json::Value::Object(base) = ev else {
        return;
    };
    let ts = json_u64_at(ev, ts_path);
    for kv in json_keys_at(ev, join_path) {
        let mut map = base.clone();
        map.insert(key_field.to_string(), serde_json::Value::String(kv));
        map.insert(ts_field.to_string(), serde_json::json!(ts));
        out.push(Document::from_json(&serde_json::Value::Object(map)));
    }
}

/// Navigate a dotted path (`info.id`, `target.file.name`) into a JSON value.
fn json_at<'a>(v: &'a serde_json::Value, path: &str) -> Option<&'a serde_json::Value> {
    let mut cur = v;
    for seg in path.split('.') {
        cur = cur.get(seg)?;
    }
    Some(cur)
}

/// Whether a correlation join/ts path is safe to interpolate into a backend's SQL
/// JSON-path expression (PG `doc#>>'{…}'`, SQLite `json_extract(doc,'$.…')`). Paths
/// come from trusted topology config, but a stray quote/space/separator could craft
/// a query that under-selects; a backend whose path fails this disables pushdown
/// (falls back to a recall-complete full stream) rather than run interpolated SQL.
/// Accepts a dotted identifier path: non-empty segments of `[A-Za-z0-9_]`.
pub(crate) fn safe_corr_path(p: &str) -> bool {
    !p.is_empty()
        && p.split('.').all(|seg| {
            !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
}

/// Render a JSON scalar (string/number/bool) as a key string; `None` for composites.
/// Numbers are canonicalized so an integer and an integral float compare equal: `1`
/// and `1.0` both render `"1"` (matching the engine's `value_key_string`, which uses
/// Rust's float Display). Without this, a join key stored as int in one source and
/// float in another would partition into different keys and never correlate.
pub(crate) fn json_scalar_string(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(
            n.as_i64()
                .map(|i| i.to_string())
                .or_else(|| n.as_u64().map(|u| u.to_string()))
                .or_else(|| n.as_f64().map(|f| f.to_string()))
                .unwrap_or_else(|| n.to_string()),
        ),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Key value(s) at `path`: an array leaf fans out to one key per scalar element; a
/// scalar leaf is a single key; anything else (missing/composite) yields none.
fn json_keys_at(v: &serde_json::Value, path: &str) -> Vec<String> {
    match json_at(v, path) {
        Some(serde_json::Value::Array(a)) => a.iter().filter_map(json_scalar_string).collect(),
        Some(x) => json_scalar_string(x).into_iter().collect(),
        None => Vec::new(),
    }
}

/// Numeric timestamp at `path` (0 if missing/non-numeric), matching the engine's seq
/// fallback for ordering.
fn json_u64_at(v: &serde_json::Value, path: &str) -> u64 {
    match json_at(v, path) {
        Some(serde_json::Value::Number(n)) => n
            .as_u64()
            .or_else(|| n.as_f64().map(|f| f as u64))
            .unwrap_or(0),
        Some(serde_json::Value::String(s)) => s.parse().unwrap_or(0),
        _ => 0,
    }
}

/// A dependency-free in-memory [`CorpusBackend`] — the reference implementation
/// (and test rig). Real backends (Postgres, OpenSearch) translate the IR into a
/// native query instead of scanning every stored document here.
#[derive(Debug, Default, Clone)]
pub struct MemoryCorpusBackend {
    docs: Vec<(String, Document)>,
}

impl MemoryCorpusBackend {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a document under an id.
    pub fn insert(&mut self, id: impl Into<String>, doc: Document) {
        self.docs.push((id.into(), doc));
    }

    pub fn len(&self) -> usize {
        self.docs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.docs.is_empty()
    }
}

impl CorpusBackend for MemoryCorpusBackend {
    fn candidates(&self, irs: &[&RulePrefilterIr]) -> Vec<String> {
        self.docs
            .iter()
            .filter(|(_, d)| irs.iter().any(|ir| ir_could_match(ir, d)))
            .map(|(id, _)| id.clone())
            .collect()
    }

    fn fetch(&self, ids: &[String]) -> Vec<(String, Document)> {
        let want: BTreeSet<&str> = ids.iter().map(String::as_str).collect();
        self.docs
            .iter()
            .filter(|(id, _)| want.contains(id.as_str()))
            .cloned()
            .collect()
    }

    fn all_ids(&self) -> Vec<String> {
        self.docs.iter().map(|(id, _)| id.clone()).collect()
    }
}

#[cfg(test)]
mod path_safety_tests {
    use super::safe_corr_path;

    #[test]
    fn accepts_identifier_paths_rejects_injection() {
        for ok in ["user", "info.id", "data.task_ids", "a.b.c", "_x9"] {
            assert!(safe_corr_path(ok), "{ok} should be a safe path");
        }
        for bad in [
            "", "a.", ".a", "a..b", "a'b", "a','$.b", "a b", "a;DROP", "a)b", "a[0]",
        ] {
            assert!(!safe_corr_path(bad), "{bad:?} must be rejected");
        }
    }
}
