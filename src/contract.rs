//! Data-structure inference for rule authors — a discovery aid, **not** a
//! requirement.
//!
//! Point [`Contract::infer`] at a set of documents (CAPE reports, RedTusk rmeta,
//! arbitrary JSON…) and it reports the fields you can match on: their selector
//! names, the store paths they occupy, observed types, how common they are, and
//! example values. The crucial property is that it flattens each document through
//! the SAME walker the matcher uses ([`Document::from_json`](crate::model::Document::from_json)),
//! so every field it lists is exactly a selector a rule can write — the catalog
//! can never drift from what the engine actually sees.
//!
//! Two ways to use the result, same engine:
//!   * **Contract-free (default):** ignore it. argon-matrix selectors are
//!     depth-agnostic, so rules match whatever structure shows up at scan time —
//!     the matcher stays fully structureless. The contract is pure discovery.
//!   * **Locked/tight:** feed [`Contract::to_field_mapping`] to the store-pushdown
//!     layer for a precise, **recall-safe** mapping (a name → *every* path it
//!     occupies), and use the catalog to validate rules against a known shape.
//!
//! Inference is additive and never touches matching: scanning works identically
//! with or without a contract.

use std::collections::{BTreeMap, BTreeSet};

use crate::matcher::{CmpVal, Matcher};
use crate::model::{Document, Selector, Value};
use crate::rule::{Predicate, Rule};

const MAX_EXAMPLES: usize = 5;
const MAX_EXAMPLE_LEN: usize = 64;

/// The scalar kind a leaf value took.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ScalarType {
    Str,
    Int,
    Float,
    Bool,
    Bytes,
    Null,
}

/// What was observed for one selector name across the sampled corpus.
#[derive(Debug, Clone)]
pub struct FieldStat {
    /// Depth-agnostic buffer name (what a rule writes as `buffer`).
    pub name: String,
    /// Store-style dotted paths the field occupies, array indices collapsed
    /// (e.g. `signatures[3].name` → `signatures.name`). What a `FieldMapping` needs.
    pub paths: BTreeSet<String>,
    /// Scalar types seen for this field.
    pub types: BTreeSet<ScalarType>,
    /// Total leaf nodes carrying this name.
    pub occurrences: usize,
    /// Documents that contained this name at least once.
    pub docs: usize,
    /// The field appears as an array element somewhere.
    pub in_array: bool,
    /// Deepest nesting depth observed.
    pub max_depth: usize,
    /// A few distinct example values (capped/truncated).
    pub examples: Vec<String>,
}

impl FieldStat {
    fn new(name: &str) -> Self {
        FieldStat {
            name: name.to_string(),
            paths: BTreeSet::new(),
            types: BTreeSet::new(),
            occurrences: 0,
            docs: 0,
            in_array: false,
            max_depth: 0,
            examples: Vec::new(),
        }
    }

    /// `true` when every observed value is numeric — the field can drive numeric
    /// store predicates (`FieldKind::Numeric`); otherwise treat it as text.
    pub fn is_numeric(&self) -> bool {
        !self.types.is_empty()
            && self
                .types
                .iter()
                .all(|t| matches!(t, ScalarType::Int | ScalarType::Float))
    }
}

/// The inferred data contract: a field catalog keyed by selector name.
#[derive(Debug, Clone, Default)]
pub struct Contract {
    pub doc_count: usize,
    pub fields: BTreeMap<String, FieldStat>,
}

impl Contract {
    /// Infer a contract by flattening each document through the matcher's own
    /// walker and aggregating per selector name.
    pub fn infer<'a, I: IntoIterator<Item = &'a Document>>(docs: I) -> Contract {
        let mut c = Contract::default();
        for doc in docs {
            c.doc_count += 1;
            let mut seen: BTreeSet<&str> = BTreeSet::new();
            for node in &doc.nodes {
                let st = c
                    .fields
                    .entry(node.name.clone())
                    .or_insert_with(|| FieldStat::new(&node.name));
                st.occurrences += 1;
                st.paths.insert(collapse_indices(&node.path));
                st.max_depth = st.max_depth.max(node.depth);
                if node.path.contains('[') {
                    st.in_array = true;
                }
                if let Some(t) = scalar_type(&node.value) {
                    st.types.insert(t);
                }
                if let Some(ex) = example(&node.value) {
                    if st.examples.len() < MAX_EXAMPLES && !st.examples.contains(&ex) {
                        st.examples.push(ex);
                    }
                }
                seen.insert(node.name.as_str());
            }
            for name in seen {
                if let Some(st) = c.fields.get_mut(name) {
                    st.docs += 1;
                }
            }
        }
        c
    }

    /// Convenience: infer directly from JSON documents.
    pub fn infer_json<'a, I: IntoIterator<Item = &'a serde_json::Value>>(docs: I) -> Contract {
        let flattened: Vec<Document> = docs.into_iter().map(Document::from_json).collect();
        Contract::infer(flattened.iter())
    }

    /// A human/AI-readable Markdown catalog of the matchable fields.
    pub fn render_markdown(&self) -> String {
        let mut out = format!(
            "# data contract — {} docs, {} fields\n\n\
             | field | kind | type(s) | in docs | array | paths | examples |\n\
             |---|---|---|---|---|---|---|\n",
            self.doc_count,
            self.fields.len()
        );
        for (name, st) in &self.fields {
            let pct = (st.docs * 100).checked_div(self.doc_count).unwrap_or(0);
            let kind = if st.is_numeric() { "numeric" } else { "text" };
            let types = st
                .types
                .iter()
                .map(|t| format!("{t:?}"))
                .collect::<Vec<_>>()
                .join("/");
            let paths = st.paths.iter().cloned().collect::<Vec<_>>().join(", ");
            let examples = st.examples.join(" · ");
            out.push_str(&format!(
                "| {name} | {kind} | {types} | {pct}% | {} | {paths} | {examples} |\n",
                if st.in_array { "yes" } else { "no" }
            ));
        }
        out
    }
}

/// Severity of a [`ValidationIssue`] from [`Contract::validate_rules`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueLevel {
    /// A selector names a field/path absent from the contract — in locked mode the
    /// rule can match nothing the sampled corpus contains (a typo or stale name).
    Error,
    /// The selector resolves, but the matcher's kind disagrees with the field's
    /// observed type (numeric comparison on a text field, or a content match on a
    /// numeric-only field). The rule is accepted; the field may never satisfy it.
    Warning,
}

/// One finding from validating a rule's selectors against a [`Contract`].
#[derive(Debug, Clone)]
pub struct ValidationIssue {
    pub level: IssueLevel,
    pub rule_id: String,
    /// The predicate (string) whose selector raised the issue.
    pub predicate: String,
    /// The selector text (buffer name or path) involved.
    pub selector: String,
    pub message: String,
}

/// Whether a matcher expects a numeric or a textual value — used to flag a matcher
/// applied to a field of the contradicting observed type. Byte-level/structural
/// matchers (`byte_test`, `entropy`, `hamming`, `exists`, `isdataat`) are
/// kind-neutral and don't participate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MatchKind {
    Numeric,
    Text,
}

fn matcher_kind(m: &Matcher) -> Option<MatchKind> {
    match m {
        Matcher::Content { .. }
        | Matcher::ContentChain { .. }
        | Matcher::Regex { .. }
        | Matcher::Hex { .. }
        | Matcher::Balanced { .. } => Some(MatchKind::Text),
        Matcher::Compare { rhs, .. } => match rhs {
            CmpVal::Int(_) | CmpVal::Float(_) => Some(MatchKind::Numeric),
            CmpVal::Str(_) => Some(MatchKind::Text),
            CmpVal::Bool(_) => None,
        },
        Matcher::InSet { values } => {
            let numeric = values
                .iter()
                .all(|v| matches!(v, CmpVal::Int(_) | CmpVal::Float(_)));
            let text = values.iter().all(|v| matches!(v, CmpVal::Str(_)));
            match (values.is_empty(), numeric, text) {
                (false, true, _) => Some(MatchKind::Numeric),
                (false, _, true) => Some(MatchKind::Text),
                _ => None,
            }
        }
        Matcher::Exists
        | Matcher::ByteTest { .. }
        | Matcher::IsDataAt { .. }
        | Matcher::Hamming { .. }
        | Matcher::Entropy { .. }
        | Matcher::MinHash { .. }
        | Matcher::Tlsh { .. } => None,
    }
}

fn render_types(types: &BTreeSet<ScalarType>) -> String {
    if types.is_empty() {
        return "none".to_string();
    }
    types
        .iter()
        .map(|t| format!("{t:?}"))
        .collect::<Vec<_>>()
        .join("/")
}

impl Contract {
    /// Validate parsed rules against this contract ("locked mode"). For every
    /// predicate selector that names a concrete field ([`Selector::Name`]) or path
    /// ([`Selector::Path`]):
    ///   * absent from the contract → [`IssueLevel::Error`] (the selector can match
    ///     nothing the sampled corpus contains — a typo or a stale field name);
    ///   * present but the matcher's kind contradicts the field's observed type
    ///     (numeric comparison on a text-only field, or content/string match on a
    ///     numeric-only field) → [`IssueLevel::Warning`].
    ///
    /// [`Selector::Any`] (the `*`/`any` catch-all and the raw-bytes buffer) and
    /// `cap:` derived buffers are exempt — they don't name a document field. An
    /// empty result means every concrete selector is backed by the contract.
    ///
    /// This never changes matching: the engine stays structureless. Validation is a
    /// pre-flight check an author opts into, against a contract sampled from the
    /// corpus the rules will run over (see [`infer`](Contract::infer) /
    /// [`sample_backend`](Contract::sample_backend)).
    pub fn validate_rules(&self, rules: &[Rule]) -> Vec<ValidationIssue> {
        let mut issues = Vec::new();
        for rule in rules {
            for p in &rule.predicates {
                self.check_predicate(rule, p, &mut issues);
            }
        }
        issues
    }

    fn check_predicate(&self, rule: &Rule, p: &Predicate, issues: &mut Vec<ValidationIssue>) {
        let (sel_text, field) = match &p.selector {
            Selector::Any => return,
            Selector::Name(n) => {
                if n == "*" || n.starts_with("cap:") {
                    return;
                }
                (n.clone(), self.fields.get(n))
            }
            Selector::Path(path) => {
                if path.starts_with("cap:") {
                    return;
                }
                (path.clone(), self.field_for_path(path))
            }
        };
        let Some(field) = field else {
            issues.push(ValidationIssue {
                level: IssueLevel::Error,
                rule_id: rule.id.clone(),
                predicate: p.name.clone(),
                selector: sel_text.clone(),
                message: format!(
                    "selector '{sel_text}' is absent from the contract \
                     ({} sampled docs) — unknown field or stale path",
                    self.doc_count
                ),
            });
            return;
        };
        match matcher_kind(&p.matcher) {
            Some(MatchKind::Numeric) if !field.is_numeric() => issues.push(ValidationIssue {
                level: IssueLevel::Warning,
                rule_id: rule.id.clone(),
                predicate: p.name.clone(),
                selector: sel_text,
                message: format!(
                    "numeric comparison on a non-numeric field (observed types: {})",
                    render_types(&field.types)
                ),
            }),
            Some(MatchKind::Text) if field.is_numeric() => issues.push(ValidationIssue {
                level: IssueLevel::Warning,
                rule_id: rule.id.clone(),
                predicate: p.name.clone(),
                selector: sel_text,
                message: format!(
                    "text/content match on a numeric-only field (observed types: {})",
                    render_types(&field.types)
                ),
            }),
            _ => {}
        }
    }

    /// The [`FieldStat`] a [`Selector::Path`] refers to: the field whose collapsed
    /// paths include this path (array indices and `[*]` wildcards collapsed the same
    /// way [`infer`](Contract::infer) collapses real indices). `None` if unoccupied.
    fn field_for_path(&self, path: &str) -> Option<&FieldStat> {
        let collapsed = collapse_indices(path);
        self.fields
            .values()
            .find(|st| st.paths.contains(&collapsed))
    }
}

#[cfg(feature = "store")]
impl Contract {
    /// Infer a contract by sampling up to `limit` documents from a live store
    /// [`CorpusBackend`](crate::store::CorpusBackend) — the discovery aid pointed at
    /// a real corpus instead of in-memory documents. Takes the first `limit` ids the
    /// backend reports (deterministic; pass [`usize::MAX`] for the whole corpus). The
    /// per-field stats are exactly what [`infer`](Contract::infer) produces, so the
    /// catalog drives [`to_field_mapping`](Contract::to_field_mapping) and
    /// [`validate_rules`](Contract::validate_rules) identically.
    pub fn sample_backend<B: crate::store::CorpusBackend + ?Sized>(
        backend: &B,
        limit: usize,
    ) -> Contract {
        let mut ids = backend.all_ids();
        if ids.len() > limit {
            ids.truncate(limit);
        }
        let docs: Vec<Document> = backend.fetch(&ids).into_iter().map(|(_, d)| d).collect();
        Contract::infer(docs.iter())
    }

    /// Build a store [`FieldMapping`](crate::store::FieldMapping) from the contract:
    /// each selector name maps to **every** store path it was seen at, with a
    /// numeric kind when all its values were numeric. Mapping a name to *all* its
    /// paths is recall-safe by construction — the store pushdown can't drop a match
    /// hiding under a path the rule author forgot (the "faithful mapping" the store
    /// layer needs, generated instead of hand-written).
    pub fn to_field_mapping(&self, any_field: impl Into<String>) -> crate::store::FieldMapping {
        let mut m = crate::store::FieldMapping::identity(any_field);
        for (name, st) in &self.fields {
            if st.paths.is_empty() {
                continue;
            }
            m = m.map_name(name.clone(), st.paths.iter().cloned());
            if st.is_numeric() {
                m = m.set_kind(name.clone(), crate::store::FieldKind::Numeric);
            }
        }
        m
    }
}

/// Drop `[..]` array-index segments: `signatures[3].name` → `signatures.name`.
fn collapse_indices(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut chars = path.chars();
    while let Some(c) = chars.next() {
        if c == '[' {
            for d in chars.by_ref() {
                if d == ']' {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn scalar_type(v: &Value) -> Option<ScalarType> {
    Some(match v {
        Value::Str(_) => ScalarType::Str,
        Value::Int(_) => ScalarType::Int,
        Value::Float(_) => ScalarType::Float,
        Value::Bool(_) => ScalarType::Bool,
        Value::Bytes(_) => ScalarType::Bytes,
        Value::Null => ScalarType::Null,
    })
}

fn example(v: &Value) -> Option<String> {
    let s = match v {
        Value::Str(s) => s.clone(),
        Value::Int(i) => i.to_string(),
        Value::Float(f) => f.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Bytes(b) => format!("<{} bytes>", b.len()),
        Value::Null => return None,
    };
    if s.chars().count() > MAX_EXAMPLE_LEN {
        Some(format!(
            "{}…",
            s.chars().take(MAX_EXAMPLE_LEN).collect::<String>()
        ))
    } else {
        Some(s)
    }
}
