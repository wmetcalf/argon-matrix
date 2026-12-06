//! Cross-run / cross-engine correlation — the subject-keyed scope.
//!
//! The key idea: **findings are data too.** Findings from many engine runs on
//! the same subject (e.g. one sample analyzed by ClippyShot *and* RedTusk) are
//! accumulated keyed by subject, then turned back into a [`Document`] and scanned
//! with ordinary correlation rules. So "X happened in the ClippyShot run AND Y in
//! the RedTusk run" is just a normal rule over the findings document — no
//! special-case correlation engine.
//!
//! The findings document exposes these buffers per finding:
//! `rule` (the fired rule id), `category`, `run` (the engine/run), `severity`.
//!
//! Persistence is pluggable via [`CorrelationStore`]: the default [`MemoryStore`]
//! keeps findings in a `BTreeMap`, but the same trait can be backed by Postgres
//! or the Loadout ArtifactGraph for persistent cross-time correlation.
//!
//! A **completeness barrier** lets a subject declare the contributors it expects
//! (engine/run ids); [`Correlator::correlate_complete`] holds a subject back
//! until every expected contributor has reported, so a multi-engine verdict isn't
//! emitted on partial evidence.

use std::collections::{BTreeMap, BTreeSet};

use crate::model::{Document, Node, Value};
use crate::rule::Detection;
use crate::scanner::RuleSet;

/// Pluggable persistence for accumulated per-subject findings. Implement this to
/// back correlation with Postgres / the ArtifactGraph; [`MemoryStore`] is the
/// in-process default.
pub trait CorrelationStore {
    /// Append findings for a subject (preserving earlier ones).
    fn append(&mut self, subject: &str, dets: Vec<Detection>);
    /// All findings accumulated for a subject (empty if unknown).
    fn get(&self, subject: &str) -> &[Detection];
    /// Every subject that has at least one finding.
    fn subjects(&self) -> Vec<&str>;
}

/// In-memory [`CorrelationStore`] backed by a `BTreeMap` (deterministic order).
#[derive(Debug, Default)]
pub struct MemoryStore {
    by_subject: BTreeMap<String, Vec<Detection>>,
}

impl CorrelationStore for MemoryStore {
    fn append(&mut self, subject: &str, dets: Vec<Detection>) {
        self.by_subject
            .entry(subject.to_string())
            .or_default()
            .extend(dets);
    }

    fn get(&self, subject: &str) -> &[Detection] {
        self.by_subject
            .get(subject)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }

    fn subjects(&self) -> Vec<&str> {
        self.by_subject.keys().map(String::as_str).collect()
    }
}

/// Lets a boxed store be used as the `Correlator`'s store type
/// (`Correlator<Box<dyn CorrelationStore>>`) for runtime backend selection.
impl CorrelationStore for Box<dyn CorrelationStore> {
    fn append(&mut self, subject: &str, dets: Vec<Detection>) {
        (**self).append(subject, dets);
    }
    fn get(&self, subject: &str) -> &[Detection] {
        (**self).get(subject)
    }
    fn subjects(&self) -> Vec<&str> {
        (**self).subjects()
    }
}

/// Accumulates findings per subject and correlates across runs. Generic over the
/// [`CorrelationStore`]; defaults to [`MemoryStore`].
#[derive(Debug, Default)]
pub struct Correlator<S: CorrelationStore = MemoryStore> {
    store: S,
    /// subject -> contributor (run/engine) ids expected before completeness.
    expected: BTreeMap<String, BTreeSet<String>>,
    /// subject -> contributor ids that have reported via `ingest`.
    reported: BTreeMap<String, BTreeSet<String>>,
}

impl Correlator<MemoryStore> {
    pub fn new() -> Self {
        Self::default()
    }
}

impl<S: CorrelationStore> Correlator<S> {
    /// Build a correlator over a custom store (e.g. a Postgres-backed one).
    pub fn with_store(store: S) -> Self {
        Correlator {
            store,
            expected: BTreeMap::new(),
            reported: BTreeMap::new(),
        }
    }

    /// Ingest the findings of one engine run for a subject. Each finding is
    /// tagged with the subject and run, and the run is recorded as reported (for
    /// the completeness barrier).
    pub fn ingest(&mut self, subject: &str, run: &str, mut dets: Vec<Detection>) {
        for d in &mut dets {
            d.subject = Some(subject.to_string());
            d.run = Some(run.to_string());
        }
        self.store.append(subject, dets);
        self.reported
            .entry(subject.to_string())
            .or_default()
            .insert(run.to_string());
    }

    /// All accumulated findings for a subject.
    pub fn findings(&self, subject: &str) -> &[Detection] {
        self.store.get(subject)
    }

    /// Every subject with at least one finding.
    pub fn subjects(&self) -> Vec<&str> {
        self.store.subjects()
    }

    /// Declare the contributors (run/engine ids) expected for a subject before it
    /// is considered complete. Calling it more than once unions the sets.
    pub fn expect<I, T>(&mut self, subject: &str, runs: I)
    where
        I: IntoIterator<Item = T>,
        T: Into<String>,
    {
        let set = self.expected.entry(subject.to_string()).or_default();
        for r in runs {
            set.insert(r.into());
        }
    }

    /// True when a subject has no outstanding expected contributors — either none
    /// were declared, or every declared one has reported.
    pub fn is_complete(&self, subject: &str) -> bool {
        match self.expected.get(subject) {
            None => true,
            Some(exp) if exp.is_empty() => true,
            Some(exp) => {
                let rep = self.reported.get(subject);
                exp.iter()
                    .all(|e| rep.is_some_and(|r| r.contains(e.as_str())))
            }
        }
    }

    /// Declared-expected contributors for a subject that have not reported yet.
    pub fn missing(&self, subject: &str) -> Vec<&str> {
        match self.expected.get(subject) {
            None => Vec::new(),
            Some(exp) => {
                let rep = self.reported.get(subject);
                exp.iter()
                    .filter(|e| !rep.is_some_and(|r| r.contains(e.as_str())))
                    .map(String::as_str)
                    .collect()
            }
        }
    }

    /// Build the "findings document" for a subject — the accumulated findings
    /// rendered as matchable nodes so correlation rules can run over them.
    pub fn findings_document(&self, subject: &str) -> Document {
        let mut nodes = Vec::new();
        for (i, f) in self.store.get(subject).iter().enumerate() {
            let base = format!("findings[{i}]");
            nodes.push(node(
                &format!("{base}.rule"),
                "rule",
                Value::Str(f.rule_id.clone()),
            ));
            nodes.push(node(
                &format!("{base}.category"),
                "category",
                Value::Str(f.category.clone()),
            ));
            if let Some(run) = &f.run {
                nodes.push(node(&format!("{base}.run"), "run", Value::Str(run.clone())));
            }
            nodes.push(node(
                &format!("{base}.severity"),
                "severity",
                Value::Int(f.severity as i64),
            ));
        }
        Document::from_nodes(nodes)
    }

    /// Correlate: scan a subject's findings document with correlation rules.
    /// Emitted Detections are tagged with the subject. Ignores the completeness
    /// barrier — use [`Self::correlate_complete`] to honour it.
    pub fn correlate(&self, subject: &str, correlation_rules: &RuleSet) -> Vec<Detection> {
        let doc = self.findings_document(subject);
        let mut out = correlation_rules.scan(&doc);
        for d in &mut out {
            d.subject = Some(subject.to_string());
            d.run = Some("correlation".to_string());
        }
        out
    }

    /// Correlate every subject that [`is_complete`](Self::is_complete), honouring
    /// the completeness barrier: subjects still waiting on an expected contributor
    /// are held back. Returns all emitted detections across complete subjects.
    pub fn correlate_complete(&self, correlation_rules: &RuleSet) -> Vec<Detection> {
        let mut out = Vec::new();
        for subject in self.store.subjects() {
            if self.is_complete(subject) {
                out.extend(self.correlate(subject, correlation_rules));
            }
        }
        out
    }
}

fn node(path: &str, name: &str, value: Value) -> Node {
    Node {
        path: path.to_string(),
        depth: 2,
        name: name.to_string(),
        value,
    }
}
