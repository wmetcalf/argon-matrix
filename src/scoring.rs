//! Optional post-match scoring. Matching, evidence and rule dependencies are immutable.
use crate::model::{Document, Value as Scalar};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};

type Fields = Map<String, Value>;

/// A finding supplied by a host with its own scoring scale.
#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub rule_id: String,
    pub score: f64,
    #[serde(default)]
    pub context: Fields,
    #[serde(default)]
    pub evidence: Vec<Fields>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Decision {
    pub original: f64,
    pub score: f64,
    pub override_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Exclude {},
    CapScore { value: f64 },
    MultiplyScore { value: f64 },
    DivideScore { value: f64 },
    SubtractScore { value: f64 },
    SetScore { value: f64 },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Override {
    id: String,
    rule_id: String,
    #[serde(default, deserialize_with = "nonempty_when")]
    when: Fields,
    #[serde(default, deserialize_with = "nonempty_evidence")]
    evidence: Vec<Fields>,
    #[serde(default)]
    max_events: Option<usize>,
    action: Action,
}

fn nonempty_when<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Fields, D::Error> {
    let fields = Fields::deserialize(de)?;
    if fields.is_empty() {
        return Err(serde::de::Error::custom("empty scoring condition"));
    }
    Ok(fields)
}

fn nonempty_evidence<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Vec<Fields>, D::Error> {
    let patterns = Vec::<Fields>::deserialize(de)?;
    if patterns.is_empty() {
        return Err(serde::de::Error::custom("empty scoring evidence"));
    }
    Ok(patterns)
}

#[derive(Debug, Default)]
pub(crate) struct Policy {
    rules: HashMap<String, Vec<Override>>,
    native: HashMap<String, usize>,
    pub(crate) require_all: bool,
}

// A field is an exact non-null scalar, a nonempty subset of a string list,
// or an inclusive integer range. No coercion of missing or malformed input.
fn valid(value: &Value) -> bool {
    match value {
        Value::String(_) | Value::Bool(_) => true,
        Value::Number(n) => n.is_i64(),
        Value::Object(o) if o.len() == 1 => {
            if let Some(Value::Array(a)) = o.get("subset_of") {
                return !a.is_empty() && a.iter().all(Value::is_string);
            }
            matches!(o.get("range"),Some(Value::Array(a)) if a.len()==2 && matches!((a[0].as_i64(),a[1].as_i64()),(Some(l),Some(h)) if l<=h))
        }
        _ => false,
    }
}
fn matches(expected: &Value, actual: &Value) -> bool {
    if let Some(a) = expected.get("subset_of").and_then(Value::as_array) {
        return actual
            .as_array()
            .is_some_and(|v| !v.is_empty() && v.iter().all(|x| a.contains(x)));
    }
    if let Some(a) = expected.get("range").and_then(Value::as_array) {
        return actual
            .as_i64()
            .is_some_and(|x| a[0].as_i64().unwrap() <= x && x <= a[1].as_i64().unwrap());
    }
    actual == expected
}
fn includes(pattern: &Fields, record: &Fields) -> bool {
    pattern
        .iter()
        .all(|(k, v)| record.get(k).is_some_and(|a| matches(v, a)))
}
impl Finding {
    /// Decode a scoring batch without discarding repeated context or evidence keys.
    pub fn parse_json(json: &str) -> serde_json::Result<Vec<Self>> {
        serde_json::from_value(crate::strict_json::parse(json)?)
    }
}
impl Policy {
    pub(crate) fn bind(&mut self, rules: &[crate::rule::Rule]) {
        if !self.rules.is_empty() {
            for (i, rule) in rules.iter().enumerate() {
                if self.rules.contains_key(&rule.id) {
                    self.native.insert(rule.id.clone(), i);
                }
            }
        }
    }

    pub(crate) fn native_index(&self, id: &str) -> Option<usize> {
        self.native.get(id).copied()
    }

    pub(crate) fn needs_paths(&self, id: &str) -> bool {
        self.rules
            .get(id)
            .is_some_and(|rules| rules.iter().any(|r| !r.evidence.is_empty()))
    }
    pub(crate) fn compile(value: Value) -> Result<Self, String> {
        let overrides: Vec<Override> = serde_json::from_value(value).map_err(|e| e.to_string())?;
        let mut ids = HashSet::new();
        let mut policy = Self::default();
        for rule in overrides {
            let valid_action = match rule.action {
                Action::Exclude {} => true,
                Action::CapScore { value }
                | Action::SetScore { value }
                | Action::SubtractScore { value } => value >= 0.,
                Action::MultiplyScore { value } => (0.0..=1.0).contains(&value),
                Action::DivideScore { value } => value >= 1.,
            };
            if !valid_action
                || rule.id.trim().is_empty()
                || rule.rule_id.trim().is_empty()
                || !ids.insert(rule.id.clone())
                || (rule.when.is_empty() && rule.evidence.is_empty())
                || rule.max_events == Some(0)
                || (rule.max_events.is_some() && rule.evidence.is_empty())
                || rule.evidence.iter().any(Fields::is_empty)
                || rule
                    .when
                    .iter()
                    .chain(rule.evidence.iter().flatten())
                    .any(|(k, v)| k.is_empty() || !valid(v))
            {
                return Err(format!("invalid or duplicate score override {:?}", rule.id));
            }
            policy
                .rules
                .entry(rule.rule_id.clone())
                .or_default()
                .push(rule);
        }
        Ok(policy)
    }
    pub(crate) fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
    pub(crate) fn apply(&self, f: &Finding) -> Decision {
        self.apply_checked(f, true)
    }
    fn apply_checked(&self, f: &Finding, complete: bool) -> Decision {
        let mut d = Decision {
            original: f.score,
            score: f.score,
            override_id: None,
        };
        if let Some(rules) = self.rules.get(&f.rule_id) {
            for r in rules {
                if !includes(&r.when, &f.context)
                    || r.max_events.is_some_and(|n| f.evidence.len() > n)
                {
                    continue;
                }
                if !complete && !r.evidence.is_empty() {
                    // An unresolved higher-priority rule cannot be skipped.
                    break;
                }
                if !r.evidence.is_empty()
                    && (f.evidence.is_empty()
                        || !f
                            .evidence
                            .iter()
                            .all(|e| r.evidence.iter().any(|p| includes(p, e))))
                {
                    continue;
                }
                d.override_id = Some(r.id.clone());
                d.score = match r.action {
                    Action::Exclude {} => 0.,
                    // A requested target above the input cannot raise the score.
                    Action::CapScore { value } | Action::SetScore { value } => f.score.min(value),
                    Action::MultiplyScore { value } => f.score * value,
                    Action::DivideScore { value } => f.score / value,
                    Action::SubtractScore { value } => (f.score - value).max(0.),
                };
                break;
            }
        }
        d
    }
    pub(crate) fn apply_native(
        &self,
        doc: &Document,
        d: &mut ScoredDetection,
        paths: Option<&[String]>,
    ) {
        let Some(rules) = self.rules.get(&d.rule_id) else {
            return;
        };
        if doc.flatten_truncations() != 0 {
            return;
        }
        let mut context = Fields::new();
        for key in rules.iter().flat_map(|r| r.when.keys()) {
            if context.contains_key(key) {
                continue;
            }
            let mut nodes = doc.nodes.iter().filter(|n| n.path == *key);
            let Some(n) = nodes.next() else { continue };
            if nodes.next().is_some() || n.depth != 1 || n.name != *key {
                continue;
            }
            let value = match &n.value {
                Scalar::Str(s) => Value::from(s.clone()),
                Scalar::Int(i) => Value::from(*i),
                Scalar::Bool(b) => Value::from(*b),
                _ => continue,
            };
            context.insert(key.clone(), value);
        }
        let f = Finding {
            rule_id: d.rule_id.clone(),
            score: (f64::from(d.severity) * d.confidence).clamp(0., 100.),
            context,
            evidence: paths
                .unwrap_or_default()
                .iter()
                .map(|p| Fields::from_iter([("path".into(), Value::from(p.clone()))]))
                .collect(),
        };
        let decision = self.apply_checked(&f, paths.is_some());
        if decision.override_id.is_some() {
            d.detection.risk_score = decision.score.round() as u8;
            d.score_adjustment = Some(decision);
        }
    }
}

/// A scored result, serialized as a detection with an optional adjustment.
#[derive(Clone, Debug, Serialize)]
pub struct ScoredDetection {
    #[serde(flatten)]
    pub detection: crate::rule::Detection,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score_adjustment: Option<Decision>,
}

impl std::ops::Deref for ScoredDetection {
    type Target = crate::rule::Detection;
    fn deref(&self) -> &Self::Target {
        &self.detection
    }
}

impl ScoredDetection {
    /// Fractional score before rounding for the integer risk_score field.
    pub fn precise_score(&self) -> f64 {
        self.score_adjustment.as_ref().map_or_else(
            || (f64::from(self.severity) * self.confidence).clamp(0., 100.),
            |a| a.score,
        )
    }
}
