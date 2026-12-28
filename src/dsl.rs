//! The JSON/JSONC rule DSL — the human-editable authoring surface.
//!
//! Rules are normal multi-line JSON (a top-level array). Each rule has named
//! `strings` (predicates) and a boolean `condition` expression over those names.
//! Example:
//!
//! ```json
//! [
//!   {
//!     "id": "phish:branded_cred",
//!     "name": "Branded credential capture",
//!     "category": "phishing_delivery",
//!     "severity": 85,
//!     "confidence": 0.9,
//!     "strings": {
//!       "cred": { "buffer": "ocr", "content": "verify your account", "nocase": true },
//!       "pw":   { "buffer": "ocr", "content": "password", "nocase": true },
//!       "qr":   { "buffer": "qr",  "re": "^https?://" },
//!       "tmpl": { "buffer": "ocr", "content": "INTERNAL-TEMPLATE-7731" }
//!     },
//!     "condition": "(cred and pw) and not tmpl"
//!   }
//! ]
//! ```

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::config::Config;
use crate::matcher::{
    ByteJump, ByteOp, ChainStep, CmpOp, CmpVal, ContentMods, ContentStep, Endian, JumpFrom,
    Matcher, RegexPref,
};
use crate::model::Selector;
use crate::rule::{
    Anchored, Condition, Contract, Enrichment, ForBinding, ForQuant, InputSpec, IntExpr, Level,
    OnMissing, Predicate, Quant, Rule, SameGroup, Scope, StateOp,
};

#[derive(Debug, thiserror::Error)]
pub enum DslError {
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("predicate '{0}': {1}")]
    Predicate(String, String),
    #[error("condition parse: {0}")]
    Condition(String),
    #[error("validation: {0}")]
    Validate(String),
}

#[derive(Debug, Deserialize)]
struct RuleDef {
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    category: String,
    #[serde(default)]
    severity: u8,
    #[serde(default = "default_confidence")]
    confidence: f64,
    strings: BTreeMap<String, PredDef>,
    condition: String,
    /// When set, emit one Detection per matched node of this predicate.
    #[serde(default)]
    iterate: Option<String>,
    /// Same-object binding groups (predicates that must co-occur in one entry).
    #[serde(default)]
    same: Vec<SameDef>,
    /// Content-gated enrichment: run an external tool when the gate fires, then
    /// match its output (see [`EnrichDef`]).
    #[serde(default)]
    enrich: Option<EnrichDef>,
    /// Structural localization: either a container path string (whole-rule, one
    /// instance) or an anchored object `{from, back, ...}` (relative to a match).
    /// See [`ScopeDef`]. Named `scope` to avoid colliding with the byte-position
    /// `within`/`distance` of a content `chain` step.
    #[serde(default)]
    scope: Option<ScopeDef>,
    /// Correlation key: selectors whose values partition the state store.
    #[serde(default)]
    key: Vec<KeyDef>,
    /// Selector for an event timestamp (orders events, bounds `isset` windows).
    #[serde(default)]
    ts: Option<KeyDef>,
    /// State writes applied when the rule fires (`set`/`unset` flags).
    #[serde(default)]
    state: Option<StateDef>,
    /// Named integer extractions (Suricata `byte_extract`/`byte_math`):
    /// `name → int-expr string` (`{"size": "uint32(0)", "end": "uint32(0) + 8"}`).
    /// Each is in scope as a `Var` in the condition's `uintN`/`for` terms.
    #[serde(default)]
    extract: BTreeMap<String, String>,
    /// Analyst metadata (`{"description": "...", "author": "...", "mitre": "T1059"}`).
    /// Values are string/int/bool; other JSON types are ignored.
    #[serde(default)]
    meta: BTreeMap<String, serde_json::Value>,
    /// Silent state-setter: maintain state / be referenceable, but never emit a
    /// detection. Default `false`.
    #[serde(default)]
    silent: bool,
}

/// Wire form of a key/timestamp selector: a `path` (exact) or a `buffer` (by name,
/// depth-agnostic; `"*"`/`"any"` = the catch-all).
#[derive(Debug, Deserialize)]
struct KeyDef {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    buffer: Option<String>,
}

impl KeyDef {
    fn to_selector(&self) -> crate::model::Selector {
        use crate::model::Selector;
        if let Some(p) = &self.path {
            Selector::Path(p.clone())
        } else {
            match self.buffer.as_deref() {
                Some("*") | Some("any") | None => Selector::Any,
                Some(b) => Selector::Name(b.to_string()),
            }
        }
    }
}

/// Wire form of the `state` block — flags to set/unset when the rule fires. Each
/// of `set`/`unset` accepts a single flag or a list.
#[derive(Debug, Deserialize)]
struct StateDef {
    #[serde(default)]
    set: Option<OneOrMany>,
    #[serde(default)]
    unset: Option<OneOrMany>,
}

/// A scalar-or-array of strings (so `"set": "x"` and `"set": ["x","y"]` both work).
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl OneOrMany {
    fn into_vec(self) -> Vec<String> {
        match self {
            OneOrMany::One(s) => vec![s],
            OneOrMany::Many(v) => v,
        }
    }
}

/// Wire form of [`crate::rule::Scope`]: a bare string is a container path; an
/// object is the anchored (relative) form.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ScopeDef {
    Container(String),
    Anchored(AnchoredDef),
}

/// Wire form of [`Anchored`].
#[derive(Debug, Deserialize)]
struct AnchoredDef {
    from: String,
    back: LevelDef,
    #[serde(default)]
    forward: Option<usize>,
    #[serde(default)]
    on_missing: Option<String>,
    #[serde(default)]
    distinct: bool,
}

/// Wire form of [`Level`]: an integer (`Up(n)`) or a named level
/// (`record`/`list`/`parent`).
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum LevelDef {
    Up(usize),
    Named(String),
}

fn level_from_def(d: LevelDef) -> Result<Level, String> {
    Ok(match d {
        LevelDef::Up(n) => Level::Up(n),
        LevelDef::Named(s) => match s.as_str() {
            "record" => Level::Record,
            "list" => Level::List,
            "parent" => Level::Parent,
            other => {
                return Err(format!(
                    "unknown level '{other}' (expected record|list|parent or an integer)"
                ))
            }
        },
    })
}

/// Wire form of [`InputSpec`]: a string (`"file"` / `"a.b.c"` / `"*"` / `"any"` /
/// `"cap:<name>"` / `"self"`) or an object `{ "buffer": "...", "scope"?: <level> }`
/// (the `scope` form is the adjacent/relative selector).
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum InputDef {
    Str(String),
    /// `{"record": "list"}` — the whole scoped sub-record around the gate node.
    Rec {
        record: LevelDef,
    },
    Obj {
        buffer: String,
        #[serde(default)]
        scope: Option<LevelDef>,
    },
}

impl InputDef {
    fn into_spec(self) -> Result<InputSpec, String> {
        match self {
            InputDef::Str(s) => {
                if let Some(name) = s.strip_prefix("cap:") {
                    if name.is_empty() {
                        return Err("enrich.input 'cap:' needs a capture name".into());
                    }
                    Ok(InputSpec::Capture(name.to_string()))
                } else if s == "self" {
                    Ok(InputSpec::SelfNode)
                } else if s.is_empty() {
                    Err("enrich.input must be non-empty".into())
                } else {
                    Ok(InputSpec::Buffer(s))
                }
            }
            InputDef::Rec { record } => Ok(InputSpec::Record {
                scope: level_from_def(record)?,
            }),
            InputDef::Obj { buffer, scope } => {
                if buffer.is_empty() {
                    return Err("enrich.input.buffer must be non-empty".into());
                }
                match scope {
                    None => Ok(InputSpec::Buffer(buffer)),
                    Some(l) => Ok(InputSpec::Adjacent {
                        buffer,
                        scope: level_from_def(l)?,
                    }),
                }
            }
        }
    }
}

impl ScopeDef {
    fn into_scope(self) -> Result<Scope, String> {
        match self {
            ScopeDef::Container(c) => Ok(Scope::Container(c)),
            ScopeDef::Anchored(a) => {
                let back = match a.back {
                    LevelDef::Up(n) => Level::Up(n),
                    LevelDef::Named(s) => match s.as_str() {
                        "record" => Level::Record,
                        "list" => Level::List,
                        "parent" => Level::Parent,
                        other => {
                            return Err(format!(
                                "unknown scope.back level '{other}' (expected record|list|parent or an integer)"
                            ));
                        }
                    },
                };
                let on_missing = match a.on_missing.as_deref() {
                    None | Some("no_match") => OnMissing::NoMatch,
                    Some("clamp") => OnMissing::Clamp,
                    Some(other) => {
                        return Err(format!(
                            "unknown scope.on_missing '{other}' (expected no_match|clamp)"
                        ));
                    }
                };
                Ok(Scope::Anchored(Anchored {
                    from: a.from,
                    back,
                    forward: a.forward,
                    on_missing,
                    distinct: a.distinct,
                }))
            }
        }
    }
}

/// Content-gated detection-as-code: when predicate `when` fires, the host runs
/// `tool` on the `input` buffer and feeds the output back under buffer `as`, which
/// later predicates match. `contract` (default `"bytes"`) is how the output is
/// ingested.
#[derive(Debug, Deserialize)]
struct EnrichDef {
    when: String,
    tool: String,
    input: InputDef,
    #[serde(rename = "as")]
    as_buffer: String,
    #[serde(default)]
    contract: Option<String>,
    /// Extra labeled inputs sent alongside `input` (e.g. a screenshot with the URL).
    #[serde(default)]
    context: Vec<ContextDef>,
    /// Declarative tools a model-driven enrichment may call (see [`ToolCallDef`]).
    #[serde(default)]
    tools: Vec<ToolCallDef>,
    /// Extra buffers projected from the tool's JSON envelope in one callout.
    #[serde(default)]
    outputs: Vec<OutputDef>,
}

/// Wire form of [`OutputProjection`]: `{ "as", "path", "decode"? }`.
#[derive(Debug, Deserialize)]
struct OutputDef {
    #[serde(rename = "as")]
    as_buffer: String,
    path: String,
    #[serde(default)]
    decode: Option<String>,
}

/// Wire form of [`ContextInput`]: `{ "label": "screenshot", "input": <InputDef> }`.
#[derive(Debug, Deserialize)]
struct ContextDef {
    label: String,
    input: InputDef,
}

/// Wire form of [`ToolDef`]: `{ "name", "description", "parameters"?, "run": {...} }`.
#[derive(Debug, Deserialize)]
struct ToolCallDef {
    name: String,
    #[serde(default)]
    description: String,
    /// JSON-Schema for the tool args; defaults to an empty object schema.
    #[serde(default)]
    parameters: Option<serde_json::Value>,
    run: RunDef,
}

/// Wire form of a tool's local binding: which enrich tool runs it, on what input.
#[derive(Debug, Deserialize)]
struct RunDef {
    tool: String,
    #[serde(default)]
    input: Option<InputDef>,
    #[serde(default)]
    contract: Option<String>,
}

/// A same-object binding: `of` predicates must all match within one instance of
/// `container`; referenced in the condition by the `as` name.
#[derive(Debug, Deserialize)]
struct SameDef {
    #[serde(rename = "as")]
    name: String,
    container: String,
    of: Vec<String>,
}

fn default_confidence() -> f64 {
    1.0
}

#[derive(Debug, Deserialize)]
struct PredDef {
    /// Buffer name to select (depth-agnostic), or `"*"` / `"any"` for every
    /// buffer. Absent (`None`) is the same catch-all as `"*"`.
    #[serde(default)]
    buffer: Option<String>,
    /// Exact node path (alternative to `buffer`).
    #[serde(default)]
    path: Option<String>,
    /// Literal content to match.
    #[serde(default)]
    content: Option<String>,
    /// Regular expression to match.
    #[serde(default)]
    re: Option<String>,
    /// YARA-style hex string (`"4D 5A ?? 90 [2-4] C3"`).
    #[serde(default)]
    hex: Option<String>,
    /// Regex engine preference: "auto" (default), "linear", "fancy", "pcre2".
    #[serde(default)]
    engine: Option<String>,
    /// Inline regex flags applied to the WHOLE pattern, e.g. `"is"` → `(?is:…)`.
    /// Allowed: `i` (case-insensitive), `m` (multi-line `^`/`$`), `s` (dot matches
    /// newline), `x` (ignore whitespace). Applied after widening; composes with
    /// `nocase`. (Scoped inline flags inside the pattern still work too.)
    #[serde(default)]
    reflags: Option<String>,
    /// Per-pattern PCRE2 JIT stack size in bytes (overrides the global default).
    #[serde(default)]
    jit_stack_size: Option<usize>,
    #[serde(default)]
    nocase: bool,
    /// Require the literal to be bounded by non-word bytes (YARA `fullword`).
    #[serde(default)]
    fullword: bool,
    /// Content modifiers (YARA-style) for a `content` literal.
    #[serde(default)]
    wide: bool,
    #[serde(default)]
    ascii: bool,
    /// xor: `true` (0x00-0xff), a single key, or `[lo, hi]` range.
    #[serde(default)]
    xor: Option<XorSpec>,
    /// Search for the needle's base64 encoding (all three byte alignments).
    #[serde(default)]
    base64: bool,
    /// Search for the base64 encoding of the wide (UTF-16LE) needle.
    #[serde(default)]
    base64wide: bool,
    /// Custom 64-char base64 alphabet (YARA `base64("ALPHABET")`); implies base64.
    #[serde(default)]
    base64_alphabet: Option<String>,
    /// Presence test: the selected node exists.
    #[serde(default)]
    exists: Option<bool>,
    /// Structured-field comparisons (value: number or string).
    #[serde(default)]
    eq: Option<serde_json::Value>,
    #[serde(default)]
    ne: Option<serde_json::Value>,
    #[serde(default)]
    gt: Option<serde_json::Value>,
    #[serde(default)]
    ge: Option<serde_json::Value>,
    #[serde(default)]
    lt: Option<serde_json::Value>,
    #[serde(default)]
    le: Option<serde_json::Value>,
    /// Set membership: value equals any list member (`"in": ["a","b"]` or `[1,2]`).
    #[serde(default, rename = "in")]
    in_set: Option<Vec<serde_json::Value>>,
    /// Perceptual-hash reference (hex). Matches a stored hash within
    /// `max_distance` Hamming. Set `binbits` for a non-square colorhash.
    #[serde(default)]
    hamming: Option<String>,
    #[serde(default)]
    max_distance: Option<usize>,
    #[serde(default)]
    binbits: Option<usize>,
    /// MinHash reference signature (hex). Matches a node's stored signature within
    /// `min_similarity` (0.0–1.0 estimated Jaccard). Set-similarity companion to
    /// `hamming` (see `crate::minhash`).
    #[serde(default)]
    minhash: Option<String>,
    #[serde(default)]
    min_similarity: Option<f64>,
    /// TLSH fuzzy-hash reference (hex). Matches a node's stored TLSH hash within
    /// `max_distance` (shared with `hamming`; 0 = identical, ~30–70 typical).
    #[serde(default)]
    tlsh: Option<String>,
    /// Suricata-style ordered content chain with relative anchoring.
    #[serde(default)]
    chain: Option<Vec<ChainStepDef>>,
    /// Suricata `byte_test`: read N bytes at an absolute offset and compare.
    #[serde(default)]
    byte_test: Option<ByteTestDef>,
    /// Suricata `isdataat` (absolute): assert data is/isn't present at an offset.
    #[serde(default)]
    isdataat: Option<IsDataAtSpec>,
    /// Balanced-pair span extraction (Lua `%b` / tag pairs) with a sub-matcher.
    #[serde(default)]
    balanced: Option<BalancedDef>,
    /// Shannon-entropy gate (bits/byte, 0–8): `{ "min": 7.2 }` and/or `{ "max": 8.0 }`.
    #[serde(default)]
    entropy: Option<EntropySpec>,
    /// `any` (default), `all`, `none`, or `count>=N`.
    #[serde(default)]
    quantify: Option<String>,
}

/// Balanced-pair extractor: carve the buffer into top-level `open`/`close` spans
/// and run the `match` sub-predicate over each span's content. `match` is a full
/// (nestable) predicate — its `buffer`/`quantify` are ignored. Caps default to
/// depth 64, 1024 spans, 1 MiB per span.
#[derive(Debug, Deserialize)]
struct BalancedDef {
    open: String,
    close: String,
    /// Include the delimiters in each span (default: content only).
    #[serde(default)]
    include_delims: bool,
    #[serde(default)]
    max_depth: Option<usize>,
    #[serde(default)]
    max_spans: Option<usize>,
    #[serde(default)]
    max_span_len: Option<usize>,
    /// Sub-matcher run over each extracted span (may itself be `balanced`).
    #[serde(rename = "match")]
    inner: Box<PredDef>,
}

/// One content-chain step: a literal (`content`) OR a `byte_jump` (exactly one).
#[derive(Debug, Deserialize)]
struct ChainStepDef {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    nocase: bool,
    #[serde(default)]
    offset: Option<usize>,
    #[serde(default)]
    depth: Option<usize>,
    #[serde(default)]
    distance: Option<i64>,
    #[serde(default)]
    within: Option<usize>,
    #[serde(default)]
    byte_jump: Option<ByteJumpDef>,
}

/// `byte_jump` chain step: read `bytes` at `offset` (relative to the cursor when
/// `relative`, else absolute), `* multiplier + post_offset`, round up to `align`,
/// then move the cursor (`from_beginning`/`from_end`, else past the read field).
#[derive(Debug, Deserialize)]
struct ByteJumpDef {
    bytes: usize,
    #[serde(default)]
    offset: i64,
    #[serde(default)]
    relative: bool,
    #[serde(default)]
    endian: Option<String>,
    #[serde(default = "default_multiplier")]
    multiplier: i64,
    #[serde(default)]
    post_offset: i64,
    #[serde(default)]
    align: Option<usize>,
    #[serde(default)]
    from_beginning: bool,
    #[serde(default)]
    from_end: bool,
}

fn default_multiplier() -> i64 {
    1
}

/// `byte_test` spec. `value` and `bitmask` accept a JSON number or a hex string
/// (`"0x0f"`). `op` is one of `< <= > >= = == != &`. `endian` is `big` (default)
/// or `little`. `negate` inverts the test.
#[derive(Debug, Deserialize)]
struct ByteTestDef {
    bytes: usize,
    op: String,
    value: serde_json::Value,
    #[serde(default)]
    offset: usize,
    #[serde(default)]
    endian: Option<String>,
    #[serde(default)]
    bitmask: Option<serde_json::Value>,
    #[serde(default)]
    negate: bool,
}

/// `entropy` spec: inclusive `min` and/or `max` bound in bits per byte (0.0–8.0);
/// at least one is required. e.g. `{ "min": 7.2 }` flags packed/encrypted data.
#[derive(Debug, Deserialize)]
struct EntropySpec {
    #[serde(default)]
    min: Option<f64>,
    #[serde(default)]
    max: Option<f64>,
}

/// `isdataat` spec: a bare offset (`100`) or `{ "offset": 100, "negate": true }`.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum IsDataAtSpec {
    Offset(usize),
    Obj {
        offset: usize,
        #[serde(default)]
        negate: bool,
    },
}

/// `xor` modifier spec: `true` (all keys 0x00-0xff), a single key, or `[lo, hi]`.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(untagged)]
enum XorSpec {
    All(bool),
    Key(u8),
    Range([u8; 2]),
}

fn xor_range(spec: Option<XorSpec>) -> Option<(u8, u8)> {
    match spec {
        None | Some(XorSpec::All(false)) => None,
        Some(XorSpec::All(true)) => Some((0, 255)),
        Some(XorSpec::Key(k)) => Some((k, k)),
        Some(XorSpec::Range([lo, hi])) => Some((lo, hi)),
    }
}

/// Parse a JSON ruleset into compiled rules with the default [`Config`].
///
/// Accepts either a bare top-level array of rule objects, or an object wrapper
/// `{ "$schema": "...", "rules": [ ... ] }` — the `$schema` key (for editor
/// validation against `schemas/rule.schema.json`) is accepted and ignored.
pub fn parse_ruleset(json: &str) -> Result<Vec<Rule>, DslError> {
    parse_ruleset_with(json, &Config::default())
}

/// Parse a JSON ruleset with an explicit [`Config`] (governs regex engine
/// defaults + per-engine knobs like the PCRE2 JIT stack size). Accepts the same
/// bare-array or `{ "$schema"?, "rules" }` wrapper forms as [`parse_ruleset`].
pub fn parse_ruleset_with(json: &str, config: &Config) -> Result<Vec<Rule>, DslError> {
    let (rules, scoring) = parse_bundle(json, config)?;
    if !scoring.is_empty() {
        return Err(DslError::Validate(
            "score_overrides requires RuleSet::from_json_with".into(),
        ));
    }
    Ok(rules)
}

pub(crate) fn parse_bundle(
    json: &str,
    config: &Config,
) -> Result<(Vec<Rule>, crate::scoring::Policy), DslError> {
    let value = match crate::strict_json::parse(json) {
        Ok(value) => value,
        Err(error) => {
            let legacy: serde_json::Value = serde_json::from_str(json)?;
            if legacy.get("score_overrides").is_some() || legacy.get("score_batch_mode").is_some() {
                return Err(error.into());
            }
            legacy
        }
    };
    let mut scoring = crate::scoring::Policy::default();

    if let Some(raw) = value.get("score_overrides") {
        scoring = crate::scoring::Policy::compile(raw.clone()).map_err(DslError::Validate)?;
    }
    if let Some(mode) = value.get("score_batch_mode") {
        scoring.require_all = match mode.as_str() {
            Some("independent") => false,
            Some("require_all") if !scoring.is_empty() => true,
            _ => {
                return Err(DslError::Validate(
                    "invalid score_batch_mode or missing overrides".into(),
                ))
            }
        };
    }
    let defs: Vec<RuleDef> = deserialize_value(value)?;
    let rules = defs
        .into_iter()
        .map(|d| compile_rule(d, config))
        .collect::<Result<_, _>>()?;
    Ok((rules, scoring))
}

pub(crate) fn deserialize_ruleset<T: serde::de::DeserializeOwned>(
    json: &str,
) -> Result<Vec<T>, DslError> {
    deserialize_value(serde_json::from_str(json)?)
}

fn deserialize_value<T: serde::de::DeserializeOwned>(
    value: serde_json::Value,
) -> Result<Vec<T>, DslError> {
    let rules = match value {
        serde_json::Value::Array(_) => value,
        serde_json::Value::Object(mut map) => map.remove("rules").ok_or_else(|| {
            DslError::Validate(
                "ruleset object must have a \"rules\" array (or be a bare array)".into(),
            )
        })?,
        _ => {
            return Err(DslError::Validate(
                "ruleset must be a JSON array of rules or an object with a \"rules\" array".into(),
            ))
        }
    };
    Ok(serde_json::from_value(rules)?)
}

fn compile_rule(def: RuleDef, config: &Config) -> Result<Rule, DslError> {
    let mut predicates = Vec::with_capacity(def.strings.len());
    for (name, pd) in def.strings {
        let selector = selector_for(&pd);
        let matcher = build_matcher(&name, &pd, config)?;
        let quant = parse_quant(pd.quantify.as_deref())
            .map_err(|e| DslError::Predicate(name.clone(), e))?;
        predicates.push(Predicate {
            name,
            selector,
            matcher,
            quant,
        });
    }

    let condition = parse_condition(&def.condition)?;
    let enrich = match def.enrich {
        None => None,
        Some(e) => {
            if e.tool.is_empty() || e.as_buffer.is_empty() {
                return Err(DslError::Validate(format!(
                    "rule '{}': enrich requires non-empty tool/input/as",
                    def.id
                )));
            }
            let input = e
                .input
                .into_spec()
                .map_err(|m| DslError::Validate(format!("rule '{}': {m}", def.id)))?;
            let gate = predicates
                .iter()
                .find(|p| p.name == e.when)
                .ok_or_else(|| {
                    DslError::Validate(format!(
                        "rule '{}': enrich.when '{}' is not a predicate name",
                        def.id, e.when
                    ))
                })?;
            // The gate must be a cheap, document-level predicate. A `cap:` derived
            // buffer (a Stage-2 regex capture) does not exist when the gate is
            // evaluated, so such a gate could never fire — reject it.
            if let Selector::Name(n) | Selector::Path(n) = &gate.selector {
                if n.starts_with("cap:") {
                    return Err(DslError::Validate(format!(
                        "rule '{}': enrich.when '{}' gates on a cap: derived buffer \
                         (absent when the gate is evaluated)",
                        def.id, e.when
                    )));
                }
            }
            // A `cap:<name>` input must be a capture the gate predicate actually
            // produces (else there is nothing to feed the tool).
            if let InputSpec::Capture(name) = &input {
                if !gate.matcher.produced_captures().iter().any(|c| c == name) {
                    return Err(DslError::Validate(format!(
                        "rule '{}': enrich.input 'cap:{name}' is not a capture produced by \
                         the when gate '{}'",
                        def.id, e.when
                    )));
                }
            }
            // `as` collisions silently suppress enrichment (the output buffer would
            // already be "present"): forbid `as == input` and a `cap:`-named `as`.
            if input.buffer_name() == Some(e.as_buffer.as_str()) {
                return Err(DslError::Validate(format!(
                    "rule '{}': enrich.as ('{}') must differ from enrich.input",
                    def.id, e.as_buffer
                )));
            }
            if e.as_buffer.starts_with("cap:") {
                return Err(DslError::Validate(format!(
                    "rule '{}': enrich.as ('{}') must not be a cap: derived buffer name",
                    def.id, e.as_buffer
                )));
            }
            let contract = match e.contract.as_deref() {
                None | Some("bytes") => Contract::Bytes,
                Some("json") => Contract::Json,
                Some(other) => {
                    return Err(DslError::Validate(format!(
                    "rule '{}': unsupported enrich.contract '{}' (expected \"bytes\" or \"json\")",
                    def.id, other
                )))
                }
            };
            // Extra labeled inputs sent alongside the primary (e.g. a screenshot
            // with the decoded URL). Each is resolved like the primary input; a
            // `cap:` context input must likewise be a capture the gate produces.
            let mut context = Vec::with_capacity(e.context.len());
            for c in e.context {
                if c.label.is_empty() {
                    return Err(DslError::Validate(format!(
                        "rule '{}': enrich.context label must be non-empty",
                        def.id
                    )));
                }
                let cin = c
                    .input
                    .into_spec()
                    .map_err(|m| DslError::Validate(format!("rule '{}': context {m}", def.id)))?;
                if let InputSpec::Capture(name) = &cin {
                    if !gate.matcher.produced_captures().iter().any(|c| c == name) {
                        return Err(DslError::Validate(format!(
                            "rule '{}': enrich.context 'cap:{name}' is not a capture produced \
                             by the when gate '{}'",
                            def.id, e.when
                        )));
                    }
                }
                context.push(crate::rule::ContextInput {
                    label: c.label,
                    input: cin,
                });
            }
            // Declarative agentic tools: each binds to an enrich tool-id the host
            // broker runs locally on a model call. `parameters` defaults to an empty
            // object schema; `run.contract` defaults to bytes (like the primary).
            let parse_contract = |c: Option<&str>, what: &str| match c {
                None | Some("bytes") => Ok(Contract::Bytes),
                Some("json") => Ok(Contract::Json),
                Some(other) => Err(DslError::Validate(format!(
                    "rule '{}': unsupported {what} '{}' (expected \"bytes\" or \"json\")",
                    def.id, other
                ))),
            };
            let mut tools = Vec::with_capacity(e.tools.len());
            for t in e.tools {
                if t.name.is_empty() || t.run.tool.is_empty() {
                    return Err(DslError::Validate(format!(
                        "rule '{}': enrich.tools entry needs non-empty name + run.tool",
                        def.id
                    )));
                }
                let run_input =
                    match t.run.input {
                        None => None,
                        Some(i) => Some(i.into_spec().map_err(|m| {
                            DslError::Validate(format!("rule '{}': tool {m}", def.id))
                        })?),
                    };
                tools.push(crate::rule::ToolDef {
                    name: t.name,
                    description: t.description,
                    parameters: t
                        .parameters
                        .unwrap_or_else(|| serde_json::json!({"type": "object", "properties": {}})),
                    run_tool: t.run.tool,
                    run_input,
                    run_contract: parse_contract(t.run.contract.as_deref(), "tool run.contract")?,
                });
            }
            // Multi-output projections: extra buffers carved from the JSON envelope
            // in the SAME callout. Requires the primary contract to be json (you
            // cannot path-select out of raw bytes).
            if !e.outputs.is_empty() && contract != Contract::Json {
                return Err(DslError::Validate(format!(
                    "rule '{}': enrich.outputs requires contract \"json\" (the envelope is path-selected)",
                    def.id
                )));
            }
            let mut outputs = Vec::with_capacity(e.outputs.len());
            for o in e.outputs {
                if o.as_buffer.is_empty() || o.path.is_empty() {
                    return Err(DslError::Validate(format!(
                        "rule '{}': enrich.outputs entry needs non-empty as + path",
                        def.id
                    )));
                }
                if o.as_buffer == e.as_buffer {
                    return Err(DslError::Validate(format!(
                        "rule '{}': enrich.outputs.as ('{}') must differ from the primary enrich.as",
                        def.id, o.as_buffer
                    )));
                }
                let decode = match o.decode.as_deref() {
                    None | Some("none") => crate::rule::Decode::None,
                    Some("base64") => crate::rule::Decode::Base64,
                    Some(other) => {
                        return Err(DslError::Validate(format!(
                            "rule '{}': unsupported enrich.outputs.decode '{}' (expected \"none\" or \"base64\")",
                            def.id, other
                        )))
                    }
                };
                outputs.push(crate::rule::OutputProjection {
                    as_buffer: o.as_buffer,
                    path: o.path,
                    decode,
                });
            }
            Some(Enrichment {
                when: e.when,
                tool: e.tool,
                input,
                as_buffer: e.as_buffer,
                contract,
                context,
                tools,
                outputs,
            })
        }
    };
    let rule = Rule {
        id: def.id,
        name: def.name,
        category: def.category,
        severity: def.severity,
        confidence: def.confidence,
        predicates,
        condition,
        iterate: def.iterate,
        same: def
            .same
            .into_iter()
            .map(|s| SameGroup {
                name: s.name,
                container: s.container,
                of: s.of,
            })
            .collect(),
        enrich,
        scope: def
            .scope
            .map(ScopeDef::into_scope)
            .transpose()
            .map_err(DslError::Validate)?,
        key: def.key.iter().map(KeyDef::to_selector).collect(),
        ts: def.ts.as_ref().map(KeyDef::to_selector),
        state: {
            let mut ops = Vec::new();
            if let Some(s) = def.state {
                if let Some(set) = s.set {
                    ops.extend(set.into_vec().into_iter().map(StateOp::Set));
                }
                if let Some(unset) = s.unset {
                    ops.extend(unset.into_vec().into_iter().map(StateOp::Unset));
                }
            }
            ops
        },
        extract: def
            .extract
            .into_iter()
            .map(|(name, expr)| {
                parse_int_expr_str(&expr)
                    .map(|e| (name.clone(), e))
                    .map_err(|err| DslError::Validate(format!("extract '{name}': {err}")))
            })
            .collect::<Result<Vec<_>, _>>()?,
        meta: def
            .meta
            .into_iter()
            .filter_map(|(k, v)| meta_value(v).map(|mv| (k, mv)))
            .collect(),
        silent: def.silent,
    };
    rule.validate().map_err(DslError::Validate)?;
    Ok(rule)
}

/// Convert a JSON metadata value to a [`MetaValue`] (string/int/bool); other JSON
/// types (arrays, objects, null, floats) are dropped.
fn meta_value(v: serde_json::Value) -> Option<crate::rule::MetaValue> {
    use crate::rule::MetaValue;
    match v {
        serde_json::Value::String(s) => Some(MetaValue::Str(s)),
        serde_json::Value::Bool(b) => Some(MetaValue::Bool(b)),
        serde_json::Value::Number(n) => n.as_i64().map(MetaValue::Int),
        _ => None,
    }
}

fn selector_for(pd: &PredDef) -> Selector {
    if let Some(p) = &pd.path {
        Selector::Path(p.clone())
    } else {
        match pd.buffer.as_deref() {
            // `*` / `any` (and an absent `buffer`) all mean the catch-all selector
            // — every node, any depth. They are reserved spellings: a buffer
            // literally named `any`/`*` is unreachable by name (target it with
            // `path` instead). Quantification (how many of the selected nodes must
            // match) is the separate `quantify` field, not this.
            Some("*") | Some("any") | None => Selector::Any,
            Some(b) => Selector::Name(b.to_string()),
        }
    }
}

/// Build the single [`Matcher`] a predicate declares, enforcing that exactly one
/// matcher kind is set. Borrows `pd` so it can recurse (a `balanced` predicate's
/// inner `match` is itself a `PredDef`, ignoring its `buffer`/`quantify`).
fn build_matcher(name: &str, pd: &PredDef, config: &Config) -> Result<Matcher, DslError> {
    let mut matcher: Option<Matcher> = None;
    let mut set_count = 0usize;
    let perr = |e: String| DslError::Predicate(name.to_string(), e);

    if let Some(c) = &pd.content {
        set_count += 1;
        // A custom alphabet implies base64; validate it is exactly 64 distinct bytes.
        let base64_alphabet = match &pd.base64_alphabet {
            Some(a) => {
                let bytes = a.as_bytes();
                if bytes.len() != 64 {
                    return Err(perr(format!(
                        "base64_alphabet must be exactly 64 bytes, got {}",
                        bytes.len()
                    )));
                }
                let mut arr = [0u8; 64];
                arr.copy_from_slice(bytes);
                Some(arr)
            }
            None => None,
        };
        let mods = ContentMods {
            nocase: pd.nocase,
            ascii: pd.ascii,
            wide: pd.wide,
            xor: xor_range(pd.xor),
            base64: pd.base64 || (base64_alphabet.is_some() && !pd.base64wide),
            base64wide: pd.base64wide,
            base64_alphabet,
            fullword: pd.fullword,
        };
        matcher = Some(Matcher::content_modified(c.as_bytes(), &mods));
    }
    if let Some(r) = &pd.re {
        set_count += 1;
        let pref =
            parse_regex_pref(pd.engine.as_deref(), config.regex.default_pref).map_err(perr)?;
        let mut pcre2 = config.regex.pcre2;
        if let Some(sz) = pd.jit_stack_size {
            pcre2.jit_stack_size = Some(sz);
        }
        // `wide` rewrites the pattern to match the UTF-16LE form and forces a
        // byte-exact engine (linear or pcre2, never fancy); `ascii wide` matches EITHER
        // form, like YARA. (Inline flags — `(?i)`/`(?s)`/`(?m)` — flow through the
        // pipeline unchanged, including under `wide`.)
        let (mut pattern, byte_exact) = if pd.wide {
            if matches!(pref, RegexPref::Fancy) {
                return Err(perr(
                    "`wide` is byte-exact and cannot use the fancy engine; use \
                     \"linear\" or \"pcre2\""
                        .to_string(),
                ));
            }
            let widened = crate::widen::widen_ast(r).map_err(perr)?;
            let p = if pd.ascii {
                format!("(?:{r})|(?:{widened})")
            } else {
                widened
            };
            (p, true)
        } else {
            (r.clone(), false)
        };
        // `reflags` => inline flags over the whole pattern, e.g. "is" -> `(?is:…)`.
        if let Some(flags) = &pd.reflags {
            if flags.is_empty()
                || !flags
                    .bytes()
                    .all(|c| matches!(c, b'i' | b'm' | b's' | b'x'))
            {
                return Err(perr(format!(
                    "reflags {flags:?} must be a non-empty subset of `imsx`"
                )));
            }
            pattern = format!("(?{flags}:{pattern})");
        }
        // `nocase` => case-insensitive over the whole pattern (YARA semantics; wrapped
        // after widening, like the importer).
        if pd.nocase {
            pattern = format!("(?i:{pattern})");
        }
        matcher = Some(
            Matcher::regex_full(&pattern, pref, pcre2, pd.fullword, byte_exact).map_err(perr)?,
        );
    }
    if let Some(h) = &pd.hex {
        set_count += 1;
        matcher = Some(Matcher::hex(h).map_err(perr)?);
    }
    if pd.exists == Some(true) {
        set_count += 1;
        matcher = Some(Matcher::exists());
    }
    if let Some(href) = &pd.hamming {
        set_count += 1;
        let max = pd.max_distance.unwrap_or(10);
        let m = match pd.binbits {
            Some(bb) => Matcher::hamming_flat(href, max, bb),
            None => Matcher::hamming(href, max),
        }
        .map_err(perr)?;
        matcher = Some(m);
    }
    if let Some(sig) = &pd.minhash {
        set_count += 1;
        let sim = pd.min_similarity.unwrap_or(0.7);
        matcher = Some(Matcher::minhash(sig, sim).map_err(perr)?);
    }
    if let Some(h) = &pd.tlsh {
        set_count += 1;
        let max = pd.max_distance.unwrap_or(70);
        matcher = Some(Matcher::tlsh(h, max).map_err(perr)?);
    }
    if let Some(chain) = &pd.chain {
        set_count += 1;
        let mut steps = Vec::with_capacity(chain.len());
        for s in chain {
            steps.push(build_chain_step(name, s)?);
        }
        matcher = Some(Matcher::content_chain(steps));
    }
    if let Some(bt) = &pd.byte_test {
        set_count += 1;
        let op = parse_byte_op(&bt.op).map_err(perr)?;
        let endian = parse_endian(bt.endian.as_deref()).map_err(perr)?;
        let value = parse_u64_field(name, "value", &bt.value)?;
        let bitmask = match &bt.bitmask {
            Some(v) => Some(parse_u64_field(name, "bitmask", v)?),
            None => None,
        };
        if bt.bytes == 0 || bt.bytes > 8 {
            return Err(perr(format!(
                "byte_test bytes must be 1..=8, got {}",
                bt.bytes
            )));
        }
        matcher = Some(Matcher::byte_test(
            bt.bytes, op, value, bt.offset, endian, bitmask, bt.negate,
        ));
    }
    if let Some(spec) = &pd.isdataat {
        set_count += 1;
        let (offset, negate) = match spec {
            IsDataAtSpec::Offset(o) => (*o, false),
            IsDataAtSpec::Obj { offset, negate } => (*offset, *negate),
        };
        matcher = Some(Matcher::is_data_at(offset, negate));
    }
    if let Some(bd) = &pd.balanced {
        set_count += 1;
        if bd.open.is_empty() || bd.close.is_empty() {
            return Err(perr("balanced needs non-empty 'open' and 'close'".into()));
        }
        let inner = build_matcher(name, &bd.inner, config)?;
        matcher = Some(Matcher::balanced(
            bd.open.as_bytes(),
            bd.close.as_bytes(),
            bd.include_delims,
            bd.max_depth.unwrap_or(64),
            bd.max_spans.unwrap_or(1024),
            bd.max_span_len.unwrap_or(1 << 20),
            inner,
        ));
    }
    for (op, val) in [
        (CmpOp::Eq, &pd.eq),
        (CmpOp::Ne, &pd.ne),
        (CmpOp::Gt, &pd.gt),
        (CmpOp::Ge, &pd.ge),
        (CmpOp::Lt, &pd.lt),
        (CmpOp::Le, &pd.le),
    ] {
        if let Some(v) = val {
            set_count += 1;
            matcher = Some(Matcher::compare(op, json_to_cmpval(name, v.clone())?));
        }
    }
    if let Some(items) = &pd.in_set {
        set_count += 1;
        let values = items
            .iter()
            .map(|v| json_to_cmpval(name, v.clone()))
            .collect::<Result<Vec<_>, _>>()?;
        matcher = Some(Matcher::in_set(values));
    }
    if let Some(es) = &pd.entropy {
        set_count += 1;
        if es.min.is_none() && es.max.is_none() {
            return Err(perr("entropy needs at least one of 'min' / 'max'".into()));
        }
        let min = es.min.unwrap_or(0.0);
        let max = es.max.unwrap_or(8.0);
        if !(0.0..=8.0).contains(&min) || !(0.0..=8.0).contains(&max) || min > max {
            return Err(perr(format!(
                "entropy bounds must be within 0..=8 with min<=max (got min={min}, max={max})"
            )));
        }
        matcher = Some(Matcher::entropy(min, max));
    }
    match (set_count, matcher) {
        (1, Some(m)) => Ok(m),
        (0, _) => Err(perr(
            "needs a matcher: content / re / hex / exists / chain / hamming / minhash / \
             tlsh / byte_test / isdataat / balanced / entropy / in / eq|ne|gt|ge|lt|le"
                .into(),
        )),
        _ => Err(perr("multiple matchers specified — pick one".into())),
    }
}

/// Build one content-chain step, enforcing exactly one of `content`/`byte_jump`.
fn build_chain_step(name: &str, s: &ChainStepDef) -> Result<ChainStep, DslError> {
    let perr = |e: String| DslError::Predicate(name.to_string(), e);
    match (&s.content, &s.byte_jump) {
        (Some(c), None) => Ok(ChainStep::Content(ContentStep {
            needle: c.as_bytes().to_vec(),
            nocase: s.nocase,
            offset: s.offset,
            depth: s.depth,
            distance: s.distance,
            within: s.within,
        })),
        (None, Some(bj)) => {
            if bj.bytes == 0 || bj.bytes > 8 {
                return Err(perr(format!(
                    "chain byte_jump bytes must be 1..=8, got {}",
                    bj.bytes
                )));
            }
            if bj.from_beginning && bj.from_end {
                return Err(perr(
                    "chain byte_jump: from_beginning and from_end are mutually exclusive".into(),
                ));
            }
            let endian = parse_endian(bj.endian.as_deref()).map_err(perr)?;
            let from = if bj.from_beginning {
                JumpFrom::Beginning
            } else if bj.from_end {
                JumpFrom::End
            } else {
                JumpFrom::Field
            };
            Ok(ChainStep::ByteJump(ByteJump {
                num_bytes: bj.bytes,
                offset: bj.offset,
                relative: bj.relative,
                endian,
                multiplier: bj.multiplier,
                post_offset: bj.post_offset,
                align: bj.align.unwrap_or(0),
                from,
            }))
        }
        (Some(_), Some(_)) => Err(perr(
            "chain step has both content and byte_jump — pick one".into(),
        )),
        (None, None) => Err(perr("chain step needs content or byte_jump".into())),
    }
}

fn parse_quant(s: Option<&str>) -> Result<Quant, String> {
    match s {
        None | Some("any") => Ok(Quant::Any),
        Some("all") => Ok(Quant::All),
        Some("none") => Ok(Quant::None),
        Some(other) => {
            // `count>=N`
            if let Some(rest) = other.strip_prefix("count>=") {
                rest.trim()
                    .parse::<usize>()
                    .map(Quant::AtLeast)
                    .map_err(|_| format!("bad count quantifier '{other}'"))
            } else {
                Err(format!("unknown quantifier '{other}'"))
            }
        }
    }
}

fn parse_regex_pref(s: Option<&str>, default: RegexPref) -> Result<RegexPref, String> {
    match s {
        None => Ok(default),
        Some("auto") => Ok(RegexPref::Auto),
        Some("linear") => Ok(RegexPref::Linear),
        Some("fancy") => Ok(RegexPref::Fancy),
        Some("pcre2") | Some("pcre") => Ok(RegexPref::Pcre),
        Some(other) => Err(format!(
            "unknown regex engine '{other}' (use auto/linear/fancy/pcre2)"
        )),
    }
}

fn parse_byte_op(s: &str) -> Result<ByteOp, String> {
    match s.trim() {
        "<" => Ok(ByteOp::Lt),
        "<=" => Ok(ByteOp::Le),
        ">" => Ok(ByteOp::Gt),
        ">=" => Ok(ByteOp::Ge),
        "=" | "==" => Ok(ByteOp::Eq),
        "!=" => Ok(ByteOp::Ne),
        "&" => Ok(ByteOp::BitAnd),
        other => Err(format!(
            "unknown byte_test op '{other}' (use < <= > >= = == != &)"
        )),
    }
}

fn parse_endian(s: Option<&str>) -> Result<Endian, String> {
    match s {
        None | Some("big") | Some("be") => Ok(Endian::Big),
        Some("little") | Some("le") => Ok(Endian::Little),
        Some(other) => Err(format!("unknown endian '{other}' (use big/little)")),
    }
}

/// Parse a `u64` from a JSON number or a decimal/hex (`0x..`) string — Suricata
/// rules commonly express byte_test values and bitmasks in hex.
fn parse_u64_field(name: &str, field: &str, v: &serde_json::Value) -> Result<u64, DslError> {
    let err = |msg: String| DslError::Predicate(name.to_string(), msg);
    match v {
        serde_json::Value::Number(n) => n
            .as_u64()
            .ok_or_else(|| err(format!("{field} must be a non-negative integer, got {n}"))),
        serde_json::Value::String(s) => {
            let s = s.trim();
            let parsed = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                Some(hex) => u64::from_str_radix(hex, 16),
                None => s.parse::<u64>(),
            };
            parsed.map_err(|_| err(format!("{field} is not a valid integer: {s:?}")))
        }
        other => Err(err(format!(
            "{field} must be a number or hex string, got {other}"
        ))),
    }
}

fn json_to_cmpval(name: &str, v: serde_json::Value) -> Result<CmpVal, DslError> {
    match v {
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(CmpVal::Int(i))
            } else {
                Ok(CmpVal::Float(n.as_f64().unwrap_or(0.0)))
            }
        }
        serde_json::Value::String(s) => Ok(CmpVal::Str(s)),
        serde_json::Value::Bool(b) => Ok(CmpVal::Bool(b)),
        other => Err(DslError::Predicate(
            name.to_string(),
            format!("comparison value must be a number, string, or bool, got {other}"),
        )),
    }
}

// ---- condition expression parser ------------------------------------------
//
// Grammar (lowest to highest precedence):
//   or   := and ( "or"  and )*
//   and  := not ( "and" not )*
//   not  := "not" not | primary
//   prim := IDENT | IDENT "at" INT | IDENT "in" "(" INT ".." INT ")"
//         | "#" IDENT CMP INT | "@" IDENT IDX? CMP INT | "!" IDENT IDX? CMP INT
//         | INT "of" "(" or ( "," or )* ")" | "(" or ")"
//   IDX  := "[" INT "]"        CMP := ">" | ">=" | "<" | "<=" | "==" | "=" | "!="
// `and`/`or`/`not`/`of`/`at`/`in` are keywords (case-insensitive); identifiers are
// case-sensitive predicate names. `N of (a, b, c)` is satisfied when at least N of
// its members are true (N=1 is OR, N=len is AND). YARA-style: `#a <op> N` =
// occurrence count; `@a[i] <op> N` = i-th match offset; `!a[i] <op> N` = i-th match
// length (`@a`/`!a` default to index 1); `a at N` = a match starts at offset N;
// `a in (lo..hi)` = a match starts within the inclusive byte range.

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    And,
    Or,
    Not,
    Of,
    Comma,
    Int(usize),
    LParen,
    RParen,
    Ident(String),
    /// `#` — prefixes a predicate name in a `#a <op> N` occurrence count.
    Hash,
    /// `@` — prefixes a predicate name in a `@a[i] <op> N` match-offset term.
    At,
    /// `!` (not followed by `=`) — prefixes a `!a[i] <op> N` match-length term.
    Bang,
    /// The `at` keyword in `a at N` (string at an absolute offset).
    AtKw,
    /// The `in` keyword in `a in (lo..hi)` (string within a byte range).
    InKw,
    /// `..` — the range separator in `(lo..hi)`.
    DotDot,
    LBracket,
    RBracket,
    /// A comparison operator (`> >= < <= == = !=`).
    Cmp(CmpOp),
    /// Arithmetic / bitwise operators in a numeric (`uintN(...)`) comparison:
    /// `+ - *`, `\` (integer division), `%`, bitwise `& | ^ ~`, shifts `<< >>`.
    Plus,
    Minus,
    Star,
    Backslash,
    Percent,
    Amp,
    Pipe,
    Caret,
    Tilde,
    Shl,
    Shr,
    /// `:` — separates a `for` header from its body.
    Colon,
    /// `$` — the current string of an enclosing `for ... of` loop.
    Dollar,
}

/// Lower a numeric comparison to the most specific condition: a literal-index
/// `@a[i]`/`!a[i]`/`#a` compared to a non-negative literal becomes the
/// prefilterable [`Condition::Offset`]/[`Length`](Condition::Length)/[`Count`](Condition::Count)
/// (so candidacy can anchor on the predicate); anything else (computed offsets,
/// arithmetic, expr-vs-expr) stays a [`Condition::NumCmp`].
fn specialize_num(lhs: IntExpr, op: CmpOp, rhs: IntExpr) -> Condition {
    if let IntExpr::Const(v) = rhs {
        if v >= 0 {
            match &lhs {
                IntExpr::Offset { pred, index } => {
                    if let IntExpr::Const(i) = index.as_ref() {
                        if *i >= 1 {
                            return Condition::Offset {
                                pred: pred.clone(),
                                index: *i as usize,
                                op,
                                value: v as u64,
                            };
                        }
                    }
                }
                IntExpr::Length { pred, index } => {
                    if let IntExpr::Const(i) = index.as_ref() {
                        if *i >= 1 {
                            return Condition::Length {
                                pred: pred.clone(),
                                index: *i as usize,
                                op,
                                value: v as u64,
                            };
                        }
                    }
                }
                IntExpr::Count(pred) => {
                    return Condition::Count {
                        pred: pred.clone(),
                        op,
                        value: v as u64,
                    };
                }
                _ => {}
            }
        }
    }
    Condition::NumCmp { lhs, op, rhs }
}

/// Byte width + big-endianness for a `uintN`/`uintNbe` accessor (unsigned reads).
fn uint_spec(name: &str) -> Option<(u8, bool, bool)> {
    // (width, big-endian, signed)
    match name {
        "uint8" | "uint8be" => Some((1, false, false)),
        "uint16" => Some((2, false, false)),
        "uint16be" => Some((2, true, false)),
        "uint32" => Some((4, false, false)),
        "uint32be" => Some((4, true, false)),
        "uint64" => Some((8, false, false)),
        "uint64be" => Some((8, true, false)),
        "int8" | "int8be" => Some((1, false, true)),
        "int16" => Some((2, false, true)),
        "int16be" => Some((2, true, true)),
        "int32" => Some((4, false, true)),
        "int32be" => Some((4, true, true)),
        "int64" => Some((8, false, true)),
        "int64be" => Some((8, true, true)),
        _ => None,
    }
}

fn tokenize(s: &str) -> Result<Vec<Tok>, DslError> {
    let mut toks = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if c.is_ascii_whitespace() {
            i += 1;
        } else if c == b'(' {
            toks.push(Tok::LParen);
            i += 1;
        } else if c == b')' {
            toks.push(Tok::RParen);
            i += 1;
        } else if c == b',' {
            toks.push(Tok::Comma);
            i += 1;
        } else if c == b'#' {
            toks.push(Tok::Hash);
            i += 1;
        } else if c == b'@' {
            toks.push(Tok::At);
            i += 1;
        } else if c == b'[' {
            toks.push(Tok::LBracket);
            i += 1;
        } else if c == b']' {
            toks.push(Tok::RBracket);
            i += 1;
        } else if c == b'+' {
            toks.push(Tok::Plus);
            i += 1;
        } else if c == b'-' {
            toks.push(Tok::Minus);
            i += 1;
        } else if c == b'*' {
            toks.push(Tok::Star);
            i += 1;
        } else if c == b'\\' {
            toks.push(Tok::Backslash);
            i += 1;
        } else if c == b'%' {
            toks.push(Tok::Percent);
            i += 1;
        } else if c == b'&' {
            toks.push(Tok::Amp);
            i += 1;
        } else if c == b'|' {
            toks.push(Tok::Pipe);
            i += 1;
        } else if c == b'^' {
            toks.push(Tok::Caret);
            i += 1;
        } else if c == b'~' {
            toks.push(Tok::Tilde);
            i += 1;
        } else if c == b':' {
            toks.push(Tok::Colon);
            i += 1;
        } else if c == b'$' {
            toks.push(Tok::Dollar);
            i += 1;
        } else if c == b'.' {
            if bytes.get(i + 1) == Some(&b'.') {
                toks.push(Tok::DotDot);
                i += 2;
            } else {
                return Err(DslError::Condition("unexpected '.' in condition".into()));
            }
        } else if c == b'>' {
            // `>>` (shift) must be checked before `>`/`>=`.
            if bytes.get(i + 1) == Some(&b'>') {
                toks.push(Tok::Shr);
                i += 2;
            } else {
                let ge = bytes.get(i + 1) == Some(&b'=');
                toks.push(Tok::Cmp(if ge { CmpOp::Ge } else { CmpOp::Gt }));
                i += if ge { 2 } else { 1 };
            }
        } else if c == b'<' {
            // `<<` (shift) must be checked before `<`/`<=`.
            if bytes.get(i + 1) == Some(&b'<') {
                toks.push(Tok::Shl);
                i += 2;
            } else {
                let le = bytes.get(i + 1) == Some(&b'=');
                toks.push(Tok::Cmp(if le { CmpOp::Le } else { CmpOp::Lt }));
                i += if le { 2 } else { 1 };
            }
        } else if c == b'=' {
            // `=` or `==` both mean equality.
            let eq = bytes.get(i + 1) == Some(&b'=');
            toks.push(Tok::Cmp(CmpOp::Eq));
            i += if eq { 2 } else { 1 };
        } else if c == b'!' {
            if bytes.get(i + 1) == Some(&b'=') {
                toks.push(Tok::Cmp(CmpOp::Ne));
                i += 2;
            } else {
                // `!a[i]` match length.
                toks.push(Tok::Bang);
                i += 1;
            }
        } else if c == b'_' || c.is_ascii_alphanumeric() {
            let start = i;
            while i < bytes.len() && (bytes[i] == b'_' || bytes[i].is_ascii_alphanumeric()) {
                i += 1;
            }
            let word = &s[start..i];
            if word.eq_ignore_ascii_case("and") {
                toks.push(Tok::And);
            } else if word.eq_ignore_ascii_case("or") {
                toks.push(Tok::Or);
            } else if word.eq_ignore_ascii_case("not") {
                toks.push(Tok::Not);
            } else if word.eq_ignore_ascii_case("of") {
                toks.push(Tok::Of);
            } else if word.eq_ignore_ascii_case("at") {
                toks.push(Tok::AtKw);
            } else if word.eq_ignore_ascii_case("in") {
                toks.push(Tok::InKw);
            } else if let Some(hex) = word.strip_prefix("0x").or_else(|| word.strip_prefix("0X")) {
                // A hex integer literal (e.g. `0x5a4d` in a `uintN(...)` comparison).
                let n = usize::from_str_radix(hex, 16)
                    .map_err(|_| DslError::Condition(format!("bad hex literal '{word}'")))?;
                toks.push(Tok::Int(n));
            } else if word.bytes().all(|b| b.is_ascii_digit()) {
                // A bare decimal integer (for `N of (...)`, indices, numeric values).
                let n = word
                    .parse::<usize>()
                    .map_err(|_| DslError::Condition(format!("bad count '{word}'")))?;
                toks.push(Tok::Int(n));
            } else {
                toks.push(Tok::Ident(word.to_string()));
            }
        } else {
            return Err(DslError::Condition(format!(
                "unexpected character '{}' in condition",
                c as char
            )));
        }
    }
    Ok(toks)
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
    /// Current recursion depth — bounded by [`MAX_COND_DEPTH`] so a deeply nested
    /// condition (parens / `not` / unary `-` / nested `uintN`) errors instead of
    /// overflowing the stack on hostile or malformed input.
    depth: usize,
}

/// Maximum condition nesting depth before the parser rejects the input. Far beyond
/// any hand-written rule (real conditions nest a handful deep), yet low enough that
/// the worst-case recursion fits comfortably on a small (≤1 MiB) thread stack —
/// recursive-descent frames here are fat, so this is deliberately conservative.
const MAX_COND_DEPTH: usize = 64;

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn eat(&mut self, t: &Tok) -> bool {
        if self.peek() == Some(t) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn parse_or(&mut self) -> Result<Condition, DslError> {
        let mut items = vec![self.parse_and()?];
        while self.eat(&Tok::Or) {
            items.push(self.parse_and()?);
        }
        Ok(if items.len() == 1 {
            items.pop().unwrap()
        } else {
            Condition::Or(items)
        })
    }

    fn parse_and(&mut self) -> Result<Condition, DslError> {
        let mut items = vec![self.parse_not()?];
        while self.eat(&Tok::And) {
            items.push(self.parse_not()?);
        }
        Ok(if items.len() == 1 {
            items.pop().unwrap()
        } else {
            Condition::And(items)
        })
    }

    /// Enter one recursion level, erroring if the nesting cap is exceeded.
    fn descend(&mut self) -> Result<(), DslError> {
        self.depth += 1;
        if self.depth > MAX_COND_DEPTH {
            self.depth -= 1;
            return Err(DslError::Condition(format!(
                "condition nested too deeply (> {MAX_COND_DEPTH})"
            )));
        }
        Ok(())
    }

    fn parse_not(&mut self) -> Result<Condition, DslError> {
        // Boolean-side recursion root (parens / `not` / `for` all flow through here).
        self.descend()?;
        let r = if self.eat(&Tok::Not) {
            self.parse_not().map(|c| Condition::Not(Box::new(c)))
        } else {
            self.parse_primary()
        };
        self.depth -= 1;
        r
    }

    fn expect_ident(&mut self, ctx: &str) -> Result<String, DslError> {
        match self.peek().cloned() {
            Some(Tok::Ident(n)) => {
                self.pos += 1;
                Ok(n)
            }
            other => Err(DslError::Condition(format!(
                "expected a predicate name {ctx}, got {other:?}"
            ))),
        }
    }

    fn expect_cmp(&mut self, ctx: &str) -> Result<CmpOp, DslError> {
        match self.peek().cloned() {
            Some(Tok::Cmp(op)) => {
                self.pos += 1;
                Ok(op)
            }
            other => Err(DslError::Condition(format!(
                "expected a comparison (> >= < <= == !=) {ctx}, got {other:?}"
            ))),
        }
    }

    fn expect_int(&mut self, ctx: &str) -> Result<u64, DslError> {
        match self.peek().cloned() {
            Some(Tok::Int(n)) => {
                self.pos += 1;
                Ok(n as u64)
            }
            other => Err(DslError::Condition(format!(
                "expected an integer {ctx}, got {other:?}"
            ))),
        }
    }

    /// Optional `[ <int-expr> ]` index (e.g. `@a[i + 1]`); defaults to `1`.
    fn opt_index_expr(&mut self) -> Result<IntExpr, DslError> {
        if !self.eat(&Tok::LBracket) {
            return Ok(IntExpr::Const(1));
        }
        let e = self.parse_int_expr()?;
        if !self.eat(&Tok::RBracket) {
            return Err(DslError::Condition("missing ']' in index".into()));
        }
        if matches!(e, IntExpr::Const(0)) {
            return Err(DslError::Condition(
                "match index is 1-based; [0] is invalid".into(),
            ));
        }
        Ok(e)
    }

    /// Integer expression — additive (`+`/`-`), lowest precedence.
    /// Entry point for a numeric expression. Precedence follows YARA (lowest→highest):
    /// `|` < `^` < `&` < `<< >>` < `+ -` < `* \ %` < unary (`- ~`).
    fn parse_int_expr(&mut self) -> Result<IntExpr, DslError> {
        let mut lhs = self.parse_bitxor()?;
        while self.eat(&Tok::Pipe) {
            lhs = IntExpr::BitOr(Box::new(lhs), Box::new(self.parse_bitxor()?));
        }
        Ok(lhs)
    }

    /// Bitwise xor (`^`).
    fn parse_bitxor(&mut self) -> Result<IntExpr, DslError> {
        let mut lhs = self.parse_bitand()?;
        while self.eat(&Tok::Caret) {
            lhs = IntExpr::BitXor(Box::new(lhs), Box::new(self.parse_bitand()?));
        }
        Ok(lhs)
    }

    /// Bitwise and (`&`).
    fn parse_bitand(&mut self) -> Result<IntExpr, DslError> {
        let mut lhs = self.parse_shift()?;
        while self.eat(&Tok::Amp) {
            lhs = IntExpr::BitAnd(Box::new(lhs), Box::new(self.parse_shift()?));
        }
        Ok(lhs)
    }

    /// Shifts (`<<`, `>>`).
    fn parse_shift(&mut self) -> Result<IntExpr, DslError> {
        let mut lhs = self.parse_addsub()?;
        loop {
            if self.eat(&Tok::Shl) {
                lhs = IntExpr::Shl(Box::new(lhs), Box::new(self.parse_addsub()?));
            } else if self.eat(&Tok::Shr) {
                lhs = IntExpr::Shr(Box::new(lhs), Box::new(self.parse_addsub()?));
            } else {
                return Ok(lhs);
            }
        }
    }

    /// Additive (`+`, `-`).
    fn parse_addsub(&mut self) -> Result<IntExpr, DslError> {
        let mut lhs = self.parse_int_term()?;
        loop {
            if self.eat(&Tok::Plus) {
                lhs = IntExpr::Add(Box::new(lhs), Box::new(self.parse_int_term()?));
            } else if self.eat(&Tok::Minus) {
                lhs = IntExpr::Sub(Box::new(lhs), Box::new(self.parse_int_term()?));
            } else {
                return Ok(lhs);
            }
        }
    }

    /// Multiplicative — `*`, `\` (YARA integer division), `%` (modulo). Binds
    /// tighter than `+`/`-`.
    fn parse_int_term(&mut self) -> Result<IntExpr, DslError> {
        let mut lhs = self.parse_int_atom()?;
        loop {
            if self.eat(&Tok::Star) {
                lhs = IntExpr::Mul(Box::new(lhs), Box::new(self.parse_int_atom()?));
            } else if self.eat(&Tok::Backslash) {
                lhs = IntExpr::Div(Box::new(lhs), Box::new(self.parse_int_atom()?));
            } else if self.eat(&Tok::Percent) {
                lhs = IntExpr::Mod(Box::new(lhs), Box::new(self.parse_int_atom()?));
            } else {
                return Ok(lhs);
            }
        }
    }

    /// Integer atom: literal, `uintN(expr)`, `@id[i]`, `!id[i]`, `#id`, `filesize`,
    /// `(expr)`, or a bare identifier (a `for`-loop variable).
    fn parse_int_atom(&mut self) -> Result<IntExpr, DslError> {
        // Numeric-side recursion root (unary `-`, nested `uintN(...)`, `(expr)`).
        self.descend()?;
        let r = self.parse_int_atom_inner();
        self.depth -= 1;
        r
    }

    fn parse_int_atom_inner(&mut self) -> Result<IntExpr, DslError> {
        match self.peek().cloned() {
            Some(Tok::Int(n)) => {
                self.pos += 1;
                Ok(IntExpr::Const(n as i64))
            }
            // Unary minus — negative literals (`int8(0) == -1`) and `-expr`.
            Some(Tok::Minus) => {
                self.pos += 1;
                let inner = self.parse_int_atom()?;
                Ok(IntExpr::Sub(Box::new(IntExpr::Const(0)), Box::new(inner)))
            }
            // Unary bitwise-not (`~expr`).
            Some(Tok::Tilde) => {
                self.pos += 1;
                let inner = self.parse_int_atom()?;
                Ok(IntExpr::BitNot(Box::new(inner)))
            }
            Some(Tok::LParen) => {
                self.pos += 1;
                let e = self.parse_int_expr()?;
                if !self.eat(&Tok::RParen) {
                    return Err(DslError::Condition("missing ')' in numeric expr".into()));
                }
                Ok(e)
            }
            Some(Tok::Hash) => {
                self.pos += 1;
                Ok(IntExpr::Count(self.expect_ident("after '#'")?))
            }
            Some(Tok::At) => {
                self.pos += 1;
                let pred = self.expect_ident("after '@'")?;
                let index = Box::new(self.opt_index_expr()?);
                Ok(IntExpr::Offset { pred, index })
            }
            Some(Tok::Bang) => {
                self.pos += 1;
                let pred = self.expect_ident("after '!'")?;
                let index = Box::new(self.opt_index_expr()?);
                Ok(IntExpr::Length { pred, index })
            }
            Some(Tok::Ident(w)) => {
                if let Some((width, be, signed)) = uint_spec(&w) {
                    self.pos += 1;
                    if !self.eat(&Tok::LParen) {
                        return Err(DslError::Condition(format!("expected '(' after '{w}'")));
                    }
                    let addr = Box::new(self.parse_int_expr()?);
                    if !self.eat(&Tok::RParen) {
                        return Err(DslError::Condition(format!("missing ')' after '{w}('")));
                    }
                    Ok(IntExpr::Uint {
                        width,
                        be,
                        signed,
                        addr,
                    })
                } else if w == "filesize" {
                    self.pos += 1;
                    Ok(IntExpr::Filesize)
                } else if self.toks.get(self.pos + 1) == Some(&Tok::LParen) {
                    Err(DslError::Condition(format!(
                        "unsupported numeric function '{w}' (only uintN/uintNbe)"
                    )))
                } else {
                    // A bare identifier in numeric position = a for-loop variable.
                    self.pos += 1;
                    Ok(IntExpr::Var(w))
                }
            }
            other => Err(DslError::Condition(format!(
                "expected a numeric term, got {other:?}"
            ))),
        }
    }

    /// Parse `( lo .. hi )` after an `in`, where the bounds are integer expressions.
    /// Literal bounds → [`Condition::InRange`] (prefilterable); computed bounds →
    /// [`Condition::InRangeExpr`].
    fn finish_in_range(&mut self, pred: String) -> Result<Condition, DslError> {
        if !self.eat(&Tok::LParen) {
            return Err(DslError::Condition(format!(
                "expected '(' after '{pred} in'"
            )));
        }
        let lo = self.parse_int_expr()?;
        if !self.eat(&Tok::DotDot) {
            return Err(DslError::Condition(format!(
                "expected '..' in '{pred} in (lo..hi)'"
            )));
        }
        let hi = self.parse_int_expr()?;
        if !self.eat(&Tok::RParen) {
            return Err(DslError::Condition(format!(
                "missing closing ')' in '{pred} in (lo..hi)'"
            )));
        }
        match (&lo, &hi) {
            (IntExpr::Const(l), IntExpr::Const(h)) => {
                if l > h {
                    return Err(DslError::Condition(format!(
                        "'{pred} in ({l}..{h})' has lo > hi"
                    )));
                }
                Ok(Condition::InRange {
                    pred,
                    lo: *l as u64,
                    hi: *h as u64,
                })
            }
            _ => Ok(Condition::InRangeExpr { pred, lo, hi }),
        }
    }

    /// `for <quant> <binding> : (<body>)` — `quant` = `any`/`all`/N; `binding` is
    /// `<var> in (lo..hi)` or `of (s1, s2, …)`.
    fn parse_for(&mut self) -> Result<Condition, DslError> {
        let quant = match self.peek().cloned() {
            Some(Tok::Ident(w)) if w == "any" => {
                self.pos += 1;
                ForQuant::Any
            }
            Some(Tok::Ident(w)) if w == "all" => {
                self.pos += 1;
                ForQuant::All
            }
            Some(Tok::Int(n)) => {
                self.pos += 1;
                ForQuant::AtLeast(n)
            }
            other => {
                return Err(DslError::Condition(format!(
                    "expected any/all/N after 'for', got {other:?}"
                )))
            }
        };
        let binding = if self.eat(&Tok::Of) {
            ForBinding::StringSet(self.parse_for_set()?)
        } else {
            let var = self.expect_ident("for the loop variable after 'for <quant>'")?;
            if !self.eat(&Tok::InKw) {
                return Err(DslError::Condition(
                    "expected 'in' after the loop variable".into(),
                ));
            }
            if !self.eat(&Tok::LParen) {
                return Err(DslError::Condition("expected '(' after 'in'".into()));
            }
            let lo = self.parse_int_expr()?;
            if !self.eat(&Tok::DotDot) {
                return Err(DslError::Condition("expected '..' in the for range".into()));
            }
            let hi = self.parse_int_expr()?;
            if !self.eat(&Tok::RParen) {
                return Err(DslError::Condition("missing ')' in the for range".into()));
            }
            ForBinding::IntRange { var, lo, hi }
        };
        if !self.eat(&Tok::Colon) {
            return Err(DslError::Condition(
                "expected ':' after the for header".into(),
            ));
        }
        if !self.eat(&Tok::LParen) {
            return Err(DslError::Condition(
                "expected '(' around the for body".into(),
            ));
        }
        let body = Box::new(self.parse_or()?);
        if !self.eat(&Tok::RParen) {
            return Err(DslError::Condition("missing ')' after the for body".into()));
        }
        Ok(Condition::For {
            quant,
            binding,
            body,
        })
    }

    /// Parse `( name, name, … )` — the string set of a `for ... of`.
    fn parse_for_set(&mut self) -> Result<Vec<String>, DslError> {
        if !self.eat(&Tok::LParen) {
            return Err(DslError::Condition("expected '(' after 'of'".into()));
        }
        let mut members = Vec::new();
        loop {
            match self.peek().cloned() {
                Some(Tok::Ident(n)) => {
                    self.pos += 1;
                    members.push(n);
                }
                other => {
                    return Err(DslError::Condition(format!(
                        "expected a string name in the for-of set, got {other:?}"
                    )))
                }
            }
            match self.peek().cloned() {
                Some(Tok::Comma) => {
                    self.pos += 1;
                }
                Some(Tok::RParen) => {
                    self.pos += 1;
                    break;
                }
                other => {
                    return Err(DslError::Condition(format!(
                        "expected ',' or ')' in the for-of set, got {other:?}"
                    )))
                }
            }
        }
        Ok(members)
    }

    /// Attempt to parse a full numeric comparison `<numexpr> <cmp> <numexpr>` at the
    /// current position. Returns `None` and restores the cursor if it doesn't parse as
    /// one (e.g. a boolean group `(a or b)` breaks numeric parsing before any `<cmp>`).
    fn try_numeric_comparison(&mut self) -> Option<Condition> {
        let save = self.pos;
        let Ok(lhs) = self.parse_int_expr() else {
            self.pos = save;
            return None;
        };
        let Some(Tok::Cmp(op)) = self.peek().cloned() else {
            self.pos = save;
            return None;
        };
        self.pos += 1;
        let Ok(rhs) = self.parse_int_expr() else {
            self.pos = save;
            return None;
        };
        Some(specialize_num(lhs, op, rhs))
    }

    fn parse_primary(&mut self) -> Result<Condition, DslError> {
        // Look for numeric infix operators without claiming bare predicates,
        // range predicates, state functions, or a literal N-of quantifier.
        let next = self.toks.get(self.pos + 1);
        let numeric_infix = matches!(
            next,
            Some(
                Tok::Cmp(_)
                    | Tok::Pipe
                    | Tok::Caret
                    | Tok::Amp
                    | Tok::Shl
                    | Tok::Shr
                    | Tok::Plus
                    | Tok::Minus
                    | Tok::Star
                    | Tok::Backslash
                    | Tok::Percent
            )
        );
        let numeric_lead = match self.peek() {
            Some(Tok::At | Tok::Bang | Tok::Hash) => true,
            Some(Tok::Ident(w)) if uint_spec(w).is_some() => next == Some(&Tok::LParen),
            Some(Tok::Ident(_) | Tok::Int(_)) => numeric_infix,
            _ => false,
        };
        if numeric_lead {
            let lhs = self.parse_int_expr()?;
            let op = self.expect_cmp("in a numeric comparison")?;
            let rhs = self.parse_int_expr()?;
            return Ok(specialize_num(lhs, op, rhs));
        }
        // A `(`-led numeric LHS (`(#a + #b) > N`) or a unary-led numeric comparison
        // (`~uint8(0) == -256`, `-x == y`). A boolean group can't parse as a numeric
        // expression, so the try-parse backtracks and falls through to the group below.
        if matches!(
            self.peek(),
            Some(Tok::LParen) | Some(Tok::Tilde) | Some(Tok::Minus)
        ) {
            if let Some(cond) = self.try_numeric_comparison() {
                return Ok(cond);
            }
        }
        match self.peek().cloned() {
            Some(Tok::LParen) => {
                self.pos += 1;
                let inner = self.parse_or()?;
                if !self.eat(&Tok::RParen) {
                    return Err(DslError::Condition("missing closing ')'".into()));
                }
                Ok(inner)
            }
            Some(Tok::Ident(name)) => {
                self.pos += 1;
                // `for <quant> <binding> : (<body>)` — YARA iterators.
                if name == "for" {
                    return self.parse_for();
                }
                // `isset(flag)` / `isset(flag, within)` — correlation-state read.
                // `isset` is only a keyword when followed by `(`; otherwise it is an
                // ordinary predicate name.
                if name == "isset" && self.peek() == Some(&Tok::LParen) {
                    self.pos += 1; // consume '('
                    let flag = self.expect_ident("for the flag in 'isset(flag)'")?;
                    let within = if self.eat(&Tok::Comma) {
                        Some(self.expect_int("for the window in 'isset(flag, within)'")?)
                    } else {
                        None
                    };
                    if !self.eat(&Tok::RParen) {
                        return Err(DslError::Condition(
                            "missing closing ')' in 'isset(...)'".into(),
                        ));
                    }
                    return Ok(Condition::IsSet { flag, within });
                }
                // `count(flag) <op> N` / `count(flag, within) <op> N` — windowed
                // correlation-state count (keyword only when followed by `(`).
                if name == "count" && self.peek() == Some(&Tok::LParen) {
                    self.pos += 1; // consume '('
                    let flag = self.expect_ident("for the flag in 'count(flag)'")?;
                    let within = if self.eat(&Tok::Comma) {
                        Some(self.expect_int("for the window in 'count(flag, within)'")?)
                    } else {
                        None
                    };
                    if !self.eat(&Tok::RParen) {
                        return Err(DslError::Condition(
                            "missing closing ')' in 'count(...)'".into(),
                        ));
                    }
                    let op = self.expect_cmp("after 'count(...)'")?;
                    let value = self.expect_int("after 'count(...) <op>'")?;
                    return Ok(Condition::StateCount {
                        flag,
                        within,
                        op,
                        value,
                    });
                }
                // `name at N` — a match at an absolute offset.
                if self.eat(&Tok::AtKw) {
                    let offset = self.expect_int(&format!("after '{name} at'"))?;
                    Ok(Condition::At { pred: name, offset })
                } else if self.eat(&Tok::InKw) {
                    self.finish_in_range(name)
                } else {
                    Ok(Condition::Pred(name))
                }
            }
            // `$` — the current string of an enclosing `for ... of` loop.
            Some(Tok::Dollar) => {
                self.pos += 1;
                if self.eat(&Tok::AtKw) {
                    let offset = self.expect_int("after '$ at'")?;
                    Ok(Condition::At {
                        pred: "$".into(),
                        offset,
                    })
                } else if self.eat(&Tok::InKw) {
                    self.finish_in_range("$".into())
                } else {
                    Ok(Condition::Pred("$".into()))
                }
            }
            // `N of ( expr, expr, ... )` — a count quantifier over members.
            Some(Tok::Int(n)) => {
                self.pos += 1;
                if !self.eat(&Tok::Of) {
                    return Err(DslError::Condition("expected 'of' after a count".into()));
                }
                if !self.eat(&Tok::LParen) {
                    return Err(DslError::Condition("expected '(' after 'N of'".into()));
                }
                let mut of = vec![self.parse_or()?];
                while self.eat(&Tok::Comma) {
                    of.push(self.parse_or()?);
                }
                if !self.eat(&Tok::RParen) {
                    return Err(DslError::Condition(
                        "missing closing ')' in 'N of (...)'".into(),
                    ));
                }
                Ok(Condition::NOf { need: n, of })
            }
            other => Err(DslError::Condition(format!(
                "expected predicate name or '(', got {other:?}"
            ))),
        }
    }
}

pub(crate) fn parse_condition(s: &str) -> Result<Condition, DslError> {
    let toks = tokenize(s)?;
    if toks.is_empty() {
        return Err(DslError::Condition("empty condition".into()));
    }
    let mut p = Parser {
        toks,
        pos: 0,
        depth: 0,
    };
    let c = p.parse_or()?;
    if p.pos != p.toks.len() {
        return Err(DslError::Condition(format!(
            "unexpected trailing tokens at position {}",
            p.pos
        )));
    }
    Ok(c)
}

/// Parse a standalone integer expression (an `extract` binding: `uint32(0)`,
/// `uint16be(@a[1]) + 8`, …). Same numeric grammar as a condition's `uintN` terms.
pub(crate) fn parse_int_expr_str(s: &str) -> Result<IntExpr, DslError> {
    let toks = tokenize(s)?;
    if toks.is_empty() {
        return Err(DslError::Condition("empty extract expression".into()));
    }
    let mut p = Parser {
        toks,
        pos: 0,
        depth: 0,
    };
    let e = p.parse_int_expr()?;
    if p.pos != p.toks.len() {
        return Err(DslError::Condition(
            "unexpected trailing tokens in an extract expression".into(),
        ));
    }
    Ok(e)
}
