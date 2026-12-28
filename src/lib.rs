//! # argon-matrix (working name)
//!
//! An embeddable, multi-modal detection-rule engine: one rule language that
//! matches over **raw binary buffers** and **structured data** (the flattened
//! JSON a tool like ClippyShot or RedTusk emits), with a two-stage
//! atom-prefilter → full-eval pipeline. See `DESIGN.md` for the full design.
//!
//! Implemented: the generic document model; `Content` (nocase + ascii/wide/xor/
//! base64 modifiers), `ContentChain` (+ `byte_jump`), the linear→fancy→PCRE2
//! `Regex` cascade with atom extraction, `ByteTest`/`IsDataAt`, `Balanced`,
//! `Compare`, `Exists`, and `Hamming` matchers; named captures → `cap:` derived
//! buffers with topological eval; short-circuit quantifiers; boolean conditions
//! with the negation-DNF anchor check; rule-level `iterate` multiplicity;
//! same-object binding; the Aho-Corasick (or vectorscan) MPM + BK-tree hash
//! prefilters; the JSON DSL; cross-run correlation with a pluggable store; and a
//! C ABI (`capi`) / PyO3 (`python`) surface. See `DESIGN.md` for the full design.

/// Version of the argon-matrix engine crate.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod attack;
pub mod config;
pub mod contract;
#[cfg(feature="http-contract")]
pub mod http_contract;
pub mod correlation;
pub mod dsl;
pub mod enrich;
pub mod explain;
#[cfg(feature = "capi")]
pub mod ffi;
mod hashindex;
pub mod matcher;
#[cfg(feature = "capi")]
mod byte_regex;
#[cfg(feature = "capi")]
mod match_ffi;
#[cfg(all(feature = "capi", feature = "re2", not(target_family = "wasm")))]
mod re2_backend;
pub mod minhash;
pub mod model;
mod mpm;
#[cfg(any(feature = "python", feature = "python-extension"))]
pub mod python;

#[cfg(all(feature = "python", feature = "python-extension"))]
compile_error!(
    "enable only one of `python` (embedded interpreter / auto-initialize) or \
     `python-extension` (maturin wheel / extension-module) — they conflict at link time"
);
pub mod rule;
pub mod scanner;
pub mod scoring;
#[cfg(feature = "sigma")]
pub mod sigma;
pub mod state;
#[cfg(feature = "store")]
pub mod store;
#[cfg(any(
    feature = "mongo-live",
    feature = "pg-live",
    feature = "os-live",
    feature = "sqlite-live"
))]
pub mod store_live;
mod strict_json;
pub mod testkit;
pub mod tlsh;
mod widen;
pub mod yara;

// `contract::Contract` is referenced module-qualified to avoid colliding with the
// enrichment `rule::Contract`; the helper types are re-exported.
pub use config::{
    Config, MpmBackend, MpmStrategy, Pcre2Config, RegexConfig, ScanDiagnostics, ScanLimits,
    SpmBackend,
};
pub use contract::{FieldStat, IssueLevel, ScalarType, ValidationIssue};
pub use correlation::{CorrelationStore, Correlator, MemoryStore};
pub use dsl::{parse_ruleset, parse_ruleset_with, DslError};
#[cfg(feature = "command-enricher")]
pub use enrich::CommandEnricher;
#[cfg(feature = "llm-enricher")]
pub use enrich::LlmEnricher;
pub use enrich::{
    apply_outputs, file_digest, input_digest, project_outputs, CachingEnricher, ContextPart,
    EnrichError, Enricher, EnrichmentRequest, InputSource, Projected, ScanOutcome, ToolSpec,
};
pub use explain::{
    explain, explain_rule, explain_rule_stateful, explain_stateful, PredicateExplain, RuleExplain,
};
pub use matcher::{
    ByteJump, ByteOp, ChainStep, CmpOp, CmpVal, ContentMods, ContentStep, Endian, JumpFrom,
    Matcher, RegexEngine, RegexPref,
};
pub use model::{Document, Node, Selector, Shape, TreeSource, Value, MAX_FLATTEN_DEPTH};
pub use rule::{
    AnchorClause, AnchorGroup, AnchorLiteral, Anchored, Condition, ContextInput, Contract, Decode,
    Detection, Enrichment, EqAnchor, IntExpr, Level, OnMissing, OutputProjection, Predicate, Quant,
    RangeAnchor, Rule, RulePrefilterIr, SameGroup, Scope, StateOp, ToolDef,
};
pub use scanner::{
    BuildError, CompileError, CorrelationTrace, EventBatch, EventStream, IncompleteScan, Profile,
    RuleProfile, RuleSet, ScanScratch, ScopeInstanceTrace, ScopeTrace, StateTermTrace,
};
pub use state::{MemoryState, StateStore};
#[cfg(feature = "store")]
pub use store::{
    CandidateKeys, CompileReport, CompositeCorrelationBackend, CorpusBackend, CorrelationBackend,
    CorrelationIr, CorrelationRuleIr, FieldKind, FieldMapping, MemoryCorpusBackend,
    MemoryEventStore, Methodology, MongoEmitter, MultiSourceEventStore, OpenSearchEmitter,
    PostgresEmitter, Resolved, SourceSpec, StoreScanner, WindowCount,
};
/// Build a correlation backend from a declarative topology JSON (rules + topology,
/// no per-deployment code). Available when at least one live-store feature is on.
#[cfg(any(
    feature = "mongo-live",
    feature = "pg-live",
    feature = "os-live",
    feature = "sqlite-live"
))]
pub use store_live::build_correlation_backend;
#[cfg(feature = "mongo-live")]
pub use store_live::{MongoBackend, MongoCorrelationBackend, MongoEventStream};
#[cfg(feature = "os-live")]
pub use store_live::{OpenSearchBackend, OpenSearchCorrelationBackend, OpenSearchScanError};
#[cfg(feature = "pg-live")]
pub use store_live::{
    PostgresBackend, PostgresCorrelationBackend, PostgresEventStream, PostgresNativeBackend,
};
#[cfg(feature = "sqlite-live")]
pub use store_live::{SqliteBackend, SqliteCorrelationBackend};
pub use yara::import as import_yara;
