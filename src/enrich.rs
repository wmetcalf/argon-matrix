//! Content-gated detection-as-code (the "performance gate"): a rule's cheap gate
//! predicate, when it fires, asks the host to run an external tool on a buffer and
//! feed the output back as a derived buffer that later predicates match — so the
//! expensive tool runs only on the small fraction the prefilter admits.
//!
//! **The matcher never executes anything.** [`RuleSet::scan_enriched`] is pure: it
//! returns the detections found so far PLUS a list of [`EnrichmentRequest`]s
//! (gate fired, output buffer not yet present). The *host* fulfils each request
//! through an [`Enricher`] — in-process for trusted/light tools, a blastbox job for
//! heavy/untrusted ones — injects the result as a buffer, and re-scans. The output
//! re-entering the engine as a new buffer is just the existing derived-buffer /
//! recursion model: `rule → gated tool → artifact → rules`.
//!
//! [`RuleSet::scan_with_enricher`] is the convenience driver that loops
//! scan → fulfil → re-scan to a fixpoint (bounded by `max_rounds`). The reference
//! [`CommandEnricher`] (feature `command-enricher`) is the only piece that spawns a
//! process; it is the trusted, in-process executor (allow-listed, no shell, capped).

use std::borrow::Cow;
use std::path::{Path, PathBuf};

use crate::model::Document;
use crate::rule::{
    Contract, Decode, Detection, Enrichment, InputSpec, OnMissing, OutputProjection, Rule,
};
use crate::scanner::{
    incomplete_if_truncated, resolve_scope, under_instance, IncompleteScan, Resolved, RuleSet,
};

/// SHA-256 of a buffer's bytes. The content-addressed identity used to collapse
/// duplicate callouts: same `(tool, digest)` ⇒ same work, so it is keyed on the
/// *content*, not the buffer name — identical bytes arriving under different
/// buffer names (or across re-scan rounds) hit the same key. A crypto digest, so
/// an adversarial collision can never make one sample serve another's cached
/// parse. For a file-backed input use [`file_digest`], which streams the file
/// rather than requiring it resident.
pub fn input_digest(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().into()
}

/// Convert one document leaf value to a JSON value (for serializing a scoped
/// sub-record as an enricher input). Binary becomes a lossy UTF-8 string.
fn value_to_json(v: &crate::model::Value) -> serde_json::Value {
    use crate::model::Value as V;
    match v {
        V::Str(s) => serde_json::Value::String(s.clone()),
        V::Int(i) => serde_json::Value::from(*i),
        V::Float(f) => serde_json::Number::from_f64(*f)
            .map(serde_json::Value::Number)
            .unwrap_or(serde_json::Value::Null),
        V::Bool(b) => serde_json::Value::Bool(*b),
        V::Null => serde_json::Value::Null,
        V::Bytes(b) => serde_json::Value::String(String::from_utf8_lossy(b).into_owned()),
    }
}

/// A short human label for an [`InputSpec`], for the request's `input_buffer`
/// provenance field (not used for resolution).
fn input_label(spec: &InputSpec) -> String {
    match spec {
        InputSpec::Buffer(s) => s.clone(),
        InputSpec::Capture(n) => format!("cap:{n}"),
        InputSpec::SelfNode => "self".to_string(),
        InputSpec::Adjacent { buffer, .. } => buffer.clone(),
        InputSpec::Record { .. } => "record".to_string(),
    }
}

/// SHA-256 of a file's contents, read in chunks so a large sample is never slurped
/// into a single buffer just to hash it. The streaming counterpart to
/// [`input_digest`]; same cache-key meaning.
pub fn file_digest(path: &Path) -> std::io::Result<[u8; 32]> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().into())
}

/// Where an enrichment input's bytes live. The matcher is generic and never
/// assumes a transport; the *executor* materializes whichever form it needs:
///
///   * a **local detonation** (a blastbox job, a CLI tool) takes [`File`] by path —
///     zero-copy, no spill — and only falls back to writing [`Bytes`] to a temp
///     file when it must;
///   * a **remote/API** engine (RedTusk/ClippyShot over HTTP, an OpenAI-compatible
///     endpoint) can't take a path — it reads [`InputSource::bytes`] and uploads
///     them over the wire.
///
/// Either way the request's `input_digest` is the cache key, so the content is
/// hashed once regardless of how it is transported. No filename or storage
/// convention is assumed — the digest is always computed from the content.
///
/// [`File`]: InputSource::File
/// [`Bytes`]: InputSource::Bytes
#[derive(Debug, Clone, PartialEq)]
pub enum InputSource {
    /// Resident bytes — a buffer the matcher already held, or a small artifact.
    Bytes(Vec<u8>),
    /// A file on disk — handed to a file-taking tool by path (no copy), or read
    /// when an executor must upload the bytes.
    File(PathBuf),
}

impl InputSource {
    /// The input size without materializing it: the byte length for resident
    /// [`Bytes`](InputSource::Bytes), or the file length (a cheap `stat`) for
    /// [`File`](InputSource::File). `None` if a file can't be stat'd (it's likely
    /// gone — a subsequent read fails fast, no OOM). Used to enforce
    /// `max_enrich_input_bytes` before handing the input to a host.
    pub fn size_hint(&self) -> Option<usize> {
        match self {
            InputSource::Bytes(b) => Some(b.len()),
            InputSource::File(p) => std::fs::metadata(p).ok().map(|m| m.len() as usize),
        }
    }

    /// The backing file path, if this input is file-backed. `None` for in-memory
    /// bytes — an executor that *needs* a path must spill them itself.
    pub fn path(&self) -> Option<&Path> {
        match self {
            InputSource::File(p) => Some(p),
            InputSource::Bytes(_) => None,
        }
    }

    /// The input bytes, for an executor that must send them (an API upload, stdin):
    /// borrowed for [`Bytes`](InputSource::Bytes), read from disk for
    /// [`File`](InputSource::File). The only place a file-backed input is read here.
    pub fn bytes(&self) -> std::io::Result<Cow<'_, [u8]>> {
        match self {
            InputSource::Bytes(b) => Ok(Cow::Borrowed(b)),
            InputSource::File(p) => Ok(Cow::Owned(std::fs::read(p)?)),
        }
    }
}

/// One resolved extra input for a multi-input enrichment — the [`ContextInput`]'s
/// label plus its materialized source and content digest. An enricher that only
/// handles a single input ignores these; a multimodal one (e.g. [`LlmEnricher`])
/// sends each as an additional part.
///
/// [`ContextInput`]: crate::rule::ContextInput
#[derive(Debug, Clone, PartialEq)]
pub struct ContextPart {
    /// Human label for the part (annotates a text part; an image part ignores it).
    pub label: String,
    /// Where this part's bytes live (resident or file-backed).
    pub input: InputSource,
    /// SHA-256 of this part's content — folded into the request's cache key.
    pub digest: [u8; 32],
}

/// A resolved declarative tool offered to a model-driven enrichment (from a
/// [`ToolDef`]). The broker advertises `name`/`description`/`parameters` to the
/// model; on a call it runs the bound engine `run_tool` on `run_input` (or the
/// model's arguments when `run_input` is `None`) and returns the output.
///
/// [`ToolDef`]: crate::rule::ToolDef
#[derive(Debug, Clone, PartialEq)]
pub struct ToolSpec {
    /// Tool name advertised to the model.
    pub name: String,
    /// What the tool does.
    pub description: String,
    /// JSON-Schema of the tool's parameters (verbatim to the model).
    pub parameters: serde_json::Value,
    /// Enrich tool-id the broker dispatches to when the model calls this tool.
    pub run_tool: String,
    /// Resolved bound-engine input (source + digest); `None` ⇒ feed call arguments.
    pub run_input: Option<(InputSource, [u8; 32])>,
    /// How the bound engine's output is rendered into the tool-result message.
    pub run_contract: Contract,
}

/// A request to run an external tool, emitted by [`RuleSet::scan_enriched`] when a
/// rule's gate fired but its output buffer is not yet present. Carries the input as
/// an [`InputSource`] (resident bytes or a file path) plus the precomputed content
/// `input_digest`; the host runs the tool and injects the result under `as_buffer`.
#[derive(Debug, Clone, PartialEq)]
pub struct EnrichmentRequest {
    /// The rule that requested the enrichment.
    pub rule_id: String,
    /// Opaque tool id (the host's [`Enricher`] resolves it to an executor).
    pub tool: String,
    /// Buffer the input came from (for provenance / the host's reference).
    pub input_buffer: String,
    /// Where the input bytes live — resident, or a file path for zero-copy handoff.
    pub input: InputSource,
    /// SHA-256 of the input content (the cache key), computed once by the engine.
    pub input_digest: [u8; 32],
    /// Buffer name to inject the tool output under.
    pub as_buffer: String,
    /// How to ingest the output.
    pub contract: Contract,
    /// Extra labeled inputs sent alongside `input` in the same call (see
    /// [`ContextPart`]). Empty for a single-input callout.
    pub context: Vec<ContextPart>,
    /// Declarative tools the model may call (see [`ToolSpec`]). Empty ⇒ single-shot.
    /// An enricher without an agentic loop ignores these.
    pub tools: Vec<ToolSpec>,
    /// Extra buffers to project from the tool's JSON output in the same callout (see
    /// [`OutputProjection`]). The driver applies these after injecting the primary
    /// output; a host fulfilling requests directly should call [`apply_outputs`].
    pub outputs: Vec<OutputProjection>,
}

impl EnrichmentRequest {
    /// The input bytes to feed the tool (materializing a file-backed input). Use
    /// [`input_path`](EnrichmentRequest::input_path) first if the executor can take
    /// a path, to avoid reading the file here.
    pub fn input_bytes(&self) -> std::io::Result<Cow<'_, [u8]>> {
        self.input.bytes()
    }

    /// The backing file path, if file-backed — a file-taking executor hands this to
    /// the tool directly (no copy). `None` for an in-memory buffer.
    pub fn input_path(&self) -> Option<&Path> {
        self.input.path()
    }

    /// The content key for caching/dedup. A primary input with no context or tools
    /// retains its original digest. For other requests the key includes the input,
    /// context labels and digests, and full tool specifications.
    pub fn cache_digest(&self) -> [u8; 32] {
        if self.context.is_empty() && self.tools.is_empty() {
            return self.input_digest;
        }
        use sha2::{Digest, Sha256};
        fn field(h: &mut Sha256, bytes: &[u8]) {
            h.update((bytes.len() as u64).to_le_bytes());
            h.update(bytes);
        }

        let mut h = Sha256::new();
        h.update(b"argon-matrix/enrichment-cache/v2");
        h.update(self.input_digest);
        h.update((self.context.len() as u64).to_le_bytes());
        for c in &self.context {
            field(&mut h, c.label.as_bytes());
            h.update(c.digest);
        }
        h.update((self.tools.len() as u64).to_le_bytes());
        for t in &self.tools {
            field(&mut h, t.name.as_bytes());
            field(&mut h, t.description.as_bytes());
            field(
                &mut h,
                &serde_json::to_vec(&t.parameters).unwrap_or_default(),
            );
            field(&mut h, t.run_tool.as_bytes());
            h.update([match t.run_contract {
                Contract::Bytes => 0,
                Contract::Json => 1,
            }]);
            match &t.run_input {
                Some((_, digest)) => {
                    h.update([1]);
                    h.update(digest);
                }
                None => h.update([0]),
            }
        }
        h.finalize().into()
    }
}

/// The result of a pure [`RuleSet::scan_enriched`]: detections found in the current
/// document, plus pending enrichment requests the host must fulfil and re-scan.
#[derive(Debug, Default, Clone)]
pub struct ScanOutcome {
    pub detections: Vec<Detection>,
    pub enrichments: Vec<EnrichmentRequest>,
    /// Enrichment requests omitted because a resolved input exceeded
    /// `max_enrich_input_bytes` or its size was unavailable. Zero when uncapped.
    pub enrich_inputs_skipped: usize,
}

/// Errors from fulfilling an [`EnrichmentRequest`].
#[derive(Debug, thiserror::Error)]
pub enum EnrichError {
    #[error("enrichment tool '{0}' is not registered")]
    UnknownTool(String),
    #[error("enrichment tool '{tool}' failed: {msg}")]
    ToolFailed { tool: String, msg: String },
    #[error("enrichment output exceeded the {0}-byte cap")]
    OutputTooLarge(usize),
    #[error("enrichment tool '{tool}' timed out after {secs}s")]
    Timeout { tool: String, secs: u64 },
}

/// Host-supplied executor that fulfils an [`EnrichmentRequest`]. The engine calls
/// this; it never spawns anything itself, so the trust/sandbox policy lives
/// entirely in the implementation (in-process callback vs. a blastbox job).
pub trait Enricher {
    fn run(&mut self, req: &EnrichmentRequest) -> Result<Vec<u8>, EnrichError>;
}

impl RuleSet {
    /// Collect detections and enrichment requests after checking structural coverage.
    /// A truncated document returns its partial detections in [`IncompleteScan`].
    /// The caller can retry with shallower input to collect enrichment requests.
    pub fn scan_enriched_checked(&self, doc: &Document) -> Result<ScanOutcome, IncompleteScan> {
        let outcome = self.scan_enriched(doc);
        let detections = incomplete_if_truncated(doc, outcome.detections)?;
        Ok(ScanOutcome {
            detections,
            ..outcome
        })
    }

    /// Pure two-channel scan: the detections a normal [`scan`](RuleSet::scan) finds,
    /// plus an [`EnrichmentRequest`] for every rule whose gate predicate fired but
    /// whose output buffer is absent. Executes nothing — the host fulfils the
    /// requests and re-scans (see [`scan_with_enricher`](RuleSet::scan_with_enricher)).
    pub fn scan_enriched(&self, doc: &Document) -> ScanOutcome {
        let detections = self.scan(doc);
        let mut enrichments = Vec::new();
        let mut enrich_inputs_skipped = 0usize;
        // One callout per distinct (tool, CONTENT, output) — when several rules gate
        // on the same engine over the same artifact, the engine runs ONCE and every
        // rule matches the single retrieved result. Keyed on the SHA-256 of the input
        // bytes (content-addressed), so identical bytes arriving under different
        // buffer names collapse to one request while genuinely different bytes still
        // get their own callout. Distinct output slots (`as`) stay separate requests
        // (each injects its own buffer); the `as`-independent de-dup of the actual
        // work lives in `CachingEnricher`.
        let mut requested: std::collections::HashSet<(String, [u8; 32], String)> =
            std::collections::HashSet::new();
        for (ri, rule) in self.rules().iter().enumerate() {
            let Some(en) = &rule.enrich else { continue };
            // Already fulfilled (output present) → nothing to request.
            if doc.has_buffer(&en.as_buffer) {
                continue;
            }
            // The gate is a named predicate; evaluate it with the SAME node filtering
            // `scan` uses (selector + max_node_bytes) so the gate can't fire on a node
            // the detection pass would skip. (`when` is validated non-`cap:`, so the
            // document's own nodes are the complete input for the gate.)
            let Some(gate) = rule.predicates.iter().find(|p| p.name == en.when) else {
                continue;
            };
            if !self.predicate_matches(gate, doc) {
                continue;
            }
            // Resolve what to feed the tool (a buffer/path, a regex capture, the gate
            // node itself, or an adjacent buffer in the gate node's scope) → bytes/path
            // + content digest. `None` (no such buffer/capture/sibling) ⇒ no callout.
            let Some((source, digest)) = self.resolve_enrich_input(ri, rule, en, doc) else {
                continue;
            };
            let exceeds_cap = |input: &InputSource| {
                self.limits()
                    .max_enrich_input_bytes
                    .is_some_and(|cap| input.size_hint().is_none_or(|n| n > cap))
            };
            if exceeds_cap(&source) {
                enrich_inputs_skipped += 1;
                continue;
            }
            // Resolve each extra labeled input (e.g. a screenshot paired with the
            // URL). An unresolvable context part is omitted, not fatal — the primary
            // input is what gates the callout.
            let context: Vec<ContextPart> = en
                .context
                .iter()
                .filter_map(|c| {
                    let (input, digest) =
                        self.resolve_input_spec(ri, rule, &en.when, &c.input, doc)?;
                    Some(ContextPart {
                        label: c.label.clone(),
                        input,
                        digest,
                    })
                })
                .collect();
            // Resolve each declarative tool's bound-engine input (like context); a
            // tool with no `run_input` is fed the model's call arguments at run time.
            let tools: Vec<ToolSpec> =
                en.tools
                    .iter()
                    .map(|t| ToolSpec {
                        name: t.name.clone(),
                        description: t.description.clone(),
                        parameters: t.parameters.clone(),
                        run_tool: t.run_tool.clone(),
                        run_input: t.run_input.as_ref().and_then(|spec| {
                            self.resolve_input_spec(ri, rule, &en.when, spec, doc)
                        }),
                        run_contract: t.run_contract,
                    })
                    .collect();
            if context
                .iter()
                .map(|part| &part.input)
                .chain(
                    tools
                        .iter()
                        .filter_map(|tool| tool.run_input.as_ref().map(|(input, _)| input)),
                )
                .any(exceeds_cap)
            {
                enrich_inputs_skipped += 1;
                continue;
            }
            let request = EnrichmentRequest {
                rule_id: rule.id.clone(),
                tool: en.tool.clone(),
                input_buffer: input_label(&en.input),
                input: source,
                input_digest: digest,
                as_buffer: en.as_buffer.clone(),
                contract: en.contract,
                context,
                tools,
                outputs: en.outputs.clone(),
            };
            // Collapse duplicate callouts across rules (same engine + content +
            // output slot). `cache_digest` folds context + tool identity so two
            // callouts differing only in those stay distinct — the SAME key the
            // CachingEnricher uses, so dedup and cache never disagree. First id kept.
            if !requested.insert((
                en.tool.clone(),
                request.cache_digest(),
                en.as_buffer.clone(),
            )) {
                continue;
            }
            enrichments.push(request);
        }
        ScanOutcome {
            detections,
            enrichments,
            enrich_inputs_skipped,
        }
    }

    /// Resolve an [`Enrichment`]'s [`InputSpec`] to the bytes/path fed to the tool
    /// plus the content digest. The relative forms resolve against the node the
    /// `when` gate matched (its first match): `cap:` extracts a regex capture,
    /// `self` is the gate node's own value, an adjacent spec is the named buffer
    /// within the gate node's `scope` (record/list/parent). `None` when the input
    /// can't be resolved — the callout is then simply not requested.
    fn resolve_enrich_input(
        &self,
        ri: usize,
        rule: &Rule,
        en: &Enrichment,
        doc: &Document,
    ) -> Option<(InputSource, [u8; 32])> {
        self.resolve_input_spec(ri, rule, &en.when, &en.input, doc)
    }

    /// Resolve one [`InputSpec`] against `doc`, with the relative forms anchored on
    /// the node the `when` gate matched. Shared by the primary input and each
    /// [`context`](Enrichment::context) input.
    fn resolve_input_spec(
        &self,
        ri: usize,
        rule: &Rule,
        when: &str,
        spec: &InputSpec,
        doc: &Document,
    ) -> Option<(InputSource, [u8; 32])> {
        match spec {
            // A named/path buffer, or `*`/`any` for the raw primary. A host-registered
            // file-backed buffer is a zero-copy path handoff with a precomputed digest.
            InputSpec::Buffer(name) => {
                if let Some((path, dg)) = doc.file_source(name) {
                    return Some((InputSource::File(path.clone()), *dg));
                }
                let bytes = if name == "*" || name == "any" {
                    doc.nodes.iter().find_map(|n| n.value.as_bytes())
                } else {
                    doc.buffer_bytes(name)
                }?;
                Some((InputSource::Bytes(bytes.to_vec()), input_digest(bytes)))
            }
            // The single node the gate matched (its bytes).
            InputSpec::SelfNode => {
                let path = self.anchor_paths(ri, when, doc).into_iter().next()?;
                let bytes = doc
                    .nodes
                    .iter()
                    .find(|n| n.path == path)?
                    .value
                    .as_bytes()?;
                Some((InputSource::Bytes(bytes.to_vec()), input_digest(bytes)))
            }
            // A named regex capture extracted from the gate node's value.
            InputSpec::Capture(name) => {
                let path = self.anchor_paths(ri, when, doc).into_iter().next()?;
                let node = doc.nodes.iter().find(|n| n.path == path)?;
                let gate = rule.predicates.iter().find(|p| p.name == when)?;
                let mut caps: Vec<(String, Vec<u8>)> = Vec::new();
                gate.matcher
                    .collect_captures(&node.value, std::slice::from_ref(name), &mut caps);
                let val = caps.into_iter().find(|(k, _)| k == name).map(|(_, v)| v)?;
                let dg = input_digest(&val);
                Some((InputSource::Bytes(val), dg))
            }
            // The `buffer` adjacent to the gate node — within its record/list/parent.
            InputSpec::Adjacent { buffer, scope } => {
                let anchor = self.anchor_paths(ri, when, doc).into_iter().next()?;
                let prefix = match resolve_scope(&anchor, scope, OnMissing::NoMatch) {
                    Resolved::Prefix(p) => p,
                    Resolved::Root => String::new(), // whole document
                    Resolved::Skip => return None,
                };
                let bytes = doc
                    .nodes
                    .iter()
                    .find(|n| {
                        &n.name == buffer && (prefix.is_empty() || under_instance(&n.path, &prefix))
                    })?
                    .value
                    .as_bytes()?;
                Some((InputSource::Bytes(bytes.to_vec()), input_digest(bytes)))
            }
            // The whole scoped sub-record → a JSON object of relative-path → value
            // (what the localization selected; e.g. the input to an AI enricher).
            InputSpec::Record { scope } => {
                let anchor = self.anchor_paths(ri, when, doc).into_iter().next()?;
                let prefix = match resolve_scope(&anchor, scope, OnMissing::NoMatch) {
                    Resolved::Prefix(p) => p,
                    Resolved::Root => String::new(), // whole document
                    Resolved::Skip => return None,
                };
                let mut obj = serde_json::Map::new();
                for n in &doc.nodes {
                    if !(prefix.is_empty() || under_instance(&n.path, &prefix)) {
                        continue;
                    }
                    let rel = if prefix.is_empty() {
                        n.path.clone()
                    } else {
                        // Strip the prefix; child paths begin with `.field` (object)
                        // or `[i]` (array element) — drop a leading `.` only.
                        match n.path.strip_prefix(&prefix) {
                            Some(r) => r.strip_prefix('.').unwrap_or(r).to_string(),
                            None => continue,
                        }
                    };
                    if rel.is_empty() {
                        continue; // the scope marker node itself
                    }
                    obj.insert(rel, value_to_json(&n.value));
                }
                if obj.is_empty() {
                    return None;
                }
                let bytes = serde_json::to_vec(&serde_json::Value::Object(obj)).ok()?;
                let dg = input_digest(&bytes);
                Some((InputSource::Bytes(bytes), dg))
            }
        }
    }

    /// Drive enrichment to a fixpoint: scan → fulfil every request through
    /// `enricher` → inject outputs → re-scan, until no new requests (or
    /// `max_rounds`). Returns the detections from the final, fully-enriched
    /// document. The engine never executes — `enricher` does (and decides the trust
    /// boundary). Cascades work: a tool's output can satisfy another rule's gate.
    pub fn scan_with_enricher(
        &self,
        doc: &Document,
        enricher: &mut dyn Enricher,
        max_rounds: usize,
    ) -> Result<Vec<Detection>, EnrichError> {
        let mut doc = doc.clone();
        let mut outcome = self.scan_enriched(&doc);
        let mut round = 0;
        while !outcome.enrichments.is_empty() && round < max_rounds {
            let mut progressed = false;
            for req in &outcome.enrichments {
                // Two rules may request the same output buffer; run it once.
                if doc.has_buffer(&req.as_buffer) {
                    continue;
                }
                let output = enricher.run(req)?;
                match req.contract {
                    Contract::Bytes => doc.push_bytes_buffer(req.as_buffer.clone(), output),
                    Contract::Json => {
                        // Parse the tool's stdout as JSON and inject it as a
                        // structured artifact under the `as` namespace.
                        let value: serde_json::Value =
                            serde_json::from_slice(&output).map_err(|e| {
                                EnrichError::ToolFailed {
                                    tool: req.tool.clone(),
                                    msg: format!("json contract: invalid JSON output: {e}"),
                                }
                            })?;
                        doc.push_json_buffer(&req.as_buffer, &value);
                        // Project extra buffers from the SAME envelope (one callout →
                        // many buffers; e.g. ClippyShot → screenshot + OCR + QR).
                        apply_outputs(&mut doc, req, &value)?;
                    }
                }
                progressed = true;
            }
            if !progressed {
                break;
            }
            round += 1;
            outcome = self.scan_enriched(&doc);
        }
        Ok(outcome.detections)
    }
}

/// Project each [`OutputProjection`] from a parsed JSON envelope into its own buffer
/// on `doc` — the multi-output side of an enrichment (one callout → many buffers,
/// e.g. ClippyShot → screenshot + OCR + QR). `Base64` selections become raw bytes
/// buffers; everything else is injected as a structured buffer under `as`. A path
/// that doesn't resolve is skipped (the buffer simply isn't created). Called
/// automatically by [`RuleSet::scan_with_enricher`]; a host driving `scan_enriched`
/// itself calls this after injecting the primary JSON output.
pub fn apply_outputs(
    doc: &mut Document,
    req: &EnrichmentRequest,
    value: &serde_json::Value,
) -> Result<(), EnrichError> {
    for (name, projected) in project_outputs(&req.outputs, value, &req.tool)? {
        match projected {
            Projected::Bytes(b) => doc.push_bytes_buffer(name, b),
            Projected::Json(v) => doc.push_json_buffer(&name, &v),
        }
    }
    Ok(())
}

/// A projected sub-value of an enrichment envelope: raw bytes (a `base64`-decoded
/// field, e.g. a screenshot) or a structured JSON value.
pub enum Projected {
    Bytes(Vec<u8>),
    Json(serde_json::Value),
}

/// Resolve each [`OutputProjection`] against a parsed JSON envelope into `(buffer
/// name, value)` pairs — the engine-agnostic core of [`apply_outputs`], also used by
/// the Python binding so a host driving `scan_enriched` itself applies projections.
/// A path that doesn't resolve is skipped.
pub fn project_outputs(
    outputs: &[OutputProjection],
    value: &serde_json::Value,
    tool: &str,
) -> Result<Vec<(String, Projected)>, EnrichError> {
    let mut out = Vec::new();
    for o in outputs {
        let Some(sub) = json_path(value, &o.path) else {
            continue;
        };
        let projected = match o.decode {
            Decode::Base64 => {
                let s = sub.as_str().ok_or_else(|| EnrichError::ToolFailed {
                    tool: tool.to_string(),
                    msg: format!(
                        "outputs '{}': base64 decode needs a string at '{}'",
                        o.as_buffer, o.path
                    ),
                })?;
                let bytes = base64_decode(s).ok_or_else(|| EnrichError::ToolFailed {
                    tool: tool.to_string(),
                    msg: format!("outputs '{}': invalid base64 at '{}'", o.as_buffer, o.path),
                })?;
                Projected::Bytes(bytes)
            }
            Decode::None => Projected::Json(sub.clone()),
        };
        out.push((o.as_buffer.clone(), projected));
    }
    Ok(out)
}

/// Navigate a dotted/indexed path (`a.b[0].c`) into a JSON value. `[i]` indexes an
/// array; bare segments index an object. `None` if any step is missing.
fn json_path<'a>(mut cur: &'a serde_json::Value, path: &str) -> Option<&'a serde_json::Value> {
    for seg in path.split('.') {
        let (field, mut brackets) = match seg.find('[') {
            Some(i) => (&seg[..i], &seg[i..]),
            None => (seg, ""),
        };
        if !field.is_empty() {
            cur = cur.get(field)?;
        }
        while !brackets.is_empty() {
            let (index, rest) = brackets.strip_prefix('[')?.split_once(']')?;
            cur = cur.get(index.parse::<usize>().ok()?)?;
            brackets = rest;
        }
    }
    Some(cur)
}

/// Decode standard base64 (RFC 4648), tolerating whitespace and trailing `=` padding.
/// `None` on an invalid character or a truncated group. The decoder counterpart to
/// the encoder used for image data URIs — for projecting a base64 sub-field (a
/// screenshot in a JSON envelope) into a raw bytes buffer.
fn base64_decode(s: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let filtered: Vec<u8> = s
        .bytes()
        .take_while(|&c| c != b'=')
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let mut out = Vec::with_capacity(filtered.len() * 3 / 4);
    for grp in filtered.chunks(4) {
        if grp.len() < 2 {
            return None; // a lone trailing sextet can't form a byte
        }
        let mut acc = [0u8; 4];
        for (i, &c) in grp.iter().enumerate() {
            acc[i] = val(c)?;
        }
        out.push((acc[0] << 2) | (acc[1] >> 4));
        if grp.len() >= 3 {
            out.push((acc[1] << 4) | (acc[2] >> 2));
        }
        if grp.len() == 4 {
            out.push((acc[2] << 6) | acc[3]);
        }
    }
    Some(out)
}

/// An [`Enricher`] decorator that memoizes results by **content** — the
/// `(tool, input_digest)` of each request — so a tool never runs twice for the
/// same engine over the same bytes, regardless of how many rules ask, which `as`
/// slot they bind, or which fixpoint round it is. The digest is precomputed on the
/// request, so a file-backed input is not even read here.
///
/// The engine's own request-collapse ([`scan_enriched`](RuleSet::scan_enriched))
/// already de-dups by `(tool, content, as)`, and the fixpoint driver skips a
/// request whose output buffer is already present — but neither covers two rules
/// asking for the *same* `(tool, content)` under *different* `as` names. This
/// wrapper does: content-addressed, `as`-independent. Wrap any inner executor:
///
/// ```ignore
/// let mut inner = CommandEnricher::new().allow("pe", "/usr/bin/pe_parse", []);
/// let mut cache = CachingEnricher::new(&mut inner);
/// let dets = rs.scan_with_enricher(&doc, &mut cache, 8)?;
/// ```
///
/// [`seed`](CachingEnricher::seed) primes the cache from a digest the host already
/// holds — from *any* source (a prior scan, a manifest, a DB column), no filename
/// or storage convention assumed — so the tool is skipped without re-running.
pub struct CachingEnricher<'a> {
    inner: &'a mut dyn Enricher,
    cache: std::collections::HashMap<(String, [u8; 32]), Vec<u8>>,
    hits: usize,
}

impl<'a> CachingEnricher<'a> {
    /// Wrap an inner executor with an empty content cache.
    pub fn new(inner: &'a mut dyn Enricher) -> Self {
        CachingEnricher {
            inner,
            cache: std::collections::HashMap::new(),
            hits: 0,
        }
    }

    /// Prime the cache: register a tool's output for an input identified by its
    /// content `digest`, so a later request for that `(tool, digest)` is a hit and
    /// the inner executor is never invoked. The digest may come from any source the
    /// host already has it from — a prior scan, a manifest, a stored column — with
    /// no assumption about how the input is named or stored.
    ///
    /// `digest` must be the request's [`cache_digest`](EnrichmentRequest::cache_digest),
    /// which equals the primary [`input_digest`](EnrichmentRequest::input_digest) only
    /// for a single-input callout. A request carrying `context` or `tools` has a
    /// composite cache digest, so a seed keyed by the primary digest alone will NOT
    /// hit it (the tool simply runs) — seed those via `cache_digest()`.
    pub fn seed(&mut self, tool: impl Into<String>, digest: [u8; 32], output: Vec<u8>) {
        self.cache.insert((tool.into(), digest), output);
    }

    /// How many requests were served from the cache (the callouts avoided).
    pub fn hits(&self) -> usize {
        self.hits
    }
}

impl Enricher for CachingEnricher<'_> {
    fn run(&mut self, req: &EnrichmentRequest) -> Result<Vec<u8>, EnrichError> {
        let key = (req.tool.clone(), req.cache_digest());
        if let Some(out) = self.cache.get(&key) {
            self.hits += 1;
            return Ok(out.clone());
        }
        // Only successful results are cached, so a transient failure can be retried.
        let out = self.inner.run(req)?;
        self.cache.insert(key, out.clone());
        Ok(out)
    }
}

#[cfg(feature = "command-enricher")]
pub use command::CommandEnricher;

#[cfg(feature = "command-enricher")]
mod command {
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use super::{EnrichError, Enricher, EnrichmentRequest};

    /// A **trusted, in-process** [`Enricher`] that runs ALLOW-LISTED command-line
    /// tools — fixed program + argv, **no shell** — piping the input buffer to
    /// stdin and capturing stdout (capped, with a wall-clock timeout). For
    /// lightweight first-party tools; heavy or untrusted code belongs in a blastbox
    /// job (a different `Enricher`) which adds a full resource jail. The timeout
    /// here bounds a hung tool but is not a substitute for that jail.
    pub struct CommandEnricher {
        tools: HashMap<String, (String, Vec<String>)>,
        max_output: usize,
        timeout: Duration,
    }

    impl Default for CommandEnricher {
        fn default() -> Self {
            Self::new()
        }
    }

    impl CommandEnricher {
        pub fn new() -> Self {
            CommandEnricher {
                tools: HashMap::new(),
                max_output: 16 * 1024 * 1024,
                timeout: Duration::from_secs(30),
            }
        }

        /// Register `tool_id` → an allow-listed program + fixed args (no shell).
        pub fn allow(
            mut self,
            tool_id: impl Into<String>,
            program: impl Into<String>,
            args: impl IntoIterator<Item = impl Into<String>>,
        ) -> Self {
            self.tools.insert(
                tool_id.into(),
                (program.into(), args.into_iter().map(Into::into).collect()),
            );
            self
        }

        /// Cap the bytes read from a tool's stdout (default 16 MiB).
        pub fn with_max_output(mut self, n: usize) -> Self {
            self.max_output = n;
            self
        }

        /// Wall-clock timeout per tool run (default 30s). A tool still running at the
        /// deadline is killed and the run fails with [`EnrichError::Timeout`].
        pub fn with_timeout(mut self, d: Duration) -> Self {
            self.timeout = d;
            self
        }
    }

    impl Enricher for CommandEnricher {
        fn run(&mut self, req: &EnrichmentRequest) -> Result<Vec<u8>, EnrichError> {
            let (program, args) = self
                .tools
                .get(&req.tool)
                .ok_or_else(|| EnrichError::UnknownTool(req.tool.clone()))?;
            let fail = |e: String| EnrichError::ToolFailed {
                tool: req.tool.clone(),
                msg: e,
            };
            let input = req
                .input_bytes()
                .map_err(|e| fail(e.to_string()))?
                .into_owned();
            let mut child = Command::new(program)
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| fail(e.to_string()))?;

            // stdin writer + stdout reader run on threads so the MAIN thread is free
            // to poll for completion and enforce the wall-clock deadline (neither a
            // hung tool nor one that floods stdout can block us). Dropping the stdin
            // handle closes it (EOF); killing the child closes stdout (reader returns).
            let stdin = child.stdin.take();
            let writer = std::thread::spawn(move || {
                if let Some(mut s) = stdin {
                    let _ = s.write_all(&input);
                }
            });
            let stdout = child.stdout.take();
            let cap = self.max_output;
            let reader = std::thread::spawn(move || {
                let mut out = Vec::new();
                if let Some(s) = stdout {
                    // Read one past the cap so an over-large output is detectable.
                    let _ = s.take((cap as u64).saturating_add(1)).read_to_end(&mut out);
                }
                out
            });

            let deadline = Instant::now() + self.timeout;
            let result = loop {
                match child.try_wait() {
                    Ok(Some(status)) => break Ok(status),
                    Ok(None) => {
                        if Instant::now() >= deadline {
                            break Err(EnrichError::Timeout {
                                tool: req.tool.clone(),
                                secs: self.timeout.as_secs(),
                            });
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(e) => break Err(fail(e.to_string())),
                }
            };
            if result.is_err() {
                let _ = child.kill();
                let _ = child.wait();
            }
            let _ = writer.join();
            let out = reader
                .join()
                .map_err(|_| fail("stdout reader panicked".into()))?;
            let status = result?;
            if out.len() > self.max_output {
                return Err(EnrichError::OutputTooLarge(self.max_output));
            }
            if !status.success() {
                return Err(fail(format!("process exited unsuccessfully ({status})")));
            }
            Ok(out)
        }
    }
}

/// A reference [`Enricher`] that runs AI-gated inspection against an OpenAI-compatible
/// chat-completions endpoint (Qwen3 via vLLM / SGLang / Ollama, OpenAI, OpenRouter…).
///
/// The cheap rule `enrich.when` gate decides WHEN to spend the (expensive) call; the
/// scoped/normalized `input` decides WHAT is sent (not the raw artifact); this enricher
/// just makes the HTTP call host-side — the engine never calls out. The model's reply
/// re-enters under the rule's `as` buffer, so with `contract: "json"` later predicates
/// match `ai.verdict` / `ai.score` / etc.
///
/// Configure the endpoint, model, prompt definition, and token params:
/// ```ignore
/// let mut ai = LlmEnricher::new("http://host:8000/v1/chat/completions", "qwen3")
///     .system_prompt("Classify the evidence. Reply ONLY JSON {\"verdict\":\"malicious|benign\",\"score\":0-100}.")
///     .temperature(0.0)
///     .max_tokens(256)
///     .json_mode(true);
/// let dets = ruleset.scan_with_enricher(&doc, &mut ai, 4)?;
/// ```
#[cfg(feature = "llm-enricher")]
pub struct LlmEnricher {
    client: reqwest::blocking::Client,
    endpoint: String,
    model: String,
    system_prompt: String,
    temperature: Option<f32>,
    max_tokens: Option<u32>,
    top_p: Option<f32>,
    api_key: Option<String>,
    json_mode: bool,
    image_prompt: String,
    tool_runner: Option<Box<dyn Enricher>>,
    max_tool_rounds: usize,
}

#[cfg(feature = "llm-enricher")]
impl LlmEnricher {
    /// `endpoint` is the full chat-completions URL (e.g.
    /// `http://host:8000/v1/chat/completions`); `model` the served model id.
    pub fn new(endpoint: impl Into<String>, model: impl Into<String>) -> Self {
        LlmEnricher {
            client: reqwest::blocking::Client::new(),
            endpoint: endpoint.into(),
            model: model.into(),
            system_prompt: String::new(),
            temperature: None,
            max_tokens: None,
            top_p: None,
            api_key: None,
            json_mode: false,
            image_prompt: "Analyze this image.".to_string(),
            tool_runner: None,
            max_tool_rounds: 4,
        }
    }

    /// The prompt definition / instructions sent as the system message.
    pub fn system_prompt(mut self, p: impl Into<String>) -> Self {
        self.system_prompt = p.into();
        self
    }
    pub fn temperature(mut self, t: f32) -> Self {
        self.temperature = Some(t);
        self
    }
    pub fn max_tokens(mut self, n: u32) -> Self {
        self.max_tokens = Some(n);
        self
    }
    pub fn top_p(mut self, p: f32) -> Self {
        self.top_p = Some(p);
        self
    }
    /// Bearer token for hosted endpoints (OpenAI/OpenRouter); omit for local servers.
    pub fn api_key(mut self, k: impl Into<String>) -> Self {
        self.api_key = Some(k.into());
        self
    }
    /// Request `response_format: json_object` (servers that honor it return pure JSON).
    pub fn json_mode(mut self, on: bool) -> Self {
        self.json_mode = on;
        self
    }
    /// The text part paired with an image when the enrichment input is an image
    /// (e.g. a ClippyShot screenshot). Ignored for text input. Defaults to
    /// "Analyze this image."; the detailed instructions still belong in the system
    /// prompt (e.g. "is this a phishing lure? reply ONLY JSON {verdict,score}").
    pub fn image_prompt(mut self, p: impl Into<String>) -> Self {
        self.image_prompt = p.into();
        self
    }
    /// The local broker that executes a rule's declarative `tools` when the model
    /// calls one (an [`Enricher`] that resolves the tools' bound `run_tool` ids —
    /// e.g. ClippyShot/RedTusk/blastbox engines, the same dispatch the rest of the
    /// pipeline uses). Without it, advertised tools are ignored (single-shot). The
    /// model only ever *proposes* a call; this runner executes it under the host's
    /// trust boundary.
    pub fn tool_runner(mut self, runner: Box<dyn Enricher>) -> Self {
        self.tool_runner = Some(runner);
        self
    }
    /// Cap on tool-call rounds before giving up (default 4) — bounds an agentic loop.
    pub fn max_tool_rounds(mut self, n: usize) -> Self {
        self.max_tool_rounds = n;
        self
    }

    fn fail(tool: &str, msg: impl Into<String>) -> EnrichError {
        EnrichError::ToolFailed {
            tool: tool.to_string(),
            msg: msg.into(),
        }
    }

    /// POST a chat-completion turn and return `choices[0].message`. `tools` (when
    /// present) advertises the function schemas; `response_format: json_object` is
    /// only requested for a single-shot call (it conflicts with tool calling).
    fn post_chat(
        &self,
        tool: &str,
        messages: &serde_json::Value,
        tools: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, EnrichError> {
        let mut body = serde_json::json!({"model": self.model, "messages": messages});
        if let Some(t) = self.temperature {
            body["temperature"] = t.into();
        }
        if let Some(m) = self.max_tokens {
            body["max_tokens"] = m.into();
        }
        if let Some(p) = self.top_p {
            body["top_p"] = p.into();
        }
        match tools {
            Some(schemas) => body["tools"] = schemas.clone(),
            None if self.json_mode => {
                body["response_format"] = serde_json::json!({"type": "json_object"})
            }
            None => {}
        }
        let mut rb = self.client.post(&self.endpoint).json(&body);
        if let Some(k) = &self.api_key {
            rb = rb.bearer_auth(k);
        }
        let resp = rb
            .send()
            .map_err(|e| Self::fail(tool, format!("request: {e}")))?;
        let status = resp.status();
        let v: serde_json::Value = resp
            .json()
            .map_err(|e| Self::fail(tool, format!("decode: {e}")))?;
        if !status.is_success() {
            return Err(Self::fail(tool, format!("http {status}: {v}")));
        }
        // Return the whole choice (message + finish_reason). Validate it exists: a
        // degraded endpoint can return 200 with no/empty `choices`, which must be a
        // clear error rather than a Null that later masquerades as "empty content".
        match v["choices"].as_array().and_then(|a| a.first()) {
            Some(choice) if choice.is_object() => Ok(choice.clone()),
            _ => Err(Self::fail(
                tool,
                format!("malformed response: no choices[0] ({v})"),
            )),
        }
    }

    /// Execute one tool the model called: run the bound engine `run_tool` (via the
    /// `tool_runner`) on the resolved `run_input`, or on the model's call `args` when
    /// the tool has no bound input. Returns the output rendered for the tool message.
    fn run_bound_tool(
        &mut self,
        req: &EnrichmentRequest,
        spec: &ToolSpec,
        args: &str,
    ) -> Result<Vec<u8>, EnrichError> {
        let (input, digest) = match &spec.run_input {
            Some((src, dg)) => (src.clone(), *dg),
            None => (
                InputSource::Bytes(args.as_bytes().to_vec()),
                input_digest(args.as_bytes()),
            ),
        };
        let sub = EnrichmentRequest {
            rule_id: req.rule_id.clone(),
            tool: spec.run_tool.clone(),
            input_buffer: spec.name.clone(),
            input,
            input_digest: digest,
            as_buffer: String::new(),
            contract: spec.run_contract,
            context: Vec::new(),
            tools: Vec::new(),
            outputs: Vec::new(),
        };
        let runner = self
            .tool_runner
            .as_mut()
            .ok_or_else(|| Self::fail(&req.tool, "tool called but no tool_runner configured"))?;
        runner.run(&sub)
    }
}

/// Extract the outermost JSON object from `s` (first `{` … matching last `}`), so a
/// reply wrapped in ```json fences or preceded by a Qwen3 `<think>` preamble still
/// feeds the rule's `contract: "json"` cleanly. Returns `s` unchanged if no object.
#[cfg(feature = "llm-enricher")]
fn extract_json_object(s: &str) -> &str {
    match (s.find('{'), s.rfind('}')) {
        (Some(a), Some(b)) if b >= a => &s[a..=b],
        _ => s,
    }
}

/// Sniff an image MIME type from leading magic bytes, so an enrichment input that is
/// an image (a ClippyShot screenshot/QR render) is sent as a multimodal `image_url`
/// part rather than mojibake text. `None` ⇒ treat the input as text.
#[cfg(feature = "llm-enricher")]
fn image_mime(b: &[u8]) -> Option<&'static str> {
    if b.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
        Some("image/png")
    } else if b.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if b.starts_with(b"GIF8") {
        Some("image/gif")
    } else if b.len() >= 12 && &b[0..4] == b"RIFF" && &b[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

/// An OpenAI multimodal `image_url` content part with a base64 `data:` URI.
#[cfg(feature = "llm-enricher")]
fn image_url_part(mime: &str, bytes: &[u8]) -> serde_json::Value {
    serde_json::json!({
        "type": "image_url",
        "image_url": {"url": format!("data:{mime};base64,{}", base64(bytes))},
    })
}

/// Standard base64 (RFC 4648, padded) — small + dependency-free, for the image
/// `data:` URI. Avoids pulling a base64 crate just for the enricher.
#[cfg(feature = "llm-enricher")]
fn base64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(A[(n >> 18 & 63) as usize] as char);
        out.push(A[(n >> 12 & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            A[(n >> 6 & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            A[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(feature = "llm-enricher")]
impl Enricher for LlmEnricher {
    fn run(&mut self, req: &EnrichmentRequest) -> Result<Vec<u8>, EnrichError> {
        let input = req
            .input_bytes()
            .map_err(|e| Self::fail(&req.tool, format!("read input: {e}")))?;

        // Build the user message from the primary input + any context parts. An image
        // (magic-sniffed) becomes a base64 `data:` image_url part; text becomes a text
        // part (context text is prefixed with its label so the model knows what it is,
        // e.g. "qr_url: http://…"). The primary image carries `image_prompt` as its
        // text. A single text part collapses to a plain string (the common case).
        let mut parts: Vec<serde_json::Value> = Vec::new();
        match image_mime(&input) {
            Some(mime) => {
                parts.push(serde_json::json!({"type": "text", "text": self.image_prompt}));
                parts.push(image_url_part(mime, &input));
            }
            None => parts
                .push(serde_json::json!({"type": "text", "text": String::from_utf8_lossy(&input)})),
        }
        for c in &req.context {
            let b = c
                .input
                .bytes()
                .map_err(|e| Self::fail(&req.tool, format!("read context '{}': {e}", c.label)))?;
            match image_mime(&b) {
                Some(mime) => parts.push(image_url_part(mime, &b)),
                None => parts.push(serde_json::json!({
                    "type": "text",
                    "text": format!("{}: {}", c.label, String::from_utf8_lossy(&b)),
                })),
            }
        }
        let user_content =
            if parts.len() == 1 && parts[0].get("type").and_then(|t| t.as_str()) == Some("text") {
                parts[0]["text"].clone()
            } else {
                serde_json::Value::Array(parts)
            };

        let mut messages = serde_json::json!([
            {"role": "system", "content": self.system_prompt},
            {"role": "user", "content": user_content},
        ]);

        // Single-shot unless the rule advertises tools AND a broker is wired.
        let agentic = !req.tools.is_empty() && self.tool_runner.is_some();
        let tool_schemas = agentic.then(|| {
            serde_json::Value::Array(
                req.tools
                    .iter()
                    .map(|t| {
                        serde_json::json!({
                            "type": "function",
                            "function": {
                                "name": t.name,
                                "description": t.description,
                                "parameters": t.parameters,
                            },
                        })
                    })
                    .collect(),
            )
        });

        // Agentic loop: the model may REQUEST tool calls; the broker executes each
        // locally and feeds results back, until the model returns a final answer
        // (or `max_tool_rounds` is hit). A non-agentic call runs the loop body once.
        let mut rounds = 0;
        loop {
            let choice = self.post_chat(&req.tool, &messages, tool_schemas.as_ref())?;
            let msg = &choice["message"];
            let calls = msg["tool_calls"].as_array().filter(|c| !c.is_empty());
            if let Some(calls) = calls {
                if rounds >= self.max_tool_rounds {
                    return Err(Self::fail(
                        &req.tool,
                        format!("exceeded max_tool_rounds ({})", self.max_tool_rounds),
                    ));
                }
                rounds += 1;
                let calls = calls.clone();
                messages.as_array_mut().unwrap().push(msg.clone()); // assistant turn w/ calls
                for call in &calls {
                    let id = call["id"].as_str().unwrap_or("");
                    let name = call["function"]["name"].as_str().unwrap_or("");
                    let args = call["function"]["arguments"].as_str().unwrap_or("{}");
                    let result = match req.tools.iter().find(|t| t.name == name) {
                        Some(spec) => {
                            let out = self.run_bound_tool(req, spec, args)?;
                            String::from_utf8_lossy(&out).into_owned()
                        }
                        None => format!("error: unknown tool '{name}'"),
                    };
                    messages.as_array_mut().unwrap().push(serde_json::json!({
                        "role": "tool", "tool_call_id": id, "content": result,
                    }));
                }
                continue;
            }
            // No tool call → final answer. The FINAL answer is `message.content`;
            // reasoning models leave it null until they finish, so an empty content
            // (finish_reason="length") is an actionable error, not a silent miss. We
            // do NOT mine the reasoning field — it echoes the prompt's example schema.
            let content = msg["content"].as_str().unwrap_or("");
            if content.trim().is_empty() {
                let finish = choice["finish_reason"].as_str().unwrap_or("?");
                return Err(Self::fail(
                    &req.tool,
                    format!(
                        "empty message.content (finish_reason={finish}); raise max_tokens so a \
                         reasoning model emits its final answer after the reasoning"
                    ),
                ));
            }
            return Ok(extract_json_object(content).as_bytes().to_vec());
        }
    }
}

#[cfg(test)]
mod output_tests {
    use super::{base64_decode, json_path};

    #[test]
    fn base64_decode_roundtrips_known_vectors() {
        assert_eq!(base64_decode("").unwrap(), b"");
        assert_eq!(base64_decode("Zg==").unwrap(), b"f");
        assert_eq!(base64_decode("Zm8=").unwrap(), b"fo");
        assert_eq!(base64_decode("Zm9v").unwrap(), b"foo");
        assert_eq!(base64_decode("Zm9vYmFy").unwrap(), b"foobar");
        // whitespace tolerated; the PNG header from the projection tests.
        assert_eq!(
            base64_decode("iVBORw0K\nGgoAAQID").unwrap(),
            &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x01, 0x02, 0x03]
        );
        assert!(base64_decode("not*base64").is_none());
    }

    #[test]
    fn json_path_walks_fields_and_indices() {
        let v = serde_json::json!({
            "qr_codes": ["http://a", "http://b"],
            "meta": {"url": "http://c", "pages": [{"n": 1}, {"n": 2}]}
        });
        assert_eq!(json_path(&v, "qr_codes[0]").unwrap(), "http://a");
        assert_eq!(json_path(&v, "meta.url").unwrap(), "http://c");
        assert_eq!(
            json_path(&v, "meta.pages[1].n").unwrap(),
            &serde_json::json!(2)
        );
        assert!(json_path(&v, "missing").is_none());
        assert!(json_path(&v, "qr_codes[9]").is_none());
    }
}

#[cfg(all(test, feature = "llm-enricher"))]
mod llm_tests {
    use super::extract_json_object;

    #[test]
    fn strips_markdown_fences() {
        let s = "```json\n{\"verdict\":\"malicious\",\"score\":91}\n```";
        assert_eq!(
            extract_json_object(s),
            "{\"verdict\":\"malicious\",\"score\":91}"
        );
    }

    #[test]
    fn strips_reasoning_preamble() {
        let s = "<think>looks like a packer</think>\nHere: {\"verdict\":\"benign\"}";
        assert_eq!(extract_json_object(s), "{\"verdict\":\"benign\"}");
    }

    #[test]
    fn pure_json_unchanged() {
        let s = "{\"a\":1}";
        assert_eq!(extract_json_object(s), s);
    }

    #[test]
    fn no_object_returned_verbatim() {
        let s = "no json here";
        assert_eq!(extract_json_object(s), s);
    }

    #[test]
    fn base64_matches_known_vectors() {
        use super::base64;
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foob"), "Zm9vYg==");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn image_mime_sniffs_magic() {
        use super::image_mime;
        assert_eq!(
            image_mime(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]),
            Some("image/png")
        );
        assert_eq!(image_mime(&[0xFF, 0xD8, 0xFF, 0xE0]), Some("image/jpeg"));
        assert_eq!(image_mime(b"GIF89a"), Some("image/gif"));
        assert_eq!(image_mime(b"RIFF\0\0\0\0WEBPxx"), Some("image/webp"));
        assert_eq!(image_mime(b"{\"verdict\":\"x\"}"), None);
        assert_eq!(image_mime(b""), None);
    }
}
