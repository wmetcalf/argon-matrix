//! PyO3 Python bindings — behind the `python` / `python-extension` features.
//!
//! Exposes a `RuleSet` class mirroring the core engine: construct it from a
//! ruleset-JSON string, then `scan_json` / `scan_bytes` to get the detections as
//! a JSON string. JSON parse errors, including the parser's nesting limit, raise
//! `ValueError`. A native object or structured enrichment value that exceeds the
//! flatten depth cap raises `IncompleteScanError`, a `ValueError` subclass.
//!
//! Two build paths select different pyo3 interpreter-linking features (enable
//! exactly one):
//!   * `python` — pyo3 `auto-initialize`: `cargo test --features python` embeds
//!     an interpreter (`Python::with_gil`) so the binding is exercised without
//!     maturin.
//!   * `python-extension` — pyo3 `extension-module`: the maturin wheel path; the
//!     wheel does not link libpython. Build with `maturin build` (see
//!     `pyproject.toml`, which sets `features = ["python-extension"]`).
//!
//! Either way the `#[pymodule]` below provides the `PyInit_argon_matrix` entry point.

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyByteArray, PyBytes, PyDict, PyList, PyString, PyTuple};

use crate::enrich::{InputSource, ScanOutcome};
use crate::model::{Document, Shape, TreeSource, Value};
use crate::rule::{Contract, Detection};
use crate::scanner::{IncompleteScan, RuleSet as CoreRuleSet};
use crate::state::MemoryState as CoreMemoryState;

pyo3::create_exception!(
    argon_matrix,
    IncompleteScanError,
    PyValueError,
    "The structured walk stopped at the flatten depth cap. The exception exposes \
     provisional results in `partial_detections_json` and the number of omitted subtrees \
     in `flatten_truncations`. Omitted fields can change which rules match."
);

/// Detections JSON for a complete scan; [`IncompleteScanError`] (carrying the partial
/// detections and the cut count) for a truncated one — never a silent "no match".
fn checked_json(
    rs: &CoreRuleSet,
    doc: &Document,
    res: Result<Vec<Detection>, IncompleteScan>,
) -> PyResult<String> {
    match res {
        Ok(dets) => serde_json::to_string(&rs.score_hits(doc, dets))
            .map_err(|e| PyValueError::new_err(e.to_string())),
        Err(e) => Err(incomplete_err(&e)),
    }
}

fn incomplete_err(e: &IncompleteScan) -> PyErr {
    let partial = serde_json::to_string(&e.detections).ok();
    let error = IncompleteScanError::new_err(e.to_string());
    Python::with_gil(|py| -> PyResult<()> {
        let value = error.value(py);
        value.setattr("partial_detections_json", partial)?;
        value.setattr("flatten_truncations", e.flatten_truncations)
    })
    .err()
    .unwrap_or(error)
}

/// Flatten a native Python object into argon-matrix nodes — WITHOUT a JSON round-trip, so
/// `bytes`/`bytearray`/`memoryview` are preserved as [`Value::Bytes`] (binary that
/// JSON cannot carry). `dict` keys become buffer names (so a rule's `buffer:"x"`
/// transparently selects `obj["x"]` at any depth); `list`/`tuple` elements inherit
/// the container name (identical to the JSON path via the shared [`TreeSource`]).
impl TreeSource for Bound<'_, PyAny> {
    fn shape(&self) -> Shape {
        if self.is_instance_of::<PyDict>() {
            return Shape::Object;
        }
        if self.is_instance_of::<PyList>() || self.is_instance_of::<PyTuple>() {
            return Shape::Array;
        }
        Shape::Leaf(py_leaf(self))
    }

    fn entries(&self, f: &mut dyn FnMut(&str, &dyn TreeSource)) {
        if let Ok(dict) = self.downcast::<PyDict>() {
            for (k, v) in dict.iter() {
                // Non-string keys are stringified so they remain addressable.
                let key = k
                    .str()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                f(&key, &v as &dyn TreeSource);
            }
        }
    }

    fn items(&self, f: &mut dyn FnMut(&dyn TreeSource)) {
        if let Ok(list) = self.downcast::<PyList>() {
            for item in list.iter() {
                f(&item as &dyn TreeSource);
            }
        } else if let Ok(tuple) = self.downcast::<PyTuple>() {
            for item in tuple.iter() {
                f(&item as &dyn TreeSource);
            }
        }
    }
}

/// Map a scalar Python object to a argon-matrix [`Value`]. `bool` is checked before `int`
/// (Python `bool` subclasses `int`); binary is read via the buffer protocol so
/// `bytes`, `bytearray`, and `memoryview` all become [`Value::Bytes`]. Unknown
/// types degrade to `Null` (never match) rather than a surprising coercion.
fn py_leaf(o: &Bound<'_, PyAny>) -> Value {
    if let Ok(b) = o.downcast::<PyBool>() {
        return Value::Bool(b.is_true());
    }
    if let Ok(i) = o.extract::<i64>() {
        return Value::Int(i);
    }
    if let Ok(fl) = o.extract::<f64>() {
        return Value::Float(fl);
    }
    if let Ok(s) = o.downcast::<PyString>() {
        return Value::Str(s.to_string_lossy().into_owned());
    }
    if let Some(bytes) = py_bytes(o) {
        return Value::Bytes(bytes);
    }
    Value::Null
}

/// Read `bytes`/`bytearray`, or any buffer-like object exposing `tobytes()`
/// (`memoryview`, numpy arrays, …), as raw bytes. `None` otherwise.
fn py_bytes(o: &Bound<'_, PyAny>) -> Option<Vec<u8>> {
    if let Ok(b) = o.downcast::<PyBytes>() {
        return Some(b.as_bytes().to_vec());
    }
    if let Ok(ba) = o.downcast::<PyByteArray>() {
        return Some(ba.to_vec());
    }
    // memoryview / numpy / other buffer objects expose `tobytes()`.
    let tb = o.call_method0("tobytes").ok()?;
    tb.downcast::<PyBytes>().ok().map(|b| b.as_bytes().to_vec())
}

/// A pending content-gated enrichment, mirroring [`crate::enrich::EnrichmentRequest`].
/// The host runs `tool` on the input (in-process, or a blastbox job) and feeds the
/// output back under `as_buffer` on the next `scan_enriched_*` call. The input is
/// either resident `bytes` or a file `path`: an executor that takes a file uses
/// `input_path` (zero-copy); one that must upload reads `input_bytes`. `input_digest`
/// (hex SHA-256) is the content-addressed cache key, precomputed.
#[pyclass(name = "EnrichmentRequest")]
#[derive(Clone)]
pub struct PyEnrichmentRequest {
    #[pyo3(get)]
    rule_id: String,
    #[pyo3(get)]
    tool: String,
    #[pyo3(get)]
    input_buffer: String,
    input: InputSource,
    digest: [u8; 32],
    /// The content-addressed CACHE key (folds in context + tool identity), distinct
    /// from `digest` (the primary input only) when context/tools are present.
    cache_digest: [u8; 32],
    #[pyo3(get)]
    as_buffer: String,
    #[pyo3(get)]
    contract: String,
    /// Extra labeled inputs sent alongside the primary, as `[(label, bytes)]`.
    context: Vec<(String, InputSource)>,
    /// Declarative tools advertised to the model, as `[(name, run_tool)]`.
    #[pyo3(get)]
    tools: Vec<(String, String)>,
    /// Multi-output projection specs (applied to the tool output by `project`).
    outputs: Vec<crate::rule::OutputProjection>,
}

#[pymethods]
impl PyEnrichmentRequest {
    /// The bytes to feed the tool (Python `bytes`) — for an executor that must send
    /// them (an API upload, stdin). A file-backed input is read here; prefer
    /// `input_path` when the executor can take a path.
    #[getter]
    fn input_bytes<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        let bytes = self
            .input
            .bytes()
            .map_err(|e| PyValueError::new_err(format!("reading enrichment input: {e}")))?;
        Ok(PyBytes::new(py, &bytes))
    }

    /// The backing file path (`str`) when the input is file-backed, else `None` —
    /// a file-taking executor hands this to the tool directly, no copy.
    #[getter]
    fn input_path(&self) -> Option<String> {
        self.input.path().map(|p| p.to_string_lossy().into_owned())
    }

    /// Hex SHA-256 of the PRIMARY input content.
    #[getter]
    fn input_digest(&self) -> String {
        self.digest.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Hex SHA-256 of the full cache identity — the primary input PLUS any context
    /// parts and advertised tool schemas. Cache fulfilled-enrichment results under
    /// THIS, not `input_digest`: two callouts differing only in context/tools (e.g. a
    /// multimodal or agentic LLM request) have the same `input_digest` but distinct
    /// `cache_digest`, so keying on `input_digest` would return a wrong cached result.
    #[getter]
    fn cache_digest(&self) -> String {
        self.cache_digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// Apply the request's `outputs` projections to the tool's JSON output.
    /// Merge the resulting dict into `extra` for the next `scan_enriched_*` call.
    /// Base64-decoded projections are bytes. JSON projections use native Python
    /// values so the next scan can match their structured fields. Pass
    /// `native=False` for UTF-8 bytes for strings and JSON bytes for other values.
    #[pyo3(signature = (output, *, native=true))]
    fn project<'py>(
        &self,
        py: Python<'py>,
        output: &[u8],
        native: bool,
    ) -> PyResult<Bound<'py, PyDict>> {
        let value: serde_json::Value = serde_json::from_slice(output)
            .map_err(|e| PyValueError::new_err(format!("project: invalid JSON output: {e}")))?;
        let pairs = crate::enrich::project_outputs(&self.outputs, &value, &self.tool)
            .map_err(|e| PyValueError::new_err(format!("project: {e:?}")))?;
        let loads = native
            .then(|| py.import("json")?.getattr("loads"))
            .transpose()?;
        let d = PyDict::new(py);
        for (name, projected) in pairs {
            match projected {
                crate::enrich::Projected::Bytes(b) => d.set_item(name, PyBytes::new(py, &b))?,
                crate::enrich::Projected::Json(v) => match &loads {
                    Some(loads) => d.set_item(name, loads.call1((v.to_string(),))?)?,
                    None => {
                        let text = match v {
                            serde_json::Value::String(text) => text,
                            value => value.to_string(),
                        };
                        d.set_item(name, PyBytes::new(py, text.as_bytes()))?;
                    }
                },
            }
        }
        Ok(d)
    }

    /// Extra labeled inputs sent alongside the primary, as `[(label, bytes)]` — the
    /// multimodal context parts (e.g. a screenshot paired with the primary URL).
    #[getter]
    fn context<'py>(&self, py: Python<'py>) -> PyResult<Vec<(String, Bound<'py, PyBytes>)>> {
        self.context
            .iter()
            .map(|(label, src)| {
                let bytes = src
                    .bytes()
                    .map_err(|e| PyValueError::new_err(format!("reading context input: {e}")))?;
                Ok((label.clone(), PyBytes::new(py, &bytes)))
            })
            .collect()
    }

    fn __repr__(&self) -> String {
        format!(
            "EnrichmentRequest(rule_id={:?}, tool={:?}, input_buffer={:?}, as_buffer={:?}, contract={:?}, path={:?})",
            self.rule_id, self.tool, self.input_buffer, self.as_buffer, self.contract, self.input.path()
        )
    }
}

/// Result of a pure [`PyRuleSet::scan_enriched_json`]/`scan_enriched_obj`:
/// `detections` (a JSON string, as the other scan methods return) plus
/// `enrichments` (the pending [`PyEnrichmentRequest`]s the host must fulfil).
#[pyclass(name = "ScanOutcome")]
pub struct PyScanOutcome {
    #[pyo3(get)]
    detections: String,
    enrichments: Vec<PyEnrichmentRequest>,
}

#[pymethods]
impl PyScanOutcome {
    #[getter]
    fn enrichments(&self) -> Vec<PyEnrichmentRequest> {
        self.enrichments.clone()
    }
}

fn to_py_outcome(o: ScanOutcome) -> PyResult<PyScanOutcome> {
    let detections =
        serde_json::to_string(&o.detections).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let enrichments = o
        .enrichments
        .into_iter()
        .map(|r| {
            let cache_digest = r.cache_digest();
            PyEnrichmentRequest {
                rule_id: r.rule_id,
                tool: r.tool,
                input_buffer: r.input_buffer,
                input: r.input,
                digest: r.input_digest,
                cache_digest,
                as_buffer: r.as_buffer,
                contract: match r.contract {
                    Contract::Bytes => "bytes".to_string(),
                    Contract::Json => "json".to_string(),
                },
                context: r.context.into_iter().map(|c| (c.label, c.input)).collect(),
                tools: r.tools.into_iter().map(|t| (t.name, t.run_tool)).collect(),
                outputs: r.outputs,
            }
        })
        .collect();
    Ok(PyScanOutcome {
        detections,
        enrichments,
    })
}

/// Inject `extra` (buffer names mapped to bytes-like or structured values) into
/// `doc` for a re-scan after enrichment.
fn inject_extra(doc: &mut Document, extra: Option<&Bound<'_, PyDict>>) -> PyResult<()> {
    let Some(d) = extra else { return Ok(()) };
    for (k, v) in d.iter() {
        let name = k.str()?.to_string_lossy().into_owned();
        // Bytes-like → a raw buffer (the `bytes` enrichment contract). Anything else
        // (a `dict`/`list`/scalar) → a STRUCTURED artifact flattened under `name`
        // (the `json` contract), so an enricher's parsed output (e.g. a PE struct)
        // is matched by `path:"name.field"` / `buffer:"field"`.
        match py_bytes(&v) {
            Some(bytes) => doc.push_bytes_buffer(name, bytes),
            None => doc.push_tree_buffer(&name, &v),
        }
    }
    Ok(())
}

/// Register file-backed buffers: `files` is a `dict` of buffer-name -> filesystem
/// path (`str`). Each file is read once for matching and recorded, so an enrichment
/// callout over that buffer is a zero-copy path handoff (`req.input_path`) with a
/// digest streamed from the file — no byte copy into the request. No naming
/// convention is assumed; the path is whatever the host supplies.
fn inject_files(doc: &mut Document, files: Option<&Bound<'_, PyDict>>) -> PyResult<()> {
    let Some(d) = files else { return Ok(()) };
    for (k, v) in d.iter() {
        let name = k.str()?.to_string_lossy().into_owned();
        let path = v.str()?.to_string_lossy().into_owned();
        doc.push_file_buffer(name, path)
            .map_err(|e| PyValueError::new_err(format!("reading file buffer: {e}")))?;
    }
    Ok(())
}

/// A compiled set of detection rules (Python-facing wrapper around the core).
/// Keyed correlation state for [`PyRuleSet::scan_stateful_json`]. Construct once
/// and thread it through a stream of events; `set`/`isset`/`count` are scoped to
/// each event's `key`. `ttl` bounds per-flag retention, `max_keys` the key count.
#[pyclass(name = "MemoryState")]
pub struct PyMemoryState {
    inner: CoreMemoryState,
}

#[pymethods]
impl PyMemoryState {
    #[new]
    #[pyo3(signature = (ttl=None, max_keys=None))]
    fn new(ttl: Option<u64>, max_keys: Option<usize>) -> Self {
        let mut inner = match ttl {
            Some(t) => CoreMemoryState::with_ttl(t),
            None => CoreMemoryState::new(),
        };
        if let Some(n) = max_keys {
            inner = inner.max_keys(n);
        }
        PyMemoryState { inner }
    }

    /// Number of keys currently holding live state.
    fn key_count(&self) -> usize {
        self.inner.key_count()
    }
}

#[pyclass(name = "RuleSet")]
pub struct PyRuleSet {
    inner: CoreRuleSet,
}

#[pymethods]
impl PyRuleSet {
    /// Compile a ruleset from a JSON string. Raises `ValueError` on a bad rule.
    #[new]
    fn new(rules_json: &str) -> PyResult<Self> {
        CoreRuleSet::from_json(rules_json)
            .map(|inner| PyRuleSet { inner })
            .map_err(|e| PyValueError::new_err(e.to_string()))
    }

    /// Number of compiled rules.
    fn __len__(&self) -> usize {
        self.inner.len()
    }

    /// Score external findings without rounding. Returns ordered decisions as JSON.
    fn score_json(&self, findings_json: &str) -> PyResult<String> {
        let findings: Vec<crate::scoring::Finding> =
            crate::scoring::Finding::parse_json(findings_json)
                .map_err(|e| PyValueError::new_err(format!("invalid findings JSON: {e}")))?;
        let decisions = self
            .inner
            .score_findings(&findings)
            .map_err(PyValueError::new_err)?;
        serde_json::to_string(&decisions).map_err(|e| PyValueError::new_err(e.to_string()))
    }

    /// Scan a JSON document string; returns the detections as a JSON string.
    fn scan_json(&self, doc_json: &str) -> PyResult<String> {
        let value = self
            .inner
            .parse_input_json(doc_json)
            .map_err(|e| PyValueError::new_err(format!("invalid document JSON: {e}")))?;
        checked_json(&self.inner, &value, self.inner.scan_checked(&value))
    }

    /// Scan a raw byte buffer; returns the detections as a JSON string.
    fn scan_bytes(&self, name: &str, data: Vec<u8>) -> PyResult<String> {
        let dets = self.inner.scan_scored(&Document::from_bytes(name, data));
        serde_json::to_string(&dets).map_err(|e| PyValueError::new_err(e.to_string()))
    }

    /// Scan a native Python object — a `dict`/`list`/`tuple` of scalars and binary
    /// (`bytes`/`bytearray`/`memoryview`) — preserving binary as bytes (no JSON
    /// round-trip). `dict` keys are buffer names, so one rule can match structured
    /// fields and a binary blob in the same object. Returns the detections JSON.
    ///
    /// Raises `IncompleteScanError` (a `ValueError`) when the object is nested deeper
    /// than the flatten depth cap: the result is then not a clean miss.
    fn scan_obj(&self, obj: &Bound<'_, PyAny>) -> PyResult<String> {
        let doc = Document::from_tree(obj);
        checked_json(&self.inner, &doc, self.inner.scan_checked(&doc))
    }

    /// Content-gated detection-as-code, two-channel: scan a JSON document and
    /// return a [`ScanOutcome`](PyScanOutcome) with `detections` (JSON) plus pending
    /// `enrichments`. Pass `extra` (a `dict` of buffer-name -> bytes) to inject the
    /// outputs of previously-fulfilled enrichments and re-scan. The engine executes
    /// nothing — the host runs each tool (in-process or a blastbox job) and loops:
    ///
    /// ```python
    /// buffers = {}
    /// while True:
    ///     out = rs.scan_enriched_json(doc, buffers)
    ///     if not out.enrichments: break
    ///     for req in out.enrichments:
    ///         if req.as_buffer in buffers: continue
    ///         buffers[req.as_buffer] = run_tool(req)   # uses req.input_path or req.input_bytes
    /// detections = json.loads(out.detections)
    /// ```
    ///
    /// `files` (a `dict` of buffer-name -> path `str`) registers file-backed inputs:
    /// a callout over such a buffer carries `req.input_path` for a zero-copy handoff.
    #[pyo3(signature = (doc_json, extra=None, files=None))]
    fn scan_enriched_json(
        &self,
        doc_json: &str,
        extra: Option<&Bound<'_, PyDict>>,
        files: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<PyScanOutcome> {
        let value = self
            .inner
            .parse_input_json(doc_json)
            .map_err(|e| PyValueError::new_err(format!("invalid document JSON: {e}")))?;
        let mut doc = value;
        inject_extra(&mut doc, extra)?;
        inject_files(&mut doc, files)?;
        to_py_outcome(
            self.inner
                .scan_enriched_checked(&doc)
                .map_err(|error| incomplete_err(&error))?,
        )
    }

    /// Like [`scan_enriched_json`](Self::scan_enriched_json) but over a native
    /// Python object (`dict`/`list`/`tuple`, binary preserved — see `scan_obj`).
    #[pyo3(signature = (obj, extra=None, files=None))]
    fn scan_enriched_obj(
        &self,
        obj: &Bound<'_, PyAny>,
        extra: Option<&Bound<'_, PyDict>>,
        files: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<PyScanOutcome> {
        let mut doc = Document::from_tree(obj);
        inject_extra(&mut doc, extra)?;
        inject_files(&mut doc, files)?;
        to_py_outcome(
            self.inner
                .scan_enriched_checked(&doc)
                .map_err(|error| incomplete_err(&error))?,
        )
    }

    /// Scan one JSON event in a correlation stream against a persistent
    /// [`MemoryState`](PyMemoryState), resolving `isset`/`count` and applying
    /// `set`/`unset` for the event's key. Returns the detections JSON. Loop it over
    /// ts-ordered events, threading the same `state`:
    ///
    /// ```python
    /// st = argon_matrix.MemoryState()
    /// for ev in events_ordered_by_ts:
    ///     dets = json.loads(rs.scan_stateful_json(json.dumps(ev), st))
    /// ```
    fn scan_stateful_json(
        &self,
        doc_json: &str,
        state: &Bound<'_, PyMemoryState>,
    ) -> PyResult<String> {
        let value = self
            .inner
            .parse_input_json(doc_json)
            .map_err(|e| PyValueError::new_err(format!("invalid document JSON: {e}")))?;
        let doc = value;
        let result = self
            .inner
            .scan_stateful_checked(&doc, &mut state.borrow_mut().inner);
        checked_json(&self.inner, &doc, result)
    }

    /// Like [`scan_stateful_json`](Self::scan_stateful_json) but over a native
    /// Python object (`dict`/`list`/`tuple`, binary preserved — see `scan_obj`).
    fn scan_stateful_obj(
        &self,
        obj: &Bound<'_, PyAny>,
        state: &Bound<'_, PyMemoryState>,
    ) -> PyResult<String> {
        let doc = Document::from_tree(obj);
        let result = self
            .inner
            .scan_stateful_checked(&doc, &mut state.borrow_mut().inner);
        checked_json(&self.inner, &doc, result)
    }

    /// Human-readable explanation of why each rule did or didn't match `doc_json`
    /// (per-predicate match/where + scope breakdown + verdict). Returns the rendered
    /// text for all rules.
    fn explain_json(&self, doc_json: &str) -> PyResult<String> {
        let value: serde_json::Value = serde_json::from_str(doc_json)
            .map_err(|e| PyValueError::new_err(format!("invalid document JSON: {e}")))?;
        let doc = Document::from_json(&value);
        Ok(render_all(crate::explain::explain(&self.inner, &doc)))
    }

    /// Like [`explain_json`](Self::explain_json) but resolves correlation
    /// (`key`/`isset`/`count`) against `state` — read-only (the store is not
    /// mutated). Shows the keyed timeline: resolved key, ts, each state term's
    /// observed value, and the writes a match would apply.
    fn explain_stateful_json(
        &self,
        doc_json: &str,
        state: &Bound<'_, PyMemoryState>,
    ) -> PyResult<String> {
        let value: serde_json::Value = serde_json::from_str(doc_json)
            .map_err(|e| PyValueError::new_err(format!("invalid document JSON: {e}")))?;
        let doc = Document::from_json(&value);
        let st = state.borrow();
        Ok(render_all(crate::explain::explain_stateful(
            &self.inner,
            &doc,
            &st.inner,
        )))
    }
}

/// Join the per-rule explanations into one rendered block.
fn render_all(explains: Vec<crate::explain::RuleExplain>) -> String {
    explains
        .iter()
        .map(|r| r.render())
        .collect::<Vec<_>>()
        .join("\n")
}

/// The `argon_matrix` Python module (entry point `PyInit_argon_matrix` for maturin-built wheels).
#[pymodule]
fn argon_matrix(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyRuleSet>()?;
    m.add_class::<PyMemoryState>()?;
    m.add_class::<PyScanOutcome>()?;
    m.add_class::<PyEnrichmentRequest>()?;
    m.add(
        "IncompleteScanError",
        m.py().get_type::<IncompleteScanError>(),
    )?;
    Ok(())
}
