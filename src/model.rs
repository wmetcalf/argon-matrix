//! The generic document model the engine matches over.
//!
//! Input from any source (raw bytes, a structured JSON document produced by an
//! engine like ClippyShot/RedTusk, …) is normalized into a flat set of
//! addressable [`Node`]s. Each node carries its `path`, `depth`, and leaf
//! `name`, so "match buffer `ocr` at any level" is just selecting every node
//! whose name is `ocr` — depth-agnostic, no recursive-descent query needed.

/// A scalar value living at one node of the document.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Bytes(Vec<u8>),
    Str(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    Null,
}

impl Value {
    /// View string/bytes values as a byte slice for content/regex matching.
    /// Non-textual scalars return `None`.
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            Value::Str(s) => Some(s.as_bytes()),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }
}

/// One addressable unit of the flattened document.
#[derive(Debug, Clone)]
pub struct Node {
    /// Full path, e.g. `extraction.entries[3].ocr`.
    pub path: String,
    /// Nesting depth from the document root.
    pub depth: usize,
    /// Leaf/buffer name, e.g. `ocr`. Array elements inherit their container's name.
    pub name: String,
    pub value: Value,
}

/// The generic document: a flat, addressable node set, plus an optional record of
/// which buffers are backed by a file on disk (see [`push_file_buffer`]).
///
/// [`push_file_buffer`]: Document::push_file_buffer
#[derive(Debug, Clone, Default)]
pub struct Document {
    pub nodes: Vec<Node>,
    /// Buffer name → (backing file path, precomputed SHA-256). Lets an enrichment
    /// callout over that buffer be a zero-copy path handoff with a free cache key,
    /// without the matcher caring where bytes came from. Empty for pure buffers.
    file_sources: std::collections::HashMap<String, (std::path::PathBuf, [u8; 32])>,
    /// How many sub-trees were cut at the flatten depth cap (see
    /// [`MAX_FLATTEN_DEPTH`]). Non-zero means the document was deeper (or cyclic)
    /// than the cap and is INCOMPLETE — surfaced as data so a host can log it / record
    /// it in a Safety Label rather than silently scanning a truncated document.
    flatten_truncations: usize,
    // Flattening does not escape separators. Never use ambiguous keys as
    // evidence for reducing risk, even if they occur on an ancestor.
    pub(crate) ambiguous_paths: bool,
    pub(crate) ambiguous_input: bool,
}

/// Default cap on structured-flattening recursion depth. Bounds the call stack
/// against hostile deeply-nested or cyclic inputs (a cycle hits the cap and stops),
/// while being far deeper than any real forensic document. Override with
/// [`Document::from_tree_with_max_depth`].
pub const MAX_FLATTEN_DEPTH: usize = 1024;

impl Document {
    pub fn new() -> Self {
        Document::default()
    }

    /// Build a document directly from a node set (no file-backed buffers).
    pub fn from_nodes(nodes: Vec<Node>) -> Self {
        Document {
            nodes,
            ..Default::default()
        }
    }

    /// Inject a derived/enrichment buffer: one bytes node whose `name` and `path`
    /// are both `buffer`, so it is selectable by `buffer:<name>` and `path:<name>`.
    /// Used to feed an external tool's output back into the engine for a re-scan.
    pub fn push_bytes_buffer(&mut self, buffer: impl Into<String>, bytes: Vec<u8>) {
        let buffer = buffer.into();
        self.nodes.push(Node {
            path: buffer.clone(),
            depth: 0,
            name: buffer,
            value: Value::Bytes(bytes),
        });
    }

    /// Inject a STRUCTURED enrichment artifact: flatten `value` into nodes under
    /// the `prefix` namespace (so a top-level key `k` becomes path `prefix.k`, name
    /// `k`), plus a presence marker node named/pathed `prefix`. Lets an enricher
    /// (e.g. a PE parser) emit a struct the matcher selects with `path:"prefix.k"` /
    /// `buffer:"k"` + `eq`/`in`/compare/`exists` — no format parsing in the matcher.
    pub fn push_json_buffer(&mut self, prefix: &str, value: &serde_json::Value) {
        self.push_tree_buffer(prefix, value);
    }

    /// Inject a structured artifact from any [`TreeSource`] (a `serde_json::Value`,
    /// or a Python object under the `python` feature) under the `prefix` namespace.
    /// Reuses the one flattening algorithm so a host can inject native objects too.
    pub fn push_tree_buffer(&mut self, prefix: &str, value: &dyn TreeSource) {
        // Presence marker so `has_buffer(prefix)` is true (the enrich loop's
        // already-injected guard) and `path:prefix exists` works.
        self.nodes.push(Node {
            path: prefix.to_string(),
            depth: 0,
            name: prefix.to_string(),
            value: Value::Bool(true),
        });
        // Injected enrichment output is depth-capped too (a hostile tool envelope
        // could be deeply nested); truncations accumulate on the document.
        walk(
            value,
            prefix,
            prefix,
            0,
            MAX_FLATTEN_DEPTH,
            &mut self.nodes,
            &mut self.flatten_truncations,
            &mut self.ambiguous_paths,
        );
    }

    /// Whether any node carries the buffer `name` (by node name OR path — covers
    /// both `from_json` name-keyed and `from_bytes` path-keyed nodes).
    pub fn has_buffer(&self, name: &str) -> bool {
        self.nodes.iter().any(|n| n.name == name || n.path == name)
    }

    /// The bytes of the first node carrying buffer `name` (name OR path), if any.
    pub fn buffer_bytes(&self, name: &str) -> Option<&[u8]> {
        self.nodes
            .iter()
            .find(|n| n.name == name || n.path == name)
            .and_then(|n| n.value.as_bytes())
    }

    /// Present a single raw byte buffer as a one-node document.
    pub fn from_bytes(name: impl Into<String>, bytes: Vec<u8>) -> Self {
        Document {
            nodes: vec![Node {
                path: name.into(),
                depth: 0,
                name: String::new(),
                value: Value::Bytes(bytes),
            }],
            ..Default::default()
        }
    }

    /// Register a **file-backed buffer**: read `path` once (the matcher needs the
    /// bytes resident to match content gates), push it as the buffer `name`, AND
    /// record the path + precomputed SHA-256 so an enrichment callout over `name`
    /// is a zero-copy path handoff with a free cache key. The matcher is unchanged —
    /// it matches the resident bytes; only [`scan_enriched`] consults the backing
    /// path. Returns any read error.
    ///
    /// [`scan_enriched`]: crate::scanner::RuleSet::scan_enriched
    pub fn push_file_buffer(
        &mut self,
        name: impl Into<String>,
        path: impl Into<std::path::PathBuf>,
    ) -> std::io::Result<()> {
        let name = name.into();
        let path = path.into();
        let bytes = std::fs::read(&path)?;
        let digest = crate::enrich::input_digest(&bytes);
        self.push_bytes_buffer(name.clone(), bytes);
        self.file_sources.insert(name, (path, digest));
        Ok(())
    }

    /// The backing `(path, digest)` for a file-backed buffer, if `name` was
    /// registered via [`push_file_buffer`](Document::push_file_buffer).
    pub fn file_source(&self, name: &str) -> Option<&(std::path::PathBuf, [u8; 32])> {
        self.file_sources.get(name)
    }

    /// Flatten a `serde_json::Value` into addressable nodes. Object keys become
    /// the node `name`; array elements inherit their container's key as `name`
    /// (so `entries[*].ocr` all share name `ocr`).
    pub fn from_json(v: &serde_json::Value) -> Self {
        Self::from_tree(v)
    }

    /// Flatten any [`TreeSource`] into addressable nodes. The single flattening
    /// algorithm behind every structured entry point (`from_json`, and the Python
    /// `scan_obj` dict path), so path/name/depth and array-element naming are
    /// identical regardless of where the tree came from — and a binary leaf
    /// (`Value::Bytes`) is preserved, which a JSON round-trip cannot carry.
    pub fn from_tree(src: &dyn TreeSource) -> Self {
        Self::from_tree_with_max_depth(src, MAX_FLATTEN_DEPTH)
    }

    /// As [`from_tree`](Self::from_tree) with an explicit flatten depth cap. Sub-trees
    /// deeper than `max_depth` are not descended (bounding the stack against hostile
    /// deeply-nested / cyclic inputs); each cut is counted in
    /// [`flatten_truncations`](Self::flatten_truncations).
    pub fn from_tree_with_max_depth(src: &dyn TreeSource, max_depth: usize) -> Self {
        let mut nodes = Vec::new();
        let mut truncations = 0usize;
        let mut ambiguous_paths = false;
        walk(
            src,
            "",
            "",
            0,
            max_depth,
            &mut nodes,
            &mut truncations,
            &mut ambiguous_paths,
        );
        Document {
            nodes,
            flatten_truncations: truncations,
            ambiguous_paths,
            ..Default::default()
        }
    }

    /// Number of sub-trees cut at the flatten depth cap. Non-zero ⇒ the document was
    /// deeper (or cyclic) than the cap and is INCOMPLETE.
    pub fn flatten_truncations(&self) -> usize {
        self.flatten_truncations
    }

    /// Select every node a [`Selector`] picks out.
    pub fn select<'a>(&'a self, sel: &Selector) -> Vec<&'a Node> {
        self.nodes.iter().filter(|n| sel.matches(n)).collect()
    }
}

/// One level of a source tree being flattened (see [`TreeSource`]).
pub enum Shape {
    /// A keyed object — its `entries` become named child nodes.
    Object,
    /// An ordered array — its `items` inherit the container's name.
    Array,
    /// A scalar leaf carrying its value (binary stays [`Value::Bytes`]).
    Leaf(Value),
}

/// A tree that can be flattened into a [`Document`]'s nodes. Implemented for
/// `serde_json::Value` and (under the `python` feature) for a Python object, so
/// every entry point reuses [`Document::from_tree`]'s one flattening algorithm.
/// Embedders can implement it for their own container types too.
pub trait TreeSource {
    /// This node's shape; `Leaf` carries the scalar value.
    fn shape(&self) -> Shape;
    /// For an `Object`, invoke `f(key, child)` for each entry (no-op otherwise).
    fn entries(&self, f: &mut dyn FnMut(&str, &dyn TreeSource));
    /// For an `Array`, invoke `f(child)` for each element (no-op otherwise).
    fn items(&self, f: &mut dyn FnMut(&dyn TreeSource));
}

#[allow(clippy::too_many_arguments)]
fn walk(
    v: &dyn TreeSource,
    path: &str,
    name: &str,
    depth: usize,
    max_depth: usize,
    out: &mut Vec<Node>,
    truncations: &mut usize,
    ambiguous: &mut bool,
) {
    // Depth cap: stop descending past `max_depth`. Bounds the call stack against
    // hostile deeply-nested or cyclic sources (a cycle re-enters until the cap), and
    // records the cut so the truncation is visible rather than silent.
    if depth > max_depth {
        *truncations += 1;
        return;
    }
    match v.shape() {
        Shape::Object => v.entries(&mut |k, child| {
            *ambiguous |= k.is_empty() || k.contains(['.', '[', ']']);
            let p = if path.is_empty() {
                k.to_string()
            } else {
                format!("{path}.{k}")
            };
            walk(
                child,
                &p,
                k,
                depth + 1,
                max_depth,
                out,
                truncations,
                ambiguous,
            );
        }),
        Shape::Array => {
            let mut i = 0usize;
            v.items(&mut |child| {
                let p = format!("{path}[{i}]");
                walk(
                    child,
                    &p,
                    name,
                    depth + 1,
                    max_depth,
                    out,
                    truncations,
                    ambiguous,
                );
                i += 1;
            });
        }
        Shape::Leaf(val) => out.push(leaf(path, name, depth, val)),
    }
}

impl TreeSource for serde_json::Value {
    fn shape(&self) -> Shape {
        use serde_json::Value as J;
        match self {
            J::Object(_) => Shape::Object,
            J::Array(_) => Shape::Array,
            J::String(s) => Shape::Leaf(Value::Str(s.clone())),
            J::Number(n) => Shape::Leaf(if let Some(i) = n.as_i64() {
                Value::Int(i)
            } else {
                Value::Float(n.as_f64().unwrap_or(0.0))
            }),
            J::Bool(b) => Shape::Leaf(Value::Bool(*b)),
            J::Null => Shape::Leaf(Value::Null),
        }
    }

    fn entries(&self, f: &mut dyn FnMut(&str, &dyn TreeSource)) {
        if let serde_json::Value::Object(map) = self {
            for (k, child) in map {
                f(k, child as &dyn TreeSource);
            }
        }
    }

    fn items(&self, f: &mut dyn FnMut(&dyn TreeSource)) {
        if let serde_json::Value::Array(arr) = self {
            for child in arr {
                f(child as &dyn TreeSource);
            }
        }
    }
}

fn leaf(path: &str, name: &str, depth: usize, value: Value) -> Node {
    Node {
        path: path.to_string(),
        depth,
        name: name.to_string(),
        value,
    }
}

/// Picks which nodes a predicate applies to.
///
/// `Name` is depth-agnostic (every node with that leaf name, at any level) —
/// which is exactly the "deep / recurse-through-all" selector. `Path` targets one
/// exact location, OR — if it contains one or more `[*]` array-index wildcards —
/// every leaf whose path matches with any concrete index in those slots (e.g.
/// `entries[*].qr.codes[*].data` selects across all entries/codes). `Any` is the
/// catch-all (`*`) buffer.
///
/// A wildcard `Path` typically selects MANY nodes; the predicate's `quantify`
/// (`any` (default) / `all` / `none` / `count>=N`) then decides how many of them
/// must match — so "any extracted image's QR decodes to a URL" is
/// `path:"…entries[*]…codes[*].data"` with the default `any` quantifier.
#[derive(Debug, Clone, PartialEq)]
pub enum Selector {
    Name(String),
    Path(String),
    Any,
}

impl Selector {
    pub fn matches(&self, n: &Node) -> bool {
        match self {
            Selector::Name(s) => &n.name == s,
            Selector::Path(p) => path_matches(p, &n.path),
            Selector::Any => true,
        }
    }
}

/// Match a `path:` selector against a node path. Plain string equality, except a
/// `[*]` token in `pattern` is an array-index wildcard matching exactly one
/// concrete `[<digits>]` index in `path`. Recall-safe by construction: with no
/// `[*]` it is identical to the old exact-equality behavior.
pub(crate) fn path_matches(pattern: &str, path: &str) -> bool {
    // Exact hit first — the only way a wildcard-free selector matches, and the
    // common case. `contains` only runs once the cheap compare has failed.
    if pattern == path {
        return true;
    }
    pattern.contains("[*]") && glob_match(pattern, path)
}

/// Walk a `[*]`-bearing `pattern` against `path`: literal runs must match exactly,
/// and each `[*]` must line up with one concrete `[<digits>]` index token.
fn glob_match(pattern: &str, path: &str) -> bool {
    let mut parts = pattern.split("[*]");
    // `split` always yields ≥1 part; the first is the literal prefix before any `[*]`.
    let first = parts.next().unwrap_or("");
    let Some(mut rest) = path.strip_prefix(first) else {
        return false;
    };
    for lit in parts {
        // Each `[*]` consumes exactly one `[<digits>]` index token...
        let Some(after_idx) = strip_index(rest) else {
            return false;
        };
        // ...immediately followed by the next literal run.
        let Some(after_lit) = after_idx.strip_prefix(lit) else {
            return false;
        };
        rest = after_lit;
    }
    rest.is_empty()
}

/// Strip a leading `[<digits>]` (a concrete array index), returning the remainder.
fn strip_index(s: &str) -> Option<&str> {
    let s = s.strip_prefix('[')?;
    let end = s.find(']')?;
    let (idx, after) = s.split_at(end);
    if idx.is_empty() || !idx.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(&after[1..]) // drop the ']'
}

#[cfg(test)]
mod flatten_depth_tests {
    use super::Document;
    use serde_json::json;

    // Build a JSON object nested `n` levels deep: {"a":{"a":{...{"v":1}}}}.
    fn nested(n: usize) -> serde_json::Value {
        let mut v = json!({"v": 1});
        for _ in 0..n {
            v = json!({ "a": v });
        }
        v
    }

    #[test]
    fn depth_cap_truncates_and_counts() {
        let deep = nested(50);
        // A cap shallower than the structure cuts sub-trees and records it.
        let doc = Document::from_tree_with_max_depth(&deep, 5);
        assert!(
            doc.flatten_truncations() > 0,
            "deep tree should be truncated"
        );
        assert!(
            doc.nodes.iter().all(|n| n.depth <= 6),
            "no node should exceed the cap"
        );
    }

    #[test]
    fn within_cap_is_complete() {
        let shallow = nested(50);
        let doc = Document::from_tree_with_max_depth(&shallow, 1024);
        assert_eq!(
            doc.flatten_truncations(),
            0,
            "well within the cap → complete"
        );
        assert!(
            doc.nodes
                .iter()
                .any(|n| matches!(&n.value, super::Value::Int(1))),
            "the deep leaf is present"
        );
    }
}
