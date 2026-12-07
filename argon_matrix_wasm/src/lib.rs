//! `argon-matrix-wasm` — wasm-bindgen bindings for the argon-matrix detection engine.
//!
//! Runs the unchanged engine in the browser (extension service worker / page):
//! compile a ruleset once, scan DOM-snapshot JSON documents or raw bytes per event.
//! Everything stays client-side — rules come in, verdicts come out, page content
//! never leaves the machine.
//!
//! The PCRE2 tier does not exist on wasm (C, and no runtime codegen for its JIT):
//! `engine:"pcre2"` and `wide`+look-around/back-reference rules fail closed at
//! compile time; the linear engine (WASM SIMD via aho-corasick/memchr) and
//! fancy-regex (pure Rust) cover the rest. Perceptual hashing IS available:
//! [`phash_rgba`] turns canvas `ImageData` pixels into a rosetta-squint hex hash the
//! engine's `hamming` predicate matches against (visual brand-impersonation rules).

use argon_matrix::{Config, Document, RuleSet, ScanLimits};
use wasm_bindgen::prelude::*;

/// Conservative fail-safe caps for in-browser scans — page content is untrusted by
/// definition. Mirrors the pg_argon_matrix in-DB defaults; hits are surfaced in the
/// `diagnostics` object of every scan result rather than silently truncating.
fn scan_config() -> Config {
    Config {
        limits: ScanLimits {
            max_node_bytes: Some(16 * 1024 * 1024),
            max_derived_nodes: Some(100_000),
            max_for_iterations: Some(1_000_000),
            max_enrich_input_bytes: None, // enrichment callouts are not used in-browser
            max_hash_radius: Some(24),    // BK-tree degenerates past ~24/64 bits
        },
        ..Default::default()
    }
}

/// A compiled ruleset, held in wasm memory. Compile once (per worker), scan many.
#[wasm_bindgen]
pub struct WasmRuleSet {
    inner: RuleSet,
}

#[wasm_bindgen]
impl WasmRuleSet {
    /// Compile a ruleset from the argon-matrix JSON DSL. Throws (JS exception) on a
    /// parse/compile error with the engine's actionable message.
    #[wasm_bindgen(constructor)]
    pub fn new(rules_json: &str) -> Result<WasmRuleSet, JsError> {
        let inner = RuleSet::from_json_with(rules_json, &scan_config())
            .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(WasmRuleSet { inner })
    }

    /// Scan a JSON document (e.g. a DOM snapshot). Returns
    /// `{ detections: [...], diagnostics: {...} }` — diagnostics report any fail-safe
    /// cap hits (the scan was partial, not clean).
    #[wasm_bindgen(js_name = scanJson)]
    pub fn scan_json(&self, doc_json: &str) -> Result<JsValue, JsError> {
        let v: serde_json::Value =
            serde_json::from_str(doc_json).map_err(|e| JsError::new(&format!("bad doc: {e}")))?;
        self.scan_doc(&Document::from_json(&v))
    }

    /// Scan raw bytes (e.g. a download body) as a single-buffer document named `name`.
    #[wasm_bindgen(js_name = scanBytes)]
    pub fn scan_bytes(&self, name: &str, bytes: &[u8]) -> Result<JsValue, JsError> {
        self.scan_doc(&Document::from_bytes(name, bytes.to_vec()))
    }

    fn scan_doc(&self, doc: &Document) -> Result<JsValue, JsError> {
        let (detections, diag) = self.inner.scan_with_diagnostics(doc);
        let mut diagnostics =
            serde_json::to_value(&diag).map_err(|e| JsError::new(&e.to_string()))?;
        diagnostics["any_capped"] = diag.any_capped().into();
        let result = serde_json::json!({
            "detections": detections,
            "diagnostics": diagnostics,
        });
        // json_compatible: plain JS objects/arrays (not Map), matching JSON semantics.
        use serde::Serialize;
        result
            .serialize(&serde_wasm_bindgen::Serializer::json_compatible())
            .map_err(|e| JsError::new(&e.to_string()))
    }
}

/// Perceptual-hash RGBA pixels (canvas `ImageData.data`, row-major RGBA8) into a
/// rosetta-squint phash hex string — feed the result into a document buffer matched
/// by a `hamming` predicate. `hash_size` 8 gives the standard 64-bit / 16-hex hash.
#[wasm_bindgen(js_name = phashRgba)]
pub fn phash_rgba(
    width: u32,
    height: u32,
    rgba: &[u8],
    hash_size: usize,
) -> Result<String, JsError> {
    let img = image::RgbaImage::from_raw(width, height, rgba.to_vec())
        .ok_or_else(|| JsError::new("rgba buffer does not match width*height*4"))?;
    let hash = rosetta_squint_hash::phash(&image::DynamicImage::ImageRgba8(img), hash_size)
        .map_err(|e| JsError::new(&e.to_string()))?;
    Ok(hash.to_hex())
}

/// Engine version (the argon-matrix crate version this module was built from).
#[wasm_bindgen]
pub fn version() -> String {
    argon_matrix::VERSION.to_string()
}

#[cfg(test)]
mod tests {
    #[test]
    fn reports_the_engine_crate_version() {
        assert_eq!(super::version(), argon_matrix::VERSION);
    }
}
