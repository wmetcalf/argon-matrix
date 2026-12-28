//! C ABI (`extern "C"`) surface — behind the `capi` cargo feature.
//!
//! Lifecycle: [`argon_matrix_compile`] a ruleset-JSON string into an opaque handle,
//! [`argon_matrix_scan_bytes`] / [`argon_matrix_scan_json`] a document into a Detections-JSON
//! string, then release both with [`argon_matrix_ruleset_free`] / [`argon_matrix_string_free`].
//! The matching C header is `include/argon_matrix.h`.
//! Rust callers must acknowledge the pointer and ownership contracts with `unsafe`.
//!
//! ```compile_fail,E0133
//! use argon_matrix::ffi::argon_matrix_string_free;
//! argon_matrix_string_free(std::ptr::null_mut());
//! ```
//!
//! Returned allocations are owned by the caller. Release them once using the
//! matching free function, and keep them alive while a call is using them.

use std::ffi::{c_char, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;

use crate::model::Document;
use crate::scanner::RuleSet;
use crate::state::MemoryState;

/// Move a Rust `String` into a heap C string, or null if it has an interior NUL
/// (never happens for our JSON output).
fn to_c_string(s: String) -> *mut c_char {
    match CString::new(s) {
        Ok(c) => c.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

/// Borrow a C string as `&str` (None if null or not valid UTF-8).
///
/// # Safety
/// `p` must be null or a valid NUL-terminated C string for the call's duration.
unsafe fn c_str<'a>(p: *const c_char) -> Option<&'a str> {
    if p.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(p) }.to_str().ok()
}

fn scan_to_json(rs: &RuleSet, doc: &Document) -> *mut c_char {
    match serde_json::to_string(&rs.scan_scored(doc)) {
        Ok(s) => to_c_string(s),
        Err(_) => ptr::null_mut(),
    }
}

/// Return the engine version as a borrowed, NUL-terminated string with static
/// lifetime. The caller must treat it as read-only.
#[no_mangle]
pub extern "C" fn argon_matrix_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr().cast()
}

/// Compile a ruleset from a JSON string.
///
/// On success returns a non-null opaque handle and writes null to `*err_out`.
/// On failure returns null and, when `err_out` is non-null, writes an allocated
/// error string to `*err_out` (free it with [`argon_matrix_string_free`]).
///
/// # Safety
/// A non-null `rules_json` must point to a readable, NUL-terminated C string that
/// remains valid and unchanged during the call. A non-null `err_out` must be
/// aligned and valid for an exclusive write of one `*mut c_char`.
#[no_mangle]
pub unsafe extern "C" fn argon_matrix_compile(
    rules_json: *const c_char,
    err_out: *mut *mut c_char,
) -> *mut RuleSet {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let json = match unsafe { c_str(rules_json) } {
            Some(s) => s,
            None => return Err("rules_json is null or not valid UTF-8".to_string()),
        };
        RuleSet::from_json(json).map_err(|e| e.to_string())
    }));
    let (handle, err) = match outcome {
        Ok(Ok(rs)) => (Box::into_raw(Box::new(rs)), ptr::null_mut()),
        Ok(Err(msg)) => (ptr::null_mut(), to_c_string(msg)),
        Err(_) => (
            ptr::null_mut(),
            to_c_string("panic during argon_matrix_compile".to_string()),
        ),
    };
    if !err_out.is_null() {
        unsafe { *err_out = err };
    } else if !err.is_null() {
        // Caller discarded the error out-param; don't leak the string.
        unsafe { drop(CString::from_raw(err)) };
    }
    handle
}

/// Scan a raw byte buffer. Returns an allocated Detections-JSON string (free with
/// [`argon_matrix_string_free`]), or null on error. A null `name` defaults to
/// empty. A null `data` with positive `len` returns null. A zero `len` scans
/// an empty buffer, including when `data` is null.
///
/// # Safety
/// A non-null `handle` must be a live handle returned by [`argon_matrix_compile`].
/// A non-null `name` must point to a readable, NUL-terminated C string. If
/// `data` is non-null and `len` is positive, it must point to `len` initialized
/// bytes in one allocation and `len` must not exceed `isize::MAX`. The handle
/// and inputs must remain valid and unchanged during the call.
#[no_mangle]
pub unsafe extern "C" fn argon_matrix_scan_bytes(
    handle: *const RuleSet,
    name: *const c_char,
    data: *const u8,
    len: usize,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() || (data.is_null() && len != 0) {
            return ptr::null_mut();
        }
        let rs = unsafe { &*handle };
        let name = unsafe { c_str(name) }.unwrap_or("").to_string();
        let bytes = if len == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(data, len) }.to_vec()
        };
        scan_to_json(rs, &Document::from_bytes(name, bytes))
    }))
    .unwrap_or(ptr::null_mut())
}

/// Scan a JSON document string (flattened into the node model). Returns an
/// allocated Detections-JSON string (free with [`argon_matrix_string_free`]), or null on
/// error (null handle, invalid UTF-8, or the JSON does not parse).
///
/// # Safety
/// A non-null `handle` must be a live handle returned by [`argon_matrix_compile`].
/// A non-null `doc_json` must point to a readable, NUL-terminated C string.
/// Both must remain valid and unchanged during the call.
#[no_mangle]
pub unsafe extern "C" fn argon_matrix_scan_json(
    handle: *const RuleSet,
    doc_json: *const c_char,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return ptr::null_mut();
        }
        let rs = unsafe { &*handle };
        let json = match unsafe { c_str(doc_json) } {
            Some(s) => s,
            None => return ptr::null_mut(),
        };
        let value = match rs.parse_input_json(json) {
            Ok(v) => v,
            Err(_) => return ptr::null_mut(),
        };
        scan_to_json(rs, &value)
    }))
    .unwrap_or(ptr::null_mut())
}

/// Create a correlation state store for stateful scanning. `ttl` / `max_keys`
/// are negative to disable that bound (e.g. `-1, -1` = unbounded). Free with
/// [`argon_matrix_state_free`].
#[no_mangle]
pub extern "C" fn argon_matrix_state_new(ttl: i64, max_keys: i64) -> *mut MemoryState {
    let mut s = if ttl >= 0 {
        MemoryState::with_ttl(ttl as u64)
    } else {
        MemoryState::new()
    };
    if max_keys >= 0 {
        s = s.max_keys(max_keys as usize);
    }
    Box::into_raw(Box::new(s))
}

/// Free a state store from [`argon_matrix_state_new`]. Null is a no-op.
///
/// # Safety
/// A non-null `state` must be owned by the caller, returned by
/// [`argon_matrix_state_new`], and neither in use nor previously freed.
#[no_mangle]
pub unsafe extern "C" fn argon_matrix_state_free(state: *mut MemoryState) {
    if state.is_null() {
        return;
    }
    unsafe { drop(Box::from_raw(state)) };
}

/// Scan one JSON event in a correlation stream against a persistent `state`
/// (resolving `isset`/`count`, applying `set`/`unset` for the event's key).
/// Returns an allocated Detections-JSON string (free with
/// [`argon_matrix_string_free`]), or null on a null handle / bad JSON. Call
/// repeatedly over ts-ordered events with the same `state` handle.
///
/// # Safety
/// A non-null `handle` must be a live handle returned by [`argon_matrix_compile`].
/// A non-null `doc_json` must point to a readable, NUL-terminated C string, and
/// both inputs must remain valid and unchanged during the call. A non-null
/// `state` must be a live store from [`argon_matrix_state_new`] and must be
/// exclusively accessible to this call for its duration.
#[no_mangle]
pub unsafe extern "C" fn argon_matrix_scan_stateful_json(
    handle: *const RuleSet,
    doc_json: *const c_char,
    state: *mut MemoryState,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() || state.is_null() {
            return ptr::null_mut();
        }
        let rs = unsafe { &*handle };
        let store = unsafe { &mut *state };
        let json = match unsafe { c_str(doc_json) } {
            Some(s) => s,
            None => return ptr::null_mut(),
        };
        let value = match rs.parse_input_json(json) {
            Ok(v) => v,
            Err(_) => return ptr::null_mut(),
        };
        let dets = rs.score_hits(&value, rs.scan_stateful(&value, store));
        match serde_json::to_string(&dets) {
            Ok(s) => to_c_string(s),
            Err(_) => ptr::null_mut(),
        }
    }))
    .unwrap_or(ptr::null_mut())
}

/// Human-readable explanation (per-predicate match/where + scope breakdown +
/// verdict) of why each rule did or didn't match the JSON document. Returns an
/// allocated string (free with [`argon_matrix_string_free`]), or null on a null
/// handle / bad JSON.
///
/// # Safety
/// A non-null `handle` must be a live handle returned by [`argon_matrix_compile`].
/// A non-null `doc_json` must point to a readable, NUL-terminated C string.
/// Both must remain valid and unchanged during the call.
#[no_mangle]
pub unsafe extern "C" fn argon_matrix_explain_json(
    handle: *const RuleSet,
    doc_json: *const c_char,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return ptr::null_mut();
        }
        let rs = unsafe { &*handle };
        let json = match unsafe { c_str(doc_json) } {
            Some(s) => s,
            None => return ptr::null_mut(),
        };
        let value: serde_json::Value = match serde_json::from_str(json) {
            Ok(v) => v,
            Err(_) => return ptr::null_mut(),
        };
        let doc = Document::from_json(&value);
        let text = crate::explain::explain(rs, &doc)
            .iter()
            .map(|r| r.render())
            .collect::<Vec<_>>()
            .join("\n");
        to_c_string(text)
    }))
    .unwrap_or(ptr::null_mut())
}

/// Like [`argon_matrix_explain_json`] but resolves correlation
/// (`key`/`isset`/`count`) against `state` — read-only (the store is not
/// mutated). Null on a null handle/state or bad JSON.
///
/// # Safety
/// A non-null `handle` must be a live handle returned by [`argon_matrix_compile`].
/// A non-null `doc_json` must point to a readable, NUL-terminated C string.
/// A non-null `state` must be a live store from [`argon_matrix_state_new`].
/// All inputs must remain valid and unchanged during the call.
#[no_mangle]
pub unsafe extern "C" fn argon_matrix_explain_stateful_json(
    handle: *const RuleSet,
    doc_json: *const c_char,
    state: *const MemoryState,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() || state.is_null() {
            return ptr::null_mut();
        }
        let rs = unsafe { &*handle };
        let store = unsafe { &*state };
        let json = match unsafe { c_str(doc_json) } {
            Some(s) => s,
            None => return ptr::null_mut(),
        };
        let value: serde_json::Value = match serde_json::from_str(json) {
            Ok(v) => v,
            Err(_) => return ptr::null_mut(),
        };
        let doc = Document::from_json(&value);
        let text = crate::explain::explain_stateful(rs, &doc, store)
            .iter()
            .map(|r| r.render())
            .collect::<Vec<_>>()
            .join("\n");
        to_c_string(text)
    }))
    .unwrap_or(ptr::null_mut())
}

/// Free a ruleset handle returned by [`argon_matrix_compile`]. Null is a no-op.
///
/// # Safety
/// A non-null `handle` must be owned by the caller, returned by
/// [`argon_matrix_compile`], and neither in use nor previously freed.
#[no_mangle]
pub unsafe extern "C" fn argon_matrix_ruleset_free(handle: *mut RuleSet) {
    if handle.is_null() {
        return;
    }
    unsafe { drop(Box::from_raw(handle)) };
}

/// Free an owned string returned by this API. Null is a no-op.
///
/// # Safety
/// A non-null `s` must be an owned string returned by this API. It must not be
/// in use or previously freed, and its terminating NUL must be in the original
/// position without any interior NULs.
#[no_mangle]
pub unsafe extern "C" fn argon_matrix_string_free(s: *mut c_char) {
    if s.is_null() {
        return;
    }
    unsafe { drop(CString::from_raw(s)) };
}

/// Allocate `len` bytes of linear memory and return a pointer the caller can write
/// into (e.g. a WASI/JS host writing a ruleset string or a document buffer before
/// calling `argon_matrix_compile` / `argon_matrix_scan_bytes`). Returns null on a
/// zero length or allocation failure. Release with [`argon_matrix_dealloc`] passing
/// the SAME `len`. Primarily for wasm hosts, which can't otherwise allocate in the
/// module's linear memory; harmless elsewhere.
#[no_mangle]
pub extern "C" fn argon_matrix_alloc(len: usize) -> *mut u8 {
    if len == 0 {
        return ptr::null_mut();
    }
    // A leading usize stores the layout size so `dealloc` is exact even if a caller
    // loses track — but we require the same `len` back, so keep it simple: Vec route.
    let mut buf = Vec::<u8>::with_capacity(len);
    let p = buf.as_mut_ptr();
    std::mem::forget(buf);
    p
}

/// Free memory from [`argon_matrix_alloc`]. `len` MUST match the original allocation.
///
/// # Safety
/// If `ptr` is non-null and `len` is positive, `ptr` must be an allocation
/// returned by [`argon_matrix_alloc`] for exactly `len` bytes that the caller
/// owns and has not already released. No other code may be using the allocation.
#[no_mangle]
pub unsafe extern "C" fn argon_matrix_dealloc(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    // Reconstruct the Vec with the exact capacity it was created with (== len).
    unsafe { drop(Vec::from_raw_parts(ptr, 0, len)) };
}

/// Perceptual-hash RGBA8 pixels (row-major, `width*height*4` bytes — e.g. a canvas
/// `ImageData.data`) into a rosetta-squint phash hex string, for feeding a `hamming`
/// predicate. `hash_size` 8 → the standard 64-bit / 16-hex hash. Returns an allocated
/// C string (free with [`argon_matrix_string_free`]), or null on a size mismatch /
/// bad input. Lets a wasm host do client-side visual matching without a separate
/// image module.
///
/// # Safety
/// A non-null `rgba` must point to `rgba_len` initialized bytes in one allocation,
/// and `rgba_len` must not exceed `isize::MAX`. The bytes must remain valid and
/// unchanged during the call.
#[cfg(feature = "capi")]
#[no_mangle]
pub unsafe extern "C" fn argon_matrix_phash_rgba(
    width: u32,
    height: u32,
    rgba: *const u8,
    rgba_len: usize,
    hash_size: usize,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        if rgba.is_null() || rgba_len != (width as usize) * (height as usize) * 4 {
            return ptr::null_mut();
        }
        let pixels = unsafe { std::slice::from_raw_parts(rgba, rgba_len) }.to_vec();
        let Some(img) = image::RgbaImage::from_raw(width, height, pixels) else {
            return ptr::null_mut();
        };
        match rosetta_squint_hash::phash(&image::DynamicImage::ImageRgba8(img), hash_size) {
            Ok(h) => to_c_string(h.to_hex()),
            Err(_) => ptr::null_mut(),
        }
    }))
    .unwrap_or(ptr::null_mut())
}

/// Apply the compiled scoring policy to external findings.
/// # Safety
/// The handle must be live and findings must point to a NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn argon_matrix_score_json(
    handle: *const RuleSet,
    findings: *const c_char,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let rs = unsafe { handle.as_ref() }?;
        let input: Vec<crate::scoring::Finding> =
            crate::scoring::Finding::parse_json(unsafe { c_str(findings) }?).ok()?;
        let decisions = rs.score_findings(&input).ok()?;
        Some(to_c_string(serde_json::to_string(&decisions).ok()?))
    }))
    .ok()
    .flatten()
    .unwrap_or(ptr::null_mut())
}
