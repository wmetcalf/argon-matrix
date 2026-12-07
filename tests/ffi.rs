//! C ABI smoke tests — item 9. Exercises the `extern "C"` surface directly
//! (only built under the `capi` feature: `cargo test --features capi`).
#![cfg(feature = "capi")]

use std::ffi::{c_char, CStr, CString};
use std::ptr;

use argon_matrix::ffi::{
    argon_matrix_compile, argon_matrix_explain_stateful_json, argon_matrix_ruleset_free,
    argon_matrix_scan_bytes, argon_matrix_scan_json, argon_matrix_scan_stateful_json,
    argon_matrix_state_free, argon_matrix_state_new, argon_matrix_string_free,
};

#[test]
fn abi_reports_the_engine_crate_version() {
    let ptr = argon_matrix::ffi::argon_matrix_version();
    assert!(!ptr.is_null());
    let version = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap();
    assert_eq!(version, env!("CARGO_PKG_VERSION"));
}

fn cstr(s: &str) -> CString {
    CString::new(s).unwrap()
}

unsafe fn take_json(p: *mut c_char) -> String {
    assert!(!p.is_null(), "expected a non-null detections string");
    let s = unsafe { CStr::from_ptr(p) }.to_str().unwrap().to_string();
    unsafe { argon_matrix_string_free(p) };
    s
}

const RULES: &str = r#"[{
  "id":"x:evil","name":"n","category":"c","severity":50,
  "strings":{"m":{"buffer":"*","content":"evil"}},
  "condition":"m"
}]"#;

#[test]
fn compile_scan_bytes_roundtrip() {
    let rules = cstr(RULES);
    let mut err: *mut c_char = ptr::null_mut();
    let h = unsafe { argon_matrix_compile(rules.as_ptr(), &mut err) };
    assert!(!h.is_null());
    assert!(err.is_null());

    let name = cstr("f");
    let data = b"this is evil content";
    let json = unsafe {
        take_json(argon_matrix_scan_bytes(
            h,
            name.as_ptr(),
            data.as_ptr(),
            data.len(),
        ))
    };
    assert!(json.contains("\"rule_id\":\"x:evil\""), "got: {json}");

    // a buffer without the atom yields an empty detections array.
    let clean = b"totally benign";
    let json2 = unsafe {
        take_json(argon_matrix_scan_bytes(
            h,
            name.as_ptr(),
            clean.as_ptr(),
            clean.len(),
        ))
    };
    assert_eq!(json2, "[]");

    unsafe { argon_matrix_ruleset_free(h) };
}

#[test]
fn scan_json_document() {
    let rules = cstr(
        r#"[{"id":"j","name":"n","category":"c","severity":50,
            "strings":{"m":{"buffer":"ocr","content":"verify"}},"condition":"m"}]"#,
    );
    let mut err: *mut c_char = ptr::null_mut();
    let h = unsafe { argon_matrix_compile(rules.as_ptr(), &mut err) };
    assert!(!h.is_null());

    let doc = cstr(r#"{"pages":[{"ocr":"please verify now"}]}"#);
    let json = unsafe { take_json(argon_matrix_scan_json(h, doc.as_ptr())) };
    assert!(json.contains("\"rule_id\":\"j\""), "got: {json}");
    unsafe { argon_matrix_ruleset_free(h) };
}

#[test]
fn invalid_rules_sets_error() {
    let bad = cstr(r#"[{"id":"oops","condition":"missing"}]"#); // unknown predicate
    let mut err: *mut c_char = ptr::null_mut();
    let h = unsafe { argon_matrix_compile(bad.as_ptr(), &mut err) };
    assert!(h.is_null(), "bad rules must not produce a handle");
    assert!(!err.is_null(), "an error string should be set");
    let msg = unsafe { CStr::from_ptr(err).to_str().unwrap().to_string() };
    assert!(!msg.is_empty());
    unsafe { argon_matrix_string_free(err) };
}

#[test]
fn stateful_scan_across_events() {
    // Setter sets `c2` for a job; checker fires on a later event for the SAME job.
    let rules = cstr(
        r#"[
          {"id":"set:c2","name":"c2","category":"c","severity":40,
           "key":[{"path":"job"}],
           "strings":{"c2":{"buffer":"dst","content":"paste.ee"}},
           "condition":"c2","state":{"set":"c2_seen"}},
          {"id":"dl_after","name":"d","category":"c","severity":90,
           "key":[{"path":"job"}],
           "strings":{"dl":{"buffer":"api","content":"InternetReadFile"}},
           "condition":"dl and isset(c2_seen)"}
        ]"#,
    );
    let mut err: *mut c_char = ptr::null_mut();
    let h = unsafe { argon_matrix_compile(rules.as_ptr(), &mut err) };
    assert!(!h.is_null());
    let state = argon_matrix_state_new(-1, -1); // unbounded

    // Event 1 (job A): C2 contact -> setter fires, records state.
    let e1 = cstr(r#"{"job":"A","dst":"paste.ee"}"#);
    let j1 = unsafe { take_json(argon_matrix_scan_stateful_json(h, e1.as_ptr(), state)) };
    assert!(j1.contains("set:c2"), "got: {j1}");

    // Event 2 (job B): download, but B never contacted C2 -> no fire.
    let e2 = cstr(r#"{"job":"B","api":"InternetReadFile"}"#);
    let j2 = unsafe { take_json(argon_matrix_scan_stateful_json(h, e2.as_ptr(), state)) };
    assert_eq!(j2, "[]", "state must not leak across keys");

    // Event 3 (job A): download -> checker fires (c2_seen set for A).
    let e3 = cstr(r#"{"job":"A","api":"InternetReadFile"}"#);
    let j3 = unsafe { take_json(argon_matrix_scan_stateful_json(h, e3.as_ptr(), state)) };
    assert!(j3.contains("dl_after"), "got: {j3}");

    // The stateful explainer (read-only) shows the keyed correlation breakdown.
    let exp = unsafe { take_json(argon_matrix_explain_stateful_json(h, e3.as_ptr(), state)) };
    assert!(exp.contains("correlation:"), "explain output: {exp}");
    assert!(exp.contains("isset(c2_seen)"), "explain output: {exp}");

    unsafe { argon_matrix_state_free(state) };
    unsafe { argon_matrix_ruleset_free(h) };
    // free fns tolerate null.
    unsafe { argon_matrix_state_free(ptr::null_mut()) };
}

#[test]
fn null_pointers_are_safe() {
    // null rules -> null handle + error string.
    let mut err: *mut c_char = ptr::null_mut();
    let h = unsafe { argon_matrix_compile(ptr::null(), &mut err) };
    assert!(h.is_null());
    assert!(!err.is_null());
    unsafe { argon_matrix_string_free(err) };

    // scanning with a null handle returns null, no crash.
    assert!(unsafe { argon_matrix_scan_json(ptr::null(), cstr("{}").as_ptr()) }.is_null());
    let data = b"x";
    assert!(unsafe {
        argon_matrix_scan_bytes(ptr::null(), ptr::null(), data.as_ptr(), data.len())
    }
    .is_null());

    // free fns tolerate null.
    unsafe { argon_matrix_string_free(ptr::null_mut()) };
    unsafe { argon_matrix_ruleset_free(ptr::null_mut()) };
}

#[test]
fn scan_bytes_distinguishes_missing_and_empty_buffers() {
    let rules = cstr(RULES);
    let handle = unsafe { argon_matrix_compile(rules.as_ptr(), ptr::null_mut()) };
    assert!(!handle.is_null());

    // The ABI treats these as a missing buffer and an empty document, respectively.
    let missing = unsafe { argon_matrix_scan_bytes(handle, ptr::null(), ptr::null(), 1) };
    let empty = unsafe { take_json(argon_matrix_scan_bytes(handle, ptr::null(), ptr::null(), 0)) };
    unsafe { argon_matrix_string_free(missing) };
    unsafe { argon_matrix_ruleset_free(handle) };

    assert!(missing.is_null());
    assert_eq!(empty, "[]");
}
