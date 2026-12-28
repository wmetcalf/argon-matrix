//! Immutable per-process policy. Only explicitly selected request-line rules.
use argon_matrix::{
    http_contract::{compile_policy, match_ids, parse_policy_json, request_document},
    RuleSet,
};
use std::{
    ffi::{c_char, CStr},
    sync::OnceLock,
};
static RULES: OnceLock<RuleSet> = OnceLock::new();

fn load(args: &[&str]) -> Option<RuleSet> {
    let (path, ids) = args.split_first()?;
    if ids.is_empty() {
        return None;
    }
    let data = std::fs::read(path).ok()?;
    let config = parse_policy_json(&data).ok()?;
    let mut selected = vec![];
    for id in ids {
        if !id.starts_with("deny.") {
            return None;
        }
        let mut choices = config["request"]
            .as_array()?
            .iter()
            .filter(|r| r["id"] == *id);
        let rule = choices.next()?;
        if choices.next().is_some()
            || rule
                .as_object()?
                .keys()
                .any(|k| !matches!(k.as_str(), "id" | "strings" | "condition"))
        {
            return None;
        }
        let strings = rule["strings"].as_object()?;
        if strings.is_empty()
            || strings.values().any(|s| {
                s.get("path").is_some()
                    || !matches!(
                        s["buffer"].as_str(),
                        Some(
                            "request.method"
                                | "request.path"
                                | "request.path_raw"
                                | "request.query"
                        )
                    )
            })
        {
            return None;
        }
        selected.push(rule);
    }
    let policy = serde_json::json!({"request":selected,"response":[]});
    Some(compile_policy(&serde_json::to_vec(&policy).ok()?).ok()?.0)
}

/// # Safety
/// argv contains argc valid C strings, borrowed only during plugin initialization.
#[no_mangle]
pub unsafe extern "C" fn am_start(argc: usize, argv: *const *const c_char) -> i32 {
    std::panic::catch_unwind(|| {
        let args = std::slice::from_raw_parts(argv, argc)
            .iter()
            .map(|s| CStr::from_ptr(*s).to_str().ok())
            .collect::<Option<Vec<_>>>()?;
        RULES.set(load(&args)?).ok()
    })
    .ok()
    .flatten()
    .is_none() as i32
}
fn decision(bytes: &[u8]) -> Option<bool> {
    let line = std::str::from_utf8(bytes).ok()?;
    let line = line.strip_suffix("\r\n").unwrap_or(line);
    if line.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }
    let mut parts = line.split(' ');
    let method = http::Method::from_bytes(parts.next()?.as_bytes()).ok()?;
    let target = parts.next()?;
    if !matches!(parts.next(), Some("HTTP/1.0" | "HTTP/1.1"))
        || parts.next().is_some()
        || target.is_empty()
    {
        return None;
    }
    // A tunnel is not a plaintext HTTP transaction. Leave it to the host ACL.
    if method == http::Method::CONNECT {
        return Some(false);
    }
    if target.contains('#') {
        return None;
    }
    let uri = target.parse::<http::Uri>().ok()?;
    let doc = request_document(
        method.as_str().as_bytes(),
        &uri,
        &Default::default(),
        vec![],
        &Default::default(),
    );
    Some(!match_ids(RULES.get()?, &doc).ok()?.is_empty())
}
/// # Safety
/// ptr is borrowed from the 3proxy request filter and valid for len bytes.
#[no_mangle]
pub unsafe extern "C" fn am_reject(ptr: *const u8, len: usize) -> i32 {
    std::panic::catch_unwind(|| decision(std::slice::from_raw_parts(ptr, len)))
        .ok()
        .flatten()
        .unwrap_or(true) as i32
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_extra_target_tokens() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/http.json");
        assert!(RULES.set(load(&[path, "deny.path"]).unwrap()).is_ok());
        assert_eq!(decision(b"GET /ok HTTP/1.1\r\n"), Some(false));
        assert_eq!(decision(b"GET /ok extra HTTP/1.1\r\n"), None);
        assert_eq!(decision(b"GET /ok\textra HTTP/1.1\r\n"), None);
    }
}
