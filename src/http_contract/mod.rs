//! Common byte-oriented HTTP buffers, independent of the transport or server.
use crate::{Document, RuleSet};
use http::{header::*, StatusCode};
use std::collections::BTreeSet;
pub mod capture;
pub const COOKIE_NAME: &str = "__Host-argon";
pub const LIMIT: usize = 8 * 1024 * 1024;
pub fn headers(doc: &mut Document, phase: &str, h: &HeaderMap) {
    for (name, value) in h.iter() {
        doc.push_bytes_buffer(
            format!("{phase}.header.{}", name.as_str()),
            value.as_bytes().to_vec(),
        );
    }
}
pub fn remove_hop(h: &mut HeaderMap) -> Result<(), StatusCode> {
    // A native adapter cannot guarantee removal of arbitrary nominated
    // fields on the forwarding hop. Reject unsupported nominations.
    for value in h.get_all(CONNECTION) {
        for name in value
            .to_str()
            .map_err(|_| StatusCode::BAD_REQUEST)?
            .split(',')
        {
            if !matches!(
                name.trim().to_ascii_lowercase().as_str(),
                "close" | "keep-alive"
            ) {
                return Err(StatusCode::BAD_REQUEST);
            }
        }
    }
    for name in [
        "connection",
        "keep-alive",
        "upgrade",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "content-length",
        "expect",
    ] {
        h.remove(name);
    }
    Ok(())
}
// The correlation cookie is private to this hop and never sent to the origin.
pub fn take_token(h: &mut HeaderMap) -> Result<String, StatusCode> {
    let mut keep = Vec::new();
    let mut token = None;
    for header in h.get_all(COOKIE) {
        for part in header
            .to_str()
            .map_err(|_| StatusCode::BAD_REQUEST)?
            .split(';')
            .map(str::trim)
        {
            if let Some((_, v)) = part
                .split_once('=')
                .filter(|(k, _)| k.trim() == COOKIE_NAME)
            {
                if token.is_some() || v.len() != 32 || !v.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(StatusCode::BAD_REQUEST);
                }
                token = Some(v.to_string());
            } else if !part.is_empty() {
                keep.push(part.to_string())
            }
        }
    }
    h.remove(COOKIE);
    if !keep.is_empty() {
        h.insert(
            COOKIE,
            HeaderValue::from_str(&keep.join("; ")).map_err(|_| StatusCode::BAD_REQUEST)?,
        );
    }
    Ok(token.unwrap_or_default())
}
pub fn match_ids(rs: &RuleSet, doc: &Document) -> Result<Vec<String>, StatusCode> {
    let (hits, d) = rs.scan_with_diagnostics(doc);
    if d.any_capped() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    Ok(hits.into_iter().map(|hit| hit.rule_id).collect())
}

pub fn compile_policy(bytes: &[u8]) -> Result<(RuleSet, RuleSet), String> {
    let config = parse_policy_json(bytes)?;
    if config.as_object().map(|m| m.len()) != Some(2)
        || !config["request"].is_array()
        || !config["response"].is_array()
    {
        return Err("expected request and response rule arrays".into());
    }
    for phase in ["request", "response"] {
        for rule in config[phase].as_array().unwrap() {
            let id = rule["id"].as_str().ok_or("missing rule id")?;
            if id.is_empty() || id.contains('|') {
                return Err("invalid HTTP rule id".into());
            }
        }
    }
    let load = |key: &str| RuleSet::from_json(&config[key].to_string()).map_err(|e| e.to_string());
    Ok((load("request")?, load("response")?))
}

pub fn reserved_cookie(h: &HeaderMap) -> bool {
    h.get_all(SET_COOKIE).iter().any(|v| {
        let name = v
            .as_bytes()
            .split(|&c| c == b'=' || c == b';')
            .next()
            .unwrap_or_default();
        name.trim_ascii() == COOKIE_NAME.as_bytes()
    })
}

// Decode unreserved ASCII exactly once. Keep reserved delimiters encoded.
pub fn path_bytes(path: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(path.len());
    let mut bytes = path.as_bytes();
    while let Some((&first, rest)) = bytes.split_first() {
        if first == b'%' && rest.len() >= 2 {
            if let (Some(a), Some(b)) = (
                (rest[0] as char).to_digit(16),
                (rest[1] as char).to_digit(16),
            ) {
                let ch = (16 * a + b) as u8;
                if ch.is_ascii_alphanumeric() || b"-._~".contains(&ch) {
                    out.push(ch);
                    bytes = &rest[2..];
                    continue;
                }
            }
        }
        out.push(first);
        bytes = rest;
    }
    out
}
pub fn partial(h: &HeaderMap) -> bool {
    h.contains_key(RANGE) || h.contains_key(IF_RANGE) || h.contains_key(CONTENT_RANGE)
}
pub fn request_document(
    method: &[u8],
    uri: &http::Uri,
    h: &HeaderMap,
    body: Vec<u8>,
    prior: &BTreeSet<String>,
) -> Document {
    let mut doc = Document::default();
    doc.push_bytes_buffer("request.path", path_bytes(uri.path()));
    for (name, v) in [
        ("request.method", method),
        ("request.path_raw", uri.path().as_bytes()),
        ("request.query", uri.query().unwrap_or("").as_bytes()),
    ] {
        doc.push_bytes_buffer(name, v.to_vec());
    }
    headers(&mut doc, "request", h);
    doc.push_bytes_buffer("request.body", body);
    for id in prior {
        doc.push_bytes_buffer("session.hit", format!("|{id}|").into_bytes());
    }
    doc
}

pub fn response_document(
    status: u16,
    h: &HeaderMap,
    body: Vec<u8>,
    hits: &[String],
    prior: &BTreeSet<String>,
) -> Document {
    let mut doc = Document::default();
    doc.push_bytes_buffer("response.status", status.to_string().into_bytes());
    headers(&mut doc, "response", h);
    doc.push_bytes_buffer("response.body", body);
    for id in hits {
        doc.push_bytes_buffer("request.hit", format!("|{id}|").into_bytes());
    }
    for id in prior {
        doc.push_bytes_buffer("session.hit", format!("|{id}|").into_bytes());
    }
    doc
}

/// Reject duplicate keys before selecting a subset for an adapter.
pub fn parse_policy_json(bytes: &[u8]) -> Result<serde_json::Value, String> {
    crate::strict_json::parse(std::str::from_utf8(bytes).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())
}
