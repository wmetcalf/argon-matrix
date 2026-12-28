// Offline adapter. A HAR entry is one transaction, never a session.
//! HAR replay and flat catalog rows. One entry per exchange.
use super::*;
use crate::strict_json;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::io::Read;

fn text<'a>(v: &'a Value, key: &str) -> Result<&'a str, &'static str> {
    v[key].as_str().ok_or("missing text field")
}

fn fields(v: &Value, size: &Value, bodyless: bool) -> Result<HeaderMap, &'static str> {
    let mut h = HeaderMap::new();
    let headers = v["headers"].as_array().ok_or("missing headers")?;
    if headers.len() > 4096 {
        return Err("too many headers");
    }
    let mut pseudo = std::collections::HashSet::new();
    for field in headers {
        let name = text(field, "name")?;
        let val = text(field, "value")?;
        // HTTP/2 pseudo-fields repeat the structured HAR metadata. Never add
        // them as ordinary headers, which would change the live buffers.
        if name.starts_with(':') {
            if !pseudo.insert(name) {
                return Err("duplicate pseudo-header");
            }
            let matches = match name {
                ":method" => v["method"] == val,
                ":status" => v["status"].as_u64().is_some_and(|n| n.to_string() == val),
                ":authority" | ":scheme" | ":path" => {
                    let u = text(v, "url")?
                        .parse::<http::Uri>()
                        .map_err(|_| "invalid URL")?;
                    match name {
                        ":authority" => u.authority().map(|x| x.as_str()) == Some(val),
                        ":scheme" => u.scheme_str() == Some(val),
                        _ => u.path_and_query().map(|x| x.as_str()) == Some(val),
                    }
                }
                _ => false,
            };
            if !matches {
                return Err("inconsistent pseudo-header");
            }
            continue;
        }
        let k =
            HeaderName::from_bytes(text(field, "name")?.as_bytes()).map_err(|_| "invalid name")?;
        let value = HeaderValue::from_str(text(field, "value")?).map_err(|_| "invalid value")?;
        h.try_append(k, value).map_err(|_| "too many headers")?;
    }
    if partial(&h)
        || h.contains_key(CONTENT_ENCODING)
        || h.contains_key(UPGRADE)
        || h.contains_key(TRAILER)
    {
        return Err("unsupported encoding or protocol");
    }
    if let Some(te) = h.get(TRANSFER_ENCODING) {
        // Capture bodies are dechunked. Other transfer codings need a decoder.
        if h.get_all(TRANSFER_ENCODING).iter().count() != 1
            || !te.as_bytes().eq_ignore_ascii_case(b"chunked")
        {
            return Err("unsupported transfer coding");
        }
    }
    let n = size.as_u64().ok_or("unknown body size")?;
    if bodyless && n != 0 {
        return Err("body on bodyless response");
    }
    if let Some(raw) = h.get(CONTENT_LENGTH) {
        if h.get_all(CONTENT_LENGTH).iter().count() != 1 || h.contains_key(TRANSFER_ENCODING) {
            return Err("ambiguous body framing");
        }
        let value = raw.to_str().map_err(|_| "invalid content-length")?.trim();
        let length = value.parse::<u64>().map_err(|_| "invalid content-length")?;
        if matches!(v["status"].as_u64(), Some(204 | 205)) && length != 0 {
            return Err("nonzero length on no-content response");
        }
        if !value.bytes().all(|b| b.is_ascii_digit()) || (!bodyless && length != n) {
            return Err("content-length mismatch");
        }
    }
    remove_hop(&mut h).map_err(|_| "unsupported connection options")?;
    Ok(h)
}

fn body(v: &Value, size: &Value) -> Result<Vec<u8>, &'static str> {
    let n = size.as_u64().ok_or("unknown body size")?;
    if n > LIMIT as u64 {
        return Err("body exceeds limit");
    }
    let data = match v["text"].as_str() {
        None if n == 0
            && (v.is_null() || v.is_object())
            && v.get("text").is_none()
            && v.get("encoding").is_none()
            && v.get("params").is_none() =>
        {
            Vec::new()
        }
        None => return Err("missing body"),
        Some(s) => match v.get("encoding") {
            None => s.as_bytes().to_vec(),
            Some(x) if x == "base64" => STANDARD.decode(s).map_err(|_| "invalid base64")?,
            _ => return Err("unsupported HAR encoding"),
        },
    };
    if data.len() as u64 != n {
        return Err("body length mismatch");
    }
    Ok(data)
}

pub fn entry(req: &RuleSet, res: &RuleSet, e: &Value) -> Result<Value, &'static str> {
    let r = &e["request"];
    let p = &e["response"];
    let url = text(r, "url")?;
    let uri = url.parse::<http::Uri>().map_err(|_| "invalid URL")?;
    if !matches!(uri.scheme_str(), Some("http" | "https"))
        || uri.authority().is_none()
        || url.contains('#')
    {
        return Err("expected absolute HTTP URL without fragment");
    }
    let method =
        http::Method::from_bytes(text(r, "method")?.as_bytes()).map_err(|_| "invalid method")?;
    if method == http::Method::CONNECT {
        return Err("unsupported CONNECT");
    }
    let mut h = fields(r, &r["bodySize"], false)?;
    take_token(&mut h).map_err(|_| "invalid cookie")?;
    let prior = BTreeSet::new();
    let doc = request_document(
        method.as_str().as_bytes(),
        &uri,
        &h,
        body(&r["postData"], &r["bodySize"])?,
        &prior,
    );
    let hits = match_ids(req, &doc).map_err(|_| "request scan capped")?;
    if hits.iter().any(|id| id.starts_with("deny.")) {
        return Ok(json!({"request":hits,"response":null}));
    }
    let reply = (|| -> Result<Vec<String>, &'static str> {
        if p.is_null() {
            return Err("response unavailable");
        }
        let h = fields(
            p,
            &p["content"]["size"],
            method == http::Method::HEAD || matches!(p["status"].as_u64(), Some(204 | 205 | 304)),
        )?;
        if reserved_cookie(&h) {
            return Err("reserved response cookie");
        }
        let status = p["status"]
            .as_u64()
            .filter(|n| (200..=599).contains(n))
            .ok_or("invalid status")?;
        if status == 206 {
            return Err("partial response");
        }
        let b = body(&p["content"], &p["content"]["size"])?;
        let reply = response_document(status as u16, &h, b, &hits, &prior);
        let response = match_ids(res, &reply).map_err(|_| "response scan capped")?;
        Ok(response)
    })();
    Ok(match reply {
        Ok(ids) => json!({"request":hits,"response":ids}),
        Err(reason) => json!({"request":hits,"response":null,"incomplete":reason}),
    })
}

pub fn parse_capture(input: &str) -> Result<Value, &'static str> {
    if input.len() > 4 * LIMIT {
        return Err("capture exceeds 32 MiB");
    }
    // Bound container growth before materializing a large array of tiny values.
    let (mut quoted, mut escape, mut remaining) = (false, false, 262144usize);
    for b in input.bytes() {
        if escape {
            escape = false;
            continue;
        }
        match b {
            92 if quoted => escape = true,
            b'"' => quoted = !quoted,
            b',' | b'[' | b'{' if !quoted => {
                remaining = remaining.checked_sub(1).ok_or("capture too complex")?
            }
            _ => {}
        }
    }
    let value = strict_json::parse(input).map_err(|_| "invalid JSON or duplicate key")?;
    let rows = value
        .as_array()
        .or_else(|| value["log"]["entries"].as_array())
        .ok_or("missing exchanges")?;
    if rows.len() > 4096 {
        return Err("more than 4096 exchanges");
    }
    Ok(value)
}
pub fn replay(
    req: &RuleSet,
    res: &RuleSet,
    file: std::ffi::OsString,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut input = String::new();
    std::fs::File::open(file)?
        .take((LIMIT * 4 + 1) as u64)
        .read_to_string(&mut input)?;
    if input.len() > LIMIT * 4 {
        return Err("HAR exceeds 32 MiB".into());
    }
    let har = parse_capture(&input)?;
    let rows = har["log"]["entries"]
        .as_array()
        .ok_or("missing log.entries")?;
    let mut incomplete = false;
    for (index, row) in rows.iter().enumerate() {
        let record = scan_row(req, res, row, index);
        incomplete |= record["result"].get("incomplete").is_some();
        println!("{record}");
    }
    if incomplete {
        return Err("incomplete HAR replay".into());
    }
    Ok(())
}

/// Convert one flat catalog row, keeping repeated header values as distinct buffers.
/// Missing fields are carried through as null so partial captures stay visible.
pub fn catalog_entry(row: &Value) -> Value {
    fn headers(row: &Value, phase: &str) -> Value {
        let prefix = format!("{phase}.header.");
        let mut out = Vec::new();
        let Some(fields) = row.as_object() else {
            return Value::Null;
        };
        let mut name_budget = 256 * 1024;
        for (key, value) in fields {
            if let Some(name) = key.strip_prefix(&prefix) {
                for v in value
                    .as_array()
                    .map(Vec::as_slice)
                    .unwrap_or(std::slice::from_ref(value))
                {
                    if out.len() >= 4096 || name.len() > name_budget || !v.is_string() {
                        return Value::Null;
                    }
                    name_budget -= name.len();
                    out.push(json!({"name":name,"value":v}));
                }
            }
        }
        if out.is_empty() && row[format!("{phase}.headers_present")] != true {
            return Value::Null;
        }
        Value::Array(out)
    }
    fn data(row: &Value, phase: &str) -> Value {
        let mut obj = json!({"size":row[format!("{phase}.size")]});
        if let Some(body) = row.get(format!("{phase}.body")) {
            obj["text"] = body.clone();
        }
        if let Some(enc) = row.get(format!("{phase}.encoding")) {
            obj["encoding"] = enc.clone();
        }
        obj
    }
    json!({"request":{"url":row["request.url"],"method":row["request.method"],
        "headers":headers(row,"request"),"bodySize":row["request.size"],"postData":data(row,"request")},
        "response":{"status":row["response.status"],"headers":headers(row,"response"),"content":data(row,"response")}})
}

/// Returns one result per source record. Missing evidence never produces a clean response.
pub fn scan_row(req: &RuleSet, res: &RuleSet, row: &Value, index: usize) -> Value {
    let result = entry(req, res, row).unwrap_or_else(|error| json!({"incomplete":error}));
    json!({"index":index,"session":"unavailable","result":result})
}
