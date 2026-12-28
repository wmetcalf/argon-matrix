#![cfg(feature = "http-contract")]
use argon_matrix::http_contract::{capture::*, compile_policy};
use serde_json::{json, Value};

#[test]
fn same_policy_for_har_and_flat_rows() {
    let (request, response) = compile_policy(include_bytes!("../examples/http.json")).unwrap();
    let input = parse_capture(include_str!("../integrations/exchanges.json")).unwrap();
    for (index, e) in input["log"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        let r = &e["request"];
        let p = &e["response"];
        let mut flat = json!({"request.method":r["method"],"request.url":r["url"],"request.size":r["bodySize"],"request.body":r["postData"]["text"],"response.status":p["status"],"response.size":p["content"]["size"],"response.body":p["content"]["text"],"request.headers_present":true,"response.headers_present":true});
        for (phase, item) in [("request", r), ("response", p)] {
            for h in item["headers"].as_array().unwrap() {
                flat[format!("{}.header.{}", phase, h["name"].as_str().unwrap())] =
                    json!(["control", h["value"]]);
            }
        }
        for row in [e, &catalog_entry(&flat)] {
            let out = scan_row(&request, &response, row, index);
            assert_eq!(out["result"], e["_expected"], "case {index}");
            assert_eq!(out["session"], "unavailable");
        }
    }
}

#[test]
fn missing_or_corrupt_response_retains_request_evidence() {
    let (request, response) = compile_policy(include_bytes!("../examples/http.json")).unwrap();
    let mut row = json!({"request":{"method":"GET","url":"https://example.test/review","headers":[],"bodySize":0}});
    for p in [
        Value::Null,
        json!({"status":200,"headers":[],"content":{"size":4}}),
        json!({"status":206,"headers":[],"content":{"size":0}}),
        json!({"status":200,"headers":[],"content":{"size":2,"text":"oops","encoding":"base64"}}),
    ] {
        row["response"] = p;
        let out = entry(&request, &response, &row).unwrap();
        assert_eq!(out["request"], json!(["observe.review"]));
        assert!(out["incomplete"].is_string() && out["response"].is_null());
    }
}

#[test]
fn invalid_policy_or_capture_cannot_silently_drop_keys() {
    assert!(compile_policy(br#"{"request":[],"request":[],"response":[]}"#).is_err());
    assert!(parse_capture(r#"{"log":{},"log":{}}"#).is_err());
    assert!(compile_policy(br#"{"request":[{"id":"one|two"}],"response":[]}"#).is_err());
}

#[test]
fn reject_partial_framing_invalid_types_and_oversize_batches() {
    let (req, res) = compile_policy(include_bytes!("../examples/http.json")).unwrap();
    let mut row = json!({"request":{"method":"GET","url":"https://example.test/","headers":[{"name":"Content-Length","value":"12"}],"bodySize":0},"response":{"status":200,"headers":[],"content":{"size":0}}});
    assert!(entry(&req, &res, &row).is_err());
    row["request"]["headers"] = json!([]);
    row["response"]["content"]["text"] = json!(["data"]);
    assert!(entry(&req, &res, &row).unwrap().get("incomplete").is_some());
    row["request"]["method"] = json!("HEAD");
    row["response"]["content"] = json!({"size":0});
    row["response"]["headers"] = json!([{"name":"Content-Length","value":"123"}]);
    assert!(entry(&req, &res, &row).unwrap().get("incomplete").is_none());
    assert!(parse_capture(&serde_json::to_string(&vec![0; 4097]).unwrap()).is_err());
}

#[test]
fn har_pseudo_headers_preserve_structured_values() {
    let (req, res) = compile_policy(include_bytes!("../examples/http.json")).unwrap();
    let mut row = json!({"request":{"method":"GET","url":"https://example.test/review","headers":[{"name":":path","value":"/review"},{"name":":method","value":"GET"}],"bodySize":0},"response":{"status":200,"headers":[{"name":":status","value":"200"}],"content":{"size":12,"text":"CROSS_MARKER"}}});
    assert_eq!(
        entry(&req, &res, &row).unwrap()["response"],
        json!(["deny.transaction"])
    );
    row["request"]["headers"][0]["value"] = json!("/different");
    assert!(entry(&req, &res, &row).is_err());
}

#[test]
fn bounded_catalog_and_transfer_codings() {
    let (req, res) = compile_policy(include_bytes!("../examples/http.json")).unwrap();
    let mut flat = json!({"request.url":"https://example.test/", "request.method":"GET", "request.size":0,"request.headers_present":true,"response.status":200,"response.size":0,"response.header.Transfer-Encoding":"chunked"});
    assert!(entry(&req, &res, &catalog_entry(&flat))
        .unwrap()
        .get("incomplete")
        .is_none());
    for te in [
        json!("gzip"),
        json!(["chunked", "chunked"]),
        json!("gzip, chunked"),
    ] {
        flat["response.header.Transfer-Encoding"] = te;
        assert!(entry(&req, &res, &catalog_entry(&flat)).unwrap()["incomplete"].is_string());
    }
    flat[format!("request.header.{}", "a".repeat(32768))] = json!(vec![""; 32768]);
    assert!(catalog_entry(&flat)["request"]["headers"].is_null());
}

#[test]
fn no_content_cannot_declare_missing_bytes() {
    let (req, res) = compile_policy(include_bytes!("../examples/http.json")).unwrap();
    for status in [204, 205] {
        let row = json!({"request":{"method":"GET","url":"https://example.test/","headers":[],"bodySize":0},"response":{"status":status,"headers":[{"name":"Content-Length","value":"12"}],"content":{"size":0}}});
        assert!(entry(&req, &res, &row).unwrap()["incomplete"].is_string());
    }
}
