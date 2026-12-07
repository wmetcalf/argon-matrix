#![cfg(feature = "os-live")]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::thread;
use std::time::{Duration, Instant};

use argon_matrix::{
    build_correlation_backend, CandidateKeys, Config, CorrelationBackend, FieldKind, FieldMapping,
    MemoryState, OpenSearchBackend, OpenSearchCorrelationBackend, OpenSearchScanError, Pcre2Config,
    RegexConfig, RuleSet, ScanLimits, Selector,
};
use serde_json::{json, Value};

const LOG_RULE: &str = r#"[{"id":"bounded","name":"Login fixture","category":"log","severity":50,
    "strings":{"m":{"buffer":"message","content":"Failed publickey"}},"condition":"m"}]"#;

fn rules() -> RuleSet {
    RuleSet::from_json(LOG_RULE).unwrap()
}

fn http_fixture(
    responses: Vec<(u16, Value)>,
) -> (String, thread::JoinHandle<Vec<(String, Value)>>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    listener.set_nonblocking(true).unwrap();
    let server = thread::spawn(move || {
        let mut requests = Vec::new();
        for (status, response) in responses {
            let deadline = Instant::now() + Duration::from_secs(5);
            let (mut socket, _) = loop {
                match listener.accept() {
                    Ok(connection) => break connection,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "expected another request");
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("{error}"),
                }
            };
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut reader = BufReader::new(&mut socket);
            let mut method = String::new();
            reader.read_line(&mut method).unwrap();
            let mut length = 0;
            loop {
                let mut header = String::new();
                assert!(reader.read_line(&mut header).unwrap() > 0);
                if header == "\r\n" {
                    break;
                }
                if let Some(value) = header.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
            }
            let mut bytes = vec![0; length];
            reader.read_exact(&mut bytes).unwrap();
            let body = if bytes.is_empty() {
                Value::Null
            } else {
                serde_json::from_slice(&bytes).unwrap()
            };
            requests.push((method.trim_end().into(), body));

            let bytes = response.to_string();
            write!(
                socket,
                "HTTP/1.1 {status} Fixture\r\nContent-Length: {}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{bytes}",
                bytes.len(),
            )
            .unwrap();
        }
        requests
    });
    (endpoint, server)
}

fn fixture(
    responses: Vec<(u16, Value)>,
) -> (OpenSearchBackend, thread::JoinHandle<Vec<(String, Value)>>) {
    let (endpoint, server) = http_fixture(responses);
    let mapping = FieldMapping::identity("__none__")
        .map_name("message", ["message.whole"])
        .set_kind("message.whole", FieldKind::Keyword);
    (
        OpenSearchBackend::new(endpoint, "logs-*", mapping)
            .with_size(1)
            .with_pit_tiebreaker("event_id"),
        server,
    )
}

fn shards() -> Value {
    json!({"total": 2, "successful": 2, "skipped": 0, "failed": 0})
}

fn open_pit() -> (u16, Value) {
    (200, json!({"pit_id": "fixture", "_shards": shards()}))
}

fn page(index: &str, message: &str) -> (u16, Value) {
    (
        200,
        json!({
            "timed_out": false,
            "_shards": shards(),
            "hits": {
                "total": {"value": 2, "relation": "eq"},
                "hits": [{"sort": [index, "same-id"], "_source": {"message": message}}]
            }
        }),
    )
}

fn close_pit() -> (u16, Value) {
    (
        200,
        json!({"pits": [{"successful": true, "pit_id": "fixture"}]}),
    )
}

#[test]
fn bounded_scan_requires_a_tiebreaker_before_opening_the_snapshot() {
    let backend =
        OpenSearchBackend::new("invalid-url", "events", FieldMapping::identity("__none__"));
    assert!(matches!(
        backend.scan_bounded(&rules(), "@timestamp", 10..20),
        Err(OpenSearchScanError::InvalidTiebreaker)
    ));
    assert!(matches!(
        backend
            .with_pit_tiebreaker(" ")
            .scan_bounded(&rules(), "@timestamp", 10..20),
        Err(OpenSearchScanError::InvalidTiebreaker)
    ));
}

#[test]
fn bounded_scan_uses_one_snapshot_and_keeps_same_ids_in_different_indexes() {
    let (backend, server) = fixture(vec![
        open_pit(),
        page("logs-01", "Failed publickey for operator"),
        page("logs-02", "Failed publickey for admin"),
        close_pit(),
    ]);
    let detections = backend
        .scan_bounded(&rules(), "@timestamp", 10..20)
        .unwrap();
    assert_eq!(detections.len(), 2);
    let requests = server.join().unwrap();
    assert!(requests[0]
        .0
        .starts_with("POST /logs-*/_search/point_in_time?"));
    assert!(requests[0].0.contains("allow_partial_pit_creation=false"));
    assert!(requests[0].0.contains("allow_no_indices=false"));
    assert!(requests[0].0.contains("ignore_unavailable=false"));
    for (method, body) in &requests[1..3] {
        assert!(method.starts_with("POST /_search?"));
        assert!(method.contains("allow_partial_search_results=false"));
        assert_eq!(body["pit"]["id"], "fixture");
        assert_eq!(
            body["query"]["bool"]["filter"][0],
            json!({
                "range": {"@timestamp": {"gte": 10, "lt": 20, "format": "epoch_millis"}}
            })
        );
        assert!(body["query"].to_string().contains("message.whole"));
        assert_eq!(body["sort"], json!([{"_index":"asc"}, {"event_id":"asc"}]));
    }
    assert!(requests[1].1.get("search_after").is_none());
    assert_eq!(requests[2].1["search_after"], json!(["logs-01", "same-id"]));
    assert_eq!(
        requests[3],
        (
            "DELETE /_search/point_in_time HTTP/1.1".into(),
            json!({"pit_id":["fixture"]})
        )
    );
}

#[test]
fn a_failed_page_or_partial_shard_is_incomplete_and_closes_the_snapshot() {
    let mut failed_shard = page("logs-02", "Failed publickey for admin").1;
    failed_shard["_shards"] = json!({"total":2,"successful":1,"skipped":0,"failed":1});
    let mut timed_out = page("logs-02", "Failed publickey for admin").1;
    timed_out["timed_out"] = json!(true);
    let mut short_page = page("logs-02", "Failed publickey for admin").1;
    short_page["hits"]["hits"] = json!([]);
    let mut no_source = page("logs-02", "Failed publickey for admin").1;
    no_source["hits"]["hits"][0]
        .as_object_mut()
        .unwrap()
        .remove("_source");
    for (response, diagnostic) in [
        ((503, json!({"error":"fixture unavailable"})), "503"),
        ((200, failed_shard), "shard"),
        ((200, timed_out), "timed out"),
        ((200, short_page), "1 of 2"),
        ((200, no_source), "document source"),
        (page("logs-01", "Failed publickey for operator"), "sort"),
    ] {
        let mut first = page("logs-01", "Failed publickey for operator");
        first.1["pit_id"] = json!("rotated");
        let (backend, server) = fixture(vec![open_pit(), first, response, close_pit()]);
        let error = backend
            .scan_bounded(&rules(), "@timestamp", 10..20)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("incomplete") && error.contains(diagnostic),
            "{error}"
        );
        let requests = server.join().unwrap();
        assert_eq!(requests[2].1["pit"]["id"], "rotated");
        assert!(requests[3].0.starts_with("DELETE "));
        assert_eq!(requests[3].1["pit_id"], json!(["rotated"]));
    }
}

#[test]
fn partial_snapshot_creation_is_incomplete_and_closes_the_snapshot() {
    let mut opened = open_pit().1;
    opened["_shards"] = json!({"total":2,"successful":1,"skipped":0,"failed":1});
    let (backend, server) = fixture(vec![(200, opened), close_pit()]);
    let error = backend
        .scan_bounded(&rules(), "@timestamp", 10..20)
        .unwrap_err();
    assert!(error.to_string().contains("incomplete (open snapshot)"));
    assert!(server.join().unwrap()[1].0.starts_with("DELETE "));
}

#[test]
fn bounded_scan_checks_source_presence_without_index_exists_filter() {
    let rule = RuleSet::from_json(
        r#"[{"id":"presence","name":"Presence","category":"logs","severity":50,
        "strings":{"m":{"buffer":"message","exists":true}},"condition":"m"}]"#,
    )
    .unwrap();
    let mut response = page("logs-01", "unused").1;
    response["hits"]["total"]["value"] = json!(1);
    response["hits"]["hits"][0]["_source"]["message"] = Value::Null;
    let (backend, server) = fixture(vec![open_pit(), (200, response), close_pit()]);
    assert_eq!(
        backend
            .scan_bounded(&rule, "@timestamp", 10..20)
            .unwrap()
            .len(),
        1
    );
    let requests = server.join().unwrap();
    assert_eq!(
        requests[1].1["query"]["bool"]["filter"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn bounded_scan_does_not_prefilter_only_the_string_members_of_a_set() {
    let rules = RuleSet::from_json(
        r#"[{"id":"set","name":"Status","category":"logs","severity":50,
        "strings":{"m":{"buffer":"status","in":["ready",true]}},"condition":"m"}]"#,
    )
    .unwrap();
    let mut response = page("logs-01", "unused").1;
    response["hits"]["total"]["value"] = json!(1);
    response["hits"]["hits"][0]["_source"] = json!({"status":true});
    let (endpoint, server) = http_fixture(vec![open_pit(), (200, response), close_pit()]);
    let backend = OpenSearchBackend::new(
        endpoint,
        "logs-01",
        FieldMapping::identity("__none__")
            .map_name("status", ["status"])
            .set_kind("status", FieldKind::Keyword),
    )
    .with_pit_tiebreaker("event_id");
    let detections = backend.scan_bounded(&rules, "@timestamp", 10..20).unwrap();
    let requests = server.join().unwrap();
    assert_eq!(detections.len(), 1);
    assert_eq!(
        requests[1].1["query"]["bool"]["filter"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn a_document_skipped_by_the_matcher_makes_the_scan_incomplete() {
    let config = Config {
        limits: ScanLimits {
            max_node_bytes: Some(8),
            ..ScanLimits::default()
        },
        ..Config::default()
    };
    let rules = RuleSet::from_json_with(LOG_RULE, &config).unwrap();
    let mut response = page("logs-01", "Failed publickey for operator").1;
    response["hits"]["total"]["value"] = json!(1);
    let (backend, server) = fixture(vec![open_pit(), (200, response), close_pit()]);
    let error = backend
        .scan_bounded(&rules, "@timestamp", 10..20)
        .unwrap_err();
    assert!(error.to_string().contains("incomplete (evaluate document)"));
    assert!(server.join().unwrap()[2].0.starts_with("DELETE "));
}

#[test]
fn a_regex_runtime_limit_makes_the_scan_incomplete() {
    let config = Config {
        regex: RegexConfig {
            pcre2: Pcre2Config {
                jit: false,
                match_limit: Some(1),
                ..Pcre2Config::default()
            },
            ..RegexConfig::default()
        },
        ..Config::default()
    };
    let rules = RuleSet::from_json_with(
        r#"[{"id":"limited","name":"Limited regex","category":"log","severity":50,
        "strings":{"m":{"buffer":"message","re":"foo(?=bar)","engine":"pcre2"}},"condition":"m"}]"#,
        &config,
    )
    .unwrap();
    let mut response = page("logs-01", "foobar").1;
    response["hits"]["total"]["value"] = json!(1);
    let (backend, server) = fixture(vec![open_pit(), (200, response), close_pit()]);
    let result = backend.scan_bounded(&rules, "@timestamp", 10..20);
    assert!(server.join().unwrap()[2].0.starts_with("DELETE "));
    let error = result.unwrap_err();
    assert!(error.to_string().contains("incomplete (evaluate document)"));
}

#[test]
fn bounded_scan_rejects_rules_that_require_enrichment() {
    let rules = RuleSet::from_json(
        r#"[{"id":"needs-decoder","name":"Decode fixture","category":"log","severity":50,
        "strings":{"m":{"buffer":"message","content":"BLOB:"},
                   "d":{"buffer":"decoded","content":"ready"}},"condition":"m and d",
        "enrich":{"when":"m","tool":"decoder","input":"message","as":"decoded"}}]"#,
    )
    .unwrap();
    let backend = OpenSearchBackend::new(
        "http://127.0.0.1:1",
        "logs",
        FieldMapping::identity("message"),
    )
    .with_pit_tiebreaker("event_id");
    let error = backend
        .scan_bounded(&rules, "@timestamp", 10..20)
        .unwrap_err();
    assert!(
        error.to_string().contains("enrichment rule needs-decoder"),
        "{error}"
    );
}

#[test]
fn a_balanced_extraction_cap_makes_the_scan_incomplete() {
    let rules = RuleSet::from_json(
        r#"[{"id":"note","name":"Note","category":"log","severity":50,
        "strings":{"m":{"buffer":"message","balanced":{"open":"[","close":"]",
        "max_spans":1,"match":{"content":"ready"}}}},"condition":"m"}]"#,
    )
    .unwrap();
    for (message, complete) in [("[ready] trailing text", true), ("[old][ready]", false)] {
        let mut response = page("logs-01", message).1;
        response["hits"]["total"]["value"] = json!(1);
        let (backend, server) = fixture(vec![open_pit(), (200, response), close_pit()]);
        let result = backend.scan_bounded(&rules, "@timestamp", 10..20);
        assert!(server.join().unwrap()[2].0.starts_with("DELETE "));
        if complete {
            assert_eq!(result.unwrap().len(), 1);
        } else {
            assert!(result
                .unwrap_err()
                .to_string()
                .contains("incomplete (evaluate document)"));
        }
    }
}

fn corr_backend(endpoint: String) -> OpenSearchCorrelationBackend {
    OpenSearchCorrelationBackend::new(
        endpoint,
        &[("events", "user", "ts")],
        FieldMapping::identity("__none__")
            .map_name("event", ["event"])
            .set_kind("event", FieldKind::Keyword),
        "user",
        "ts",
    )
}

fn corr_page(events: &[Value]) -> Value {
    let hits: Vec<_> = events
        .iter()
        .enumerate()
        .map(|(i, event)| json!({"sort":[event["ts"], i.to_string(), "events"], "_source":event}))
        .collect();
    json!({
        "timed_out":false, "_shards":shards(),
        "hits":{"total":{"value":hits.len(), "relation":"eq"}, "hits":hits}
    })
}

#[test]
fn correlation_rejects_incomplete_event_pages() {
    let mut partial = corr_page(&[]);
    partial["_shards"]["successful"] = json!(1);
    partial["_shards"]["failed"] = json!(1);
    let mut timed_out = corr_page(&[]);
    timed_out["timed_out"] = json!(true);
    let mut missing_hit = corr_page(&[]);
    missing_hit["hits"]["total"]["value"] = json!(1);
    let mut missing_source = corr_page(&[json!({"event":"ready","ts":1,"user":"sam"})]);
    missing_source["hits"]["hits"][0]["_source"] = Value::Null;
    for response in [partial, timed_out, missing_hit, missing_source] {
        let (endpoint, server) = http_fixture(vec![(200, response)]);
        assert!(corr_backend(endpoint).stream(None).is_err());
        server.join().unwrap();
    }
}

#[test]
fn incomplete_aggregation_never_produces_candidate_keys() {
    let rules = RuleSet::from_json(
        r#"[{"id":"read","name":"read","category":"c","severity":20,"key":[{"buffer":"user"}],
        "strings":{"m":{"buffer":"event","content":"ready"}},"condition":"m"}]"#,
    )
    .unwrap();
    let mut response = json!({"timed_out":false, "_shards":shards(),
        "aggregations":{"ks":{"buckets":[]}}});
    response["_shards"]["successful"] = json!(1);
    response["_shards"]["failed"] = json!(1);
    let (endpoint, server) = http_fixture(vec![(200, response)]);
    assert!(corr_backend(endpoint)
        .candidate_keys(&rules.correlation_ir())
        .is_none());
    server.join().unwrap();
}

#[test]
fn correlation_confirms_multiple_state_writes_from_one_document() {
    let rules = RuleSet::from_json(
        r#"[
        {"id":"write-a","name":"first","category":"c","severity":10,"silent":true,
        "strings":{"m":{"buffer":"event","content":"write"}},"condition":"m",
        "key":[{"buffer":"user"}],"ts":{"buffer":"ts"},"state":{"set":["seen"]}},
        {"id":"write-b","name":"second","category":"c","severity":10,"silent":true,
        "strings":{"m":{"buffer":"event","content":"write"}},"condition":"m",
        "key":[{"buffer":"user"}],"ts":{"buffer":"ts"},"state":{"set":["seen"]}},
        {"id":"read","name":"read","category":"c","severity":20,
        "strings":{"m":{"buffer":"event","content":"ready"}},"condition":"m and count(seen,100) >= 2",
        "key":[{"buffer":"user"}],"ts":{"buffer":"ts"}}
        ]"#,
    )
    .unwrap();
    let presence = json!({"timed_out":false, "_shards":shards(),
        "aggregations":{"ks":{"buckets":[{"key":{"k":"sam"},"doc_count":1}]}}});
    let replay = corr_page(&[
        json!({"event":"write","ts":1,"user":"sam"}),
        json!({"event":"ready","ts":2,"user":"sam"}),
    ]);
    let (endpoint, server) = http_fixture(vec![
        (200, presence.clone()),
        (200, presence.clone()),
        (200, presence),
        (200, replay),
    ]);
    let topology = json!({
        "key_field":"user", "ts_field":"ts",
        "stores":[{
            "type":"opensearch", "uri":endpoint,
            "sources":[{"index":"events", "join":"user", "ts":"ts"}],
            "mapping":{"event":["event"]}, "keyword_fields":["event"]
        }]
    });
    let backend = build_correlation_backend(&topology.to_string()).unwrap();
    assert!(backend.candidate_keys(&rules.correlation_ir()).is_some());
    let hits = rules
        .scan_stream_pushdown(&backend, &mut MemoryState::new())
        .unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].rule_id, "read");
    let requests = server.join().unwrap();
    assert!(requests[2].1["query"].to_string().contains("ready"));
    assert_eq!(requests[3].1["query"], json!({"match_all": {}}));
}

#[test]
fn correlation_replay_preserves_document_id_order_for_timestamp_ties() {
    let rules = RuleSet::from_json(
        r#"[
        {"id":"write","name":"write","category":"c","severity":10,"silent":true,
        "strings":{"m":{"buffer":"event","content":"write"}},"condition":"m",
        "key":[{"buffer":"user"}],"ts":{"buffer":"ts"},"state":{"set":["seen"]}},
        {"id":"read","name":"read","category":"c","severity":20,
        "strings":{"m":{"buffer":"event","content":"ready"}},"condition":"m and count(seen,100) >= 1",
        "key":[{"buffer":"user"}],"ts":{"buffer":"ts"}}
        ]"#,
    )
    .unwrap();
    let mut replay = corr_page(&[
        json!({"event":"write","ts":100,"user":"sam"}),
        json!({"event":"ready","ts":100,"user":"sam"}),
    ]);
    replay["hits"]["hits"][0]["sort"] = json!([100, "a", "logs-02"]);
    replay["hits"]["hits"][1]["sort"] = json!([100, "b", "logs-01"]);
    let (endpoint, server) = http_fixture(vec![(200, replay)]);
    let backend = OpenSearchCorrelationBackend::new(
        endpoint,
        &[("logs-*", "user", "ts")],
        FieldMapping::identity("__none__"),
        "user",
        "ts",
    );
    let mut stream = backend.stream(None).unwrap();
    let detections = rules
        .try_scan_stream(&mut stream, &mut MemoryState::new())
        .unwrap();
    assert_eq!(detections.len(), 1);
    assert_eq!(detections[0].rule_id, "read");
    let requests = server.join().unwrap();
    assert_eq!(
        requests[0].1["sort"],
        json!([{"ts":"asc"},{"_id":"asc"},{"_index":"asc"}])
    );
}

#[test]
fn correlation_replay_keeps_fractional_timestamp_order() {
    let mut replay = corr_page(&[
        json!({"event":"write","ts":100.1,"user":"sam"}),
        json!({"event":"ready","ts":100.9,"user":"sam"}),
    ]);
    replay["hits"]["hits"][0]["sort"] = json!([100.1, "b", "events"]);
    replay["hits"]["hits"][1]["sort"] = json!([100.9, "a", "events"]);
    let (endpoint, server) = http_fixture(vec![(200, replay)]);
    let mut events = corr_backend(endpoint).stream(None).unwrap();
    let event = Selector::Name("event".into());
    for expected in ["write", "ready"] {
        let document = events.try_next_event().unwrap().unwrap();
        assert_eq!(document.select(&event)[0].value.as_str(), Some(expected));
    }
    let requests = server.join().unwrap();
    assert_eq!(
        requests[0].1["sort"],
        json!([{"ts":"asc"},{"_id":"asc"},{"_index":"asc"}])
    );
}

#[test]
fn correlation_retries_a_rejected_candidate_filter_with_full_replay() {
    let keys = CandidateKeys {
        per_rule: vec![(
            vec![Selector::Name("user".into())],
            ["sam".to_string()].into_iter().collect(),
        )],
    };
    let full = corr_page(&[json!({"event":"ready","ts":1,"user":"sam"})]);
    let (endpoint, server) = http_fixture(vec![
        (
            400,
            json!({"error":"candidate terms filter exceeds the index limit"}),
        ),
        (200, full),
    ]);
    let mut events = corr_backend(endpoint).stream(Some(&keys)).unwrap();
    assert!(events.try_next_event().unwrap().is_some());
    assert!(events.try_next_event().unwrap().is_none());
    let requests = server.join().unwrap();
    assert_eq!(
        requests[0].1["query"]["bool"]["filter"][0]["terms"]["user"],
        json!(["sam"])
    );
    assert_eq!(requests[1].1["query"], json!({"match_all":{}}));
}
