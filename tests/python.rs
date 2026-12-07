//! PyO3 binding smoke test — item 10. Runs only under the `python` feature
//! (`cargo test --features python`), using an embedded interpreter so the
//! `RuleSet` class is exercised from actual Python code.
#![cfg(feature = "python")]

use pyo3::prelude::*;
use pyo3::types::{PyDict, PyModule};

#[test]
fn python_ruleset_compile_and_scan() {
    Python::with_gil(|py| {
        // Build a module holding the RuleSet class and expose it as a global.
        let m = PyModule::new(py, "argon-matrix").unwrap();
        m.add_class::<argon_matrix::python::PyRuleSet>().unwrap();
        let globals = PyDict::new(py);
        globals
            .set_item("RuleSet", m.getattr("RuleSet").unwrap())
            .unwrap();

        // Exercise compile, scan_bytes, scan_json, __len__, and the error path
        // entirely from Python.
        py.run(
            cr#"
rs = RuleSet('[{"id":"x:evil","name":"n","category":"c","severity":50,"strings":{"m":{"buffer":"*","content":"evil"}},"condition":"m"}]')
assert len(rs) == 1, len(rs)

hit = rs.scan_bytes("f", b"this is evil content")
assert '"rule_id":"x:evil"' in hit, hit

clean = rs.scan_bytes("f", b"totally benign")
assert clean == "[]", clean

doc = rs.scan_json('{"pages":[{"ocr":"evil things"}]}')
assert '"rule_id":"x:evil"' in doc, doc

# invalid rules -> ValueError
try:
    RuleSet('[{"id":"bad","condition":"missing"}]')
    raised = False
except ValueError:
    raised = True
assert raised, "invalid rules should raise ValueError"

# invalid document JSON -> ValueError
try:
    rs.scan_json('{not json')
    raised2 = False
except ValueError:
    raised2 = True
assert raised2, "invalid document JSON should raise ValueError"
"#,
            Some(&globals),
            None,
        )
        .unwrap();
    });
}

#[test]
fn python_content_gated_enrichment_loop() {
    Python::with_gil(|py| {
        let m = PyModule::new(py, "argon-matrix").unwrap();
        m.add_class::<argon_matrix::python::PyRuleSet>().unwrap();
        let globals = PyDict::new(py);
        globals
            .set_item("RuleSet", m.getattr("RuleSet").unwrap())
            .unwrap();

        // The Python/blastbox layer drives the two-channel loop: scan -> fulfil ->
        // re-scan. The engine never executes; the host runs the "tool" in Python.
        py.run(
            cr#"
import json
rs = RuleSet('[{"id":"unpack:c2","name":"n","category":"c","severity":70,"strings":{"gate":{"buffer":"payload","content":"BLOB:"},"c2":{"buffer":"decoded","content":"EVIL_C2"}},"condition":"gate and c2","enrich":{"when":"gate","tool":"decoder","input":"payload","as":"decoded","contract":"bytes"}}]')

doc = '{"payload":"BLOB:zzz"}'

# round 0: gate fires -> a request, but no detection and nothing executed
out = rs.scan_enriched_json(doc)
assert json.loads(out.detections) == [], out.detections
assert len(out.enrichments) == 1
req = out.enrichments[0]
assert req.rule_id == "unpack:c2"
assert req.tool == "decoder"
assert req.as_buffer == "decoded"
assert req.input_buffer == "payload"
assert req.input_bytes == b"BLOB:zzz", req.input_bytes
assert req.contract == "bytes"

# host runs the tool (here in Python) and loops to a fixpoint
def run_tool(r):
    return b"... EVIL_C2 ..."   # the decoder output

buffers = {}
while True:
    out = rs.scan_enriched_json(doc, buffers)
    if not out.enrichments:
        break
    for r in out.enrichments:
        if r.as_buffer in buffers:
            continue
        buffers[r.as_buffer] = run_tool(r)

dets = json.loads(out.detections)
assert len(dets) == 1, dets
assert dets[0]["rule_id"] == "unpack:c2"

# clean tool output -> no detection (second-stage match is authoritative)
out_clean = rs.scan_enriched_json(doc, {"decoded": b"benign"})
assert json.loads(out_clean.detections) == [], out_clean.detections
assert out_clean.enrichments == []

# the perf gate: no cheap hit -> no request, no tool run
out_ng = rs.scan_enriched_json('{"payload":"harmless"}')
assert out_ng.enrichments == []
assert json.loads(out_ng.detections) == []

# the obj path emits requests too (native dict)
out_obj = rs.scan_enriched_obj({"payload": b"BLOB:raw"})
assert len(out_obj.enrichments) == 1
assert out_obj.enrichments[0].input_bytes == b"BLOB:raw"
"#,
            Some(&globals),
            None,
        )
        .unwrap();
    });
}

#[test]
fn python_enrichment_projection_round_trips_structured_and_binary_values() {
    Python::with_gil(|py| {
        let m = PyModule::new(py, "argon-matrix").unwrap();
        m.add_class::<argon_matrix::python::PyRuleSet>().unwrap();
        let globals = PyDict::new(py);
        globals
            .set_item("RuleSet", m.getattr("RuleSet").unwrap())
            .unwrap();
        py.run(
            cr#"
import json

rs = RuleSet("""[
    {"id":"parse","name":"parse","category":"test","severity":1,"silent":true,
     "strings":{"gate":{"buffer":"input","content":"sample"}},"condition":"gate",
     "enrich":{"when":"gate","tool":"parser","input":"input","as":"parsed","contract":"json",
         "outputs":[{"as":"artifact","path":"result"},
                    {"as":"label","path":"label"},
                    {"as":"blob","path":"payload","decode":"base64"}]}},
    {"id":"fields","name":"fields","category":"test","severity":1,
     "strings":{"field":{"path":"artifact.items[0].status","content":"ok"},
                "raw":{"buffer":"blob","hex":"00 FF"},
                "text":{"buffer":"label","content":"ready"}},
     "condition":"field and raw and text"}
]""")
event = {"input": "sample"}
request, = rs.scan_enriched_obj(event).enrichments
envelope = {"result": {"items": [{"status": "ok"}], "count": 3, "found": True, "metadata": None},
            "label": "ready", "payload": "AP8="}
extra = {"parsed": envelope, **request.project(json.dumps(envelope).encode())}
assert extra["artifact"] == envelope["result"], extra
assert extra["label"] == "ready", extra
assert extra["blob"] == bytes([0, 255]), extra
legacy = request.project(json.dumps(envelope).encode(), native=False)
assert json.loads(legacy["artifact"]) == envelope["result"]
assert legacy["label"] == b"ready"
assert legacy["blob"] == bytes([0, 255])
out = rs.scan_enriched_obj(event, extra)
assert out.enrichments == [], out.enrichments
assert [d["rule_id"] for d in json.loads(out.detections)] == ["fields"], out.detections
"#,
            Some(&globals),
            None,
        )
        .unwrap();
    });
}

#[test]
fn python_stateful_correlation() {
    Python::with_gil(|py| {
        let m = PyModule::new(py, "argon-matrix").unwrap();
        m.add_class::<argon_matrix::python::PyRuleSet>().unwrap();
        m.add_class::<argon_matrix::python::PyMemoryState>()
            .unwrap();
        let globals = PyDict::new(py);
        globals
            .set_item("RuleSet", m.getattr("RuleSet").unwrap())
            .unwrap();
        globals
            .set_item("MemoryState", m.getattr("MemoryState").unwrap())
            .unwrap();

        // Drive a keyed correlation stream from Python: set on A's C2 contact, then
        // the checker fires on A's later download but never on B's.
        py.run(
            cr#"
import json
rs = RuleSet('''[
  {"id":"set:c2","name":"c2","category":"c","severity":40,
   "key":[{"path":"job"}],
   "strings":{"c2":{"buffer":"dst","content":"paste.ee"}},
   "condition":"c2","state":{"set":"c2_seen"}},
  {"id":"dl_after","name":"d","category":"c","severity":90,
   "key":[{"path":"job"}],
   "strings":{"dl":{"buffer":"api","content":"InternetReadFile"}},
   "condition":"dl and isset(c2_seen)"}
]''')

st = MemoryState()

d1 = json.loads(rs.scan_stateful_json('{"job":"A","dst":"paste.ee"}', st))
assert any(x["rule_id"] == "set:c2" for x in d1), d1

# job B never contacted C2 -> no fire (state partitioned by key)
d2 = json.loads(rs.scan_stateful_json('{"job":"B","api":"InternetReadFile"}', st))
assert d2 == [], d2

# job A download -> checker fires
d3 = json.loads(rs.scan_stateful_json('{"job":"A","api":"InternetReadFile"}', st))
assert any(x["rule_id"] == "dl_after" for x in d3), d3

# native-object path works too
d4 = json.loads(rs.scan_stateful_obj({"job":"A","api":"InternetReadFile"}, st))
assert any(x["rule_id"] == "dl_after" for x in d4), d4

assert st.key_count() >= 1

# the stateful explainer (read-only) renders the keyed correlation breakdown
exp = rs.explain_stateful_json('{"job":"A","api":"InternetReadFile"}', st)
assert "correlation:" in exp, exp
assert "isset(c2_seen)" in exp, exp
# read-only: explaining did not change the store
assert st.key_count() >= 1
"#,
            Some(&globals),
            None,
        )
        .unwrap();
    });
}

#[test]
fn python_scan_obj_dict_with_binary() {
    Python::with_gil(|py| {
        let m = PyModule::new(py, "argon-matrix").unwrap();
        m.add_class::<argon_matrix::python::PyRuleSet>().unwrap();
        let globals = PyDict::new(py);
        globals
            .set_item("RuleSet", m.getattr("RuleSet").unwrap())
            .unwrap();

        // One rule over a mixed dict: a structured string field (kind), a numeric
        // field (score), and a BINARY blob (payload) matched by a hex pattern with a
        // non-printable byte. dict keys are buffers transparently (no mapping).
        py.run(
            cr#"
rs = RuleSet('[{"id":"x:mix","name":"n","category":"c","severity":50,"strings":{"k":{"buffer":"kind","content":"login"},"s":{"buffer":"score","gt":8},"b":{"buffer":"payload","hex":"4D 5A 90"}},"condition":"k and s and b"}]')

# bytes blob, structured fields -> fires
hit = rs.scan_obj({"kind": "login", "score": 9, "payload": b"MZ\x90\x00rest"})
assert '"rule_id":"x:mix"' in hit, hit

# memoryview carries the same binary (buffer protocol) -> fires
hit_mv = rs.scan_obj({"kind": "login", "score": 9, "payload": memoryview(b"MZ\x90zz")})
assert '"rule_id":"x:mix"' in hit_mv, hit_mv

# bytearray too
hit_ba = rs.scan_obj({"kind": "login", "score": 9, "payload": bytearray(b"MZ\x90!")})
assert '"rule_id":"x:mix"' in hit_ba, hit_ba

# binary lacking the MZ magic -> no fire (binary really is matched, not stringified)
miss_b = rs.scan_obj({"kind": "login", "score": 9, "payload": b"not a pe"})
assert miss_b == "[]", miss_b

# numeric gate respected (score not > 8) -> no fire
miss_n = rs.scan_obj({"kind": "login", "score": 3, "payload": b"MZ\x90\x00"})
assert miss_n == "[]", miss_n

# nested list: elements inherit the container name 'payload' (depth-agnostic buffer)
hit_nested = rs.scan_obj({"kind": "login", "score": 9, "wrap": {"payload": [b"junk", b"MZ\x90X"]}})
assert '"rule_id":"x:mix"' in hit_nested, hit_nested
"#,
            Some(&globals),
            None,
        )
        .unwrap();
    });
}

/// A 5000-deep native object with the matching leaf at the bottom must never come back
/// as "no match": every object scan raises `IncompleteScanError` (a `ValueError`)
/// carrying the message, the partial detections JSON, and the cut count.
#[test]
fn python_deep_document_raises_incomplete_never_a_silent_miss() {
    Python::with_gil(|py| {
        let m = PyModule::new(py, "argon-matrix").unwrap();
        m.add_class::<argon_matrix::python::PyRuleSet>().unwrap();
        m.add_class::<argon_matrix::python::PyMemoryState>()
            .unwrap();
        let globals = PyDict::new(py);
        globals
            .set_item("RuleSet", m.getattr("RuleSet").unwrap())
            .unwrap();
        globals
            .set_item("MemoryState", m.getattr("MemoryState").unwrap())
            .unwrap();
        globals
            .set_item(
                "IncompleteScanError",
                py.get_type::<argon_matrix::python::IncompleteScanError>(),
            )
            .unwrap();
        py.run(
            cr#"
import json
rs = RuleSet('[{"id":"x:deep","name":"n","category":"c","severity":50,"strings":{"u":{"buffer":"url","content":"evil.example"}},"condition":"u"}]')
deep = {"url": "http://evil.example"}
for _ in range(5000):
    deep = {"n": deep}

assert issubclass(IncompleteScanError, ValueError)

def incomplete(call, expected_ids=()):
    try:
        call()
    except IncompleteScanError as e:
        assert "incomplete" in str(e), str(e)
        assert len(e.args) == 1, e.args
        dets = json.loads(e.partial_detections_json)
        assert [d["rule_id"] for d in dets] == list(expected_ids), dets
        assert e.flatten_truncations >= 1, e.flatten_truncations
        assert e.partial_detections_json not in str(e), str(e)
        return True
    return False

assert incomplete(lambda: rs.scan_obj(deep)), "scan_obj read a truncated document as a miss"
assert incomplete(lambda: rs.scan_enriched_obj(deep)), "scan_enriched_obj"
assert incomplete(lambda: rs.scan_stateful_obj(deep, MemoryState())), "scan_stateful_obj"
assert incomplete(lambda: rs.scan_enriched_json("{}", extra={"artifact": deep}))
assert incomplete(
    lambda: rs.scan_obj({"url": "http://evil.example", "nested": deep}),
    ("x:deep",),
)

# A shallow field on a partial event would normally write state.
rs_with_state = RuleSet('''[
  {"id":"set:seen","name":"seen","category":"c","severity":50,
   "key":[{"path":"job"}],"strings":{"u":{"buffer":"url","content":"example.test"}},
   "condition":"u","state":{"set":"seen"}}
]''')
state = MemoryState()
event = {"job": "A", "url": "https://example.test"}
assert incomplete(lambda: rs_with_state.scan_stateful_obj({**event, "nested": deep}, state))
assert state.key_count() == 0
assert json.loads(rs_with_state.scan_stateful_obj(event, state))
assert state.key_count() == 1

# within the cap: an ordinary match, no exception
shallow = {"n": {"n": {"url": "http://evil.example"}}}
assert '"rule_id":"x:deep"' in rs.scan_obj(shallow)
"#,
            Some(&globals),
            None,
        )
        .unwrap();
    });
}
