"""Shared fixture driver. Run from a staging directory containing the CLI and the policy."""
import hashlib
import json
import os
import pathlib
import sys
import tempfile

from argon_http import scan

root = pathlib.Path(__file__).resolve().parent
options = {"binary": str(root / "argon-http"), "policy": str(root / "http.json")}
har = (root / "exchanges.json").read_text()
cases = json.loads(har)["log"]["entries"]


def verify(data):
    assert data["complete"], data
    assert [r["result"] for r in data["entries"]] == [e["_expected"] for e in cases], data
    print(len(cases), "ordered exchanges passed", sys.argv[1])


def catalog(e):
    r, p = e["request"], e["response"]
    row = {"request.method": r["method"], "request.url": r["url"],
           "request.body": r["postData"]["text"], "request.size": r["bodySize"],
           "response.status": p["status"], "response.size": p["content"]["size"],
           "response.body": p["content"]["text"]}
    for phase, fields in (("request", r), ("response", p)):
        row[phase + ".headers_present"] = True
        for h in fields["headers"]:
            row.setdefault(phase + ".header." + h["name"].lower(), []).append(h["value"])
    return row


def cape(e, directory):
    from urllib.parse import urlsplit
    req, res = e["request"], e["response"]
    target = urlsplit(req["url"])
    row = {"method": req["method"], "host": target.netloc, "uri": target.path + ("?" + target.query if target.query else ""), "status": res["status"]}
    for field, key, first, phase, text in (
        ("request", "req", "POST " + row["uri"] + " HTTP/1.1", req, req["postData"]["text"]),
        ("response", "resp", f'HTTP/1.1 {res["status"]} OK', res, res["content"]["text"]),
    ):
        raw = text.encode()
        row[field] = "\r\n".join([first, f"Content-Length: {len(raw)}"] + [h["name"] + ": " + h["value"] for h in phase["headers"]])
        if raw:
            digest = hashlib.sha256(raw).hexdigest()
            (pathlib.Path(directory) / digest).write_bytes(raw)
            row[key] = {"sha256": digest, "path": "must-not-be-read"}
    return row


if sys.argv[1] == "argon":
    verify(scan(**options, data=har))
    verify(scan(**options, data=list(map(catalog, cases)), mode="catalog"))
elif sys.argv[1] == "razor":
    from technology_fingerprints import extract_technology_fingerprint as detect
    baseline = detect("<html></html>", har)
    os.environ.update(ARGON_HTTP_BIN=options["binary"], ARGON_HTTP_POLICY=options["policy"])
    with_http = detect("<html></html>", har)
    verify(with_http.pop("argon_http"))
    assert baseline == with_http
    print("Original technology results and hash unchanged")
elif sys.argv[1] == "cape":
    from argon_http_contract import ArgonHTTPContract
    obj = ArgonHTTPContract()
    obj.options = options
    with tempfile.TemporaryDirectory() as directory:
        obj.network_path = directory
        rows = [cape(e, directory) for e in cases]
        for key in ("http_ex", "https_ex"):
            obj.results = {"network": {key: rows}}
            verify(obj.run())
        (pathlib.Path(directory) / rows[7]["resp"]["sha256"]).write_bytes(b"wrong")
        broken = obj.run()
        assert not broken["complete"] and broken["entries"][7]["result"]["request"] == ["observe.review"]
    for job in sys.argv[2:]:
        path = pathlib.Path("storage/analyses") / job
        obj.network_path = str(path / "network")
        obj.results = {"network": json.loads((path / "reports/report.json").read_bytes())["network"]}
        report = obj.run()
        print("retained", len(report["entries"]), "incomplete", sum("incomplete" in x["result"] for x in report["entries"]), "skipped", report["skipped"])
