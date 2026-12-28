"""Bounded batch client. Paths are trusted application configuration."""
import json
import subprocess
import tempfile


def _valid(row, index):
    if not isinstance(row, dict) or type(row.get("index")) is not int or row["index"] != index:
        return False
    result = row.get("result")
    if not isinstance(result, dict) or row.get("session") != "unavailable":
        return False
    partial = "incomplete" in result
    if partial and not isinstance(result["incomplete"], str):
        return False
    if partial and "request" not in result:
        return "response" not in result
    for phase in ("request", "response"):
        ids = result.get(phase)
        if phase == "response" and phase in result and ids is None:
            return partial or any(i.startswith("deny.") for i in result["request"])
        if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
            return False
    return not partial


def scan(binary, policy, data, mode="har", timeout=15):
    if mode not in ("catalog", "har"):
        raise ValueError("unsupported HTTP input")
    if not isinstance(data, str):
        data = json.dumps(data, ensure_ascii=False)
    payload = data.encode("utf-8")
    if len(payload) > 32 * 1024 * 1024:
        raise ValueError("HTTP batch too large")
    with tempfile.TemporaryFile() as output:
        proc = subprocess.run([binary, policy, "--" + mode], input=payload,
                              stdout=output, stderr=subprocess.DEVNULL, timeout=timeout, check=False)
        if proc.returncode not in (0, 2) or output.tell() > 8 * 1024 * 1024:
            raise ValueError("HTTP matcher failed")
        output.seek(0)
        rows = []
        for line in output:
            if len(rows) >= 4096:
                raise ValueError("too many HTTP results")
            row = json.loads(line)
            if not _valid(row, len(rows)):
                raise ValueError("invalid HTTP matcher output")
            rows.append(row)
    parsed = json.loads(data)
    expected = parsed if mode == "catalog" else parsed["log"]["entries"]
    partial = any("incomplete" in r["result"] for r in rows)
    if len(rows) != len(expected) or partial != (proc.returncode == 2):
        raise ValueError("partial HTTP matcher output")
    return {"complete": not partial, "sessions": "unavailable", "entries": rows}
