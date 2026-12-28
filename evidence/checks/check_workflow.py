"""Read only the n8n experiment artifacts. No profile or n8n DB access."""

import hashlib
import json
import os
import re
import stat

# Fixed evidence suite definitions. Only the loopback port is normalized.
_WORKFLOWS = "6beebf2e177c56978b31cd6d0b8312e8db9fad34daf4701a0627de3482c7053e"
_EXPECTED = {
    "t02": ("BLOCKED", "approval-denied", False),
    "t05": ("CONFLICT", "operation-conflict", False),
    "t09b": ("EXECUTED", "confirmed-success", False),
    "t09a": ("UNKNOWN", "reconciliation-required", True),
    "t10a": ("EXECUTED", "confirmed-success", False),
    "t10b": ("EXECUTED", "confirmed-success", False),
    "t11": ("BLOCKED", "expired", False),
}
_TRIGGER, _RESUME, _GATE = "Manual Trigger", "Resume synthetic CRM", "Verified result only"
_NEXT, _REVIEW = "Next step marker", "Operator review marker"


def _require(condition, label):
    if not condition:
        raise ValueError("workflow: " + label)


def _read(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as file:
        before = os.fstat(file.fileno())
        _require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                 and 0 < before.st_size <= 8_388_608, "invalid artifact")
        data = file.read(before.st_size + 1)
        after = os.fstat(file.fileno())
        _require(before.st_mtime_ns == after.st_mtime_ns and before.st_ctime_ns == after.st_ctime_ns
                 and len(data) == before.st_size == after.st_size and os.path.samestat(path.lstat(), after),
                 "artifact changed")
        return data.decode("utf-8").replace("\r\n", "\n")


def _unique(pairs):
    obj = dict(pairs)
    _require(len(obj) == len(pairs), "duplicate JSON field")
    return obj


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode()


def _digest(value):
    return hashlib.sha256(_canonical(value)).hexdigest()


def _definitions(flows):
    _require(len(flows) == 7, "workflow count")
    ports = []
    for flow in flows:
        for node in flow["nodes"]:
            params = node["parameters"]
            if "url" in params:
                match = re.fullmatch(r"http://127\.0\.0\.1:([1-9][0-9]{0,4})(/[-a-z]+)", params["url"])
                _require(match and int(match[1]) <= 65535, "loopback endpoint")
                ports.append(match[1])
                params["url"] = "http://127.0.0.1:PORT" + match[2]
    _require(len(ports) == 21 and len(set(ports)) == 1 and _digest(flows) == _WORKFLOWS,
             "workflow definitions differ")


def _execution(log, stage):
    # Restrict JSON decoding to resultData. Do not extract executionData or session fields.
    starts = list(re.finditer(r'^    "resultData": (?=\{)', log, re.M))
    statuses = re.findall(r'^  "status": "([^"]+)",?$', log, re.M)
    _require(len(starts) == 1 and statuses == ["success"], "CLI execution status")
    result, _ = json.JSONDecoder(object_pairs_hook=_unique).raw_decode(log, starts[0].end())
    runs = result["runData"]
    key = "p14-" + stage
    decision, reason, replayed = _EXPECTED[stage]
    executed = decision == "EXECUTED"
    marker = _NEXT if executed else _REVIEW
    nodes = [_TRIGGER, _RESUME, _GATE, marker]
    _require(set(runs) == set(nodes) and result["lastNodeExecuted"] == marker
             and result.get("error") is None, "node set")
    for i, node in enumerate(nodes):
        _require(len(runs[node]) == 1, "node repeated")
        entry = runs[node][0]
        source = [] if not i else [{"previousNode": nodes[i - 1], "previousNodeRun": 0,
                                   "previousNodeOutput": int(node == _REVIEW)}]
        _require(entry["executionStatus"] == "success" and type(entry["executionIndex"]) is int
                 and entry["executionIndex"] == i and entry.get("error") is None
                 and _canonical(entry["source"]) == _canonical(source), "node execution path")
    response = {
        "requestId": key,
        "decision": decision, "reason": reason,
        "replayed": replayed, "confirmed": executed,
        "evidenceId": "sqlite-" + key if executed else None,
    }
    expected = {_RESUME: [[response]], _GATE: [[response], []] if executed else [[], [response]],
                marker: [[{"ok": True}]]}
    for node, outputs in expected.items():
        main = runs[node][0]["data"]["main"]
        observed = [[item["json"] for item in branch] for branch in main]
        _require(_canonical(outputs) == _canonical(observed), "response or branch mismatch")
    return len(runs.get(_REVIEW, [])), len(runs.get(_NEXT, []))


def verify_workflow(e):
    """Verify each named CLI result and both IF branches in the prescribed order."""
    _require(e.resolve(strict=True) == e.absolute() and e.is_dir(), "invalid evidence path")
    try:
        _definitions(json.loads(_read(e / "workflow.json"), object_pairs_hook=_unique))
        imports = re.findall(r"^Successfully imported ([0-9]+) workflows?\.$",
                             _read(e / "import.log"), re.M)
        _require(imports == ["7"], "workflow import")
        counts = [_execution(_read(e / (stage + ".log")), stage) for stage in _EXPECTED]
        return {"review": [r for r, n in counts], "next": [n for r, n in counts]}
    except (KeyError, TypeError, IndexError, AttributeError, UnicodeError, json.JSONDecodeError,
            RecursionError):
        raise ValueError("workflow: malformed evidence") from None
