"""Read only the n8n experiment artifacts. No profile or n8n DB access."""

import hashlib
import json
import os
import re
import stat

# Canonical JSON digests for the two pinned recovery workflows. Normalize only the ephemeral
# loopback port shared by all six HTTP nodes. Both IF predicates, all edges,
# payloads, timeout and retry settings must remain exactly as in the baseline.
_WORKFLOWS = "17745404328369678b92cfec5ffeee7a6b9dc42d9ded1eb53e241b7fa612a59c"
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
    _require(len(flows) == 2, "workflow count")
    resume = flows[0]["nodes"][1]
    expected_url = resume["parameters"]["url"]
    ports = []
    for flow in flows:
        for node in flow["nodes"]:
            params = node["parameters"]
            if "url" in params:
                match = re.fullmatch(r"http://127\.0\.0\.1:([1-9][0-9]{0,4})(/[-a-z]+)", params["url"])
                _require(match and int(match[1]) <= 65535, "loopback endpoint")
                ports.append(match[1])
                params["url"] = "http://127.0.0.1:PORT" + match[2]
    _require(len(ports) == 6 and len(set(ports)) == 1 and _digest(flows) == _WORKFLOWS,
             "workflow definitions differ")
    resume["parameters"]["url"] = expected_url
    return resume


def _execution(log, scenario, resume):
    # Restrict JSON decoding to resultData. Do not extract executionData or session fields.
    starts = list(re.finditer(r'^    "resultData": (?=\{)', log, re.M))
    statuses = re.findall(r'^  "status": "([^"]+)",?$', log, re.M)
    _require(len(starts) == 1 and statuses == ["error" if scenario == 0 else "success"],
             "CLI execution status")
    result, _ = json.JSONDecoder(object_pairs_hook=_unique).raw_decode(log, starts[0].end())
    runs = result["runData"]
    marker = _REVIEW if scenario == 1 else _NEXT
    nodes = [_TRIGGER, _RESUME] + ([_GATE, marker] if scenario else [])
    _require(set(runs) == set(nodes) and result["lastNodeExecuted"] == nodes[-1], "node set")
    for i, node in enumerate(nodes):
        _require(len(runs[node]) == 1, "node repeated")
        entry = runs[node][0]
        source = [] if not i else [{"previousNode": nodes[i - 1], "previousNodeRun": 0,
                                   "previousNodeOutput": int(node == _REVIEW)}]
        status = "error" if not scenario and node == _RESUME else "success"
        _require(entry["executionStatus"] == status and entry["executionIndex"] == i
                 and _canonical(entry["source"]) == _canonical(source), "node execution path")
    if not scenario:
        failure = runs[_RESUME][0]
        error = failure["error"]
        _require(error == result["error"] and error["httpCode"] == "ECONNRESET"
                 and "data" not in failure, "missing reset")
        node = error["node"]
        # n8n may include automatically expanded defaults in the error node.
        _require(all(node[k] == v for k, v in resume.items() if k != "parameters")
                 and all(node["parameters"][k] == v for k, v in resume["parameters"].items()),
                 "failed request binding")
    else:
        replay = scenario == 1
        response = {
            "requestId": "pilot-301" if replay else "pilot-302",
            "decision": "UNKNOWN" if replay else "EXECUTED",
            "reason": "reconciliation-required" if replay else "confirmed-success",
            "replayed": replay, "confirmed": not replay,
            "evidenceId": None if replay else "sqlite-pilot-302",
        }
        expected = {_RESUME: [[response]], _GATE: [[], [response]] if replay else [[response], []],
                    marker: [[{"ok": True}]]}
        for node, outputs in expected.items():
            main = runs[node][0]["data"]["main"]
            observed = [[item["json"] for item in branch] for branch in main]
            _require(_canonical(outputs) == _canonical(observed), "response or branch mismatch")
    return len(runs.get(_REVIEW, [])), len(runs.get(_NEXT, []))


def verify_workflow(e):
    """Bind observed n8n outputs to the independent HTTP request markers."""
    _require(e.resolve(strict=True) == e.absolute() and e.is_dir(), "invalid evidence path")
    try:
        resume = _definitions(json.loads(_read(e / "workflow.json"), object_pairs_hook=_unique))
        imports = re.findall(r"^Successfully imported ([0-9]+) workflows?\.$",
                             _read(e / "import.log"), re.M)
        _require(imports == ["2"], "workflow import")
        phases = ("first", "second", "normal")
        counts = [_execution(_read(e / (p + ".log")), i, resume) for i, p in enumerate(phases)]
        return {
                "review": [r for r, n in counts], "next": [n for r, n in counts]}
    except (KeyError, TypeError, IndexError, AttributeError, UnicodeError, json.JSONDecodeError,
            RecursionError):
        raise ValueError("workflow: malformed evidence") from None
