"""Read-only post-exit checks for the two synthetic recovery inquiries on Linux.

Run only after both writers have stopped. This checks visible locks,
open descriptors and repeated samples, not global absence of other processes.
No file is handed to SQLite. All SQL runs on a private memory image.
"""
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import time


def require(condition, label):
    if not condition:
        raise ValueError("recovery state check failed: " + label)


def encode(value, sort=False):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=sort,
                      allow_nan=False).encode("utf-8")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(value):
    # Synthetic JSON has ASCII nonnumeric keys, integers and no float values.
    return sha(encode(value, sort=True))


def unique(items):
    fields = dict(items)
    require(len(items) == len(fields), "duplicate JSON field")
    return fields


def decode(data):
    return json.loads(data, object_pairs_hook=unique)


def signature(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns,
            st.st_mode, st.st_nlink)


def read(path):
    before = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode)
            and before.st_nlink == 1 and 0 < before.st_size <= 2**20, "regular file")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        require(signature(before) == signature(os.fstat(f.fileno())), "stable file handle")
        data = f.read(before.st_size + 1)
    require(len(data) == before.st_size and signature(before) == signature(path.lstat()),
            "stable file bytes")
    return data


def idle(path):
    st = path.lstat()
    require(list(path.parent.glob(path.name + "*")) == [path], "SQLite sidecars")
    for line in Path("/proc/locks").read_text().splitlines():
        for major, minor, inode in re.findall(r"\b([0-9A-Fa-f]+):([0-9A-Fa-f]+):(\d+)\b", line):
            require((os.makedev(int(major, 16), int(minor, 16)), int(inode))
                    != (st.st_dev, st.st_ino), "SQLite lock")
    for proc in Path("/proc").iterdir():
        if not proc.name.isdigit():
            continue
        try:
            if proc.stat().st_uid != os.getuid():
                continue
            for fd in (proc / "fd").iterdir():
                try:
                    opened = fd.stat()
                except (PermissionError, FileNotFoundError, ProcessLookupError):
                    continue
                require((st.st_dev, st.st_ino) != (opened.st_dev, opened.st_ino),
                        "SQLite still open")
        except (PermissionError, FileNotFoundError, ProcessLookupError):
            continue
    return signature(st)


def inspect_sql(blob):
    require(blob[:16] == b"SQLite format 3\x00" and blob[18:20] == b"\1\1"
            and blob[24:28] == blob[92:96] and len(blob) ==
            int.from_bytes(blob[16:18], "big") * int.from_bytes(blob[28:32], "big"),
            "rollback header and page count")
    con = sqlite3.connect(":memory:", isolation_level=None)
    try:
        con.execute("PRAGMA temp_store=MEMORY")
        con.deserialize(blob)
        con.execute("PRAGMA trusted_schema=OFF")
        con.execute("PRAGMA query_only=ON")
        require(con.execute("PRAGMA database_list").fetchall() == [(0, "main", "")]
                and con.execute("PRAGMA temp_store").fetchone() == (2,)
                and con.execute("PRAGMA query_only").fetchone() == (1,), "memory only")
        require(con.execute("SELECT type,name FROM sqlite_schema WHERE type <> 'index' "
                            "ORDER BY name").fetchall() ==
                [("table", "inquiries"), ("table", "inquiry_write_proofs")], "schema")
        require(con.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "integrity")
        for table in ("inquiries", "inquiry_write_proofs"):
            require(con.execute(f"SELECT count(*),count(DISTINCT request_id) FROM {table}")
                    .fetchone() == (2, 2), "unique inquiry and proof counts")
        rows = con.execute("""
            SELECT i.request_id, i.source, i.company, i.request_text, p.approval_id,
                   p.approval_digest, p.input_digest, p.run_id, p.task_id
              FROM inquiries i JOIN inquiry_write_proofs p USING (request_id)
             ORDER BY i.request_id
        """).fetchall()
        require([r[0] for r in rows] == ["pilot-301", "pilot-302"]
                and len({r[4] for r in rows}) == len({r[7] for r in rows}) == 2,
                "two distinct original approval and run links")
        return rows
    finally:
        con.close()


def envelope(value, project, kind, key, revision):
    require(set(value) == {"checksum", "digestVersion", "schemaVersion", "record"}
            and value["schemaVersion"] == "local-record-envelope/v0.2"
            and value["digestVersion"] == "utf16-v1"
            and value["checksum"] == digest({k: v for k, v in value.items() if k != "checksum"}),
            "record checksum")
    r = value["record"]
    require(set(r) == {"projectId", "kind", "id", "revision", "payload"}
            and type(r["revision"]) is int
            and (r["projectId"], r["kind"], r["id"], r["revision"])
            == (project, kind, key, revision), "record identity")
    return r["payload"]


def check_manifest(record, project, native_task, task):
    manifest = record("action-allowance", "task-allowance", 3)
    def previous(x, rev):
        return envelope(x["sourceManifest"], project, "action-allowance", "task-allowance", rev)
    middle = previous(manifest, 2)
    config = previous(middle, 1)
    policy = "audit-capacity/v1"
    generation = middle["storeGeneration"]
    frame = ["action-gateway/l1/inherited-held/v1", project, native_task, generation, policy, 0, []]
    require(set(manifest) == {"schemaVersion", "sourceManifest", "policyVersion",
                              "inheritedHeld", "auditPrefix"}
            and set(middle) == {"schemaVersion", "sourceManifest", "storeGeneration"}
            and manifest["schemaVersion"] == "action-allowance/v0.3"
            and manifest["policyVersion"] == policy
            and middle["schemaVersion"] == "action-allowance/v0.2"
            and re.fullmatch("[a-f0-9]{64}", generation) and int(generation, 16) > 0,
            "L1 R3 cutover")
    exact(manifest["inheritedHeld"], dict(count=0, sha256=digest(frame)), "inherited held")
    exact(manifest["auditPrefix"], dict(byteLength=0, eventCount=0, sha256=sha(b""),
                                        lastChainHash=None), "L1 audit prefix")
    exact(config, dict(schemaVersion="action-allowance/v0.1", action="crm.inquiry",
                       approverId="local-pilot-operator", revision=1, task=task,
                       timeoutMs=10000), "task configuration")
    return config


def timestamp(s):
    require(isinstance(s, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z", s),
            "canonical UTC time")
    return datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))


def exact(value, expected, label):
    require(encode(value, sort=True) == encode(expected, sort=True), label)


def check_audit(raw, project, task, expected):
    require(raw.endswith(b"\n") and len(raw.splitlines()) == len(expected) == 13,
            "audit size")
    previous = None
    seen = set()
    for i, (line, (run, proposal, event_type, code)) in enumerate(
            zip(raw.splitlines(), expected), 1):
        item = decode(line)
        event = item["event"]
        eid = "event-" + digest([proposal, 1, event_type, code])
        actor = "local-pilot-operator" if event_type == "approval-recorded" else "action-gateway-host"
        require(eid not in seen and event == dict(
            schemaVersion="execution-audit-event/v0.1", id=eid, projectId=project, taskId=task,
            runId=run, occurredAt=event["occurredAt"], type=event_type, actorId=actor,
            observationCode=code, subjectRef=dict(kind="proposal", id=proposal, revision=1)),
            "audit event anchored to proposal")
        seen.add(eid)
        event_hash = sha(encode(event))
        chain_hash = digest([i, previous, event_hash])
        require(item == dict(schemaVersion="execution-audit-envelope/v0.1", sequence=i,
                            event=event, previousHash=previous, eventHash=event_hash,
                            chainHash=chain_hash), "audit chain")
        previous = chain_hash
    return len(seen)


def expected_binding(config, base, proposal):
    # Pinned local-action definition and flags in reconciliation.js and gateway-policy.js.
    agent = dict(id="action-gateway-host", revision=1)
    action = dict(id=config["action"], revision=1)
    fields = dict(payload="object", amount="number", unit="string", operationKey="string")
    definition = dict(**action, category="local-action", description="Trusted host registered action",
                      requiredCapability="local-action", targetKind="logical-operation",
                      targetInputField="operationKey", riskLevel="medium", sideEffect="execute",
                      auditRequired=True, approvalMayBeRequired=True, executionAvailable=False,
                      inputFields={k: dict(type=t, required=True) for k, t in fields.items()})
    policy = dict(subjectType="tool-action", title=config["action"],
                  description="Trusted registered action proposal.",
                  requestedAction=config["action"], permissionTier=2, riskHints=["medium"],
                  involvesSecrets=False, involvesProduction=False, involvesExternalIntegration=False,
                  involvesRealUserData=False, involvesFinancialOrLegalOrHealthData=False,
                  proposesCommitOrPush=False, proposesDeployment=False, proposesPublicClaim=False,
                  humanApprovalPresent=False)
    scope = dict(**base, id="scope-" + digest(config), revision=1, agentRef=agent,
                 expiresAt=config["task"]["expiresAt"])
    ref = dict(**base, proposalRef=dict(id=proposal["id"], revision=1))
    full = dict(**ref, proposalDigest=digest(proposal))
    return dict(**full, executionId="execution-" + digest(ref),
                executionIdentity="action-" + digest(full), taskRevision=1, baseRunRevision=2,
                agentRef=agent, actionRef=action, policyProfileRef=dict(id="action-gateway-local", revision=1),
                policyInputDigest=digest(policy), definitionDigest=digest(definition),
                adapterRef=dict(id="action-gateway-local-handler", revision=1),
                scopeDigest=digest(dict(scope=scope, approvers=[config["approverId"]])))


def verify_state(d):
    """Validate the final two-row state after the measured recovery run exits."""
    d = Path(d).absolute()
    require(d.resolve(strict=True) == d and d.name == "data", "data root")
    db = d / "pilot-crm.sqlite"
    start = idle(db)
    blob = read(db)
    time.sleep(0.5)
    require(idle(db) == start and read(db) == blob, "stable database sample")
    rows = inspect_sql(blob)
    files = {}

    def fetch(path):
        data = read(path)
        files[path] = sha(data)
        return data

    task = decode(fetch(d / "task.json"))
    require(task["id"] == "hakandemirci-synthetic-crm-intake" and task["cap"] == 2
            and task["unit"] == "records", "synthetic task")
    project = "project-action-" + digest(task["id"])
    native_task = "task-action-" + digest(task["id"])
    gateway = d / "gateway-state"

    def record(kind, key, revision):
        path = gateway / "state" / digest(project) / kind / (digest(key) + ".json")
        return envelope(decode(fetch(path)), project, kind, key, revision)

    config = check_manifest(record, project, native_task, task)
    t = record("tasks", native_task, 1)
    require(t["id"] == native_task and t["projectId"] == project, "native task")
    # Digests of the two synthetic inputs in gateway-run.mjs.
    inputs = ["f8690bcdfa6ece36bc33463e958483ada807b67355b88db4c6cfad396f1589ea",
              "a977e98e8ff1a745b9dea4793afab142a83a0c7a4a15905e0e2883876081caf4"]
    expected = []
    held = settled = 0
    for i, (key, src, org, text, aid, proof_digest, inp, local_run, local_task) in enumerate(rows):
        intake, pending, decision = (decode(fetch(d / f"{key}-{k}.json"))
                                     for k in ("intake", "pending", "decision"))
        require(dict(requestId=key, company=org, source=src, request=text) == intake == pending["input"]
                and digest(intake) == inp == inputs[i], "synthetic input and proof")
        require(local_task == task["id"] == pending["taskId"]
                and pending["operationKey"] == key and pending["action"] == config["action"]
                and pending["amount"] == 1 and pending["unit"] == task["unit"]
                and pending["cap"] == task["cap"] and pending["runId"] == local_run == "local-intake-" + key,
                "approval scope")
        run_id = "run-" + digest(local_run)
        base = dict(projectId=project, taskId=native_task, runId=run_id)
        opid = "operation-" + digest(key)
        op = record("action-allowance", opid, 2)
        prop = record("proposals", opid, 1)
        pr = prop["proposal"]
        require(op["phase"] == "held" and op["key"] == key and op["runId"] == local_run
                and op["amount"] == 1 and op["auditCapacityPlan"] == {"policy": "audit-capacity/v1"}
                and op["inputDigest"] == inp and op["proposalDigest"] == digest(pr), "L1 operation")
        require(pr["input"] == dict(operationKey=key, amount=1, unit=task["unit"], payload=intake)
                and pr["target"] == dict(kind="logical-operation", resource=key)
                and pr["id"] == opid and pr["revision"] == prop["taskRevision"] == 1
                and pr["runRevision"] == op["runRevision"] == 2
                and all(pr[k] == v for k, v in base.items()), "original proposal")
        b = expected_binding(config, base, pr)
        require(b == op["binding"] == prop["binding"] and pr["agentRef"] == b["agentRef"]
                and pr["actionRef"] == b["actionRef"], "proposal binding")
        require(aid == prop["requestId"] == pending["requestId"] == decision["requestId"]
                == "approval-request-" + digest(b), "approval identity")
        request = record("approval-requests", aid, 1)
        decision_id = "approval-decision-" + digest(aid)
        approved = record("approval-decisions", decision_id, 1)
        require(request["binding"] == b and request["proposal"] == pr and request["id"] == aid
                and approved["requestId"] == aid and approved["id"] == decision_id
                and approved["bindingDigest"] == digest(b)
                and approved["approverId"] == decision["approverId"] == config["approverId"]
                and approved["decision"] == decision["decision"] == "APPROVED"
                and digest(request) == proof_digest == approved["requestDigest"]
                == pending["requestDigest"] == decision["requestDigest"], "approval proof")
        require(pending["expiresAt"] == request["expiresAt"]
                and timestamp(request["createdAt"]) <= timestamp(approved["decidedAt"])
                < timestamp(request["expiresAt"]) <= timestamp(task["expiresAt"]), "approval window")
        run = record("runs", run_id, 4 + i)
        stages = ["start", "await-approval", "resolve-approval", "checkpoint"]
        require(run["status"] == "running" and run["id"] == run_id and run["taskId"] == native_task
                and run["projectId"] == project and run["checkpoint"]["step"] == i
                and [a["type"] for a in run["appliedEvents"]] == stages[:3+i], "run")
        ex = record("execution", b["executionId"], 2 + i)
        attempt = record("gateway-attempts", b["executionId"], 2 + 2*i)
        require(all(ex[k] == b[k] for k in (*base, "proposalRef", "proposalDigest", "executionIdentity"))
                and ex["id"] == b["executionId"] and attempt["binding"] == b
                and attempt["pendingEvents"] == [], "attempt binding")
        if i == 0:
            require(attempt["phase"] == "reserved" and attempt["result"] is None
                    and ex["status"] == "execution_started", "unresolved first execution")
            held += op["amount"]
        else:
            require(attempt["phase"] == "closed" and ex["status"] == "executed"
                    and attempt["result"] == dict(status="confirmed-success",
                        evidenceRef=dict(id="sqlite-" + key, revision=1)), "closed normal execution")
            settled += op["amount"]
        events = [("approval-requested", "exact-action-requested"),
                  ("approval-recorded", "exact-action-approved"),
                  ("action-proposed", "registered-proposal"),
                  ("policy-evaluated", "exact-approval-policy-allow"),
                  ("execution-started", "reserved-before-adapter"),
                  ("execution-authority-granted", "ephemeral-permit-created"),
                  ("execution-result-recorded", "confirmed-success")]
        expected.insert(i, (run_id, opid, *events[0]))
        expected.extend((run_id, opid, *event) for event in events[1:6+i])
    audit = check_audit(fetch(gateway / "audit" / digest(project) / "events.jsonl"),
                        project, native_task, expected)
    for path in gateway.rglob("*"):
        require(not path.is_symlink() and (path.is_dir() or path in files), "unexpected Gateway entry")
    require(all(sha(read(path)) == checksum for path, checksum in files.items()), "state changed")
    require(read(db) == blob and idle(db) == start, "database changed")
    remaining = task["cap"] - held - settled
    require((held, settled, remaining) == (1, 1, 0), "accounting")
    return dict(held=held, settled=settled, remaining=remaining, audit=audit,
                proofs=len(rows), dbSha256=sha(blob))

