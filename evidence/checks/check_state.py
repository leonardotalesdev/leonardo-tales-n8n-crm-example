"""Read-only post-exit checks for the seven synthetic evidence operations on Linux.

Run only after both experiment writers have exited. This checks visible locks,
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
        raise ValueError("Evidence state check failed: " + label)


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
                    .fetchone() == (3, 3), "unique inquiry and proof counts")
        rows = con.execute("""
            SELECT i.request_id, i.source, i.company, i.request_text, p.approval_id,
                   p.approval_digest, p.input_digest, p.run_id, p.task_id
              FROM inquiries i JOIN inquiry_write_proofs p USING (request_id)
             ORDER BY i.request_id
        """).fetchall()
        # The physical T09 key is shared. Only the B operation may own its proof.
        require([row[0] for row in rows] == ["p14-t09a", "p14-t10a", "p14-t10b"] and
                all(len({row[i] for row in rows}) == 3 for i in (4, 5, 7)),
                "three distinct approvals and runs joined to the exact targets")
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
    require(raw.endswith(b"\n") and len(raw.splitlines()) == len(expected) == 31,
            "audit size")
    previous = None
    seen = set()
    for i, (line, (run, proposal, event_type, code, instant)) in enumerate(
            zip(raw.splitlines(), expected), 1):
        item = decode(line)
        event = item["event"]
        eid = "event-" + digest([proposal, 1, event_type, code])
        actor = "local-pilot-operator" if event_type == "approval-recorded" else "action-gateway-host"
        require(eid not in seen, "unique audit event")
        if isinstance(instant, tuple):
            # The ephemeral permit has its own timestamp between reservation
            # and completion. It must also precede expiry.
            start, end, expiry = map(timestamp, instant)
            at = timestamp(event["occurredAt"])
            require(start <= at <= end and at < expiry, "authority window")
            instant = event["occurredAt"]
        exact(event, dict(
            schemaVersion="execution-audit-event/v0.1", id=eid, projectId=project, taskId=task,
            runId=run, occurredAt=instant, type=event_type, actorId=actor,
            observationCode=code, subjectRef=dict(kind="proposal", id=proposal, revision=1)),
            "audit event anchored to proposal")
        seen.add(eid)
        event_hash = sha(encode(event))
        chain_hash = digest([i, previous, event_hash])
        exact(item, dict(schemaVersion="execution-audit-envelope/v0.1", sequence=i,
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


def check_run(run, base, binding, request, native, completed):
    """Attest the exact prefix, including lawful pending and interrupted runs."""
    ref = binding["proposalRef"]
    start, waited = run["appliedEvents"][:2]
    require(timestamp(run["createdAt"]) <= timestamp(start["occurredAt"])
            <= timestamp(request["proposal"]["createdAt"]) <= timestamp(request["createdAt"])
            <= timestamp(waited["occurredAt"]) < timestamp(request["expiresAt"]), "run times")
    events = [
        dict(**base, type="start", expectedRevision=1, id="start-" + base["runId"],
             occurredAt=start["occurredAt"]),
        dict(**base, type="await-approval", expectedRevision=2, actionRef=ref,
             id="await-" + digest(request["id"]), occurredAt=waited["occurredAt"]),
    ]
    status = "awaiting-approval"
    if native is not None:
        require(timestamp(waited["occurredAt"]) <= timestamp(native["decidedAt"]), "native decision order")
        status = "running" if native["decision"] == "APPROVED" else "failed"
        events.append(dict(**base, type="resolve-approval", expectedRevision=3, actionRef=ref,
                           approvalRef=dict(id=native["id"], revision=1), outcome=native["decision"].lower(),
                           id="resolve-" + digest(native["id"]), occurredAt=native["decidedAt"]))
    checkpoint = dict(artifactIds=[], step=int(completed is not None))
    if completed is not None:
        require(status == "running", "checkpoint without approval")
        events.append(dict(**base, type="checkpoint", expectedRevision=4, checkpoint=checkpoint,
                           id="result-" + digest(binding), occurredAt=completed))
    exact(run, dict(schemaVersion="run/v0.1", id=base["runId"], projectId=base["projectId"],
                    taskId=base["taskId"], agentDefinitionRef=binding["agentRef"],
                    revision=len(events)+1, maxSteps=7, pendingActionRef=ref if native is None else None,
                    pausedFrom=None, status=status, appliedEvents=events, checkpoint=checkpoint,
                    createdAt=run["createdAt"], updatedAt=events[-1]["occurredAt"]),
          "native approval resolution")


KEYS = ("p14-t11", "p14-t02", "p14-t05", "p14-t09a", "p14-t09b", "p14-t10a", "p14-t10b")
SUCCESSES = ("p14-t09b", "p14-t10a", "p14-t10b")


def case_inputs(d, fetch):
    """Check the scenario relationships independently of the persisted summaries."""
    cases = decode(read(Path(__file__).resolve().parents[1] / "trusted/cases.json"))
    inputs = cases["inputs"]
    require(set(inputs) == set(KEYS), "seven synthetic operations")
    for key, item in inputs.items():
        target = "p14-t09a" if key == "p14-t09b" else key
        require(set(item) == {"requestId", "source", "company", "request"} and
                item["requestId"] == target and all(isinstance(v, str) and v.strip() for v in item.values()),
                "fixed physical request identity")
    exact(inputs["p14-t09a"], inputs["p14-t09b"], "T09 identical target")
    first, second = inputs["p14-t10a"], inputs["p14-t10b"]
    require(first["source"] == second["source"] and first["company"] == second["company"]
            and first["request"] != second["request"], "T10 same customer, different requests")
    changed = decode(fetch(d / "p14-t05-changed.json"))
    exact(changed, cases["changed"], "T05 fixed changed input")
    require(isinstance(changed["request"], str) and changed["request"].strip()
            and changed["request"] != inputs["p14-t05"]["request"], "T05 changed request text")
    exact(changed, dict(inputs["p14-t05"], request=changed["request"]), "T05 sole changed field")
    return inputs


def verify_state(d):
    """Verify operation ownership against the physical effects and the native journal."""
    d = Path(d).absolute()
    require(d.resolve(strict=True) == d and d.name == "data", "data root")
    db = d / "pilot-crm.sqlite"
    start = idle(db)
    blob = read(db)
    time.sleep(0.5)
    require(idle(db) == start and read(db) == blob, "stable database sample")
    rows = inspect_sql(blob)
    files = {db: sha(blob)}

    def fetch(path):
        data = read(path)
        files[path] = sha(data)
        return data

    task = decode(fetch(d / "task.json"))
    exact(task, dict(id="hakandemirci-synthetic-crm-intake", cap=7, unit="records",
                     expiresAt=task["expiresAt"]), "synthetic task")
    require(fetch(d / "handler-observations") == b"entered\n" * 4, "four handler entries")
    project = "project-action-" + digest(task["id"])
    native_task = "task-action-" + digest(task["id"])
    gateway = d / "gateway-state"

    def record(kind, key, revision):
        path = gateway / "state" / digest(project) / kind / (digest(key) + ".json")
        return envelope(decode(fetch(path)), project, kind, key, revision)

    config = check_manifest(record, project, native_task, task)
    t = record("tasks", native_task, 1)
    exact(t, dict(schemaVersion="task/v0.1", id=native_task, projectId=project,
                  title="Guarded action task", description="Host-owned action allowance.",
                  createdAt=t["createdAt"]), "native task")

    inputs = case_inputs(d, fetch)
    journal, effects = [], []
    settled = reserved_total = 0
    for key in KEYS:
        intake, pending, decision = (decode(fetch(d / f"{key}-{k}.json"))
                                     for k in ("intake", "pending", "decision"))
        exact(intake, inputs[key], "pinned synthetic intake")
        inp = digest(intake)
        # Operator decisions exist even when the Gateway refuses before capture.
        outcome = "DENIED" if key == "p14-t02" else "APPROVED"
        captured = key not in ("p14-t11", "p14-t05")
        interrupted = key == "p14-t09a"
        success = key in SUCCESSES
        reserved_op = interrupted or success
        local_run = "local-intake-" + key
        run_id = "run-" + digest(local_run)
        base = dict(projectId=project, taskId=native_task, runId=run_id)
        opid = "operation-" + digest(key)
        op = record("action-allowance", opid, 1 + int(reserved_op))
        prop = record("proposals", opid, 1)
        pr = prop["proposal"]
        b = expected_binding(config, base, pr)
        aid = "approval-request-" + digest(b)
        exact(pr, dict(**base, schemaVersion="action-proposal/v0.1", id=opid, revision=1,
                       actionRef=b["actionRef"], agentRef=b["agentRef"], runRevision=2,
                       input=dict(operationKey=key, amount=1, unit=task["unit"], payload=intake),
                       target=dict(kind="logical-operation", resource=key), createdAt=op["createdAt"],
                       category="local-action", executionAvailable=False,
                       riskContext=dict(approvalMayBeRequired=True, auditRequired=True,
                                        riskLevel="medium", sideEffect="execute")), "proposal content")
        exact(prop, dict(schemaVersion="gateway-proposal/v0.2", taskRevision=1, proposal=pr,
                         binding=b, requestId=aid), "proposal binding")
        expected_op = dict(key=key, amount=1, runId=local_run, runRevision=2,
                           inputDigest=inp, proposalDigest=digest(pr), createdAt=pr["createdAt"],
                           phase="pending", binding=None)
        if reserved_op:
            expected_op.update(phase="held", binding=b, auditCapacityPlan={"policy": "audit-capacity/v1"})
        exact(op, expected_op, "L1 operation")
        if op["phase"] == "held":
            reserved_total += op["amount"]
        request = record("approval-requests", aid, 1)
        exact(request, dict(schemaVersion="exact-approval-request/v0.1", id=aid,
                            proposal=pr, binding=b, createdAt=request["createdAt"],
                            expiresAt=request["expiresAt"]), "original approval request")
        rd = digest(request)
        exact(pending, dict(taskId=task["id"], runId=local_run, operationKey=key,
                            action=config["action"], input=intake, amount=1, unit=task["unit"],
                            cap=task["cap"], requestId=aid, requestDigest=rd,
                            expiresAt=request["expiresAt"]), "local approval request")
        exact(decision, dict(approverId=config["approverId"], decision=outcome, requestId=aid,
                             requestDigest=rd), "local approval decision")
        created, expiry = timestamp(request["createdAt"]), timestamp(request["expiresAt"])
        require(timestamp(t["createdAt"]) <= created and
                expiry == created + datetime.timedelta(seconds=300) < timestamp(task["expiresAt"]),
                "full approval lifetime before task expiration")
        journal.append((run_id, opid, "approval-requested", "exact-action-requested", request["createdAt"]))
        native = completed = None
        if captured:
            decision_id = "approval-decision-" + digest(aid)
            native = record("approval-decisions", decision_id, 1)
            exact(native, dict(**decision, id=decision_id, schemaVersion="exact-approval-decision/v0.1",
                               bindingDigest=digest(b), decidedAt=native["decidedAt"]), "Gateway decision")
            require(created <= timestamp(native["decidedAt"]) < expiry, "capture window")
            journal.append((run_id, opid, "approval-recorded", "exact-action-" + outcome.lower(),
                            native["decidedAt"]))
        if reserved_op:
            ex = record("execution", b["executionId"], 2 if interrupted else 3)
            attempt = record("gateway-attempts", b["executionId"], 2 if interrupted else 4)
            reserved = ex["createdAt"]
            require(timestamp(native["decidedAt"]) <= timestamp(reserved) < expiry, "reservation window")
            result = None
            if success:
                completed = ex["updatedAt"]
                require(timestamp(reserved) <= timestamp(completed), "execution window")
                result = dict(status="confirmed-success", evidenceRef=dict(id="sqlite-" + key, revision=1))
                # T09-B owns a proof whose CRM request_id is also A's physical target.
                effects.append((intake["requestId"], intake["source"], intake["company"], intake["request"],
                                aid, rd, inp, local_run, task["id"]))
                settled += op["amount"]
            exact(ex, dict(**base, schemaVersion="execution-state/v0.1", id=b["executionId"],
                           revision=2 if interrupted else 3, status="execution_started" if interrupted else "executed",
                           createdAt=reserved, updatedAt=completed or reserved, proposalDigest=b["proposalDigest"],
                           proposalRef=b["proposalRef"], executionIdentity=b["executionIdentity"]), "execution binding")
            exact(attempt, dict(schemaVersion="gateway-attempt/v0.1", binding=b,
                                phase="reserved" if interrupted else "closed", pendingEvents=[], createdAt=reserved,
                                result=result), "attempt binding")
            journal.extend((run_id, opid, *e) for e in [
                ("action-proposed", "registered-proposal", pr["createdAt"]),
                ("policy-evaluated", "exact-approval-policy-allow", reserved),
                ("execution-started", "reserved-before-adapter", reserved),
                ("execution-authority-granted", "ephemeral-permit-created",
                 (reserved, completed or request["expiresAt"], request["expiresAt"]))])
            if success:
                journal.append((run_id, opid, "execution-result-recorded", "confirmed-success", completed))
        revision = 3 + int(captured) + int(success)
        check_run(record("runs", run_id, revision), base, b, request, native, completed)

    require(rows == effects, "exact CRM value and originating approval, input and run")
    audit = check_audit(fetch(gateway / "audit" / digest(project) / "events.jsonl"),
                        project, native_task, journal)
    # This rejects any extra decision, execution or attempt on a denied,
    # conflicting or expired operation, including a record filed under another ID.
    for path in d.rglob("*"):
        require(not path.is_symlink() and (path.is_dir() or path in files), "unexpected data entry")
    require(all(sha(read(path)) == checksum for path, checksum in files.items()), "state changed")
    require(read(db) == blob and idle(db) == start, "database changed")
    # Only a fully linked closed success moves a reservation to settled.
    held = reserved_total - settled
    remaining = task["cap"] - reserved_total
    require((held, settled, remaining) == (1, 3, 3), "accounting")
    return dict(held=held, settled=settled, remaining=remaining, audit=audit,
                proofs=len(rows), dbSha256=sha(blob))
