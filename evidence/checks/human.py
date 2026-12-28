"""Read native Gateway records independently of bridge and measured Node code."""
import datetime as dt
import re
from pathlib import Path
from check_state import (digest, read, sha, decode, require, envelope, check_manifest,
                         expected_binding, exact, timestamp)

KEYS = tuple("p14-"+s for s in ("t11","t02","t05","t09a","t09b","t10a","t10b"))
ACTOR = "local-pilot-operator"
TASK = "hakandemirci-synthetic-crm-intake"
INPUTS = decode(read(Path(__file__).resolve().parents[1]/'trusted/cases.json'))['inputs']
def get(path):
    return decode(read(path))

def record(data, kind, key, revision=1):
    project = "project-action-" + digest(TASK)
    path = data/"gateway-state"/"state"/digest(project)/kind/(digest(key)+".json")
    return envelope(get(path), project, kind, key, revision)

def cards(gw, run, key, live=False):
    data = gw/"data"
    path = gw/"evidence"/("waiting-"+key+".json")
    blob = read(path)
    waiting = decode(blob)
    task = get(data/"task.json")
    exact(task, dict(cap=7, id=TASK, unit="records", expiresAt=task["expiresAt"]), "task")
    project, native = "project-action-"+digest(TASK), "task-action-"+digest(TASK)
    config = check_manifest(lambda *args: record(data, *args), project, native, task)
    require(waiting["run"]==run and waiting["key"]==key and key in KEYS, "waiting run")
    request = get(data/(key+"-pending.json"))
    intake = get(data/(key+"-intake.json"))
    require(digest(intake) == digest(INPUTS[key]), "synthetic input")
    rid = "local-intake-"+key
    base = dict(projectId=project, taskId=native, runId="run-"+digest(rid))
    opid = "operation-"+digest(key)
    proposal = record(data, "proposals", opid)
    pr = proposal["proposal"]
    b = expected_binding(config, base, pr)
    aid = "approval-request-"+digest(b)
    original = record(data, "approval-requests", aid)
    exact(proposal, dict(schemaVersion="gateway-proposal/v0.2", taskRevision=1, proposal=pr,
                         binding=b, requestId=aid), "bound proposal")
    exact(pr["input"], dict(amount=1, unit="records", operationKey=key, payload=intake), "input")
    exact(pr["target"], dict(kind="logical-operation", resource=key), "target")
    require(pr["actionRef"] == b["actionRef"] and pr["id"] == opid and
            all(pr[k] == v for k,v in base.items()), "scope")
    start, expiry = original["createdAt"],original["expiresAt"]
    exact(original, dict(schemaVersion="exact-approval-request/v0.1", id=aid,
                         binding=b, proposal=pr, createdAt=start, expiresAt=expiry), "native request")
    require(timestamp(expiry) == min(timestamp(task["expiresAt"]),timestamp(start)+dt.timedelta(seconds=300)),
            "expiry")
    exact(request,dict(taskId=TASK,runId=rid,operationKey=key,action="crm.inquiry",input=intake,
                       amount=1,unit="records",cap=7,requestId=aid,requestDigest=digest(original),
                       expiresAt=expiry), "full request digest")
    expected = dict(run=run,request=request,createdAt=start,actionRevision=1,
                    target="pilot-crm.sqlite/inquiries",effect="INSERT + inquiry_write_proofs",
                    inputDigest=digest(INPUTS[key]),proposalDigest=digest(pr),approverId=ACTOR)
    nonce=waiting["nonce"]
    require(re.fullmatch("[a-f0-9]{32}", nonce), "nonce")
    exact(waiting["card"],expected,"display")
    if live:
        require(timestamp(start) <= dt.datetime.now(dt.timezone.utc) < timestamp(expiry), "expired")
        require(not (data/(key+"-decision.json")).exists(), "previous decision")
    return waiting, sha(blob)

def phrases(entry):
    code=digest([entry["card"],entry["nonce"]])[:8]
    return {"ONAY "+code:"APPROVED", "RET "+code:"DENIED"}

