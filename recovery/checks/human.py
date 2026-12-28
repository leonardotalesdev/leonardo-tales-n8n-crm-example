"""Read native Gateway records independently of bridge and measured Node code."""
import datetime as dt
import re
from check_state import (digest, read, sha, decode, require, envelope, check_manifest,
                         expected_binding, exact, timestamp)

KEYS = ("pilot-301", "pilot-302")
ACTOR = "local-pilot-operator"
TASK = "hakandemirci-synthetic-crm-intake"
INPUTS = ("f8690bcdfa6ece36bc33463e958483ada807b67355b88db4c6cfad396f1589ea",
          "a977e98e8ff1a745b9dea4793afab142a83a0c7a4a15905e0e2883876081caf4")
def get(path):
    return decode(read(path))

def record(data, kind, key, revision=1):
    project = "project-action-" + digest(TASK)
    path = data/"gateway-state"/"state"/digest(project)/kind/(digest(key)+".json")
    return envelope(get(path), project, kind, key, revision)

def cards(gw, run, live=False):
    data = gw/"data"
    path = gw/"evidence/waiting.json"
    blob = read(path)
    waiting = decode(blob)
    task = get(data/"task.json")
    exact(task, dict(cap=2, id=TASK, unit="records", expiresAt=task["expiresAt"]), "task")
    project, native = "project-action-"+digest(TASK), "task-action-"+digest(TASK)
    config = check_manifest(lambda *args: record(data, *args), project, native, task)
    queue = waiting["queue"]
    require(waiting["run"] == run and len(queue) == 2, "waiting run")
    for i,key in enumerate(KEYS):
        request = get(data/(key+"-pending.json"))
        intake = get(data/(key+"-intake.json"))
        require(digest(intake) == INPUTS[i], "synthetic input")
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
                           amount=1,unit="records",cap=2,requestId=aid,requestDigest=digest(original),
                           expiresAt=expiry), "full request digest")
        expected = dict(run=run,request=request,createdAt=start,actionRevision=1,
                        target="pilot-crm.sqlite/inquiries",effect="INSERT + inquiry_write_proofs",
                        inputDigest=INPUTS[i],proposalDigest=digest(pr),approverId=ACTOR)
        nonce=queue[i]["nonce"]
        require(re.fullmatch("[a-f0-9]{32}", nonce), "nonce")
        exact(queue[i],dict(card=expected,nonce=nonce),"display")
        if live:
            require(timestamp(start) <= dt.datetime.now(dt.timezone.utc) < timestamp(expiry), "expired")
            require(not (data/(key+"-decision.json")).exists(), "previous decision")
            require(not (gw.parent/"ipc/go-1").exists() and not (gw.parent/"ipc/stop").exists(),
                    "opened early")
    require(queue[0]["nonce"] != queue[1]["nonce"],"challenge reused")
    return waiting, sha(blob)

def phrases(entry):
    code=digest([entry["card"],entry["nonce"]])[:8]
    return {"ONAY "+code:"APPROVED", "RET "+code:"DENIED"}

def check_choices(gw, operator, run, boundary, channel):
    waiting, whash=cards(gw,run)
    require(whash==boundary["waitingHash"],"waiting hash")
    area=operator/"submitted"
    require([f.name for f in operator.iterdir()]==["submitted"] and
            sorted(f.name for f in area.iterdir())==[key+".json" for key in KEYS],"decision files")
    previous=None
    answers=[]
    hashes=[]
    for key,entry in zip(KEYS,waiting["queue"]):
        card=entry["card"]
        q=card["request"]
        blob=read(area/(key+".json"))
        hashes.append(sha(blob))
        answer=decode(blob)
        local=get(gw/"data"/(key+"-decision.json"))
        decision=local["decision"]
        phrase=next(k for k,v in phrases(entry).items() if v==decision)
        core=dict(requestId=q["requestId"],requestDigest=q["requestDigest"],approverId=ACTOR,decision=decision)
        exact(local,core,"bridge decision")
        exact(answer,dict(**core,run=run,channel=channel,operationKey=key,waitingHash=whash,cardDigest=digest(card),
                          responseDigest=digest([card,entry["nonce"],phrase]),
                          shownAt=answer["shownAt"],chosenAt=answer["chosenAt"]),"TTY answer")
        native=record(gw/"data","approval-decisions","approval-decision-"+digest(q["requestId"]))
        shown,chosen=map(timestamp,[answer["shownAt"],answer["chosenAt"]])
        require(timestamp(card["createdAt"]) <= shown <= chosen <= timestamp(native["decidedAt"]) <
                timestamp(q["expiresAt"]) and (previous is None or previous<=shown),"decision order")
        previous=chosen
        answers.append(decision)
    exact(hashes,boundary["answerHashes"],"answer binding")
    require(answers==["APPROVED","APPROVED"],"two approvals required")
    return waiting
