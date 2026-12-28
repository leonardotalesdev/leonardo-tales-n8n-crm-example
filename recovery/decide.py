"""Local non-root, interactive-only decisions. No network, APIs or CRM writes."""
import datetime as dt
import json
import os
from pathlib import Path
import select
import re
import time
import sys

BASE=Path(__file__).resolve().parent
sys.path.insert(0,str(BASE/"checks"))
from human import cards,phrases,digest,KEYS,ACTOR,require,timestamp

def now():
    return dt.datetime.now(dt.timezone.utc)

def stamp():
    return now().isoformat(timespec="milliseconds").replace("+00:00","Z")

def ask(entry,deadline):
    card=entry["card"]
    print("\nEach approval allows one synthetic CRM row with a matching proof.")
    print("ONAY means approve, RET means reject. Times are UTC.")
    print(json.dumps(card,ensure_ascii=False,indent=2), flush=True)
    shown=stamp()
    options=phrases(entry)
    for _ in range(3):
        seconds=(deadline-now()).total_seconds()
        require(seconds>0,"expired")
        print("Enter one complete choice. A blank line or IPTAL cancels this run.")
        print("  "+"   /   ".join(options),flush=True)
        print("Seçimin > ",end="",flush=True)
        if not select.select([sys.stdin],[],[],seconds)[0]:
            raise TimeoutError()
        raw=sys.stdin.readline(128)
        if not raw.endswith("\n") or raw in ("\n","IPTAL\n"):
            raise InterruptedError()
        if raw[:-1] in options:
            return shown, stamp(), raw[:-1], options[raw[:-1]]
        print("Input did not match either option. No decision was submitted.")
    raise InterruptedError()

def collect(root,run):
    os.umask(0o077)
    require(os.getuid()>0 and os.getgid()>0 and sys.stdin.isatty() and sys.stdout.isatty()
            and os.ttyname(0)==os.ttyname(1),"interactive terminal required")
    test=bool(re.fullmatch(r"unit-[A-Za-z0-9_-]+",run))
    require(root.resolve()==root and root.name==run and
            ((test and root.parent==BASE/"tests") or
             (re.fullmatch(r"recovery-[a-f0-9]{12}",run) and root.parent==BASE.parent/"runs")),"run root")
    gateway=root/"gateway"
    area=root/"operator"
    out=area/"submitted"
    require(out.resolve()==out and out.stat().st_uid==os.getuid() and
            list(area.iterdir())==[out] and not any(out.iterdir()),"one use")
    e=gateway/"evidence"
    end=e/"finished.json"
    ack=root/"n8n/evidence/ack.json"
    try:
        waiting,whash=cards(gateway,run,True)
        deadline=min(timestamp(x["card"]["request"]["expiresAt"]) for x in waiting["queue"])
        print("Recovery · Synthetic CRM only · "+run)
        print("Both cards must be approved to run this example. A rejection stops it before any CRM write.")
        print("The first operation will lose its response after commit. The second is a separate normal write.")
        for key,entry in zip(KEYS,waiting["queue"]):
            card=entry["card"]
            q=card["request"]
            require(cards(gateway,run,True)==(waiting,whash),"before display")
            shown,chosen,phrase,decision=ask(entry,deadline)
            require(cards(gateway,run,True)==(waiting,whash),"after display")
            response=dict(run=run,operationKey=key,waitingHash=whash,
                channel="synthetic-test-tty" if test else "local-tty",
                requestId=q["requestId"],requestDigest=q["requestDigest"],approverId=ACTOR,
                cardDigest=digest(card),responseDigest=digest([card,entry["nonce"],phrase]),
                decision=decision,shownAt=shown,chosenAt=chosen)
            tmp=area/(key+".part")
            with tmp.open("x",encoding="utf-8") as f:
                json.dump(response,f,indent=2)
                f.write("\n")
                f.flush()
                os.fsync(f.fileno())
            require(not (out/(key+".json")).exists(),"duplicate choice")
            tmp.rename(out/(key+".json"))
            print(key, decision, flush=True)
            if decision!="APPROVED":
                print("Rejection recorded. No CRM operation will run.",flush=True)
                raise InterruptedError()
        print("Waiting for recovery, replay and the separate normal write…",flush=True)
        limit=time.monotonic()+240
        while not (end.is_file() and ack.is_file()):
            if time.monotonic()>=limit:raise TimeoutError()
            if any(p.exists() for p in (e/"stopped.json",e/"failed.json",ack.parent/"failed.json")):
                raise InterruptedError()
            time.sleep(.25)
        from human import get
        require(get(end)==get(ack) and get(end)["run"]==run,"ack mismatch")
    except BaseException:
        if not end.exists() and not (area/"cancelled").exists():
            (area/"cancelled").touch(exist_ok=False)
        raise
