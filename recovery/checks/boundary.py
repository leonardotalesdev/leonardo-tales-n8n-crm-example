"""Cross-check read-only binding, direct attempts, Gateway records and relay outcomes."""
from pathlib import Path
import re
import os
from human import check_choices
from check_state import require,read,sha,decode,verify_state
from check_trace import verify_trace
from check_workflow import verify_workflow

def load(p):
    return decode(read(p))

def same(a,b,label):
    from check_state import digest
    require(digest(a)==digest(b),label)

def check_physical(d,gw,b,client,denials):
    ready=load(gw/"ready.json")
    root=d.parent.parent
    run=root.name
    test=bool(re.fullmatch(r"unit-[A-Za-z0-9_-]+",run))
    require(test or re.fullmatch(r"recovery-[0-9a-f]{12}",run),"run identity")
    waiting=check_choices(d.parent,root/"operator",run,b,
                          "synthetic-test-tty" if test else "local-tty")
    identity={k:b[k] for k in ("run","namespace","uid","node","pid","isolation")}
    same(ready,dict(**identity,open=waiting["initial"],waitingHash=b["waitingHash"]),"trusted startup")
    same({k:waiting[k] for k in identity},identity,"waiting identity")
    same({k:v for k,v in waiting["initial"].items() if k!="state"},
         {k:v for k,v in b["open"].items() if k!="state"},"same empty CRM at approval")
    require(b["uid"]==client["uid"]==os.getuid()>0 and b["run"]==client["run"]==run,
            "role identity")
    require(os.getgid()>0,"non-root group")
    for proc in (b,client):
        same(proc["isolation"],dict(rootRO=True,codeRO=True,gid=os.getgid(),effectiveCaps="0"*16,
             boundingCaps="0"*16,noNewPrivileges=1,onlyLoopback=True),"role restrictions")
    require({p.name for p in (root/"ipc").iterdir()}=={"go-1"},"IPC closure")
    same(load(root/"ipc/go-1"),dict(run=run,waitingHash=b["waitingHash"]),"decision release")
    for kind in ("mnt","pid","net"):
        pair=[r["namespace"][kind] for r in [b,client]]
        require(len(set(pair))==2 and all(re.fullmatch(kind+r":\[\d+\]",x) for x in pair),
                "separate "+kind+" namespaces")
    require(client["rejected"]==[403]*7,"client rejection count")
    refused=["route","route","shape","shape","id","sequence","sequence"]
    same(b["rejected"],[dict(step=0,reason=r,state=b["open"]["state"]) for r in refused],
         "trusted rejection with unchanged data")
    a,replay,c=b["writes"]
    for i,item in enumerate(b["writes"]):
        require((item["executionId"],item["requestId"])==(str(i+1),"pilot-302" if i==2 else "pilot-301"),
                "operation scope")
    require(a["signal"]=="SIGKILL" and replay["decision"]=="UNKNOWN" and replay["confirmed"] is False
            and c["decision"]=="EXECUTED" and c["confirmed"] is True,"result gate")
    same(a["before"],b["open"],"empty start")
    same(a["after"],replay["before"],"replay start")
    same(replay["before"],replay["after"],"no change on replay")
    same(replay["after"],c["before"],"normal start")
    same(c["after"],b["end"],"normal end")
    require(len(denials)==4,"direct probes")
    db=d/"pilot-crm.sqlite"
    st=db.stat()
    states=[b["open"],a["after"],c["after"]]
    require(len({s["sha256"] for s in states})==3,"three physical states")
    for i,s in enumerate(states):
        require((s["dev"],s["ino"])==(str(st.st_dev),str(st.st_ino)) and
                s["rows"]==s["proofs"]==i and re.fullmatch(r"[0-9a-f]{64}",s["sha256"]),
                "same physical file")
    require(sha(read(db))==b["end"]["sha256"],"final CRM hash")
    records=sorted(sha(read(f))+"  "+f.relative_to(d).as_posix() for f in d.rglob("*") if f.is_file())
    require(len(records)==26 and sha("\n".join(records).encode())==b["end"]["state"],"final state inventory")
    for x,s in zip(denials,[states[0],states[0],states[1],states[1]]):
        require(x["kernel"] in ["EACCES","EROFS"] and type(x["sqliteExtended"]) is int
                and x["sqliteExtended"]&255==8,"kernel or SQLite did not deny write")
        same(x,dict(dev=s["dev"],ino=s["ino"],sha256=s["sha256"],rows=s["rows"],proofs=s["proofs"],
             proofTable=s["rows"]>0,integrity="ok",queryOnly=0,kernel=x["kernel"],sqlite=8,
             sqliteExtended=x["sqliteExtended"],attempt="INSERT",mountRO=True,parentRO=True,
             isolated=True,privateAbsent=True,unchanged=True),"direct probe identity, flags or side effects")
    expected=[("1","/synthetic-resume","pilot-301","ECONNRESET"),("2","/synthetic-resume","pilot-301",200),
              ("2","/review","pilot-301",200),("3","/synthetic-resume","pilot-302",200),
              ("3","/next","pilot-302",200)]
    same(client["events"],[dict(eid=i,path=p,requestId=k,status=s) for i,p,k,s in expected],"relay")
    same(b["markers"],[dict(executionId=i,path=p,requestId=k) for i,p,k,s in expected if p!="/synthetic-resume"],
         "trusted markers")
    return {"executions":[x["eid"] for x in client["events"] if x["path"]=="/synthetic-resume"]}

def real_cli(e,client,pin):
    names=["import","first","second","normal"]
    require([p["stage"] for p in client["stages"]]==names,"CLI sequence")
    expected={"workflow.json"}|{s+".log" for s in names}|{"cli-"+s+".json" for s in names}
    require(set(client["files"])==expected and {f.name for f in e.iterdir()}==expected|{"ack.json","client.json"},
            "CLI file set")
    for n in expected:
        require(sha(read(e/n))==client["files"][n],"client digest")
    seen={client["pid"]}
    probes=[]
    for item in client["stages"]:
        stage=item["stage"]
        pid=item["pid"]
        require(type(pid) is int and pid>0 and pid not in seen and item["signal"] is None and
                type(item["code"]) is int and (item["code"]>0 if stage=="first" else item["code"]==0),"CLI process")
        seen.add(pid)
        info=load(e/("cli-"+stage+".json"))
        probes.append(info.pop("denial"))
        same(info,dict(run=pin["run"],stage=stage,pid=pid,ppid=client["pid"],name="n8n",
            command="import:workflow" if stage=="import" else "execute",**pin["n8n"]),"pinned n8n")
    return probes

def review(gwroot,clientroot,pin):
    gw,e,d=gwroot/"evidence",clientroot/"evidence",gwroot/"data"
    for p in [gw,e,d]:
        require(p.resolve(strict=True)==p and p.is_dir(),"unsafe folder")
    require({x.name for x in gw.iterdir()}=={"ready.json","waiting.json","finished.json","measure.jsonl",
                "operator.html","boundary.json"},"incomplete trusted side")
    end=load(gw/"finished.json")
    same(end,dict(run=pin["run"],trace=sha(read(gw/"measure.jsonl"))),"trusted trace")
    same(load(e/"ack.json"),end,"acknowledgement")
    b=load(gw/"boundary.json")
    require(b["run"]==pin["run"] and b["node"]==pin["n8n"]["node"] and
            b["clientDigest"]==sha(read(e/"client.json")),"two-sided seal")
    client=load(e/"client.json")
    require(re.fullmatch(r"recovery-[0-9a-f]{12}",pin["run"]) and
            gwroot.parent.name==pin["run"] and clientroot.parent==gwroot.parent,"real run only")
    state=verify_state(d)
    probes=real_cli(e,client,pin)
    flow=check_physical(d,gw,b,client,probes)
    flow.update(verify_workflow(e))
    trace=verify_trace(d,gw,flow)
    require(trace["events"]==201 and trace["node"]==b["node"] and
            state==verify_state(d),"trusted completion")
    return dict(status="RECOVERY_CHECKS_OK_PENDING_HUMAN_ATTESTATION_AND_REVIEW",run=pin["run"],directRejected=len(probes),
        invalidRequestsRejected=len(b["rejected"]),flow=flow,state=state,trace=trace)
