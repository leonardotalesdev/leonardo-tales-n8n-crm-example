"""Independent event grammar for recovery. No replay, no imports from measured JS."""
import re
from pathlib import Path
from check_state import require, read, decode, sha, digest, encode, inspect_sql

BASE = Path(__file__).resolve().parents[1] / "trusted"
SPEC = decode(read(BASE / "probe/spec.json"))
DRIVER, SCREEN, BRIDGE = "gateway-run.mjs", "screen.mjs", "app/bridge.mjs"
TRANSFORMED = decode(read(BASE.parent / "checks/transformed.json"))
KEYS = ["pilot-301","pilot-302"]
# Extract the exact fixed SQL from the pinned bridge, including spaces.
SQL = [(int(i), q) for i, line in enumerate(read(BASE/"source"/BRIDGE).decode().splitlines(),1)
       for q in re.findall(r"""db\.(?:prepare|exec)\((?:'([^']*)'|"([^"]*)")\)""", line)]
SQL = {i: sha((a or b).encode()) for i,(a,b) in SQL}


def trace_rows(e):
    buf = read(e/"measure.jsonl")
    require(buf.endswith(b"\n"),"incomplete trace")
    previous, rows = None, []
    for seq,line in enumerate(buf.splitlines(),1):
        r = decode(line)
        require(set(r) == {"run","seq","prev","tag","pid","ppid","execution","event","fields"}
                and r["seq"] == seq and r["prev"] == previous and r["run"] == e.parent.parent.name
                and type(r["pid"]) is int and r["pid"] > 0, "trace chain")
        rows.append(r)
        previous = sha(line)
    require(len(rows)>0, "empty trace")
    return rows


def snapshots(rows):
    crm, proofs = [], []
    def snap():
        ids = KEYS[:len(crm)]
        return dict(rows=ids,proofs=ids,entries=len(ids),crmHash=sha(encode([crm,proofs])))
    result = [snap()]
    for key,source,company,text,aid,approval,inp,run,task in rows:
        crm.append(dict(request_id=key,source=source,company=company,request_text=text))
        proofs.append(dict(request_id=key,approval_id=aid,approval_digest=approval,input_digest=inp,
                           run_id=run,task_id=task))
        result.append(snap())
    return result


class Reader:
    def __init__(self,d,e,rows):
        self.d,self.e,self.rows,self.index=d,e,rows,0
        self.driver=rows[0]["pid"]
        self.boundary=decode(read(e/"boundary.json"))
        require(self.boundary["pid"]==self.driver,"driver identity")
        self.pid=self.driver
        self.tag="driver"
        self.pids={self.driver}
        self.child_index=0
        self.execution=None
        self.node=rows[0]["fields"]["node"]
        self.cli_hashes=None
        self.shots=snapshots(inspect_sql(read(d/"pilot-crm.sqlite")))
        self.ops={}
        for path in (d/"gateway-state/state").glob("*/action-allowance/*.json"):
            op=decode(read(path))["record"]["payload"]
            if "key" in op:
                self.ops[op["key"]]=op
        require(set(self.ops)==set(KEYS),"operation set")

    def take(self,event,expected=None):
        require(self.index<len(self.rows),"missing "+event)
        r=self.rows[self.index]
        self.index+=1
        require(r["event"]==event and r["tag"]==self.tag and r["pid"]==self.pid
                and r["execution"]==self.execution and (self.tag=="driver" or r["ppid"]==self.driver),
                f"event {self.index}, expected {event}")
        if expected is not None:
            require(digest(r["fields"])==digest(expected), f"fields at {self.index}, {event}")
        return r["fields"]

    def ready(self,cmd):
        files=SPEC["source"]
        names=[DRIVER,SCREEN] if cmd=="driver" else [BRIDGE]
        js=[n for n in files if n.startswith("app/gateway/dist/") and n.endswith(".js") and "/cli/" not in n]
        require(len(js)==27 and re.fullmatch(r"\d+\.\d+\.\d+",self.node),"runtime inventory")
        self.take("ready",dict(cmd=cmd,node=self.node,gateway=SPEC["gateway"],
             packageHash=files["app/gateway/package.json"],modules={n:files[n] for n in js+names},
             instrumented={n:TRANSFORMED[n] for n in names}))

    def receipt(self,event,key,decision,held,settled,replay=False):
        op=self.ops[key]
        reasons={"APPROVAL_REQUIRED":"exact-approval-required","UNKNOWN":"reconciliation-required",
                 "EXECUTED":"confirmed-success"}
        self.take(event,dict(taskId=decode(read(self.d/"task.json"))["id"],operationKey=key,
             runId="local-intake-"+key,action="crm.inquiry",requested=1,inputDigest=op["inputDigest"],
             proposalDigest=op["proposalDigest"],approvalRequestId="approval-request-"+digest(op["binding"]),
             decision=decision,reason=reasons[decision],replayed=replay,
             evidenceId="sqlite-"+key if decision=="EXECUTED" else None,
             cap=2,held=held,settled=settled,remaining=2-held-settled))

    def sql(self,line,kind,method,conn=1):
        fields=dict(connection=conn,kind=kind,method=method,sqlHash=SQL[line])
        self.take("sql-start",dict(**fields,transaction=kind not in ("begin","select")))
        self.take("sql-return",dict(**fields,transaction=kind not in ("commit","select"),
                                    **({"changes":1} if method=="run" else {})))

    def child(self,cmd,key=None,screen=False):
        self.child_index+=1
        child="b"+str(self.child_index)
        self.take("spawn",dict(child=child,cmd=cmd,screen=screen))
        self.pid=self.rows[self.index]["pid"]
        require(self.pid not in self.pids,"bridge process reused")
        self.pids.add(self.pid)
        self.tag=child
        self.ready(cmd)
        killed=cmd=="resume" and self.execution=="1"
        if cmd in ("review","resume"):
            self.take("execute",dict(operationKey=key,requestId=key,runId="local-intake-"+key))
            if cmd=="review":
                self.receipt("return",key,"APPROVAL_REQUIRED",0,0)
            elif self.execution=="2":
                # No other event may occur between execute and the replay receipt.
                self.receipt("return",key,"UNKNOWN",1,0,True)
            else:
                self.take("handler",dict(requestId=key))
                self.sql(114,"begin","exec")
                self.sql(115,"schema","exec")
                for line,kind in [(116,"inquiry"),(118,"proof")]:
                    self.sql(line,kind,"prepare")
                    self.sql(line,kind,"run")
                self.sql(120,"commit","exec")
                if killed:
                    self.take("signal-send",dict(target=self.pid,signal="SIGKILL"))
                else:
                    self.receipt("return",key,"EXECUTED",1,1)
        elif cmd=="status":
            for method in ("prepare","all"):
                self.sql(223,"select",method)
            settled=int(self.execution!="2")
            for i,op in enumerate(KEYS):
                if not i or settled:
                    for line in (74,75,76):
                        for method in ("prepare","get"):
                            self.sql(line,"select",method,2+i)
                decision=("EXECUTED" if settled else "APPROVAL_REQUIRED") if i else "UNKNOWN"
                self.receipt("inspect",op,decision,1,settled)
        exited=dict(child=child,screen=True) if screen else dict(child=child,pid=self.pid,
                    signal="SIGKILL" if killed else None,status=None if killed else 0)
        self.tag,self.pid="driver",self.driver
        self.take("exit",exited)

    def setup(self):
        self.ready("driver")
        for key in KEYS:
            for cmd in ("review","show"):
                self.child(cmd,key)
        self.take("waiting",dict(waitingHash=sha(read(self.e/"waiting.json"))))
        for key in KEYS:
            answer=self.d.parent.parent/"operator/submitted"/(key+".json")
            self.take("choice",dict(key=key,answerHash=sha(read(answer)),decision="APPROVED"))
            self.child("approve",key)

    def scenario(self,i,execution):
        self.execution=execution
        key=KEYS[int(i==2)]
        self.take("before",dict(requestId=key,**self.shots[int(i>0)]))
        self.child("resume",key)
        if i:
            self.child("status")
        self.take("after",self.shots[1+int(i==2)])
        self.execution=None

    def operator(self):
        buf=read(self.e/"operator.html")
        self.take("operator",dict(forms=0,inputs=0,buttons=0,articlesHash=sha(buf)))
        html=buf.decode()
        cards=re.findall(r'<article aria-label="(pilot-30[12])">([\s\S]*?)</article>',html)
        require([k for k,v in cards]==KEYS and not re.search(r'<(?:button|form|input)\b|/decision|/open/',html,re.I)
                and all(t in cards[0][1] for t in ["CRM kaydı doğrulandı","Gateway sonucu henüz kapanmadı",
                    "İşlemi tekrar başlatmayın","İnsan incelemesi gerekiyor"])
                and "CRM’e yazıldı" in cards[1][1],"operator controls and status")


def verify_trace(d,e,workflow):
    r=Reader(d,e,trace_rows(e))
    r.setup()
    require(workflow==dict(executions=["1","2","3"],review=[0,1,0],next=[0,0,1]),"workflow summary")
    for i,stage in enumerate(("first","second","normal")):
        eid=workflow["executions"][i]
        r.scenario(i,eid)
        if i:
            r.take("marker",dict(executionId=eid,path="/review" if i==1 else "/next",requestId=KEYS[i-1]))
    r.child("status")
    r.child("status",screen=True)
    r.operator()
    r.take("complete",{"boundaryHash":sha(read(e/"boundary.json"))})
    require(r.index==len(r.rows),"extra trace events")
    return dict(events=r.index,node=r.node,gateway=SPEC["gateway"],
                observedModules=27,handlerEntries=[1,0,1],crmInsertCalls=[1,0,1],
                proofInsertCalls=[1,0,1],commitReturns=[1,0,1],replay="UNKNOWN")
