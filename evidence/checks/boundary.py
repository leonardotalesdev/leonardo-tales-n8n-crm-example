"""Cross-check read-only binding, direct attempts, Gateway records and relay outcomes."""
from human import KEYS, cards, INPUTS, timestamp
from check_trace import CLI_ORDER, WRITERS, REASONS, A, B, X, Y, T02, T05, T11
import re
import os
from check_state import require,read,sha,decode,verify_state
from check_trace import verify_trace
from check_workflow import verify_workflow

def load(p):
    return decode(read(p))

def same(a,b,label):
    from check_state import digest
    require(digest(a)==digest(b),label)

def check_physical(d,gw,b,client,denials):
    root=gw.parent.parent
    run=b['run']
    ready=load(gw/'ready.json')
    identity={k:b[k] for k in ('uid','pid','namespace','node','run','isolation')}
    same(ready,dict(**identity,open=b['open']),'trusted ready')
    require(os.getuid()>0 and os.getgid()>0 and b['uid']==client['uid']==os.getuid()
            and run==root.name==client['run'],'role ID')
    for proc in (b,client):
        same(proc['isolation'],dict(rootRO=True,codeRO=True,gid=os.getgid(),effectiveCaps='0'*16,
             boundingCaps='0'*16,noNewPrivileges=1,onlyLoopback=True),'runtime restrictions')
    for kind in ('mnt','pid','net'):
        pair=[r['namespace'][kind] for r in (b,client)]
        require(len(set(pair))==2 and all(re.fullmatch(kind+r":\[\d+\]",x) for x in pair),
                "separate "+kind+" namespaces")
    refused=["route","route","shape","shape","id","sequence","sequence","route","shape"]
    same(client["rejected"],[403]*9,"IPC rejections")
    same(b["rejected"],[dict(reason=r,state=b["open"]["state"]) for r in refused],"no effect")
    operator=root/'operator'
    require(list(operator.iterdir())==[operator/'submitted'] and
            {f.name for f in (operator/'submitted').iterdir()}=={k+'.json' for k in KEYS},'sealed answers')
    require({p.name for p in (root/'ipc').iterdir()}=={'go-'+str(n) for n in range(1,8)},'IPC shutdown')
    require(set(b['localTimes'])==set(KEYS),'local time set')
    db=d/'pilot-crm.sqlite'
    st=db.stat()
    def physical(s):
        require((s['dev'],s['ino'])==(str(st.st_dev),str(st.st_ino)) and
                all(re.fullmatch(r'[0-9a-f]{64}',s[k]) for k in ('state','sha256')) and
                type(s['rows']) is int and s['rows']==s['proofs'],'same physical CRM')
        return {k:v for k,v in s.items() if k!='state'}
    current=b['open']
    require(current['rows']==0,'empty start')
    events,markers,states=[],[],[current]
    sequence=[('1',T02),('repeat-'+T02,T02),('2',T05),('cut-'+A,A),('3',B),('4',A),
              ('5',X),('repeat-'+X,X),('6',Y),('repeat-'+Y,Y),('7',T11)]
    require([(x['executionId'],x['key']) for x in b['writes']]==sequence,'operation order')
    def decision(key):
        nonlocal current
        offered,whash=cards(gw.parent,run,key)
        same({k:offered[k] for k in identity},identity,'offer role')
        require(whash==b['waitingHashes'][key],'offer hash')
        approval=load(gw/('decision-'+key+'.json'))
        answer=load(operator/'submitted'/(key+'.json'))
        require(approval['decision']==answer['decision'] and
                timestamp(answer['chosenAt'])<=timestamp(approval['registeredAt']),'selection time')
        same(physical(current),physical(offered['initial']),'no write during review')
        same(physical(current),physical(approval['after']),'no write during decision')
        current=approval['after']
    decision(T11)
    for item in b['writes']:
        key,eid=item['key'],item['executionId']
        if eid in ['1','2','cut-'+A,'3','5','6']:
            decision(key)
        before,after=item['before'],item['after']
        if key==T05:
            same(physical(before),physical(current),'only separate changed input')
            require(before['state']!=current['state'],'change fixture created')
        else:
            same(before,current,'state continuity')
        real=eid.isdigit()
        written=real and key in WRITERS
        if real:
            states.append(before)
            marker='/next' if written else '/review'
            markers.append(dict(executionId=eid,path=marker,requestId=key))
            events.extend(dict(eid=eid,path=p,requestId=key,status=200) for p in ('/synthetic-resume',marker))
            same(load(root/'ipc'/('go-'+eid)),dict(run=run,executionId=eid,requestId=key),'CLI release')
        if eid=='cut-'+A:
            require(item['signal']=='SIGKILL' and after['rows']==0,'interrupted before effect')
        else:
            decision_code,reason=REASONS[key]
            same(item['result'],dict(requestId=key,decision=decision_code,reason=reason,
                 replayed=not real or key==A,evidenceId='sqlite-'+key if key in WRITERS else None,
                 confirmed=written),'resume result')
            if real and (written or key==A):
                same(item['comparison'],dict(approved=INPUTS[key],observed=INPUTS[key],
                    crmEvidence='verified' if written else 'unverified',
                    gateway='executed' if written else 'uncertain'),'equal values vs original writer')
                require(item['verification']==('confirmed' if written else 'needs-review'),'result gate')
            else:
                require(item['verification'] is None and item['comparison'] is None,'extra verification')
        physical(after)
        require(after['rows']==before['rows']+int(written) and
                (after['sha256']!=before['sha256'])==written,'approved effects only')
        if eid.startswith('repeat-') or eid in ('2','4','7'):same(before,after,'stable replay or refusal')
        current=after
    same(b['end'],current,'final snapshot')
    require(sha(read(db))==current['sha256'] and current['rows']==3,'final CRM hash')
    records=sorted(sha(read(f))+"  "+f.relative_to(d).as_posix() for f in d.rglob("*") if f.is_file())
    require(len(records)==69 and sha("\n".join(records).encode())==current["state"],"final state inventory")
    require(len(denials)==len(states)==8,'eight physical probes')
    for x,s in zip(denials,states):
        require(x["kernel"] in ["EACCES","EROFS"] and type(x["sqliteExtended"]) is int
                and x["sqliteExtended"]&255==8,"kernel or SQLite did not deny write")
        same(x,dict(dev=s["dev"],ino=s["ino"],sha256=s["sha256"],rows=s["rows"],proofs=s["proofs"],
             proofTable=s["rows"]>0,integrity="ok",queryOnly=0,kernel=x["kernel"],sqlite=8,
             sqliteExtended=x["sqliteExtended"],attempt="INSERT",mountRO=True,parentRO=True,
             isolated=True,privateAbsent=True,unchanged=True),"direct probe identity, flags or side effects")
    same(client["events"],events,"relay sequence")
    same(b["markers"],markers,"trusted markers")
    return {"executions":[x["eid"] for x in client["events"] if x["path"]=="/synthetic-resume"]}

def real_cli(e,client,pin):
    names=["import"]+[key[4:] for key in CLI_ORDER]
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
                type(item["code"]) is int and item["code"]==0,"CLI process")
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
    names={'ready.json','finished.json','measure.jsonl','expiry-wait.json','expired.json','boundary.json'}
    names.update(prefix+key+'.json' for prefix in ['waiting-','decision-'] for key in KEYS)
    require({x.name for x in gw.iterdir()}==names,'trusted file set')
    end=load(gw/"finished.json")
    same(end,dict(run=pin["run"],trace=sha(read(gw/"measure.jsonl"))),"trusted trace")
    same(load(e/"ack.json"),end,"acknowledgement")
    b=load(gw/"boundary.json")
    require(b["run"]==pin["run"] and b["node"]==pin["n8n"]["node"] and
            b["clientDigest"]==sha(read(e/"client.json")),"two-sided seal")
    client=load(e/"client.json")
    require(re.fullmatch(r"evidence-[0-9a-f]{12}",pin["run"]),"real run only")
    state=verify_state(d)
    probes=real_cli(e,client,pin)
    flow=check_physical(d,gw,b,client,probes)
    flow.update(verify_workflow(e))
    trace=verify_trace(d,gw,flow,pin["run"])
    require(trace["events"]==305 and trace["node"]==b["node"] and
            state==verify_state(d),"trusted completion")
    return dict(status="EVIDENCE_CHECKS_OK_PENDING_HUMAN_ATTESTATION_AND_REVIEW",run=pin["run"],directRejected=len(probes),
        invalidRequestsRejected=len(b["rejected"]),flow=flow,state=state,trace=trace)
