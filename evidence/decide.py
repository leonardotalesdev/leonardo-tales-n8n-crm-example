"""Local non-root, interactive-only decisions. No network, APIs or CRM writes."""
import datetime as dt
import json
import os
import re
from pathlib import Path
import select,time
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
    print("\nApproval covers only this synthetic request. Denial stops the write and next step. Times are UTC.")
    print("Onay yalnız bu kartın özgün sentetik içeriğini kapsar.")
    print("Ret bu işlem için yazmayı ve sonraki adımı durdurur. Tüm saatler UTC.")
    print(json.dumps(card,ensure_ascii=False,indent=2), flush=True)
    shown=stamp()
    options=phrases(entry)
    for _ in range(3):
        seconds=(deadline-now()).total_seconds()
        require(seconds>0,"expired")
        print("Type one full phrase below. ONAY approves, RET denies. Blank or IPTAL stops the run.")
        print("Kararını aynen yaz. Boş satır veya IPTAL deneyi durdurur.")
        print("  "+"   /   ".join(options),flush=True)
        print("Choice / Seçimin > ",end="",flush=True)
        if not select.select([sys.stdin],[],[],seconds)[0]:
            raise TimeoutError()
        raw=sys.stdin.readline(128)
        if not raw.endswith("\n") or raw in ("\n","IPTAL\n"):
            raise InterruptedError()
        if raw[:-1] in options:
            return shown, stamp(), raw[:-1], options[raw[:-1]]
        print("No match. No decision recorded. Girdi eşleşmedi. Hiçbir karar uygulanmadı.")
    raise InterruptedError()

NOTES={
 "p14-t11":"T11 · Özgün talep onaylanırsa yürütme 300 saniyelik onay süresinin bitimine kadar bekler.",
 "p14-t02":"T02 · İnsan reddi. Bu kartta ret yolu sınanır. Ret tekrarında da yazım olmamalı.",
 "p14-t05":"T05 · Onay yalnız adet 1 içindir. Sonra adet 9 denenecek. Bu değişikliğe onay verilmez.",
 "p14-t09a":"T09-A · Görev yazmadan önce kesilecek. Bu başvuru daha sonra kontrol edilecek.",
 "p14-t09b":"T09-B · İkinci işlem A ile aynı hedefe kendi onayı ve kanıtıyla yazacak. A adına başarı sayılamaz.",
 "p14-t10a":"T10-A · Aynı sentetik müşterinin ilk bağımsız talebi. Onay olursa bir kayıt yazılır.",
 "p14-t10b":"T10-B · Aynı sentetik müşterinin ikinci bağımsız talebi. Onay olursa ayrı kayıt yazılır."
}
NOTES_EN={
 "p14-t11":"T11 · If approved now, this request waits until the original 300-second window expires.",
 "p14-t02":"T02 · This scenario tests a denial (RET). A retry should have no effect.",
 "p14-t05":"T05 · Approval covers quantity 1 only. A later attempt to use quantity 9 should fail.",
 "p14-t09a":"T09-A · The bridge will stop before writing. The same operation will be checked later.",
 "p14-t09b":"T09-B · B uses the same target as A and its own approval. Its proof belongs only to B.",
 "p14-t10a":"T10-A · The first request is for delivery information. Approval allows a single write.",
 "p14-t10b":"T10-B · The same customer asks for training details. Approval allows a separate write."
}
def collect(root,run):
    os.umask(0o077)
    require(os.getuid()>0 and os.getgid()>0 and sys.stdin.isatty() and sys.stdout.isatty()
            and os.ttyname(0)==os.ttyname(1),"interactive terminal required")
    real=bool(re.fullmatch(r'evidence-[0-9a-f]{12}',run))
    unit=bool(re.fullmatch(r'unit-[A-Za-z0-9_-]+',run))
    require(root.resolve()==root and root.name==run and root.stat().st_uid==os.getuid() and
            ((real and root==BASE.parent/'runs'/run) or (unit and root.parent==BASE/'tests')),'run scope')
    gw=root/'gateway'
    area=root/'operator'
    out=area/'submitted'
    e=gw/'evidence'
    require(out.resolve()==out and out.stat().st_uid==os.getuid() and not any(out.iterdir()) and
            list(area.iterdir())==[out],"one use")
    def wait_for(path,limit=150):
        end=time.monotonic()+limit
        while not path.is_file():
            if (e/'stopped.json').exists() or (root/'n8n/evidence/failed.json').exists():
                raise InterruptedError('experiment stopped')
            if time.monotonic()>=end:raise TimeoutError('not ready')
            time.sleep(.2)
    print('Evidence suite · Synthetic only / Yalnız sentetik veriler · '+run)
    print('İşlem sırası T11, T02, T05, T09-A, T09-B, T10-A, T10-B.')
    print('Choose separately. An off-plan choice or IPTAL stops the run. Prior records remain.')
    print('Her kararı ayrı ver. Plan dışı karar veya IPTAL deneyi durdurur. Önceki kayıtlar kalır.')
    try:
        for i,key in enumerate(KEYS,1):
            print(f'\n[{i}/7] Waiting / Kart bekleniyor · {key}',flush=True)
            wait_for(e/('waiting-'+key+'.json'),210)
            entry,whash=cards(gw,run,key,True)
            card=entry['card']
            q=card['request']
            print(NOTES_EN[key])
            print(NOTES[key])
            shown,chosen,phrase,decision=ask(entry,timestamp(q['expiresAt']))
            require(cards(gw,run,key,True)==(entry,whash),'card changed')
            response=dict(run=run,operationKey=key,waitingHash=whash,
                channel="synthetic-test-tty" if run.startswith("unit-") else "local-tty",
                requestId=q["requestId"],requestDigest=q["requestDigest"],approverId=ACTOR,
                cardDigest=digest(card),responseDigest=digest([card,entry["nonce"],phrase]),
                decision=decision,shownAt=shown,chosenAt=chosen)
            tmp=area/(key+'.part')
            with tmp.open('x',encoding='utf-8') as f:
                json.dump(response,f,indent=2)
                f.write('\n')
                f.flush()
                os.fsync(f.fileno())
            require(not (out/(key+'.json')).exists(),'already decided')
            tmp.rename(out/(key+'.json'))
            print(key,decision,flush=True)
            wait_for(e/('decision-'+key+'.json'),25)
            if decision!=('DENIED' if key=='p14-t02' else 'APPROVED'):
                print('Choice recorded. Stopping this scenario. Kararın korundu. Bu seçim planlanan senaryodan farklı. Koşum duruyor.')
                raise InterruptedError()
        wait_for(e/'expiry-wait.json')
        expiry=json.loads((e/'expiry-wait.json').read_bytes())['expiresAt']
        print('T11 · Waiting for expiry. Keep the terminal open.')
        print(f'T11 · Gerçek süre sonu bekleniyor ({expiry} UTC). Terminali açık bırak.',flush=True)
        wait_for(e/'expired.json',320)
        print('T11 · Expired. Waiting for completion. Süre doldu. Gateway sonucu ve kapanış bekleniyor.',flush=True)
        wait_for(e/'finished.json')
        if real:
            wait_for(root/'n8n/evidence/ack.json',40)
            require((e/'finished.json').read_bytes()==(root/'n8n/evidence/ack.json').read_bytes(),'ack mismatch')
    except BaseException:
        if not (area/'cancelled').exists() and not (e/'finished.json').exists():
            (area/'cancelled').touch(exist_ok=False)
        raise
