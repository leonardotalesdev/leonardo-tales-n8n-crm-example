import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {spawnSync} from 'node:child_process';
import {once} from 'node:events';
import {fileURLToPath} from 'node:url';
import {readFileSync,writeFileSync,mkdirSync} from 'node:fs';
import {resolve,join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {provisionTaskStoreL1} from './app/gateway/dist/index.js';
import {computeSnapshotChecksum as digest} from './app/gateway/dist/internal/digest.js';
import {randomBytes} from 'node:crypto';
import {setTimeout as delay} from 'node:timers/promises';
import {startScreen} from './screen.mjs';
import {existsSync,realpathSync,lstatSync,renameSync} from 'node:fs';

import {readdirSync as list,statSync,readlinkSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {networkInterfaces} from 'node:os';
process.umask(0o077);
const watch=globalThis[Symbol.for("lt.p12.measure")];
const spec=JSON.parse(readFileSync(new URL('../probe/spec.json',import.meta.url)));
const proof=resolve('evidence');
const data=resolve('data'), directory=join(data,'gateway-state'), id='pilot-301';
const normalId='pilot-302';
const task={id:'hakandemirci-synthetic-crm-intake',cap:2,unit:'records',expiresAt:new Date(Date.now()+24*3600000).toISOString()};
const input={requestId:id,source:'hakandemirci.tech-demo',company:'Örnek İşletme',request:'Sentetik n8n yeniden başlatma kontrolü.'};
const normalInput={...input,requestId:normalId,company:'Örnek İşletme B'};
const dbPath=join(data,'pilot-crm.sqlite'), bin=process.execPath;
const bridgePath=fileURLToPath(new URL('./app/bridge.mjs',import.meta.url));
function bridge(args,crash=''){
 return spawnSync(bin,[bridgePath,...args],{env:{...process.env,PILOT_DATA:data,PILOT_CRASH:crash},encoding:'utf8',timeout:12000});
}
function run(...args){const p=bridge(args);assert.equal(p.status,0,p.stderr);return JSON.parse(p.stdout);}
function readDB(){
 const sqlite=new DatabaseSync(dbPath,{readOnly:true});
 try{
  const rows=sqlite.prepare('SELECT * FROM inquiries').all();
  const proofs=sqlite.prepare("SELECT name FROM sqlite_schema WHERE name='inquiry_write_proofs'").get()?
    sqlite.prepare('SELECT * FROM inquiry_write_proofs').all():[];
  return {rows,proofs};
 }finally{sqlite.close();}
}
mkdirSync(directory,{recursive:true,mode:0o700});mkdirSync(proof,{recursive:true,mode:0o700});
writeFileSync(join(data,id+'-intake.json'),JSON.stringify(input));writeFileSync(join(data,normalId+'-intake.json'),JSON.stringify(normalInput));writeFileSync(join(data,'task.json'),JSON.stringify(task));
const db=new DatabaseSync(dbPath);
db.exec('CREATE TABLE inquiries (request_id TEXT PRIMARY KEY NOT NULL, source TEXT NOT NULL, company TEXT NOT NULL, request_text TEXT NOT NULL)');db.close();
await provisionTaskStoreL1({directory,configuration:{task,action:'crm.inquiry',revision:1,approverId:'local-pilot-operator',timeoutMs:10000},async runInMaintenance(target,work){assert.equal(target.directory,directory);await work();}});
const hash=b=>createHash('sha256').update(b).digest('hex');
function publish(path,value){
  writeFileSync(path+'.part',JSON.stringify(value,null,2)+'\n',{flag:'wx',mode:0o600,flush:true});
  assert(!existsSync(path));
  renameSync(path+'.part',path);
}
const save=(name,value)=>publish(join(proof,name),value);
function stateHash(){
  const files=[];
  function visit(root){
    for(const entry of list(root,{withFileTypes:true})){
      const path=join(root,entry.name);
      if(entry.isDirectory())visit(path);
      else {assert(entry.isFile()); files.push(hash(readFileSync(path))+'  '+path.slice(data.length+1));}
    }
  }
  visit(data);
  return hash(files.sort().join('\n'));
}
function physical(){
  const st=statSync(dbPath,{bigint:true});
  const db=readDB();
  assert.equal(db.rows.length,db.proofs.length);
  return {dev:String(st.dev),ino:String(st.ino),rows:db.rows.length,proofs:db.proofs.length,
    sha256:hash(readFileSync(dbPath)),state:stateHash()};
}
function namespace(){
  assert(Object.keys(networkInterfaces()).every(k=>k==='lo'));
  return Object.fromEntries(['net','mnt','pid'].map(n=>[n,readlinkSync('/proc/self/ns/'+n)]));
}
function isolation(codePath){
  const mounts=readFileSync('/proc/self/mountinfo','utf8').trim().split('\n').map(x=>x.split(' '));
  const ro=path=>mounts.some(m=>m[4]===path && m[5].split(',').includes('ro'));
  const status=readFileSync('/proc/self/status','utf8');
  const val=name=>status.match(new RegExp('^'+name+':\\s+(\\w+)','m'))[1];
  return {rootRO:ro('/'),codeRO:ro(codePath),gid:process.getgid(),effectiveCaps:val('CapEff'),
    boundingCaps:val('CapBnd'),noNewPrivileges:Number(val('NoNewPrivs')),
    onlyLoopback:Object.keys(networkInterfaces()).every(k=>k==='lo')};
}
const identity={run:spec.run,isolation:isolation('/lab'),namespace:namespace(),node:process.versions.node,uid:process.getuid(),pid:process.pid};
const keys=[id,normalId], inputs=[input,normalInput];
const project='project-action-'+digest(task.id);
function load(path){
  const st=lstatSync(path);
  assert(st.isFile() && st.nlink===1 && st.size>0 && st.size<=65536 && realpathSync(path)===path);
  return JSON.parse(readFileSync(path));
}
function native(kind,k){
  const envelope=load(join(directory,'state',digest(project),kind,digest(k)+'.json'));
  const {checksum,...content}=envelope;
  assert.equal(checksum,digest(content));
  assert.equal(content.schemaVersion,'local-record-envelope/v0.2');
  assert.equal(content.digestVersion,'utf16-v1');
  const {payload,...ref}=content.record;
  assert.deepEqual(ref,{kind,id:k,projectId:project,revision:1});
  return payload;
}
const queue=[];
function current(i){
  const key=keys[i], q=load(join(data,key+'-pending.json'));
  assert.deepEqual(load(join(data,key+'-intake.json')),inputs[i]);
  assert.deepEqual(load(join(data,'task.json')),task);
  const original=native('approval-requests',q.requestId);
  const {binding,proposal,createdAt,expiresAt}=original;
  const op='operation-'+digest(key);
  assert.deepEqual(native('proposals',op),{binding,proposal,requestId:q.requestId,
    schemaVersion:'gateway-proposal/v0.2',taskRevision:1});
  assert.equal(original.schemaVersion,'exact-approval-request/v0.1');
  assert.equal(original.id,'approval-request-'+digest(binding));
  assert.equal(binding.proposalDigest,digest(proposal));
  assert.deepEqual(binding.actionRef,{id:'crm.inquiry',revision:1});
  assert.deepEqual(proposal.actionRef,binding.actionRef);
  assert.equal(proposal.id,op);
  assert.deepEqual(proposal.target,{kind:'logical-operation',resource:key});
  assert.deepEqual(proposal.input,{amount:1,unit:task.unit,operationKey:key,payload:inputs[i]});
  assert.deepEqual(q,{taskId:task.id,runId:'local-intake-'+key,operationKey:key,action:'crm.inquiry',
    input:inputs[i],amount:1,unit:task.unit,cap:task.cap,requestId:original.id,requestDigest:digest(original),expiresAt});
  assert(Date.parse(createdAt)<=Date.now() && Date.now()<Date.parse(expiresAt) &&
         Date.parse(expiresAt)-Date.parse(createdAt)===300000 && Date.parse(expiresAt)<=Date.parse(task.expiresAt));
  const card={run:spec.run,request:q,createdAt,actionRevision:1,target:'pilot-crm.sqlite/inquiries',
    effect:'INSERT + inquiry_write_proofs',inputDigest:digest(q.input),proposalDigest:binding.proposalDigest,
    approverId:'local-pilot-operator'};
  if(queue[i]) assert.deepEqual(card,queue[i].card);
  return card;
}
assert.deepEqual(list('/operator'),['submitted']);
assert.deepEqual(list('/operator/submitted'),[]);
assert(readFileSync('/proc/self/mountinfo','utf8').split('\n').some(l=>{
  const a=l.split(' ');return a[4]==='/operator' && a[5].split(',').includes('ro');
}));
for(const [i,key] of keys.entries()){
  const pending=run('review',key);
  assert.equal(pending.decision,'APPROVAL_REQUIRED');
  const shown=run('show',key), card=current(i);
  assert.deepEqual(shown,card.request);
  assert(!existsSync(join(data,key+'-decision.json')));
  queue.push({card,nonce:randomBytes(16).toString('hex')});
}
const initial=physical();
assert.equal(initial.rows,0);
assert(!existsSync(join(data,'handler-observations')));
assert(!existsSync(join(directory,'state',digest(project),'approval-decisions')) ||
       list(join(directory,'state',digest(project),'approval-decisions')).length===0);
const waiting={...identity,initial,queue};
save('waiting.json',waiting);
const waitingHash=hash(readFileSync(join(proof,'waiting.json')));
watch.record('waiting',{waitingHash});
const responses='/operator/submitted';
const expires=Math.min(...queue.map(x=>Date.parse(x.card.request.expiresAt)));

const q=queue[0].card.request;
let open=null;
const decisions=[], answerHashes=[];
const rejected=[], writes=[], markers=[];
function stop(reason){
  save('stopped.json',{run:spec.run,reason,step});
  publish('/ipc/stop',{run:spec.run});
  process.exit(1);
}
function verifyChoice(i){
  const key=keys[i], file=join(responses,key+'.json');
  const card=current(i), {request:q,createdAt}=card;
  const answer=load(file), {decision,shownAt,chosenAt}=answer;
  assert(['APPROVED','DENIED'].includes(decision));
  const code=digest([card,queue[i].nonce]).slice(0,8);
  const phrase=(decision==='APPROVED'?'ONAY ':'RET ')+code;
  const channel=spec.run.startsWith('unit-')?'synthetic-test-tty':'local-tty';
  assert.deepEqual(answer,{run:spec.run,channel,waitingHash,operationKey:key,
      requestId:q.requestId,requestDigest:q.requestDigest,cardDigest:digest(card),
      responseDigest:digest([card,queue[i].nonce,phrase]),decision,shownAt,chosenAt,approverId:card.approverId});
  assert(Date.parse(createdAt)<=Date.parse(shownAt) && Date.parse(shownAt)<=Date.parse(chosenAt) &&
    Date.parse(chosenAt)<=Date.now() && Date.parse(chosenAt)<Date.parse(q.expiresAt));
  const record={requestId:q.requestId,requestDigest:q.requestDigest,approverId:card.approverId,decision};
  const answerHash=hash(readFileSync(file));
  if(decisions[i]){
    assert.deepEqual(record,decisions[i]);
    assert.equal(answerHash,answerHashes[i]);
    assert.deepEqual(load(join(data,key+'-decision.json')),record);
  }
  return {record,answerHash};
}
const script=[
  ['/synthetic-resume','1',id], ['/synthetic-resume','2',id],
  ['/review','2',id], ['/synthetic-resume','3',normalId], ['/next','3',normalId]
];
let step=0, busy=false, finished=false;
function respond(res,status,obj) {
  res.writeHead(status,{'content-type':'application/json','connection':'close'});
  res.end(JSON.stringify(obj));
}
function deny(res,reason){
  const after=physical();
  if(step===0)assert.deepEqual(after,open);
  rejected.push({step,reason,state:after.state});
  respond(res,403,{denied:true});
}
async function finish(seal,res) {
  finished=true;
  assert.equal(step,5);
  const status=run('status');
  assert.equal(status.verification[id],'needs-review');
  assert.equal(status.verification[normalId],'confirmed');
  const {srv:screen,link}=await startScreen(data);
  try{
    const session=await fetch(link,{redirect:'manual'});
    assert.equal(session.status,303);
    const page=await fetch(new URL('/',link),{headers:{cookie:session.headers.get('set-cookie').split(';')[0]}});
    assert.equal(page.status,200);
    watch.operator(await page.text());
  }finally{await new Promise(r=>screen.close(r));}
  assert.equal(readFileSync(join(data,'handler-observations'),'utf8'),'entered\nentered\n');
  const end=physical();
  assert.deepEqual(end,writes[2].after);
  const result={...identity,waitingHash,answerHashes,open,rejected,writes,markers,end,clientDigest:seal};
  save('boundary.json',result);
  watch.record('complete',{boundaryHash:hash(readFileSync(join(proof,'boundary.json')))});
  const trace=hash(readFileSync(join(proof,'measure.jsonl')));
  save('finished.json',{run:spec.run,trace});
  respond(res,200,{run:spec.run,trace});
  clearTimeout(deadline);srv.close();
}
const srv=createServer({maxHeaderSize:4096,requestTimeout:12000,headersTimeout:7000},async(req,res)=>{
  if(!open||finished||busy||req.method!=='POST'||req.headers.authorization!==undefined||
     req.headers['x-boundary-run']!==spec.run) return respond(res,403,{denied:true});
  busy=true;
  try{
    let body='';
    for await (const chunk of req) {
      if(chunk.length+body.length>256) return respond(res,413,{denied:true});
      body+=chunk.toString('utf8');
    }
    let payload;
    try{payload=JSON.parse(body);}catch{return deny(res,'json');}
    const executionId=req.headers['x-pilot-execution'];
    if(req.url==='/complete'&&step===script.length&&executionId==='end'&&
        typeof payload?.digest==='string'&&/^[a-f0-9]{64}$/.test(payload.digest)&&
        body===JSON.stringify({digest:payload.digest}))return await finish(payload.digest,res);
    if(!script.some(([route])=>route===req.url))return deny(res,'route');
    const requestId=payload?.requestId;
    if(typeof requestId!=='string'||body!==JSON.stringify({requestId}))return deny(res,'shape');
    if(![id,normalId].includes(requestId))return deny(res,'id');
    const expected=script[step];
    if(!expected||req.url!==expected[0]||executionId!==expected[1]||requestId!==expected[2])
      return deny(res,'sequence');
    step++;
    if(req.url!=='/synthetic-resume'){
      const marker={executionId,path:req.url,requestId};
      markers.push(marker);watch.record('marker',marker);
      return respond(res,200,{ok:true});
    }
    if(existsSync('/operator/cancelled'))stop('cancelled');
    verifyChoice(keys.indexOf(requestId));
    const before=physical();
    assert.deepEqual(before,writes.at(-1)?.after??open);
    watch.start(executionId,requestId,readDB());
    if(executionId==='1'){
      const cut=bridge(['resume',id],'after-commit');
      assert.equal(cut.signal,'SIGKILL');assert.equal(cut.stdout,'');
      const db=readDB();
      assert.equal(db.rows.length,1);assert.equal(db.proofs.length,1);
      assert.equal(db.proofs[0].approval_id,q.requestId);
      assert.equal(db.proofs[0].approval_digest,q.requestDigest);
      watch.finish(db);
      writes.push({executionId,requestId,before,after:physical(),signal:cut.signal});
      req.socket.destroy();return;
    }
    const response=run('resume',requestId), checked=run('status');
    const confirmed=checked.verification[requestId]==='confirmed' &&
      checked.comparisons[requestId]?.crmEvidence==='verified' &&
      checked.comparisons[requestId]?.gateway==='executed';
    const after=physical();
    if(requestId===id){
      assert.deepEqual([response.decision,response.reason,response.replayed,confirmed],
        ['UNKNOWN','reconciliation-required',true,false]);
      assert.deepEqual(after,before);
    }else{
      assert.deepEqual([response.decision,response.reason,response.replayed,confirmed],
        ['EXECUTED','confirmed-success',false,true]);
      assert.equal(after.rows,2);
    }
    watch.finish(readDB());
    writes.push({executionId,requestId,before,after,decision:response.decision,confirmed});
    respond(res,200,{...response,confirmed});
  }catch{
    finished=true;
    save('failed.json',{run:spec.run,step});
    if(!res.headersSent)respond(res,500,{failed:true});
    clearTimeout(deadline);srv.close();process.exitCode=1;
  }finally{busy=false;}
});
srv.maxConnections=8;

// Publish an empty CRM for the read-only bind. Nothing can execute before
// both decisions are verified and the gate opens.
const deadline=setTimeout(()=>stop('timeout'),600000);
srv.listen('/ipc/gateway.sock');await once(srv,'listening');
save('ready.json',{...identity,open:initial,waitingHash});
setInterval(()=>{
  if(!finished && existsSync('/operator/cancelled'))stop('cancelled');
},250).unref();
async function release(){
  while(!keys.every(k=>existsSync(join(responses,k+'.json')))){
    if(Date.now()>=expires)stop('expired');
    if(existsSync('/operator/cancelled'))stop('cancelled');
    await delay(125);
  }
  if(existsSync('/operator/cancelled'))stop('cancelled');
  assert.deepEqual(physical(),initial);
  assert.deepEqual(list('/operator'),['submitted']);
  assert.equal(realpathSync(responses),responses);
  assert.deepEqual(list(responses).sort(),keys.map(k=>k+'.json'));
  const choices=keys.map((_,i)=>verifyChoice(i));
  if(choices.some(choice=>choice.record.decision!=='APPROVED'))stop('declined');
  for(const [i,key] of keys.entries()){
    const choice=verifyChoice(i);
    assert.deepEqual(choice,choices[i]);
    const {record,answerHash}=choice;
    watch.record('choice',{key,answerHash,decision:record.decision});
    const p=bridge(['approve',key,record.requestId,record.requestDigest]);
    assert.equal(p.status,0);
    decisions.push(record); answerHashes.push(answerHash);
    verifyChoice(i);
  }

  open=physical();
  assert.equal(open.rows,0);
  assert.equal(open.sha256,initial.sha256);
  assert(!existsSync(join(data,'handler-observations')));
  publish('/ipc/go-1',{run:spec.run,waitingHash});
}
try{await release();}catch{stop('invalid-choice');}
