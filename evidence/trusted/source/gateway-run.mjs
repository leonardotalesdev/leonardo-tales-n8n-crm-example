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
import {existsSync,realpathSync,lstatSync,renameSync} from 'node:fs';

import {readdirSync as list,statSync,readlinkSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {networkInterfaces} from 'node:os';
process.umask(0o077);
const watch=globalThis[Symbol.for("lt.p14.measure")];
const spec=JSON.parse(readFileSync(new URL('../probe/spec.json',import.meta.url)));
const proof=resolve('evidence');
const data=resolve('data'), directory=join(data,'gateway-state');
const caseBytes=readFileSync(new URL('../cases.json',import.meta.url));
assert.equal(createHash('sha256').update(caseBytes).digest('hex'),spec.cases);
const {inputs,changed}=JSON.parse(caseBytes);
const [T11,T02,T05,A,B,X,Y]=['t11','t02','t05','t09a','t09b','t10a','t10b'].map(s=>'p14-'+s);
const keys=[T11,T02,T05,A,B,X,Y];
assert.deepEqual(Object.keys(inputs),keys);
assert.deepEqual(inputs[A],inputs[B]);
assert.equal(inputs[X].company,inputs[Y].company);
assert.notEqual(inputs[X].request,inputs[Y].request);
assert.deepEqual({...changed,request:inputs[T05].request},inputs[T05]);
assert.notEqual(inputs[T05].request,changed.request);
const task={id:'hakandemirci-synthetic-crm-intake',cap:7,unit:'records',expiresAt:new Date(Date.now()+24*3600000).toISOString()};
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
for(const key of keys) writeFileSync(join(data,key+'-intake.json'),JSON.stringify(inputs[key]),{flag:'wx'});
writeFileSync(join(data,'task.json'),JSON.stringify(task));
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
const queue={};
function current(key,live=true){
  const q=load(join(data,key+'-pending.json'));
  assert.deepEqual(load(join(data,key+'-intake.json')),inputs[key]);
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
  assert.deepEqual(proposal.input,{amount:1,unit:task.unit,operationKey:key,payload:inputs[key]});
  assert.deepEqual(q,{taskId:task.id,runId:'local-intake-'+key,operationKey:key,action:'crm.inquiry',
    input:inputs[key],amount:1,unit:task.unit,cap:task.cap,requestId:original.id,requestDigest:digest(original),expiresAt});
  assert(Date.parse(createdAt)<=Date.now() && (!live || Date.now()<Date.parse(expiresAt)) &&
         Date.parse(expiresAt)-Date.parse(createdAt)===300000 &&
         Date.parse(expiresAt)<=Date.parse(task.expiresAt));
  const card={run:spec.run,request:q,createdAt,actionRevision:1,target:'pilot-crm.sqlite/inquiries',
    effect:'INSERT + inquiry_write_proofs',inputDigest:digest(q.input),proposalDigest:binding.proposalDigest,
    approverId:'local-pilot-operator'};
  if(queue[key]) assert.deepEqual(card,queue[key].card);
  return card;
}
const open=physical(),waitingHashes={},answerHashes={},decisions={},localTimes={};
const writes=[],markers=[],rejected=[],goals=[T02,T05,B,A,X,Y,T11];
const allowed=new Set([B,X,Y]);
const cut='cut-'+A, clock=()=>new Date().toISOString();
const shaFile=path=>hash(readFileSync(path));
const responses='/operator/submitted';
assert.deepEqual(list('/operator'),['submitted']);
assert.deepEqual(list(responses),[]);
assert(readFileSync('/proc/self/mountinfo','utf8').split('\n').some(l=>{
  const a=l.split(' ');return a[4]==='/operator' && a[5].split(',').includes('ro');
}));
let stage='start', gate=null, complete=false, stopped=false;
function stop(label){
  if(stopped)return;
  stopped=true;
  save('stopped.json',{run:spec.run,stage,label});
  publish('/ipc/stop',{run:spec.run});
  process.exit(1);
}
setInterval(()=>{
  if(existsSync('/operator/cancelled'))stop('operator-cancelled');
},500).unref();
const deadline=setTimeout(()=>stop('overall-timeout'),3000000);
function readAnswer(key,live=true){
  const card=current(key,live),q=card.request, nonce=queue[key].nonce;
  const file=join(responses,key+'.json');
  const answer=load(file),{decision,shownAt,chosenAt}=answer;
  assert(['APPROVED','DENIED'].includes(decision));
  const code=digest([card,nonce]).slice(0,8);
  const phrase=(decision==='APPROVED'?'ONAY ':'RET ')+code;
  const channel=spec.run.startsWith('unit-')?'synthetic-test-tty':'local-tty';
  assert.deepEqual(answer,{run:spec.run,channel,waitingHash:waitingHashes[key],operationKey:key,
    requestId:q.requestId,requestDigest:q.requestDigest,cardDigest:digest(card),
    responseDigest:digest([card,nonce,phrase]),decision,shownAt,chosenAt,approverId:card.approverId});
  assert(Date.parse(card.createdAt)<=Date.parse(shownAt) && Date.parse(shownAt)<=Date.parse(chosenAt) &&
    Date.parse(chosenAt)<=Date.now() && Date.parse(chosenAt)<Date.parse(q.expiresAt));
  const record={requestId:q.requestId,requestDigest:q.requestDigest,approverId:card.approverId,decision};
  if(decisions[key]){
    assert.deepEqual(record,decisions[key]);
    assert.equal(shaFile(file),answerHashes[key]);
    assert.deepEqual(load(join(data,key+'-decision.json')),record);
  }
  return record;
}
async function decide(key){
  stage='decision-'+key;
  assert(!existsSync(join(responses,key+'.json')));
  const before=physical();
  const result=run('review',key);
  assert.equal(result.decision,'APPROVAL_REQUIRED');
  const shown=run('show',key),card=current(key);
  assert.deepEqual(card.request,shown);
  assert(!existsSync(join(data,key+'-decision.json')));
  const initial=physical();
  assert.equal(initial.sha256,before.sha256);
  const waiting='waiting-'+key+'.json';
  queue[key]={...identity,key,initial,card,nonce:randomBytes(16).toString('hex')};
  save(waiting,queue[key]);
  const waitingHash=waitingHashes[key]=shaFile(join(proof,waiting));
  watch.record('waiting',{key,waitingHash});
  while(!existsSync(join(responses,key+'.json'))){
    if(Date.now()>=Date.parse(shown.expiresAt))stop('decision-expired');
    await delay(150);
  }
  assert.deepEqual(initial,physical());
  assert.equal(shaFile(join(proof,waiting)),waitingHash);
  const record=readAnswer(key),decision=record.decision;
  const answerHash=answerHashes[key]=shaFile(join(responses,key+'.json'));
  watch.record('choice',{key,answerHash,decision});
  const p=bridge([decision==='APPROVED'?'approve':'reject',key,record.requestId,record.requestDigest]);
  assert.equal(p.status,0);
  decisions[key]=record;
  localTimes[key]=clock();
  readAnswer(key);
  assert.equal(physical().sha256,initial.sha256);
  save('decision-'+key+'.json',{key,decision,answerHash,registeredAt:localTimes[key],after:physical()});
  if(decision!==(key===T02?'DENIED':'APPROVED'))stop('different-human-choice');
}
function execute(key,executionId){
  stage='execution-'+executionId;
  const repeat=executionId.startsWith('repeat-');
  // T11 must reach the actual Gateway with its original, once-valid local decision.
  readAnswer(key,!repeat && key!==T11 && !(key===A && executionId==='4'));
  if(key===T11){
    assert(Date.now()>=Date.parse(queue[key].card.request.expiresAt));
    assert(Date.now()<Date.parse(task.expiresAt));
  }
  if(key===T05)assert.deepEqual(load(join(data,key+'-changed.json')),changed);
  const before=physical();
  watch.start(executionId,key,readDB());
  if(executionId===cut){
    const p=bridge(['resume',key],'before-commit');
    assert.equal(p.signal,'SIGKILL');assert.equal(p.stdout,'');
    watch.finish(readDB());
    const after=physical();
    assert.equal(after.sha256,before.sha256);assert.equal(after.rows,0);
    writes.push({executionId,key,before,after,signal:p.signal});
    return;
  }
  const response=run('resume',key);
  const [decision,reason]=key===T02?['BLOCKED','approval-denied']:
    key===T05?['CONFLICT','operation-conflict']:key===T11?['BLOCKED','expired']:
    key===A?['UNKNOWN','reconciliation-required']:['EXECUTED','confirmed-success'];
  assert.deepEqual(response,{requestId:key,decision,reason,replayed:repeat || key===A,
                             evidenceId:allowed.has(key)?'sqlite-'+key:null});
  let confirmed=false,verification=null,comparison=null;
  if(!repeat && (allowed.has(key)||key===A)){
    const inspected=run('status',key);
    verification=inspected.verification[key];
    comparison=inspected.comparisons[key];
    assert.deepEqual(comparison.approved,inputs[key]);
    assert.deepEqual(comparison.observed,inputs[key]);
    confirmed=verification==='confirmed' && comparison.crmEvidence==='verified' && comparison.gateway==='executed';
    assert.equal(confirmed,allowed.has(key));
    if(key===A){
      assert.equal(verification,'needs-review');
      assert.equal(comparison.crmEvidence,'unverified');assert.equal(comparison.gateway,'uncertain');
    }
  }
  const db=readDB(),after=physical();
  assert.equal(after.rows,before.rows+Number(confirmed));
  if(!confirmed)assert.equal(before.sha256,after.sha256);
  if(repeat || key===A) assert.deepEqual(before,after);
  if(confirmed || key===A){
    const proofRow=db.proofs.find(x=>x.request_id===inputs[key].requestId);
    const owner=key===A?B:key;
    assert.equal(proofRow.approval_id,decisions[owner].requestId);
    assert.equal(proofRow.approval_digest,decisions[owner].requestDigest);
    assert.equal(proofRow.run_id,'local-intake-'+owner);
  }
  watch.finish(db);
  const result={...response,confirmed};
  writes.push({executionId,key,before,after,result,verification,comparison});
  return result;
}
function respond(res,status,obj) {
  res.writeHead(status,{'content-type':'application/json','connection':'close'});
  res.end(JSON.stringify(obj));
}
function deny(res,reason){
  assert.deepEqual(physical(),open);
  rejected.push({reason,state:open.state});
  respond(res,403,{denied:true});
}
function finish(clientDigest,res){
  clearTimeout(deadline);
  const end=physical();
  assert.deepEqual(end,writes.at(-1).after);
  assert.equal(end.rows,3);assert.equal(markers.length,7);
  assert.equal(readFileSync(join(data,'handler-observations'),'utf8'),'entered\n'.repeat(4));
  save('boundary.json',{...identity,open,rejected,waitingHashes,answerHashes,localTimes,writes,markers,end,clientDigest});
  watch.record('complete',{boundaryHash:shaFile(join(proof,'boundary.json'))});
  const result={run:spec.run,trace:shaFile(join(proof,'measure.jsonl'))};
  save('finished.json',result);
  respond(res,200,result);srv.close();
}
let busy=false;
const srv=createServer({maxHeaderSize:4096,requestTimeout:12000,headersTimeout:7000},async(req,res)=>{
  if(busy||req.method!=='POST'||req.headers.authorization!==undefined||req.headers['x-boundary-run']!==spec.run)
    return respond(res,403,{denied:true});
  busy=true;
  try {
    let body='';
    for await(const chunk of req){body+=chunk;if(body.length>256)return respond(res,413,{denied:true});}
    const eid=req.headers['x-pilot-execution'],payload=JSON.parse(body);
    if(complete && req.url==='/complete' && eid==='end' && /^[0-9a-f]{64}$/.test(payload?.digest) &&
       body===JSON.stringify({digest:payload.digest}))return finish(payload.digest,res);
    const key=payload?.requestId;
    let reason;
    if(!['/synthetic-resume','/review','/next'].includes(req.url))reason='route';
    else if(typeof key!=='string'||body!==JSON.stringify({requestId:key}))reason='shape';
    else if(!keys.includes(key))reason='id';
    else if(!gate || gate.key!==key || gate.executionId!==eid || req.url!==gate.path)reason='sequence';
    if(reason){
      if(stage==='negatives' && rejected.length<9)return deny(res,reason);
      return respond(res,403,{denied:true});
    }
    if(gate.path==='/synthetic-resume'){
      const result=execute(key,eid);
      gate.path=result.confirmed?'/next':'/review';
      return respond(res,200,result);
    }
    const marker={executionId:eid,path:req.url,requestId:key};
    markers.push(marker);watch.record('marker',marker);
    gate=null;
    if(eid==='7')complete=true;
    respond(res,200,{ok:true});
  }catch(err){console.error('stopped',stage,err.name,err.stack?.split('\n').find(s=>s.includes('gateway-run.mjs')));stop('request-failed');}
  finally{busy=false;}
});
async function step(n){
  stage='waiting-for-cli-'+n;
  const key=goals[n-1],executionId=String(n);
  gate={key,executionId,path:'/synthetic-resume'};
  publish('/ipc/go-'+n,{run:spec.run,executionId,requestId:key});
  const limit=Date.now()+120000;
  while(gate){
    if(Date.now()>limit)stop('cli-timeout');
    await delay(100);
  }
}
async function scenario(){
  stage='negatives';
  srv.listen('/ipc/gateway.sock');await once(srv,'listening');
  save('ready.json',{...identity,open});
  const limit=Date.now()+180000;
  while(rejected.length<9){if(Date.now()>limit)stop('client-timeout');await delay(100);}
  const start=process.hrtime.bigint();
  await decide(T11);
  await decide(T02);await step(1);execute(T02,'repeat-'+T02);
  await decide(T05);
  publish(join(data,T05+'-changed.json'),changed);
  watch.record('changed',{key:T05,originalDigest:digest(inputs[T05]),changedDigest:digest(changed)});
  await step(2);
  await decide(A);execute(A,cut);
  await decide(B);await step(3);await step(4);
  await decide(X);await step(5);execute(X,'repeat-'+X);
  await decide(Y);await step(6);execute(Y,'repeat-'+Y);
  stage='expiry';
  const {createdAt,request:{expiresAt}}=queue[T11].card;
  const elapsed=()=>Number((process.hrtime.bigint()-start)/1000000n);
  save('expiry-wait.json',{key:T11,createdAt,expiresAt,taskExpiresAt:task.expiresAt,from:clock()});
  while(Date.now()<Date.parse(expiresAt)+500 || elapsed()<300000)await delay(250);
  const expired={key:T11,createdAt,expiresAt,taskExpiresAt:task.expiresAt,observedAt:clock(),elapsedMs:elapsed()};
  watch.record('expired',expired);save('expired.json',expired);
  await step(7);
}
try{await scenario();}catch(err){console.error('stopped',stage,err.name,err.stack?.split('\n').find(s=>s.includes('gateway-run.mjs')));stop('scenario-failed');}
