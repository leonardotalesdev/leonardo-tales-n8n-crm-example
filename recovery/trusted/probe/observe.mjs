// Recovery. Synchronous observation keeps the post-COMMIT evidence on disk
// before the original bridge can signal itself. All writes are inside evidence/.
import {registerHooks} from 'node:module';
import {createHash} from 'node:crypto';
import {existsSync,readFileSync,realpathSync,writeFileSync,readdirSync,lstatSync} from 'node:fs';
import {dirname,join} from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {instrument} from './sites.mjs';
import {observeSql} from './sql.mjs';

const probe=dirname(fileURLToPath(import.meta.url)), source=join(probe,'../source');
const spec=JSON.parse(readFileSync(join(probe,'spec.json')));
if(!/^(?:recovery-[0-9a-f]{12}|unit-[A-Za-z0-9_-]+)$/.test(spec.run))throw Error('Run not prepared');
const hash=buf=>createHash('sha256').update(buf).digest('hex');
const srcUrl=pathToFileURL(source+'/').href;
const driver='gateway-run.mjs', bridge='app/bridge.mjs';
const base=process.cwd(), out=join(base,'evidence'), trace=join(out,'measure.jsonl');
const role=process.argv[1]===join(source,driver)?'driver':'bridge';
const tag=role==='driver'?'driver':process.env.LT_P12_CHILD;
function check(flag,label) { if (!flag) throw Error('Recovery: '+label); }
check(process.getuid()>0 && process.getgid()>0,'unexpected identity');
check(role==='driver'||(process.argv[1]===join(source,bridge)&&/^b[1-9]\d*$/.test(tag)),'unexpected entry');
const gatewaySource='app/gateway/', loaded={}, effective={};
const gatewayJSON=readFileSync(join(source,gatewaySource+'package.json'));
const pkg=JSON.parse(gatewayJSON);
check(hash(gatewayJSON)===spec.source[gatewaySource+'package.json'] && pkg.version===spec.gateway,'Gateway package');
if (role==='driver') {
  check(base==='/trusted','working directory');
  for(const dir of ['evidence']){
    const path=join(base,dir);
    check(realpathSync(path)===path && lstatSync(path).isDirectory() && !readdirSync(path).length,'nonempty output');
  }
  check(!readdirSync(base).includes('data'),'data already exists');
  for(const [name,digest] of Object.entries(spec.source)) {
    const path=join(source,name);
    check(realpathSync(path)===path && lstatSync(path).isFile() && hash(readFileSync(path))===digest,'source inventory');
  }
  writeFileSync(trace,'',{flag:'wx',mode:0o600});
}
let context=role==='driver'?null:(process.env.LT_P12_EXECUTION||null);
let childIndex=0;
function record(event,fields) {
  // Writers are serial: the parent blocks in spawnSync/execFileSync. CLI
  // processes have separate exclusive files and never append to this stream.
  const previous=readFileSync(trace,'utf8').trimEnd().split('\n').at(-1);
  const last=previous?JSON.parse(previous):null;
  const row={run:spec.run,seq:(last?.seq??0)+1,prev:last?hash(previous):null,
    tag,pid:process.pid,ppid:process.ppid,execution:context,event,fields};
  writeFileSync(trace,JSON.stringify(row)+'\n',{flag:'a',mode:0o600,flush:true});
}
if (role==='bridge') observeSql(join(base,'data/pilot-crm.sqlite'),record,hash);

registerHooks({load(url,ctx,next) {
  const result=next(url,ctx);
  if (!url.startsWith(srcUrl)) return result;
  const name=url.slice(srcUrl.length), bytes=Buffer.from(result.source);
  check(spec.source[name]===hash(bytes),'loaded module bytes '+name);
  loaded[name]=hash(bytes);
  const original=bytes.toString('utf8'), code=instrument(name,original);
  if (code===original) return result;
  effective[name]=hash(code);
  return {...result,source:code};
}});
function ready(){
  const expected=Object.keys(spec.source).filter(n=>n.startsWith('app/gateway/dist/') &&
    n.endsWith('.js')&&!n.includes('/cli/'));
  check(expected.length===27 && expected.every(n=>loaded[n]===spec.source[n]),'Gateway coverage');
  const name=role==='driver'?driver:bridge;
  check(loaded[name] && effective[name],'entry not observed');
  const cmd=role==='driver'?role:process.argv[2];
  record('ready',{cmd,node:process.versions.node,gateway:pkg.version,packageHash:hash(gatewayJSON),
    modules:loaded,instrumented:effective});
}
function invoke(sync,bin,args,options,screen) {
  const child='b'+(++childIndex);
  check(args[0]===join(source,bridge),'unexpected child');
  const cmd=args[1];
  record('spawn',{child,cmd,screen});
  const result=sync(bin,['--import',import.meta.url,...args],{...options,env:{
    ...options.env,LT_P12_CHILD:child,LT_P12_EXECUTION:context??''}});
  if (screen) record('exit',{child,screen:true});
  else record('exit',{child,status:result.status,signal:result.signal,pid:result.pid});
  return result;
}
function snapshot(state) {
  const marks=join(base,'data/handler-observations');
  const buf=existsSync(marks)?readFileSync(marks,'utf8'):'';
  check(/^(entered\n)*$/.test(buf),'handler file');
  const stable=arr=>[...arr].sort((a,b)=>a.request_id.localeCompare(b.request_id));
  return {rows:stable(state.rows).map(x=>x.request_id),proofs:stable(state.proofs).map(x=>x.request_id),
    crmHash:hash(JSON.stringify([stable(state.rows),stable(state.proofs)])),entries:buf.length/8};
}
const observer={
  record, ready,
  child:(...a)=>invoke(...a,false), screen:(...a)=>invoke(...a,true),
  start(id,requestId,state){
    check(context===null,'overlapping resumes');context=id;
    record('before',{requestId,...snapshot(state)});
  },
  finish(state){record('after',snapshot(state));context=null;},
  operation(value){
    record('execute',{operationKey:value.operationKey,runId:value.runId,requestId:value.input.requestId});
    return value;
  },
  receipt(event,r){
    if (!r) {record(event,{missing:true});return;}
    const names=['taskId','runId','operationKey','action','requested','inputDigest','proposalDigest',
      'cap','settled','held','remaining','approvalRequestId','decision','reason','replayed','evidenceId'];
    record(event,Object.fromEntries(names.map(k=>[k,r[k]])));
  },
  operator(html) {
    const count=re=>(html.match(re)??[]).length;
    const stats={forms:count(/<form\b/gi),buttons:count(/<button\b/gi),inputs:count(/<input\b/gi)};
    const articles=html.match(/<article\b[^>]*>[\s\S]*?<\/article>/gi)??[];
    check(!Object.values(stats).some(Boolean)&&articles.length===2,'unexpected operator controls');
    // Persist only the two allowlisted synthetic article bodies. No headers,
    // cookies, entry URLs, hidden fields or dynamic session material.
    const content=articles.join('\n')+'\n';
    const tags=content.match(/<[^>]*>/g)??[];
    check(tags.every(t=>/^<article aria-label="pilot-30[12]">$|^<\/article>$|^<\/?(header|strong|span|p|small|dl|div|dt|dd)>$/.test(t)),'unexpected markup');
    check(!/csrf|cookie|token|\/open\/|\/decision|[0-9a-f]{32}/i.test(content),'unexpected content');
    writeFileSync(join(out,'operator.html'),content,{flag:'wx',mode:0o600,flush:true});
    record('operator',{...stats,articlesHash:hash(content)});
  }
};
Object.defineProperty(globalThis,Symbol.for('lt.p12.measure'),{value:Object.freeze(observer)});
