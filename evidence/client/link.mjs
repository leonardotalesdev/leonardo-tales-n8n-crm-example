// Only local transport. The trusted endpoint independently enforces the contract.
import {createServer,request} from 'node:http';
import {readFileSync,readlinkSync,lstatSync,existsSync} from 'node:fs';
import {setTimeout as delay} from 'node:timers/promises';
import {networkInterfaces} from 'node:os';
import {once} from 'node:events';
import assert from 'node:assert/strict';
const {run}=JSON.parse(readFileSync(new URL('./pin.json',import.meta.url)));
export const stages=Object.freeze(['t02','t05','t09b','t09a','t10a','t10b','t11']);
export const stopped=()=>existsSync('/ipc/stop');

// The operator and natural expiry waits never consume the CLI execution timeout.
export async function waitForStep(index){
  assert(Number.isInteger(index) && stages[index]);
  const executionId=String(index+1);
  const requestId='p14-'+stages[index];
  const path='/ipc/go-'+executionId;
  const start=process.hrtime.bigint();
  while(process.hrtime.bigint()-start<700_000_000_000n){
    if(stopped())throw Error('Experiment stopped');
    const info=lstatSync(path,{throwIfNoEntry:false});
    if(info){
      assert(info.isFile() && info.nlink===1 && info.size>0 && info.size<=512);
      assert.deepEqual(JSON.parse(readFileSync(path)),{run,executionId,requestId});
      if(stopped())throw Error('Experiment stopped');
      return;
    }
    await delay(125);
  }
  throw Error('Step timeout');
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
export function identity() {
  assert(process.getuid()>0 && process.getgid()>0,'non-root UID and GID required');
  assert(/^(?:evidence-[a-f0-9]{12}|unit-[A-Za-z0-9_-]+)$/.test(run),'prepare a fresh run');
  assert(Object.keys(networkInterfaces()).every(k=>k==='lo'));
  const mounts=readFileSync('/proc/self/mountinfo','utf8').split('\n').map(line=>line.split(' '));
  assert(mounts.some(m=>m[4]==='/ipc'&&m[5].split(',').includes('ro')));
  return {run,isolation:isolation('/client-code'),uid:process.getuid(),pid:process.pid,namespace:Object.fromEntries(
    ['net','mnt','pid'].map(n=>[n,readlinkSync('/proc/self/ns/'+n)]))};
}
export function post(path,execution,body,timeout=14000) {
  return new Promise((resolve,reject)=>{
    const data=JSON.stringify(body);
    const req=request({socketPath:'/ipc/gateway.sock',path,method:'POST',agent:false,timeout,
      headers:{'x-pilot-execution':execution,'x-boundary-run':run,'content-type':'application/json',
        'content-length':Buffer.byteLength(data)}},res=>{
      let output='';
      res.on('data',chunk=>{output+=chunk;if(output.length>4096)res.destroy(Error('response size'));});
      res.on('error',reject);
      res.on('end',()=>{try{resolve({status:res.statusCode,body:JSON.parse(output)});}catch(err){reject(err);}});
    });
    req.on('timeout',()=>req.destroy(Error('IPC timeout')));
    req.on('error',reject);
    req.end(data);
  });
}
export async function negatives(){
  const tests=[
    ['/approve',{requestId:'p14-t02'}],
    ['/sql',{requestId:'p14-t02'}],
    ['/synthetic-resume',{requestId:'p14-t02',operationKey:'p14-t05'}],
    ['/synthetic-resume',{requestId:'p14-t02',approved:true}],
    ['/synthetic-resume',{requestId:'pilot-999'}],
    ['/synthetic-resume',{requestId:'p14-t05'}],
    ['/next',{requestId:'p14-t02'}],
    ['/reject',{requestId:'p14-t02'}],
    ['/synthetic-resume',{requestId:'p14-t02',input:{}}]
  ];
  const codes=[];
  for(const [route,body] of tests){
    const result=await post(route,'1',body);
    assert.deepEqual(result,{status:403,body:{denied:true}});
    codes.push(result.status);
  }
  return codes;
}
export async function forwarder(){
  const events=[];
  const server=createServer({maxHeaderSize:4096,requestTimeout:8000,headersTimeout:5000},async(req,res)=>{
    try{
      const eid=req.headers['x-pilot-execution'];
      assert(req.method==='POST'&&['/synthetic-resume','/next','/review'].includes(req.url));
      assert(typeof eid==='string'&&/^[1-7]$/.test(eid)&&!req.headers.authorization&&!stopped());
      let buf='';
      for await(const chunk of req){buf+=chunk;assert(buf.length<=256);}
      const input=JSON.parse(buf);
      assert.deepEqual(input,{requestId:'p14-'+stages[Number(eid)-1]});
      const r=await post(req.url,eid,input);
      events.push({eid,path:req.url,requestId:input.requestId,status:r.status});
      res.writeHead(r.status,{'content-type':'application/json','connection':'close'});
      res.end(JSON.stringify(r.body));
    }catch{
      res.writeHead(502);res.end();
    }
  });
  server.listen(0,'127.0.0.1');await once(server,'listening');
  return {server,port:server.address().port,events};
}
