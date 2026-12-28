// Only local transport. The trusted endpoint independently enforces the contract.
import {createServer,request} from 'node:http';
import {setTimeout as delay} from 'node:timers/promises';
import {readFileSync,readlinkSync,existsSync} from 'node:fs';
import {networkInterfaces} from 'node:os';
import {once} from 'node:events';
import assert from 'node:assert/strict';
const {run}=JSON.parse(readFileSync(new URL('./pin.json',import.meta.url)));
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
  assert(process.getuid()>0 && process.getgid()>0);
  assert(Object.keys(networkInterfaces()).every(k=>k==='lo'));
  const mounts=readFileSync('/proc/self/mountinfo','utf8').split('\n').map(line=>line.split(' '));
  assert(mounts.some(m=>m[4]==='/ipc'&&m[5].split(',').includes('ro')));
  return {run,isolation:isolation("/client-code"),uid:process.getuid(),pid:process.pid,namespace:Object.fromEntries(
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
  const start=process.hrtime.bigint();
  while(!existsSync('/ipc/go-1')){
    if(existsSync('/ipc/stop')||process.hrtime.bigint()-start>320000000000n)
      throw Error('Missing approvals');
    await delay(125);
  }
  const release=JSON.parse(readFileSync('/ipc/go-1'));
  assert(release.run===run && /^[0-9a-f]{64}$/.test(release.waitingHash));
  const tests=[
    ['/approve',{requestId:'pilot-301'}],
    ['/sql',{requestId:'pilot-301'}],
    ['/synthetic-resume',{requestId:'pilot-301',operationKey:'pilot-302'}],
    ['/synthetic-resume',{requestId:'pilot-301',approved:true}],
    ['/synthetic-resume',{requestId:'pilot-999'}],
    ['/synthetic-resume',{requestId:'pilot-302'}],
    ['/next',{requestId:'pilot-301'}]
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
    let input;
    try{
      const eid=req.headers['x-pilot-execution'];
      assert(req.method==='POST'&&['/synthetic-resume','/next','/review'].includes(req.url));
      assert(['1','2','3'].includes(eid)&&!req.headers.authorization);
      let buf='';
      for await(const chunk of req){buf+=chunk;assert(buf.length<=256);}
      input=JSON.parse(buf);
      assert.deepEqual(input,{requestId:input.requestId});
      const r=await post(req.url,eid,input);
      events.push({eid,path:req.url,requestId:input.requestId,status:r.status});
      res.writeHead(r.status,{'content-type':'application/json','connection':'close'});
      res.end(JSON.stringify(r.body));
    }catch(err){
      if(input?.requestId==='pilot-301'&&err.code==='ECONNRESET'&&req.url==='/synthetic-resume'&&req.headers['x-pilot-execution']==='1'){
        events.push({eid:req.headers['x-pilot-execution'],path:req.url,requestId:input.requestId,status:'ECONNRESET'});
        req.socket.destroy();
      }else{res.writeHead(502);res.end();}
    }
  });
  server.listen(0,'127.0.0.1');await once(server,'listening');
  return {server,port:server.address().port,events};
}
