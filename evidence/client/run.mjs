import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readdirSync,writeFileSync,readFileSync} from 'node:fs';
import {runWorkflow} from './workflow.mjs';
import {identity,post,negatives,forwarder,stages as scenarios,stopped} from './link.mjs';
process.umask(0o077);
let who,server;
const write=(name,v)=>writeFileSync('evidence/'+name,JSON.stringify(v,null,2)+'\n',
  {flag:'wx',mode:0o600,flush:true});
const hash=b=>createHash('sha256').update(b).digest('hex');
try {
  who=identity();
  if(stopped())throw Error('Experiment stopped');
  const rejected=await negatives();
  const relay=await forwarder();
  server=relay.server;
  const {port,events}=relay;
  const stages=await runWorkflow(process.argv[2],port);
  assert.equal(events.length,14);
  for(const [i,scenario] of scenarios.entries()){
    const requestId='p14-'+scenario;
    const eid=String(i+1);
    const path=['t09b','t10a','t10b'].includes(scenario)?'/next':'/review';
    assert.deepEqual(events.slice(i*2,i*2+2),[
      {eid,path:'/synthetic-resume',requestId,status:200},{eid,path,requestId,status:200}
    ]);
  }
  const files=Object.fromEntries(readdirSync('evidence').sort().map(n=>[n,hash(readFileSync('evidence/'+n))]));
  assert.equal(Object.keys(files).length,17);
  write('client.json',{...who,rejected,events,stages,files});
  const digest=hash(readFileSync('evidence/client.json'));
  const end=await post('/complete','end',{digest},30000);
  assert.equal(end.status,200);assert.equal(end.body.run,who.run);
  assert.match(end.body.trace,/^[a-f0-9]{64}$/);
  write('ack.json',end.body);
  console.log('Evidence',who.run,'CLI and Gateway completed. Independent review pending.');
}catch{
  try { write('failed.json',{run:who?.run??null,failed:true}); } catch {}
  console.error('Evidence n8n client stopped. Preserve evidence.');
  process.exitCode=1;
}finally{server?.close();}
