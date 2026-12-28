import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readdirSync,writeFileSync,readFileSync} from 'node:fs';
import {runWorkflow} from './workflow.mjs';
import {identity,post,negatives,forwarder} from './link.mjs';
process.umask(0o077);
const who=identity();
const write=(name,v)=>writeFileSync('evidence/'+name,JSON.stringify(v,null,2)+'\n',
  {flag:'wx',mode:0o600,flush:true});
const hash=b=>createHash('sha256').update(b).digest('hex');
let server;
try {
  const rejected=await negatives();
  const relay=await forwarder();
  const {port,events}=relay;
  server=relay.server;
  const stages=await runWorkflow(process.argv[2],port);
  assert.deepEqual(events.map(e=>e.status),['ECONNRESET',200,200,200,200]);
  assert.deepEqual(events.map(e=>e.path),['/synthetic-resume','/synthetic-resume','/review','/synthetic-resume','/next']);
  const files=Object.fromEntries(readdirSync('evidence').sort().map(n=>[n,hash(readFileSync('evidence/'+n))]));
  assert.equal(Object.keys(files).length,9);
  write('client.json',{...who,rejected,events,stages,files});
  const digest=hash(readFileSync('evidence/client.json'));
  const end=await post('/complete','end',{digest},30000);
  assert.equal(end.status,200);assert.equal(end.body.run,who.run);
  assert.match(end.body.trace,/^[a-f0-9]{64}$/);
  write('ack.json',end.body);
  console.log('Recovery',who.run,'CLI and Gateway completed. Independent review pending.');
}catch{
  write('failed.json',{run:who.run,failed:true});
  process.exitCode=1;
}finally{server?.close();}
