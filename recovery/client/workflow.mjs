import { spawn } from 'node:child_process';
import { readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { isAbsolute, join } from 'node:path';

const proof = '/client/evidence';
const options = { flag: 'wx', mode: 0o600, flush: true };
// Recovery workflow definitions. Only the ephemeral HTTP listener port is supplied here.
const workflowId='crmrecovery001', normalWorkflowId='crmrecovery002';
const trigger='Manual Trigger', node='Resume synthetic CRM';
function build(workflowId,requestId,port){
const workflow={id:workflowId,name:'Synthetic CRM gate '+requestId,active:false,settings:{executionOrder:'v1'},nodes:[
 {parameters:{},id:'f39d4eeb-a0e4-40c0-a982-3274e04eb7ea',name:trigger,type:'n8n-nodes-base.manualTrigger',typeVersion:1,position:[0,0]},
 {id:'47d0fe00-7167-4cd1-bac8-08463ffc5503',name:node,type:'n8n-nodes-base.httpRequest',typeVersion:4.2,position:[260,0],parameters:{method:'POST',url:'http://127.0.0.1:'+port+'/synthetic-resume',sendHeaders:true,headerParameters:{parameters:[{name:'X-Pilot-Execution',value:'={{ $execution.id }}'}]},sendBody:true,contentType:'json',specifyBody:'json',jsonBody:JSON.stringify({requestId}),options:{timeout:16000}},retryOnFail:false}],
 connections:{[trigger]:{main:[[{node,type:'main',index:0}]]}}};
const gate='Verified result only';
const predicate='={{ $json.requestId === '+JSON.stringify(requestId)+' && $json.decision === "EXECUTED" && $json.confirmed === true && $json.evidenceId === '+JSON.stringify('sqlite-'+requestId)+' }}';
workflow.nodes.push({id:'d37e8801-1609-4100-bba1-ee87163e07fc',name:gate,type:'n8n-nodes-base.if',typeVersion:2.2,position:[500,0],parameters:{conditions:{options:{caseSensitive:true,leftValue:'',typeValidation:'strict',version:2},conditions:[{id:'daac0062-ddec-421c-a22c-ac79fc6a32d9',leftValue:predicate,rightValue:'',operator:{type:'boolean',operation:'true',singleValue:true}}],combinator:'and'},options:{}}});
const branch=(name,path,uuid,y)=>({id:uuid,name,type:'n8n-nodes-base.httpRequest',typeVersion:4.2,position:[760,y],retryOnFail:false,parameters:{method:'POST',url:'http://127.0.0.1:'+port+path,sendHeaders:true,headerParameters:{parameters:[{name:'X-Pilot-Execution',value:'={{ $execution.id }}'}]},sendBody:true,contentType:'json',specifyBody:'json',jsonBody:JSON.stringify({requestId}),options:{timeout:12000}}});
workflow.nodes.push(branch('Next step marker','/next','406075b6-8c1a-4fe1-902f-5ad6cee17809',-100),branch('Operator review marker','/review','1e52b1be-72bc-4a15-8990-362e08f9b54d',100));
const edge=name=>({node:name,type:'main',index:0});
workflow.connections[node]={main:[[edge(gate)]]};
workflow.connections[gate]={main:[[edge('Next step marker')],[edge('Operator review marker')]]};
return workflow;
}

export function buildWorkflows(port) {
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw Error('Invalid loopback port');
  return [build(workflowId, 'pilot-301', port), build(normalWorkflowId, 'pilot-302', port)];
}

async function runStage(n8n, pin, stage, args) {
  const observer = new URL('./cli.mjs', import.meta.url);
  observer.searchParams.set('stage', stage);
  observer.searchParams.set('parent', String(process.pid));
  const child = spawn(process.execPath, ['--import', observer.href, n8n, ...args], {
    stdio: ['ignore', 'pipe', 'pipe']
  });
  const chunks = [];
  child.stdout.on('data', c => chunks.push(c));
  child.stderr.on('data', c => chunks.push(c));
  const timer = setTimeout(() => child.kill('SIGKILL'), 45000);
  let status;
  try {
    status = await new Promise((resolve, reject) => {
      child.once('error', reject);
      child.once('close', (code, signal) => resolve({ stage, pid: child.pid, code, signal }));
    });
  } finally {
    clearTimeout(timer);
  }
  const output = Buffer.concat(chunks);
  writeFileSync(join(proof, stage + '.log'), output, options);
  const observed = JSON.parse(readFileSync(join(proof, 'cli-' + stage + '.json')));
  if (observed.run !== pin.run || observed.stage !== stage ||
      observed.pid !== child.pid || observed.ppid !== process.pid ||
      observed.command !== args[0] || observed.name !== 'n8n' || !observed.denial ||
      ['entryHash', 'packageHash', 'version', 'node'].some(k => observed[k] !== pin.n8n[k])) {
    throw Error('Unbound CLI observation at ' + stage);
  }
  if (status.signal !== null || !Number.isInteger(status.code) ||
      (stage === 'first'
        ? status.code === 0 || !/socket hang up|ECONNRESET|connection.*closed/i.test(output.toString('utf8'))
        : status.code !== 0)) {
    throw Error('Unexpected CLI outcome at ' + stage);
  }
  return status;
}

export async function runWorkflow(n8n, port) {
  if (process.cwd() !== '/client' || !isAbsolute(n8n) || realpathSync(n8n) !== n8n) {
    throw Error('Invalid CLI path or working directory');
  }
  const pin = JSON.parse(readFileSync(new URL('./pin.json', import.meta.url)));
  if (!pin.run || pin.n8n.node !== process.versions.node) throw Error('Unexpected Node runtime');
  const file = join(proof, 'workflow.json');
  writeFileSync(file, JSON.stringify(buildWorkflows(port), null, 2), options);
  const results = [];
  results.push(await runStage(n8n, pin, 'import', ['import:workflow', '--input=' + file]));
  for (const stage of ['first', 'second', 'normal']) {
    const id = stage === 'normal' ? normalWorkflowId : workflowId;
    results.push(await runStage(n8n, pin, stage, ['execute', '--id=' + id, '--rawOutput']));
  }
  if (new Set(results.map(x => x.pid)).size !== results.length) throw Error('Repeated CLI PID');
  return results;
}
