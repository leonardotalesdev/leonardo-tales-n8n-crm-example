import { createServer } from 'node:http';
import { closeSync, existsSync, fsyncSync, linkSync, mkdirSync, openSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { createHash, randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { createActionGateway, createTrustedReconciliationHost } from './gateway/dist/index.js';

process.umask(0o077);
const data = process.env.PILOT_DATA ?? '/data';
const approach = 'hakandemirci-synthetic-crm-intake';
const intakePath = id => recordPath(id, 'intake');
const approverId = 'local-pilot-operator';
const sqlPath = join(data, 'pilot-crm.sqlite');
const taskPath = join(data, 'task.json');
const ids = new Set(['pilot-301', 'pilot-302']);
function recordPath(id, kind) {
  if (!ids.has(id)) throw new Error('Invalid synthetic inquiry ID');
  return join(data, id + '-' + kind + '.json');
}
const requestPath = id => recordPath(id, 'pending');
const decisionPath = id => recordPath(id, 'decision');
const source = 'hakandemirci.tech-demo';
const inputFields = ['company', 'request', 'requestId', 'source'];

function readOptional(file) {
  try { return JSON.parse(readFileSync(file, 'utf8')); }
  catch (err) { if (err.code === 'ENOENT') return null; throw err; }
}
function createOnce(file, value) {
  const tmp = join(data, '.record-' + randomUUID());
  try {
    writeFileSync(tmp, JSON.stringify(value, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
    const fd = openSync(tmp, 'r');
    try { fsyncSync(fd); } finally { closeSync(fd); }
    linkSync(tmp, file);
    const dir = openSync(data, 'r');
    try { fsyncSync(dir); } finally { closeSync(dir); }
  } finally {
    try { unlinkSync(tmp); } catch (err) { if (err.code !== 'ENOENT') throw err; }
  }
}

function valid(input) {
  return input && typeof input === 'object' && !Array.isArray(input) &&
    JSON.stringify(Object.keys(input).sort()) === JSON.stringify(inputFields) &&
    ids.has(input.requestId) && input.source === source &&
    typeof input.company === 'string' && Boolean(input.company.trim()) && input.company.length <= 100 &&
    typeof input.request === 'string' && Boolean(input.request.trim()) && input.request.length <= 500;
}

const gatewayDirectory = join(data, 'gateway-state');
const action = 'crm.inquiry';
const rowMatches = (row, input) => row && row.request_id === input.requestId &&
  row.company === input.company && row.source === input.source && row.request_text === input.request;
const exactInput = (a, b) => valid(a) && valid(b) && inputFields.every(k => a[k] === b[k]);
const hash = input => createHash('sha256').update(JSON.stringify(input)).digest('hex');
const inputHash = input => hash(Object.fromEntries(inputFields.map(k => [k, input[k]])));

function localApproval(id) {
  const input=readOptional(intakePath(id)), request=readOptional(requestPath(id));
  const approval=readOptional(decisionPath(id));
  if (!valid(input) || !request || approval?.decision !== 'APPROVED' ||
      approval.approverId !== approverId || approval.requestId !== request.requestId ||
      approval.requestDigest !== request.requestDigest || request.operationKey !== id ||
      request.taskId !== approach || request.action !== action ||
      request.runId !== 'local-intake-' + id || request.amount !== 1 || request.unit !== 'records' ||
      !exactInput(request.input, input)) return null;
  return { input, request };
}

function targetEvidence(id, input, request) {
  const db=new DatabaseSync(sqlPath,{readOnly:true});
  try {
    const row=db.prepare('SELECT request_id,source,company,request_text FROM inquiries WHERE request_id=?').get(id);
    if (!rowMatches(row,input) || !db.prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='inquiry_write_proofs'").get()) return null;
    const proof=db.prepare('SELECT * FROM inquiry_write_proofs WHERE request_id=?').get(id);
    if (!proof || proof.approval_id !== request.requestId || proof.approval_digest !== request.requestDigest ||
        proof.input_digest !== inputHash(input) || proof.run_id !== request.runId || proof.task_id !== approach) return null;
    return { row, proof };
  } finally { db.close(); }
}

const receiptMatches = (receipt, id, input, request) => receipt?.operationKey === id &&
  receipt.runId === request.runId && receipt.taskId === request.taskId && receipt.action === request.action &&
  receipt.approvalRequestId === request.requestId && receipt.requested === 1 &&
  receipt.inputDigest === inputHash(input);
function openPilotGateway(directory, inspectOnly = false) {
  return createActionGateway({
    directory, requireL1:true,
    task: readOptional(taskPath),
    approverId,
    async review(req) {
      if (inspectOnly) throw new Error('Inspection cannot review or execute');
      const id = req.operationKey;
      const old = readOptional(requestPath(id));
      if (!old) createOnce(requestPath(id), req);
      else if (old.requestId !== req.requestId || old.requestDigest !== req.requestDigest) return 'PENDING';
      const approved = readOptional(decisionPath(id));
      return ['APPROVED','DENIED'].includes(approved?.decision) && approved.approverId === approverId &&
        approved.requestId === req.requestId && approved.requestDigest === req.requestDigest ? approved.decision : 'PENDING';
    },
    tool: {
      id: 'crm.inquiry', revision: 1,
      amount(input) { if (!valid(input)) throw new Error('Invalid inquiry'); return 1; },
      async execute(input) {
        if (inspectOnly) throw new Error('Inspection cannot review or execute');
        if (!valid(input)) throw new Error('Invalid inquiry');
        const original=localApproval(input.requestId);
        if (!original || !exactInput(original.input,input)) throw new Error('Exact approval required');
        writeFileSync(join(data,'handler-observations'),'entered\n',{flag:'a'});
        if (process.env.PILOT_CRASH === 'before-commit') process.kill(process.pid,'SIGKILL');
        const db = new DatabaseSync(sqlPath);
        try {
          db.exec('BEGIN IMMEDIATE');
          db.exec('CREATE TABLE IF NOT EXISTS inquiry_write_proofs (request_id TEXT PRIMARY KEY, approval_id TEXT NOT NULL, approval_digest TEXT NOT NULL, input_digest TEXT NOT NULL, run_id TEXT NOT NULL, task_id TEXT NOT NULL)');
          db.prepare('INSERT INTO inquiries (request_id, source, company, request_text) VALUES (?, ?, ?, ?)')
            .run(input.requestId, input.source, input.company, input.request);
          db.prepare('INSERT INTO inquiry_write_proofs VALUES (?, ?, ?, ?, ?, ?)')
            .run(input.requestId,original.request.requestId,original.request.requestDigest,inputHash(input),original.request.runId,approach);
          db.exec('COMMIT');
          if (process.env.PILOT_CRASH === 'after-commit') process.kill(process.pid,'SIGKILL');
          return { outcome: 'executed', evidenceId: 'sqlite-' + input.requestId };
        } finally { db.close(); }
      },
    },
  });
}

const command = process.argv[2] ?? '';
if (command === 'show' && process.argv.length === 4) {
  console.log(JSON.stringify(readOptional(requestPath(process.argv[3])), null, 2));
} else if (command === 'count' && process.argv.length === 3) {
  const db = new DatabaseSync(sqlPath, { readOnly: true });
  try { console.log(db.prepare('SELECT COUNT(*) AS count FROM inquiries').get().count); }
  finally { db.close(); }
} else if (['approve','reject'].includes(command) && process.argv.length === 6) {
  const [, , , id, requestId, requestDigest] = process.argv;
  const request = readOptional(requestPath(id));
  if (!request || request.requestId !== requestId || request.requestDigest !== requestDigest ||
      !Number.isFinite(Date.parse(request.expiresAt)) || Date.now() >= Date.parse(request.expiresAt)) {
    throw new Error('Approval refused: request or digest mismatch, or expired request');
  }
  createOnce(decisionPath(id), { requestId, requestDigest, approverId, decision: command === 'approve' ? 'APPROVED' : 'DENIED' });
  console.log('Decision recorded. No row written by this command.');
} else if (['review', 'resume'].includes(command) && process.argv.length === 4) {
  const id = process.argv[3];
  const input = readOptional(intakePath(id));
  if (!valid(input) || input.requestId !== id) throw new Error('No matching queued inquiry');
  const pending = readOptional(requestPath(id));
  if (command === 'review' && pending) throw new Error('Review already started; use show');
  if (command === 'resume') {
    const approval = readOptional(decisionPath(id));
    if (!pending || !['APPROVED','DENIED'].includes(approval?.decision) || approval.approverId !== approverId ||
        approval.requestId !== pending.requestId || approval.requestDigest !== pending.requestDigest) {
      throw new Error('No matching operator approval');
    }
  }
  if (!readOptional(taskPath)) {
    createOnce(taskPath, {
      id: approach, unit: 'records', cap: 2,
      expiresAt: new Date(Date.now() + 7 * 86_400_000).toISOString(),
    });
  }
  mkdirSync(gatewayDirectory, { recursive: true, mode: 0o700 });
  const gateway = await openPilotGateway(gatewayDirectory);
  const result = await gateway.execute({ runId: 'local-intake-' + id, operationKey: id, input });
  console.log(JSON.stringify({ requestId: id, decision: result.decision, reason: result.reason,
    replayed: result.replayed, evidenceId: result.evidenceId }));
} else if (command === 'reconcile' && process.argv.length === 4) {
  // Trusted local operator command only; never callable by the screen or intake.
  // Only run against this synthetic pilot after offline, separately controlled promotion.
  const id=process.argv[3];
  const original=localApproval(id);
  const unresolved=()=>console.log(JSON.stringify({status:'unresolved'}));
  if (!original || !targetEvidence(id,original.input,original.request)) unresolved();
  else {
    const {input,request}=original;
    const receipt=await (await openPilotGateway(gatewayDirectory,true)).inspect(id);
    if (!receiptMatches(receipt,id,input,request) || !['UNKNOWN','EXECUTED'].includes(receipt.decision)) unresolved();
    else if (receipt.decision === 'EXECUTED' && receipt.reason !== 'reconciled-effect') {
      console.log(JSON.stringify({status:'already-confirmed'}));
    } else {
      const actor='local-pilot-recovery-operator';
      const job={requestId:'crm-recovery-'+id,operationKey:id,evidenceRef:{id:'crm-proof-'+id,revision:1}};
      const stampPath=recordPath(id,'qualification');
      const controller=await createTrustedReconciliationHost({
        directory:gatewayDirectory,taskId:approach,requireL1:true,host:{
          actorId:actor, now:()=>new Date().toISOString(),
          async resolveEvidence({requestId,actorId,evidenceRef,subject},signal) {
            writeFileSync(join(data,'resolver-observations'),'observed\n',{flag:'a'});
            const present=localApproval(id), proof=present && targetEvidence(id,present.input,present.request);
            if (signal.aborted || !proof || !exactInput(present.input,input) ||
                requestId!==job.requestId || actorId!==actor || evidenceRef.id!==job.evidenceRef.id ||
                evidenceRef.revision!==1 || subject.originalTaskId!==approach ||
                subject.originalRunId!==request.runId || subject.operationKey!==id ||
                subject.actionRef.id!==action || subject.actionRef.revision!==1 ||
                subject.target.kind!=='logical-operation' || subject.target.resource!==id ||
                subject.approvalRequestId!==request.requestId || subject.approvalRequestDigest!==request.requestDigest ||
                subject.inputDigest!==receipt.inputDigest || subject.proposalDigest!==receipt.proposalDigest ||
                subject.observedPrefix!=='reconciliation-required' || subject.amount!==1 || subject.unit!=='records')
              return {status:'unresolved'};
            const evidenceDigest=hash(['crm-proof-v1',subject.subjectDigest,proof]);
            if (!readOptional(stampPath)) {
              try { createOnce(stampPath,{evidenceDigest,qualifiedAt:new Date().toISOString()}); }
              catch(err) { if(err.code!=='EEXIST') throw err; }
            }
            const stamp=readOptional(stampPath);
            if (stamp?.evidenceDigest!==evidenceDigest) return {status:'unresolved'};
            return {status:'confirmed-effect', evidenceDigest, qualifiedAt:stamp.qualifiedAt,
              effectOccurredDigest:hash(['crm-effect-v1',proof]),
              binding:{requestId,actorId,evidenceRef,subjectDigest:subject.subjectDigest,expectedState:subject.expectedState}};
          }
        }
      });
      console.log(JSON.stringify(await controller.reconcile(job)));
    }
  }
} else if (command === 'status' && process.argv.length === 3) {
  const db = new DatabaseSync(sqlPath, { readOnly: true });
  try {
    const queue = [...ids].filter(id => readOptional(intakePath(id)));
    const pending = [...ids].filter(id => readOptional(requestPath(id)));
    const rows = db.prepare('SELECT request_id, source, company, request_text FROM inquiries ORDER BY request_id').all();
    const crm = rows.map(row => row.request_id);
    const verification = Object.create(null), comparisons = Object.create(null);
    let inspector;
    for (const id of queue) {
      const row = rows.find(row => row.request_id === id);
      try {
        if (!row && readOptional(decisionPath(id))?.decision !== 'APPROVED') continue;
        verification[id] = 'needs-review';
        const known=localApproval(id);
        const card=comparisons[id]={approved:known?.input ?? null,
          observed:row ? { company:row.company, request:row.request_text, requestId:row.request_id, source:row.source } : null,
          crmEvidence:row ? 'unverified' : 'missing', gateway:'unavailable'};
        if (known && row) {
          try {
            if (targetEvidence(id,known.input,known.request)) card.crmEvidence='verified';
          } catch { /* No positive CRM claim if the proof is unreadable. */ }
        }
        if (!known || !existsSync(join(gatewayDirectory,'state')) || !existsSync(join(gatewayDirectory,'audit'))) continue;
        inspector ??= openPilotGateway(gatewayDirectory,true);
        const receipt=await (await inspector).inspect(id);
        const { input, request }=known;
        if (!receiptMatches(receipt,id,input,request)) { card.gateway='unmatched'; continue; }
        card.gateway=receipt.decision==='UNKNOWN'?'uncertain':receipt.decision==='EXECUTED'?'executed':'not-confirmed';
        const reconciled=receipt.reason==='reconciled-effect';
        const evidenceOk=reconciled ? receipt.evidenceId && targetEvidence(id,input,request) : receipt.evidenceId==='sqlite-'+id;
        if (receipt.decision==='EXECUTED' && evidenceOk && rowMatches(row,input)) verification[id]='confirmed';
      } catch { verification[id]='needs-review'; }
    }
    console.log(JSON.stringify({ queue, pending, crm, verification, comparisons }));
  } finally { db.close(); }
} else if (command === 'serve-intake' && process.argv.length === 3) {
  const response = (res, code, value) => {
    res.writeHead(code, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
    res.end(JSON.stringify(value));
  };
  let busy = false;
  const server = createServer({ requestTimeout: 5000, headersTimeout: 5000 }, async (req, res) => {
    if (req.method === 'GET' && req.url === '/health') return response(res, 200, { status: 'ready' });
    if (req.method !== 'POST' || req.url !== '/intake') return response(res, 404, { error: 'not-found' });
    if (String(req.headers['content-type']).split(';')[0].trim() !== 'application/json') {
      return response(res, 415, { error: 'expected-json' });
    }
    if (busy) return response(res, 409, { error: 'busy' });
    busy = true;
    try {
      const chunks = [];
      let bytes = 0;
      for await (const chunk of req) {
        bytes += chunk.length;
        if (bytes > 4096) {
          response(res, 413, { error: 'input-too-large' });
          return;
        }
        chunks.push(chunk);
      }
      let input;
      try { input = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks))); }
      catch { return response(res, 400, { error: 'invalid-json' }); }
      if (!valid(input)) return response(res, 400, { error: 'invalid-synthetic-inquiry' });
      const id = input.requestId;
      const normalized = Object.fromEntries(inputFields.map(key => [key, input[key]]));
      const existing = readOptional(intakePath(id));
      if (existing && JSON.stringify(existing) !== JSON.stringify(normalized)) {
        return response(res, 409, { requestId: id, error: 'intake-conflict' });
      }
      if (!existing) createOnce(intakePath(id), normalized);
      response(res, existing ? 200 : 201, { requestId: id, status: 'QUEUED', duplicate: Boolean(existing) });
    } catch (err) {
      console.error('Pilot request refused:', err.code ?? err.name);
      if (!res.headersSent) response(res, 500, { error: 'request-incomplete' });
    } finally { busy = false; }
  });
  server.listen(Number(process.env.PILOT_PORT ?? '8080'), process.env.PILOT_BIND ?? '127.0.0.1',
    () => console.log('READY ' + server.address().port));
} else {
  throw new Error('Expected serve-intake, status, count, review ID, resume ID, show ID or approve ID REQUEST_ID REQUEST_DIGEST');
}
