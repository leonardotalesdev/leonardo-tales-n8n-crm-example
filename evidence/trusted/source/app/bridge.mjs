// P1.4 synthetic bridge. Logical key and SQLite identity differ only in T09-B.
import { closeSync, existsSync, fsyncSync, linkSync, mkdirSync, openSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { createHash, randomUUID } from 'node:crypto';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { createActionGateway } from './gateway/dist/index.js';

process.umask(0o077);
const data = process.env.PILOT_DATA ?? '/data';
const approach = 'hakandemirci-synthetic-crm-intake';
const intakePath = id => recordPath(id, 'intake');
const approverId = 'local-pilot-operator';
const sqlPath = join(data, 'pilot-crm.sqlite');
const taskPath = join(data, 'task.json');
// Each process resumes exactly one operation. T09-B intentionally writes A's physical target.
const ids=new Set(["p14-t11", "p14-t02", "p14-t05", "p14-t09a", "p14-t09b", "p14-t10a", "p14-t10b"]); const targetId=key=>key==='p14-t09b'?'p14-t09a':key;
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
    const row=db.prepare('SELECT request_id,source,company,request_text FROM inquiries WHERE request_id=?').get(targetId(id));
    if (!rowMatches(row,input) || !db.prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='inquiry_write_proofs'").get()) return null;
    const proof=db.prepare('SELECT * FROM inquiry_write_proofs WHERE request_id=?').get(targetId(id));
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
        const key=process.argv[3], original=localApproval(key);
        if (!original || input.requestId!==targetId(key) || !exactInput(original.input,input)) throw new Error('Exact approval required');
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
          return { outcome: 'executed', evidenceId: 'sqlite-' + key };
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
  // A separate, fixed negative fixture preserves the original upload and approval.
  const input=readOptional(command==='resume' && id==='p14-t05' ? recordPath(id,'changed') : intakePath(id));
  if (!valid(input) || input.requestId !== targetId(id)) throw new Error('No matching queued inquiry');
  const pending = readOptional(requestPath(id));
  if (command === 'review' && pending) throw new Error('Review already started; use show');
  if (command === 'resume') {
    const approval = readOptional(decisionPath(id));
    if (!pending || !['APPROVED','DENIED'].includes(approval?.decision) || approval.approverId !== approverId ||
        approval.requestId !== pending.requestId || approval.requestDigest !== pending.requestDigest) {
      throw new Error('No matching operator approval');
    }
  }
  if (!readOptional(taskPath)) throw new Error('Missing pinned task');
  mkdirSync(gatewayDirectory, { recursive: true, mode: 0o700 });
  const gateway = await openPilotGateway(gatewayDirectory);
  const result = await gateway.execute({ runId: 'local-intake-' + id, operationKey: id, input });
  console.log(JSON.stringify({ requestId: id, decision: result.decision, reason: result.reason,
    replayed: result.replayed, evidenceId: result.evidenceId }));
} else if (command === 'status' && process.argv.length === 4 && ids.has(process.argv[3])) {
  const db = new DatabaseSync(sqlPath, { readOnly: true });
  try {
    const queue = [process.argv[3]];
    const pending = [...ids].filter(id => readOptional(requestPath(id)));
    const rows = db.prepare('SELECT request_id, source, company, request_text FROM inquiries ORDER BY request_id').all();
    const crm = rows.map(row => row.request_id);
    const verification = Object.create(null), comparisons = Object.create(null);
    let inspector;
    for (const id of queue) {
      const row = rows.find(row => row.request_id === targetId(id));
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
} else throw new Error('Unsupported read or action');
