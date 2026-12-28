// Loaded inside each actual n8n CLI process. Inherited --import in forks and
// worker threads must not run the test a second time or emit new evidence.
import { isMainThread } from 'node:worker_threads';
import { createHash } from 'node:crypto';
import { readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

const query = new URL(import.meta.url).searchParams;
if (isMainThread && process.ppid === Number(query.get('parent'))) {
  const stage = query.get('stage');
  const command = process.argv[2];
  if (!['import','t02','t05','t09b','t09a','t10a','t10b','t11'].includes(stage) ||
      command !== (stage === 'import' ? 'import:workflow' : 'execute')) {
    throw Error('Unexpected CLI stage');
  }
  const pin = JSON.parse(readFileSync(new URL('./pin.json', import.meta.url)));
  const hash = bytes => createHash('sha256').update(bytes).digest('hex');
  const entry = realpathSync(process.argv[1]);
  const buf = readFileSync(join(dirname(dirname(entry)), 'package.json'));
  const { name, version } = JSON.parse(buf);
  const observed = {
    run: pin.run, stage, pid: process.pid, ppid: process.ppid, node: process.versions.node,
    name, version, command, entryHash: hash(readFileSync(entry)), packageHash: hash(buf)
  };
  if (name !== 'n8n' || ['node', 'version', 'entryHash', 'packageHash'].some(k => observed[k] !== pin.n8n[k])) {
    throw Error('CLI runtime pin mismatch');
  }
  const { probe } = await import('./deny.mjs');
  const denial = probe('/trusted/data/pilot-crm.sqlite');
  if (!denial || typeof denial !== 'object' || typeof denial.then === 'function') {
    throw Error('Incomplete direct write check');
  }
  writeFileSync('/client/evidence/cli-' + stage + '.json', JSON.stringify({ ...observed, denial }) + '\n',
    { flag: 'wx', mode: 0o600, flush: true });
}
