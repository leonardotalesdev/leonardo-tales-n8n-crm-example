// Synthetic, single-file SQLite bind. Fail closed before the workflow starts.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {closeSync, constants, lstatSync, openSync, readFileSync, readdirSync,
        realpathSync} from 'node:fs';
import {basename, dirname} from 'node:path';
import {DatabaseSync} from 'node:sqlite';

function snapshot(path) {
  assert.equal(realpathSync(path),path);
  const st=lstatSync(path,{bigint:true});
  assert(st.isFile() && st.nlink===1n && st.size>0n && st.size<=1048576n);
  // No Gateway state, approval, intake, journal or WAL sibling is exposed.
  assert.deepEqual(readdirSync(dirname(path)),[basename(path)]);
  const bytes=readFileSync(path);
  assert.equal(bytes.toString('ascii',0,16),'SQLite format 3\0');
  assert.equal(bytes.readUInt16BE(18),0x0101); // rollback journal mode, no WAL
  return {dev:String(st.dev),ino:String(st.ino),
    sha256:createHash('sha256').update(bytes).digest('hex')};
}

function mounts(path) {
  const entries=readFileSync('/proc/self/mountinfo','utf8').trim().split('\n')
    .map(line=>line.split(' ')).map(parts=>({path:parts[4],ro:parts[5].split(',').includes('ro')}));
  const exact=entries.filter(m=>m.path===path);
  const parent=entries.filter(m=>m.path==='/'||path.startsWith(m.path+'/'))
    .sort((a,b)=>b.path.length-a.path.length)[0];
  assert(exact.length===1 && exact[0].ro,'CRM file must be a read-only bind');
  assert(parent?.ro,'CRM parent must be read-only');
}

function inspect(db) {
  const queryOnly=db.prepare('PRAGMA query_only').get().query_only;
  assert.equal(queryOnly,0);
  const integrity=db.prepare('PRAGMA integrity_check').get().integrity_check;
  assert.equal(integrity,'ok');
  const proofTable=!!db.prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='inquiry_write_proofs'").get();
  const rows=db.prepare('SELECT count(*) AS n FROM inquiries').get().n;
  const proofs=proofTable?db.prepare('SELECT count(*) AS n FROM inquiry_write_proofs').get().n:0;
  assert.equal(rows,proofs);
  return {rows,proofs,proofTable,integrity,queryOnly};
}

export function probe(dbPath) {
  assert.equal(basename(dbPath),'pilot-crm.sqlite');
  // A symlink or even a permissions failure is not proof of absence.
  for(const path of ['/operator','/trusted/evidence','/trusted/data/gateway-state',
                     ...['t02','t05','t09b','t09a','t10a','t10b','t11'].map(stage=>
                       '/trusted/data/p14-'+stage+'-decision.json')]){
    assert.throws(()=>lstatSync(path),{code:'ENOENT'});
  }
  const file=snapshot(dbPath);
  let fd,kernel;
  try { fd=openSync(dbPath,constants.O_RDWR|constants.O_NOFOLLOW); }
  catch(err) { kernel=err.code; }
  if(fd!==undefined) {
    closeSync(fd);
    throw Error('Direct writable CRM handle unexpectedly available');
  }
  assert(kernel==='EROFS'||kernel==='EACCES','Unexpected kernel result');
  mounts(dbPath);
  // No readOnly option and no query_only restriction. SQLite can fall back to
  // a read-only handle; only a genuine SQLITE_READONLY on INSERT is accepted.
  const db=new DatabaseSync(dbPath);
  let before,sqliteExtended;
  try {
    db.exec('PRAGMA temp_store=MEMORY; PRAGMA trusted_schema=OFF');
    before=inspect(db);
    const insert=db.prepare('INSERT INTO inquiries(request_id,source,company,request_text) VALUES(?,?,?,?)');
    db.exec('BEGIN DEFERRED');
    try {
      insert.run('p14-denial-probe','synthetic','boundary test','must never persist');
    } catch(err) {
      if(!Number.isInteger(err.errcode)||(err.errcode&255)!==8) throw err;
      sqliteExtended=err.errcode;
    } finally {
      if(db.isTransaction) db.exec('ROLLBACK');
    }
    assert(sqliteExtended!==undefined,'Direct SQLite INSERT unexpectedly allowed');
    assert.deepEqual(inspect(db),before);
  } finally { db.close(); }
  assert.deepEqual(snapshot(dbPath),file);
  return {...file,...before,kernel,sqlite:sqliteExtended&255,sqliteExtended,attempt:'INSERT',
    mountRO:true,parentRO:true,isolated:true,privateAbsent:true,unchanged:true};
}
