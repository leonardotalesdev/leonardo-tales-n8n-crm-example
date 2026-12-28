import { DatabaseSync } from 'node:sqlite';
import { realpathSync } from 'node:fs';

// Observe all node:sqlite calls in every bridge process, including attempts
// that fail or roll back. Never record SQL parameters, error text or CRM values.
export function observeSql(expected, record, hash) {
  const connections = new WeakMap(), statements = new WeakMap();
  let serial=0;
  function describe(db,sql) {
    if (!connections.has(db)) {
      if (typeof db.location !== 'function' || realpathSync(db.location()) !== realpathSync(expected))
        throw Error('Unexpected CRM database location');
      connections.set(db,++serial);
    }
    const norm=sql.trim().replace(/\s+/g,' ').toUpperCase();
    const kind=norm==='BEGIN IMMEDIATE'?'begin':norm==='COMMIT'?'commit':
      norm.startsWith('CREATE TABLE IF NOT EXISTS INQUIRY_WRITE_PROOFS ')?'schema':
      norm.startsWith('INSERT INTO INQUIRIES ')?'inquiry':
      norm.startsWith('INSERT INTO INQUIRY_WRITE_PROOFS ')?'proof':
      norm.startsWith('SELECT ')?'select':'other';
    return {db,info:{connection:connections.get(db),sqlHash:hash(sql),kind}};
  }
  function observe({db,info}, method, call) {
    if (typeof db.isTransaction!=='boolean') throw Error('Transaction state unavailable');
    const fields={...info,method};
    record('sql-start',{...fields,transaction:db.isTransaction});
    let result;
    try { result=call(); }
    catch (err) {
      record('sql-error',{...fields,transaction:db.isTransaction});
      throw err;
    }
    record('sql-return',{...fields,transaction:db.isTransaction,
      ...(method==='run'?{changes:Number(result.changes)}:{})});
    return result;
  }
  const proto=DatabaseSync.prototype;
  const exec=proto.exec, prepare=proto.prepare;
  proto.exec=function(sql,...rest) {
    return observe(describe(this,sql),'exec',()=>exec.call(this,sql,...rest));
  };
  let methodsReady=false;
  proto.prepare=function(sql,...rest) {
    const desc=describe(this,sql);
    const stmt=observe(desc,'prepare',()=>prepare.call(this,sql,...rest));
    statements.set(stmt,desc);
    if (!methodsReady) {
      const st=Object.getPrototypeOf(stmt);
      for (const name of ['run','get','all','iterate']) {
        const original=st[name];
        st[name]=function(...args) {
          const d=statements.get(this);
          if (!d) throw Error('Unknown statement');
          return observe(d,name,()=>original.apply(this,args));
        };
      }
      methodsReady=true;
    }
    return stmt;
  };
}
