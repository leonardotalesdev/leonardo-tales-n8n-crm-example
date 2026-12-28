import http from 'node:http';
import { randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { once } from 'node:events';
const root=fileURLToPath(new URL('./',import.meta.url));
const app=join(root,'app','bridge.mjs');
const ids=['pilot-301','pilot-302'];
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
export async function startScreen(data=join(root,'data')) {
  const key=()=>randomBytes(24).toString('hex');
  let openKey=key();
  const session=key(), csrf=key();
  const env={...process.env,PILOT_DATA:data};
  const cli=(...args)=>execFileSync(process.execPath,[app,...args],{env,encoding:'utf8',timeout:6000});
  const read=(id,kind)=>{
    try{return JSON.parse(readFileSync(join(data,id+'-'+kind+'.json'),'utf8'));}
    catch(e){if(e.code==='ENOENT')return null;throw e;}
  };
  const hidden=(name,value)=>`<input type="hidden" name="${esc(name)}" value="${esc(value)}">`;
  const form=(id,pending=null)=>`<form method="post" action="/decision">${hidden('csrf',csrf)}${hidden('id',id)}
  ${pending ? hidden('requestId',pending.requestId)+hidden('digest',pending.requestDigest)+
    '<button name="action" value="approve">Onayla ve CRM’e yaz</button> <button class="secondary" name="action" value="reject">Reddet</button>'
    : '<button name="action" value="review">İncelemeyi başlat</button>'}</form>`;
  const labels={unavailable:'Okunamadı',unmatched:'İşlemle eşleşen makbuz bulunamadı',uncertain:'Gateway sonucu henüz kapanmadı',
    executed:'Yazım makbuzu var', 'not-confirmed':'Yazım doğrulanmadı'};
  const item=(input,fallback)=>input ? `<p>${esc(input.company)} · ${esc(input.request)}</p>` : `<p>${fallback}</p>`;
  function comparison(card) {
    if(!card) return '';
    const crmLabel={verified:'CRM kaydı doğrulandı',missing:'CRM kaydı bulunamadı',
      unverified:'CRM kaydı doğrulanamadı'}[card.crmEvidence] ?? 'CRM kaydı doğrulanamadı';
    return `<dl><div><dt>CRM kanıtı</dt><dd>${crmLabel}</dd></div><div><dt>Onaylanan talep</dt><dd>${item(card.approved,'Doğrulanamadı')}</dd></div>
      <div><dt>CRM’de görünen</dt><dd>${item(card.observed,'Kayıt bulunamadı')}</dd></div>
      <div><dt>Gateway sonucu</dt><dd>${labels[card.gateway] ?? 'Doğrulanamadı'}</dd></div></dl>`;
  }
  function view() {
    const status=JSON.parse(cli('status'));
    const cards=ids.filter(id=>status.queue.includes(id)).map(id=>{
      const q=read(id,'intake'), p=read(id,'pending'), d=read(id,'decision');
      const elapsed=p&&(!Number.isFinite(Date.parse(p.expiresAt))||Date.now()>=Date.parse(p.expiresAt));
      const expires=p?new Date(p.expiresAt).toLocaleTimeString('tr-TR',{timeZone:'Europe/Istanbul'}):'';
      const checked=status.verification[id];
      const badge=checked==='confirmed'?'CRM’e yazıldı':checked==='needs-review'?'İnsan incelemesi gerekiyor':
        d?.decision==='DENIED'?'Ret kaydedildi':elapsed?'Süresi doldu':p?'Onay bekliyor':'Listede bekliyor';
      return `<article aria-label="${esc(id)}"><header><strong>${esc(q.company)}</strong><span>${esc(badge)}</span></header>
      <p>${esc(q.request)}</p><small>${esc(id)} · CRM’e en fazla bir kayıt</small>
      ${p&&!d&&!elapsed?`<p>Son onay saati: <time>${esc(expires)}</time> (Türkiye)</p>` : ''}
      ${checked==='needs-review'?'<p>İşlemi tekrar başlatmayın.</p>'+comparison(status.comparisons[id]):''}
      ${!d&&!elapsed&&!checked&&!status.crm.includes(id)?form(id,p):''}</article>`;
    }).join('');
    return `<!doctype html><html lang="tr"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
    <title>Başvuru inceleme</title><style>
    *{box-sizing:border-box}body{font:16px/1.5 system-ui;background:#0c101b;color:#f1f4ff;margin:0;padding:24px 16px}
    dl{display:grid;gap:8px;grid-template-columns:repeat(auto-fit,minmax(155px,1fr))}dl div{border:1px solid #334260;padding:8px}dl dt{font-weight:bold}dl dd{margin:4px 0}dl p{margin:0}main{max-width:45rem;margin:0 auto}h1{line-height:1.2;margin:.3em 0}.sub,small{color:#b6c2df}
    article{margin:14px 0;padding:18px;border:1px solid #334260;border-radius:12px;background:#171f32}
    header{display:flex;flex-wrap:wrap;align-items:center;gap:8px;justify-content:space-between}span{color:#acc7ff;font-size:.85rem}
    button{margin:12px 6px 0 0;border:1px solid transparent;border-radius:8px;background:#286afd;color:#fff;padding:.55rem .8rem;font:inherit;cursor:pointer}
    .secondary{border-color:#b4c5ec;background:transparent}p{overflow-wrap:anywhere}</style>
    <main><p class="sub">HAKAN DEMİRCİ · YEREL PİLOT</p><h1>Başvuru inceleme</h1>
    <p>Yalnızca sentetik başvurular. Onay, bu talep için tek CRM yazımına izin verir.</p>
    <p role="status">CRM kayıt sayısı: ${status.crm.length}</p>${cards}</main></html>`;
  }
  const srv=http.createServer({requestTimeout:7000,headersTimeout:5000},async(req,res)=>{
    const origin='http://127.0.0.1:'+srv.address().port;
    function reply(code,body='',more={}) {
      res.writeHead(code,{'cache-control':'no-store','content-type':'text/html; charset=utf-8',
        'referrer-policy':'same-origin','content-security-policy':"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        'x-content-type-options':'nosniff',...more});res.end(body);
    }
    if(req.headers.host!==origin.slice(7))return reply(403,'Bu ekran yalnızca yereldir.');
    try {
      if(req.method==='GET'&&openKey&&req.url==='/open/'+openKey) {
        openKey=null;
        return reply(303,'',{location:'/', 'referrer-policy':'no-referrer', 'set-cookie':'ltoperator='+session+'; HttpOnly; SameSite=Lax; Path=/'});
      }
      if(!String(req.headers.cookie??'').split(';').some(x=>x.trim()==='ltoperator='+session))return reply(403,'Oturum gerekli.');
      if(req.method==='GET'&&req.url==='/')return reply(200,view());
      if(req.method!=='POST'||req.url!=='/decision')return reply(404,'Bulunamadı.');
      if(req.headers.origin!==origin||req.headers['content-type']!=='application/x-www-form-urlencoded')return reply(403,'İstek reddedildi.');
      let bytes=0; const chunks=[];
      for await(const c of req){bytes+=c.length;if(bytes>2048)return reply(413,'İstek çok büyük.');chunks.push(c);}
      const f=new URLSearchParams(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks)));
      const act=f.get('action'), id=f.get('id');
      const fields=act==='review'?['action','csrf','id']:['action','csrf','digest','id','requestId'];
      if(!['review','approve','reject'].includes(act)||JSON.stringify([...f.keys()].sort())!==JSON.stringify(fields)||
         f.get('csrf')!==csrf||!ids.includes(id))return reply(403,'İstek reddedildi.');
      if(act==='review')cli('review',id);
      else {
        const p=read(id,'pending'), queued=read(id,'intake');
        if(!p||!queued||p.operationKey!==id||p.requestId!==f.get('requestId')||p.requestDigest!==f.get('digest')||
           p.amount!==1||p.action!=='crm.inquiry'||!['company','request','requestId','source'].every(k=>p.input?.[k]===queued[k]))
          return reply(409,'Talep değişti. Yeniden incele.');
        cli(act,id,p.requestId,p.requestDigest);
        let result;
        try { result=JSON.parse(cli('resume',id)); }
        catch { return reply(303,'',{location:'/'}); }
        if(act==='approve' && (result.decision!=='EXECUTED'||result.evidenceId!=='sqlite-'+id))
          return reply(303,'',{location:'/'});
        if(act==='reject' && result.reason!=='approval-denied')
          return reply(409,'Ret kaydedildi ancak sonuç doğrulanamadı. Tekrar denemeyin.');
      }
      return reply(303,'',{location:'/'});
    } catch { return reply(409,'İşlem kaydedilemedi. Süre dolmuş veya önceden karar verilmiş olabilir.'); }
  });
  srv.listen(0,'127.0.0.1');await once(srv,'listening');
  const link='http://127.0.0.1:'+srv.address().port+'/open/'+openKey;
  return {srv,link};
}
if(process.argv[1]===fileURLToPath(import.meta.url)) {
  const {srv,link}=await startScreen(process.env.PILOT_DATA);
  console.log('İnceleme ekranı: '+link);
  setTimeout(()=>srv.close(),20*60*1000).unref();
}
