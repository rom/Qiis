package web

// indexHTML is the embedded single-page GUI. It talks to /api/scan.
const indexHTML = `<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Qiis — IIS / ASP.NET scanner</title>
<style>
/* ---- Theme palettes ------------------------------------------------- */
:root,[data-theme=dark]{
  --bg:#0f1115;--panel:#171a21;--line:#272b35;--fg:#e6e8ec;--dim:#9aa0ad;
  --acc:#4da3ff;--accfg:#04121f;--input:#0b0d11;--ok:#58d68d;--okline:#2e6b45;
  --crit:#ff5c6c;--high:#ff8a5c;--med:#ffd166;--low:#7ab8ff;--info:#9aa0ad;
  --kev:#ff5c6c;--kevline:#6b2e2e;--mono:0}
[data-theme=light]{
  --bg:#f6f7f9;--panel:#ffffff;--line:#dfe3ea;--fg:#1b1f27;--dim:#5b6472;
  --acc:#0b6bcb;--accfg:#ffffff;--input:#ffffff;--ok:#1a7f4b;--okline:#9bd8b4;
  --crit:#c0273a;--high:#b5560f;--med:#8a6d00;--low:#1565c0;--info:#5b6472;
  --kev:#c0273a;--kevline:#e3a7ad;--mono:0}
[data-theme=spring]{
  --bg:#f3faf0;--panel:#ffffff;--line:#d7e9cf;--fg:#24341f;--dim:#5e7257;
  --acc:#e86aa0;--accfg:#ffffff;--input:#ffffff;--ok:#3a9d4e;--okline:#a9dcae;
  --crit:#d6336c;--high:#e8590c;--med:#b08900;--low:#2f9e44;--info:#5e7257;
  --kev:#d6336c;--kevline:#f0b3c8;--mono:0}
[data-theme=autumn]{
  --bg:#fbf3ea;--panel:#fffaf4;--line:#e8d4bf;--fg:#3a2718;--dim:#7a5c43;
  --acc:#c1440e;--accfg:#fff6ef;--input:#fffaf4;--ok:#6f7a1a;--okline:#d8c58f;
  --crit:#9e2a0e;--high:#c1440e;--med:#a9731b;--low:#8a5a2b;--info:#7a5c43;
  --kev:#9e2a0e;--kevline:#d8a98f;--mono:0}
[data-theme=sky]{
  --bg:#eef6fd;--panel:#ffffff;--line:#cfe2f3;--fg:#16283a;--dim:#51708c;
  --acc:#1e88e5;--accfg:#ffffff;--input:#ffffff;--ok:#1b8a7a;--okline:#a9d6e5;
  --crit:#d63a4f;--high:#e06c0e;--med:#b58a00;--low:#1e88e5;--info:#51708c;
  --kev:#d63a4f;--kevline:#e3a7ad;--mono:0}
[data-theme=garden]{
  --bg:#10201a;--panel:#16302a;--line:#244a3e;--fg:#e4f0e8;--dim:#8fb3a2;
  --acc:#6fcf97;--accfg:#04120b;--input:#0c1b15;--ok:#9be09b;--okline:#2e6b45;
  --crit:#ff6b7a;--high:#ffa15c;--med:#ffd166;--low:#87d6b0;--info:#8fb3a2;
  --kev:#ff6b7a;--kevline:#6b2e2e;--mono:0}
[data-theme=green]{
  --bg:#020a04;--panel:#05160a;--line:#0d3d1a;--fg:#33ff66;--dim:#1f9a40;
  --acc:#66ff99;--accfg:#012006;--input:#020f05;--ok:#66ff99;--okline:#0d3d1a;
  --crit:#d6ffe0;--high:#8dffb0;--med:#5ef08a;--low:#39c46a;--info:#1f9a40;
  --kev:#d6ffe0;--kevline:#0d3d1a;--mono:1}
[data-theme=amber]{
  --bg:#0a0600;--panel:#140d02;--line:#3d2a0d;--fg:#ffb000;--dim:#a66f00;
  --acc:#ffcf5c;--accfg:#1a0f00;--input:#0f0a02;--ok:#ffcf5c;--okline:#3d2a0d;
  --crit:#ffe3a0;--high:#ffc24d;--med:#e0a020;--low:#b57d12;--info:#a66f00;
  --kev:#ffe3a0;--kevline:#3d2a0d;--mono:1}
/* ---- Layout --------------------------------------------------------- */
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;transition:background .2s,color .2s}
[data-theme=green] body,[data-theme=amber] body{font-family:"SF Mono",SFMono-Regular,ui-monospace,Menlo,Consolas,"Liberation Mono",monospace}
header{padding:16px 24px;border-bottom:1px solid var(--line);display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap}
h1{font-size:20px;margin:0;color:var(--acc)}
.sub{color:var(--dim);font-size:13px}
main{max-width:1000px;margin:0 auto;padding:24px}
textarea,input,select{background:var(--input);color:var(--fg);border:1px solid var(--line);border-radius:8px;padding:8px 10px;font:inherit}
textarea{width:100%;min-height:90px;resize:vertical}
.row{display:flex;gap:12px;flex-wrap:wrap;align-items:center;margin:12px 0}
.row label{color:var(--dim);font-size:13px}
button{background:var(--acc);color:var(--accfg);border:0;border-radius:8px;padding:9px 18px;font-weight:700;cursor:pointer}
button:disabled{opacity:.5;cursor:default}
.svc{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px 16px;margin-bottom:14px}
.svc h3{margin:0 0 6px;font-size:15px}
.badge{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;border:1px solid var(--line)}
.ok{color:var(--ok);border-color:var(--okline)}
.kv{color:var(--dim);margin:2px 0}
.kv b{color:var(--fg)}
table{width:100%;border-collapse:collapse;margin-top:8px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top;font-size:13px}
th{color:var(--dim);font-size:11px;text-transform:uppercase}
.sev-critical{color:var(--crit);font-weight:700}.sev-high{color:var(--high);font-weight:700}
.sev-medium{color:var(--med)}.sev-low{color:var(--low)}.sev-info{color:var(--info)}
.kev{color:var(--kev);border:1px solid var(--kevline);border-radius:4px;padding:0 5px;font-size:11px;margin-left:6px}
.err{color:var(--high)}
.cards{display:flex;gap:10px;flex-wrap:wrap;margin:10px 0 18px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:10px 14px;min-width:90px}
.card .n{font-size:20px;font-weight:700}
.ev{color:var(--dim);font-size:12px;padding-left:12px}
.eviden{margin:6px 0;font-size:12px}
.eviden summary{color:var(--dim);cursor:pointer;font-weight:600}
.eviden .ev{padding:4px 0 4px 12px;border-left:1px solid var(--line);margin:4px 0}
.etier{color:var(--acc)}
.emeta{color:var(--dim);opacity:.8;padding-left:12px}
.tabs{display:flex;gap:4px;border-bottom:1px solid var(--line);margin-bottom:16px}
.tab{background:transparent;color:var(--dim);border:1px solid var(--line);border-bottom:0;border-radius:8px 8px 0 0;padding:8px 16px;font-weight:600;cursor:pointer}
.tab.active{background:var(--panel);color:var(--acc)}
[hidden]{display:none}
.hist-row{display:flex;align-items:center;gap:12px;flex-wrap:wrap;background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:10px 14px;margin-bottom:8px;cursor:pointer}
.hist-row:hover{border-color:var(--acc)}
.hist-row .when{color:var(--fg);font-weight:600;min-width:150px}
.hist-row .tgts{color:var(--dim);flex:1;min-width:140px;word-break:break-all}
.pill{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;border:1px solid var(--line);color:var(--dim)}
.pill.hit{color:var(--ok);border-color:var(--okline)}
.toolbar{display:flex;gap:10px;align-items:center;margin-bottom:12px}
</style>
</head>
<body>
<header>
<div>
<h1>Qiis</h1>
<div class="sub">Quick IIS / ASP.NET / .NET detection and vulnerability checker. Authorised use only.</div>
</div>
<label class="sub">Theme
<select id="theme">
  <option value="dark">Dark</option>
  <option value="light">Light</option>
  <option value="spring">Spring</option>
  <option value="autumn">Autumn</option>
  <option value="sky">Sky</option>
  <option value="garden">Garden</option>
  <option value="green">Green console</option>
  <option value="amber">Amber console</option>
</select>
</label>
</header>
<main>
<div class="tabs">
  <button class="tab active" id="tab-scan" data-pane="scan">Scan</button>
  <button class="tab" id="tab-history" data-pane="history">History</button>
</div>

<div id="pane-scan">
<textarea id="targets" placeholder="One target per line:&#10;example.com&#10;https://10.0.0.5:8443&#10;10.0.0.0/28"></textarea>
<div class="row">
  <label>Mode <select id="mode"><option value="deep">deep (active probes)</option><option value="detect">detect (passive)</option></select></label>
  <label>TLS <select id="tls"><option value="auto">auto</option><option value="on">on</option><option value="off">off</option></select></label>
  <label>Ports <input id="ports" size="16" placeholder="80,443,8080"></label>
  <label><input type="checkbox" id="follow"> follow redirects</label>
  <label><input type="checkbox" id="insecure"> skip TLS verify</label>
</div>
<div class="row">
  <label><input type="checkbox" id="behavior" checked> behaviour probes</label>
  <label><input type="checkbox" id="vulns" checked> vulnerability checks</label>
  <label><input type="checkbox" id="appdetect" checked> app detection</label>
  <button id="go">Scan</button>
</div>
<div id="status" class="sub"></div>
<div id="out"></div>
</div>

<div id="pane-history" hidden>
  <div class="toolbar">
    <button id="hist-refresh">Refresh</button>
    <button id="hist-clear">Clear history</button>
    <span id="hist-status" class="sub"></span>
  </div>
  <div id="hist-list"></div>
  <div id="hist-detail"></div>
</div>
</main>
<script>
const $ = s => document.querySelector(s);
function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));}
// ---- Theme handling (persisted) ----
const THEMES=['dark','light','spring','autumn','sky','garden','green','amber'];
function applyTheme(t){
  if(!THEMES.includes(t)) t='dark';
  document.documentElement.setAttribute('data-theme',t);
  $('#theme').value=t;
  try{localStorage.setItem('qiis-theme',t);}catch(e){}
}
$('#theme').onchange=e=>applyTheme(e.target.value);
(function(){let t='dark';try{t=localStorage.getItem('qiis-theme')||'dark';}catch(e){}applyTheme(t);})();
// ---- Mode/behaviour preferences (persisted) ----
function savePrefs(){try{localStorage.setItem('qiis-prefs',JSON.stringify({
  mode:$('#mode').value,behavior:$('#behavior').checked,vulns:$('#vulns').checked,appdetect:$('#appdetect').checked
}));}catch(e){}}
(function(){try{const p=JSON.parse(localStorage.getItem('qiis-prefs')||'{}');
  if(p.mode)$('#mode').value=p.mode;
  if(p.behavior===false)$('#behavior').checked=false;
  if(p.vulns===false)$('#vulns').checked=false;
  if(p.appdetect===false)$('#appdetect').checked=false;
}catch(e){}})();
['#mode','#behavior','#vulns','#appdetect'].forEach(s=>$(s).addEventListener('change',savePrefs));
$('#go').onclick = async () => {
  const btn = $('#go'); btn.disabled = true;
  $('#status').textContent = 'scanning…'; $('#out').innerHTML='';
  try {
    const body = {
      targets: $('#targets').value,
      mode: $('#mode').value, tls: $('#tls').value, ports: $('#ports').value,
      follow: $('#follow').checked, insecure: $('#insecure').checked,
      behavior: $('#behavior').checked, vulns: $('#vulns').checked, app_detect: $('#appdetect').checked
    };
    const r = await fetch('api/scan', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)});
    if(!r.ok){ throw new Error(await r.text()); }
    renderInto(await r.json(), '#out');
    $('#status').textContent='done';
    histLoaded=false; // a new scan was recorded server-side
  } catch(e){ $('#status').innerHTML = '<span class="err">'+esc(e.message)+'</span>'; }
  btn.disabled = false;
};
function renderInto(res, elId){
  const s = res.summary||{};
  let h = '<div class="cards">'+card(s.targets_scanned,'targets')+card(s.services_probed,'services')+
    card(s.iis_services,'IIS')+card(s.aspnet_services,'ASP.NET')+card(s.findings,'findings')+
    card(s.kev_findings||0,'CISA KEV')+'</div>';
  for(const host of (res.hosts||[])) for(const svc of (host.services||[])) h += svcHTML(svc);
  $(elId).innerHTML = h;
}
// ---- Tabs ----
let histLoaded=false;
document.querySelectorAll('.tab').forEach(t=>t.onclick=()=>{
  document.querySelectorAll('.tab').forEach(x=>x.classList.remove('active'));
  t.classList.add('active');
  const pane=t.dataset.pane;
  $('#pane-scan').hidden = pane!=='scan';
  $('#pane-history').hidden = pane!=='history';
  if(pane==='history' && !histLoaded) loadHistory();
});
// ---- History ----
function fmtTime(iso){ try{return new Date(iso).toLocaleString();}catch(e){return iso;} }
async function loadHistory(){
  $('#hist-status').textContent='loading…'; $('#hist-detail').innerHTML='';
  try{
    const r = await fetch('api/history'); if(!r.ok) throw new Error(await r.text());
    const list = await r.json(); histLoaded=true;
    if(!list || !list.length){ $('#hist-list').innerHTML='<div class="sub">No scans yet. Run a scan from the Scan tab.</div>'; $('#hist-status').textContent=''; return; }
    let h='';
    for(const e of list){
      const s=e.summary||{};
      const tg=(e.targets||[]).join(', ');
      h+='<div class="hist-row" data-id="'+esc(e.id)+'">'+
        '<span class="when">'+esc(fmtTime(e.at))+'</span>'+
        '<span class="tgts">'+esc(tg)+'</span>'+
        '<span class="pill">'+esc(e.mode||'')+'</span>'+
        '<span class="pill'+(s.iis_services?' hit':'')+'">IIS '+esc(s.iis_services||0)+'</span>'+
        '<span class="pill">'+esc(s.findings||0)+' findings</span>'+
        (s.kev_findings?'<span class="pill hit">KEV '+esc(s.kev_findings)+'</span>':'')+
        '</div>';
    }
    $('#hist-list').innerHTML=h;
    document.querySelectorAll('.hist-row').forEach(row=>row.onclick=()=>viewHistory(row.dataset.id));
    $('#hist-status').textContent=list.length+' scan(s)';
  }catch(e){ $('#hist-status').innerHTML='<span class="err">'+esc(e.message)+'</span>'; }
}
async function viewHistory(id){
  $('#hist-status').textContent='loading scan…';
  try{
    const r = await fetch('api/history/item?id='+encodeURIComponent(id)); if(!r.ok) throw new Error(await r.text());
    renderInto(await r.json(), '#hist-detail');
    $('#hist-status').textContent='';
    $('#hist-detail').scrollIntoView({behavior:'smooth',block:'start'});
  }catch(e){ $('#hist-status').innerHTML='<span class="err">'+esc(e.message)+'</span>'; }
}
$('#hist-refresh').onclick=loadHistory;
$('#hist-clear').onclick=async()=>{
  if(!confirm('Clear all stored scan history?')) return;
  try{ await fetch('api/history/clear',{method:'POST'}); $('#hist-detail').innerHTML=''; loadHistory(); }
  catch(e){ $('#hist-status').innerHTML='<span class="err">'+esc(e.message)+'</span>'; }
};
function card(n,l){return '<div class="card"><div class="n">'+esc(n||0)+'</div><div class="sub">'+esc(l)+'</div></div>';}
function svcHTML(svc){
  const r = svc.iis||{};
  let b = r.is_iis ? '<span class="badge ok">'+(r.iis_version?('IIS/'+esc(r.iis_version)):'IIS')+'</span>' : '';
  let h = '<div class="svc"><h3>'+esc(svc.scheme)+'://'+esc(svc.host)+':'+esc(svc.port)+' '+b+'</h3>';
  if(!svc.reachable){ h+='<div class="kv">closed/filtered — '+esc(svc.error)+'</div></div>'; return h; }
  if(!svc.http_responded){ h+='<div class="kv">open, no HTTP — '+esc(svc.error)+'</div></div>'; return h; }
  h += '<div class="kv"><b>Confidence:</b> '+esc(r.confidence)+' ('+esc(r.band)+') · <b>Status:</b> '+esc(svc.status_code)+'</div>';
  if(r.os) h += '<div class="kv"><b>OS:</b> '+esc(r.os)+'</div>';
  if(r.aspnet) h += '<div class="kv"><b>ASP.NET:</b> '+esc(r.aspnet_kind||'')+' '+esc(r.aspnet_version||'')+(r.dotnet_version?(' — '+esc(r.dotnet_version)):'')+'</div>';
  if(r.iis_evidence&&r.iis_evidence.length) h += '<div class="kv"><b>Why IIS:</b> '+r.iis_evidence.map(esc).join('; ')+'</div>';
  if(r.front_layer) h += '<div class="kv"><b>Front:</b> '+esc(r.front_layer)+'</div>';
  if(r.modules&&r.modules.length) h += '<div class="kv"><b>Modules:</b> '+r.modules.map(m=>esc(m.name)).join(', ')+'</div>';
  if(r.vulnerabilities&&r.vulnerabilities.length){
    h += '<table><tr><th>Sev</th><th>ID</th><th>CVSS</th><th>Finding</th><th>Basis</th></tr>';
    for(const f of r.vulnerabilities){
      h += '<tr><td class="sev-'+esc(f.severity)+'">'+esc(f.severity)+'</td><td>'+esc(f.id)+
        (f.cisa_kev?'<span class="kev">KEV</span>':'')+'</td><td>'+(f.cvss?esc(f.cvss):'')+'</td><td>'+esc(f.title)+
        (f.evidence?f.evidence.map(e=>'<div class="ev">· '+esc(e)+'</div>').join(''):'')+
        (f.notes?'<div class="ev">⚠ '+esc(f.notes)+'</div>':'')+
        '</td><td class="kv">'+esc(f.confidence)+'<br>'+esc(f.match_basis)+'</td></tr>';
    }
    h += '</table>';
  }
  if(r.evidence&&r.evidence.length){
    h += '<details class="eviden"><summary>Evidence ('+r.evidence.length+' signals)</summary>';
    for(const e of r.evidence){
      let loc = esc(e.source||'');
      if(e.where) loc += '/'+esc(e.where);
      h += '<div class="ev"><span class="etier">['+esc(e.tier)+' w'+esc(e.weight)+']</span> '+esc(e.detail)+
        '<div class="emeta">'+loc+(e.data?('  =  '+esc(e.data)):'')+(e.probe?('  @ '+esc(e.probe)):'')+'</div></div>';
    }
    h += '</details>';
  }
  (r.notes||[]).forEach(n=>h+='<div class="kv">⚠ '+esc(n)+'</div>');
  return h + '</div>';
}
</script>
</body>
</html>
`
