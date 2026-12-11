package web

// indexHTML is the embedded single-page GUI. It talks to /api/scan.
const indexHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Qiis — IIS / ASP.NET scanner</title>
<style>
:root{--bg:#0f1115;--panel:#171a21;--line:#272b35;--fg:#e6e8ec;--dim:#9aa0ad;--acc:#4da3ff}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif}
header{padding:16px 24px;border-bottom:1px solid var(--line)}
h1{font-size:20px;margin:0;color:var(--acc)}
.sub{color:var(--dim);font-size:13px}
main{max-width:1000px;margin:0 auto;padding:24px}
textarea,input,select{background:#0b0d11;color:var(--fg);border:1px solid var(--line);border-radius:8px;padding:8px 10px;font:inherit}
textarea{width:100%;min-height:90px;resize:vertical}
.row{display:flex;gap:12px;flex-wrap:wrap;align-items:center;margin:12px 0}
.row label{color:var(--dim);font-size:13px}
button{background:var(--acc);color:#04121f;border:0;border-radius:8px;padding:9px 18px;font-weight:700;cursor:pointer}
button:disabled{opacity:.5;cursor:default}
.svc{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px 16px;margin-bottom:14px}
.svc h3{margin:0 0 6px;font-size:15px}
.badge{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;border:1px solid var(--line)}
.ok{color:#58d68d;border-color:#2e6b45}
.kv{color:var(--dim);margin:2px 0}
.kv b{color:var(--fg)}
table{width:100%;border-collapse:collapse;margin-top:8px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top;font-size:13px}
th{color:var(--dim);font-size:11px;text-transform:uppercase}
.sev-critical{color:#ff5c6c;font-weight:700}.sev-high{color:#ff8a5c;font-weight:700}
.sev-medium{color:#ffd166}.sev-low{color:#7ab8ff}.sev-info{color:var(--dim)}
.kev{color:#ff5c6c;border:1px solid #6b2e2e;border-radius:4px;padding:0 5px;font-size:11px;margin-left:6px}
.err{color:#ff8a5c}
.cards{display:flex;gap:10px;flex-wrap:wrap;margin:10px 0 18px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:10px 14px;min-width:90px}
.card .n{font-size:20px;font-weight:700}
.ev{color:var(--dim);font-size:12px;padding-left:12px}
</style>
</head>
<body>
<header>
<h1>Qiis</h1>
<div class="sub">Quick IIS / ASP.NET / .NET detection and vulnerability checker. Authorised use only.</div>
</header>
<main>
<textarea id="targets" placeholder="One target per line:&#10;example.com&#10;https://10.0.0.5:8443&#10;10.0.0.0/28"></textarea>
<div class="row">
  <label>Mode <select id="mode"><option value="detect">detect</option><option value="deep">deep</option></select></label>
  <label>TLS <select id="tls"><option value="auto">auto</option><option value="on">on</option><option value="off">off</option></select></label>
  <label>Ports <input id="ports" size="16" placeholder="80,443,8080"></label>
  <label><input type="checkbox" id="follow"> follow redirects</label>
  <label><input type="checkbox" id="insecure"> skip TLS verify</label>
  <button id="go">Scan</button>
</div>
<div id="status" class="sub"></div>
<div id="out"></div>
</main>
<script>
const $ = s => document.querySelector(s);
function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));}
$('#go').onclick = async () => {
  const btn = $('#go'); btn.disabled = true;
  $('#status').textContent = 'scanning…'; $('#out').innerHTML='';
  try {
    const body = {
      targets: $('#targets').value,
      mode: $('#mode').value, tls: $('#tls').value, ports: $('#ports').value,
      follow: $('#follow').checked, insecure: $('#insecure').checked
    };
    const r = await fetch('api/scan', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)});
    if(!r.ok){ throw new Error(await r.text()); }
    render(await r.json());
    $('#status').textContent='done';
  } catch(e){ $('#status').innerHTML = '<span class="err">'+esc(e.message)+'</span>'; }
  btn.disabled = false;
};
function render(res){
  const s = res.summary||{};
  let h = '<div class="cards">'+card(s.targets_scanned,'targets')+card(s.services_probed,'services')+
    card(s.iis_services,'IIS')+card(s.aspnet_services,'ASP.NET')+card(s.findings,'findings')+
    card(s.kev_findings||0,'CISA KEV')+'</div>';
  for(const host of (res.hosts||[])) for(const svc of (host.services||[])) h += svcHTML(svc);
  $('#out').innerHTML = h;
}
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
  (r.notes||[]).forEach(n=>h+='<div class="kv">⚠ '+esc(n)+'</div>');
  return h + '</div>';
}
</script>
</body>
</html>
`
