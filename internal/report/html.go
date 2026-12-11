package report

import (
	"html/template"
	"io"

	"github.com/rom/qiis/internal/scanner"
)

var htmlTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"sevClass": func(s string) string { return "sev-" + s },
}).Parse(htmlSource))

func writeHTML(w io.Writer, res *scanner.ScanResult) error {
	return htmlTmpl.Execute(w, res)
}

const htmlSource = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Qiis report — {{.Meta.StartedAt.Format "2006-01-02 15:04"}}</title>
<style>
:root{--bg:#0f1115;--panel:#171a21;--line:#272b35;--fg:#e6e8ec;--dim:#9aa0ad;--acc:#4da3ff}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif}
header{padding:20px 24px;border-bottom:1px solid var(--line);display:flex;align-items:baseline;gap:12px;flex-wrap:wrap}
h1{font-size:20px;margin:0;color:var(--acc)}
.muted{color:var(--dim)}
main{max-width:1080px;margin:0 auto;padding:24px}
.cards{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:24px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px 18px;min-width:120px}
.card .n{font-size:24px;font-weight:700}
.svc{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px 18px;margin-bottom:16px}
.svc h2{font-size:16px;margin:0 0 6px}
.badge{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;font-weight:600;border:1px solid var(--line)}
.ok{color:#58d68d;border-color:#2e6b45}
.kv{color:var(--dim);margin:2px 0}
.kv b{color:var(--fg);font-weight:600}
table{width:100%;border-collapse:collapse;margin-top:10px}
th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--dim);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.sev-critical{color:#ff5c6c;font-weight:700}
.sev-high{color:#ff8a5c;font-weight:700}
.sev-medium{color:#ffd166}
.sev-low{color:#7ab8ff}
.sev-info{color:var(--dim)}
.kev{color:#ff5c6c;font-weight:700;font-size:11px;border:1px solid #6b2e2e;border-radius:4px;padding:0 5px;margin-left:6px}
.ev{color:var(--dim);font-size:12px;margin:2px 0 0 0;padding-left:14px}
footer{color:var(--dim);padding:20px 24px;border-top:1px solid var(--line);font-size:12px}
code{background:#0b0d11;border:1px solid var(--line);border-radius:4px;padding:0 5px}
</style>
</head>
<body>
<header>
<h1>Qiis report</h1>
<span class="muted">v{{.Meta.Version}} · {{.Meta.Mode}} mode · {{.Meta.Requests}} requests · {{printf "%.2f" .Meta.DurationSec}}s · {{.Meta.StartedAt.Format "2006-01-02 15:04:05 MST"}}</span>
</header>
<main>
<div class="cards">
  <div class="card"><div class="n">{{.Summary.TargetsScanned}}</div><div class="muted">targets</div></div>
  <div class="card"><div class="n">{{.Summary.ServicesProbed}}</div><div class="muted">services</div></div>
  <div class="card"><div class="n">{{.Summary.IISServices}}</div><div class="muted">IIS</div></div>
  <div class="card"><div class="n">{{.Summary.ASPNetServices}}</div><div class="muted">ASP.NET</div></div>
  <div class="card"><div class="n">{{.Summary.Findings}}</div><div class="muted">findings</div></div>
  <div class="card"><div class="n sev-critical">{{.Summary.KEVFindings}}</div><div class="muted">CISA KEV</div></div>
</div>

{{range .Hosts}}
{{range .Services}}
<div class="svc">
  <h2>{{.Scheme}}://{{.Host}}:{{.Port}}
    {{if and .IIS .IIS.IsIIS}}<span class="badge ok">{{if .IIS.IISVersion}}IIS/{{.IIS.IISVersion}}{{else}}IIS{{end}}</span>{{end}}
  </h2>
  {{if not .Reachable}}<div class="kv">closed/filtered — <code>{{.Error}}</code></div>
  {{else if not .HTTP}}<div class="kv">open, no HTTP — <code>{{.Error}}</code></div>
  {{else if .IIS}}
    <div class="kv"><b>Confidence:</b> {{.IIS.Confidence}} ({{.IIS.Band}}) · <b>HTTP:</b> {{.StatusCode}}{{if .Title}} · <b>Title:</b> {{.Title}}{{end}}</div>
    {{if .IIS.OS}}<div class="kv"><b>OS:</b> {{.IIS.OS}}</div>{{end}}
    {{if .IIS.ASPNet}}<div class="kv"><b>ASP.NET:</b> {{.IIS.ASPNetKind}}{{if .IIS.ASPNetVer}} {{.IIS.ASPNetVer}}{{end}}{{if .IIS.DotNetVer}} — {{.IIS.DotNetVer}}{{end}}</div>{{end}}
    {{if .IIS.FrontLayer}}<div class="kv"><b>Front layer:</b> {{.IIS.FrontLayer}}</div>{{end}}
    {{if .IIS.Methods}}<div class="kv"><b>Methods:</b> {{range .IIS.Methods}}{{.}} {{end}}</div>{{end}}
    {{if .IIS.Modules}}<div class="kv"><b>Modules:</b> {{range $i,$m := .IIS.Modules}}{{if $i}}, {{end}}{{$m.Name}}{{if $m.Version}} {{$m.Version}}{{end}}{{end}}</div>{{end}}
    {{if .IIS.Vulns}}
    <table>
      <tr><th>Severity</th><th>ID</th><th>CVSS</th><th>Finding</th><th>Basis</th></tr>
      {{range .IIS.Vulns}}
      <tr>
        <td class="{{sevClass .Severity}}">{{.Severity}}</td>
        <td>{{.ID}}{{if .KEV}}<span class="kev">KEV</span>{{end}}</td>
        <td>{{if .CVSS}}{{printf "%.1f" .CVSS}}{{end}}</td>
        <td>{{.Title}}
          {{range .Evidence}}<div class="ev">· {{.}}</div>{{end}}
          {{if .Notes}}<div class="ev">⚠ {{.Notes}}</div>{{end}}
        </td>
        <td class="muted">{{.Confidence}}<br>{{.MatchBasis}}</td>
      </tr>
      {{end}}
    </table>
    {{end}}
    {{range .IIS.Notes}}<div class="kv">⚠ {{.}}</div>{{end}}
  {{end}}
</div>
{{end}}
{{end}}
</main>
<footer>
Generated by Qiis. Findings are leads based on version correlation and configuration exposure, not confirmed exploitation. Verify patch levels against vendor advisories before acting.
</footer>
</body>
</html>
`
