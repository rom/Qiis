# Qiis

**Quick IIS checker** — detect Microsoft **IIS**, **classic ASP**, **ASP.NET**
(Framework *and* Core) and the underlying **.NET / Windows** version on web
services, enumerate modules and extensions, and correlate what it finds against
a catalogue of IIS/ASP.NET/HTTP.sys vulnerabilities — including the December
2026 **NemesIIS** chain and the other actively-exploited IIS flaws.

Qiis is a single, dependency-free Go binary with a CLI, a browser GUI, and
machine-readable output (JSON / XML / CSV / SARIF / NDJSON / HTML). It is built
in the spirit of [Qphpscanner](https://github.com/rom/Qphpscanner): evidence-
based, additive, auditable detection.

> ⚠️ **Authorised use only.** Qiis issues ordinary, **read-only** HTTP requests
> (GET/HEAD/OPTIONS) and **never sends exploit payloads**. Vulnerability
> findings are **leads** derived from version correlation and configuration
> exposure — *not* confirmed exploitation. Always verify patch levels against
> the vendor advisory, and only scan systems you are authorised to test.

---

## Highlights

- **Many ways to detect IIS** — `Server` banners, `X-Powered-By`, Windows auth
  (NTLM/Negotiate), the **IIS static-file ETag format**, **canonical IIS custom
  error pages** and the **IIS 7+ detailed-error page**, http.sys error pages, the
  **`charset=us-ascii`** error content type, **Request Filtering** rejection pages
  (double-escape, URL/query too long), the ASP.NET **HttpForbiddenHandler** "page
  not served" response, the ASP.NET **cookieless-session** path behaviour, the
  OPTIONS **`Public`** header and classic IIS **verb set**, the **response
  header wire-order** (IIS emits `Date`/`Server` after the entity headers, often
  with `Date` last, unlike Apache/nginx which send `Date` first) captured over a
  dedicated HTTP/1.1 connection, the **`.aspx`/`.asp` handler-mapping**
  differential (a mapped extension behaves unlike a static file), the
  **`Content-Location`** default-document header, the **`ARRAffinity`** cookie
  (ARR / Azure App Service in front of IIS), default start
  pages/assets, `X-SourceFiles`, WebDAV/FrontPage headers, classic-ASP and
  ASP.NET cookies, `__VIEWSTATE`, Yellow-Screen-of-Death pages, read-only active
  probes of well-known handlers (`*.axd`, `/aspnet_client/`, `default.aspx`, …),
  and an **NTLM type-2 decode** that confirms Windows and pins the exact OS build
  (and can reveal the AD/NetBIOS names). Many of these are **banner-independent**,
  so a stripped or spoofed `Server` header does not hide the server.
- **A principled IIS verdict** — the "is this IIS?" confidence is built from
  *IIS-specific* evidence only (so a cross-platform ASP.NET Core app on Kestrel
  is **not** mislabelled), and every result explains *why* it was judged IIS.
  The verdict is authoritative: a host backed only by circumstantial evidence
  stays in the `possible` band and is reported **not IIS**, which suppresses the
  IIS-specific CVEs for it.
- **Explained conclusions** — the version, OS, ASP.NET and hosted-app lines each
  carry a `why …:` attribution to the evidence behind them, and `-v` prints the
  complete per-service evidence ledger (every signal with its tier, weight,
  source, value and probe); the GUI shows the same ledger in a collapsible block.
- **Version & OS fingerprinting** — maps the IIS version to the Windows
  release; **infers the IIS version from the NTLM-disclosed Windows build** when
  the `Server` banner is stripped; resolves the exact Windows feature update
  (e.g. build `10.0.19045` → Windows 10 22H2, `10.0.20348` → Server 2022) from
  the NTLM OS field; and pins the precise **.NET Framework** release (4.6/4.7/4.8…)
  from the ASP.NET build string on the error page, not just the ambiguous
  `X-AspNet-Version` header. Transport facts narrow it further: a direct
  **HTTP/2** response implies **IIS 10 / Server 2016+**, and a **TLS 1.3**
  handshake implies **Windows Server 2022 / 11+** (Schannel) — both gated to
  non-fronted origins.
- **Module & extension discovery** — ASP.NET (Framework/Core/MVC/AJAX/WebForms),
  WebDAV, ARR, OWIN, Windows Authentication, Forms Authentication, FrontPage,
  directory browsing, exposed `trace.axd` / `elmah.axd`, and more.
- **Front-layer awareness** — identifies CDNs, WAFs, reverse proxies and load
  balancers (Cloudflare, Akamai, Imperva, F5 BIG-IP, NetScaler, …) and flags
  when the origin may be concealed.
- **Hosted-application detection** — identifies IIS-hosted products with heavy
  CVE histories (Microsoft Exchange / OWA / ECP, SharePoint) so their CVEs
  (ProxyLogon, ProxyShell, ProxyNotShell, ToolShell, …) can be correlated.
- **Vulnerability catalogue** — a large built-in, data-driven knowledge base
  (featured 2026 CVEs, classic HTTP.sys / WebDAV / ASP.NET flaws, Exchange and
  SharePoint RCE chains, TLS weaknesses, dangerous HTTP methods, and
  configuration exposures) plus external feeds (`qiis-vuln-feed/1` or OSV).
- **Low false positives** — findings are LEADS, never confirmed exploitation,
  and every match says what it rests on (`match_basis`) with a confidence.
  Framework-only CVEs never match ASP.NET Core; HTTP/2-specific CVEs
  (e.g. Rapid Reset) only match when HTTP/2 was actually negotiated; and behind
  a front layer the unreliable **version-correlation leads are confidence-demoted**
  (down to `unverified`, since the version seen may be the edge's, not the
  origin's) and annotated, rather than silently dropped.
- **Live progress** — a stderr progress line shows addresses scanned vs. total
  with running IIS/ASP.NET/finding counts; toggle with `--no-progress`.
- **Feature toggles** — turn individual aspects of the check on/off
  (`--no-vuln`, `--no-tls-checks`, `--no-app-detect`, `--no-front-layer`,
  `--no-config-probes`, `--no-app-probes`, `--no-behavior-probes`), from the CLI
  or the config file.

### Featured 2026 CVEs

| CVE | What | Qiis detection |
|-----|------|----------------|
| **CVE-2026-142748** (NemesIIS) | Pre-auth RCE in IIS + ASP.NET **Framework** (logic chain), Win Server 2012–2025 | IIS + ASP.NET Framework (not Core) correlation; flagged **critical / KEV** |
| **CVE-2026-105519** | Path-equivalence (CWE-41) access-control bypass in IIS; needs Forms-Auth **and** a deny-anonymous access rule (fixed by the OOB Windows update of 2026-12-10, restart required) | IIS + (Forms Authentication) correlation, scoped to Microsoft's listed OS set (Server 2016+); **high / KEV**, patch-level caveat |
| **CVE-2026-145717** | Public sources attribute this id to **F5 BIG-IP APM** (not IIS) | Flagged only when an **F5 front layer** is seen ahead of the origin, with a provenance caveat |

Background on the NemesIIS chain:
<https://www.slcyber.io/research/nemesiis> ·
<https://www.slcyber.io/research/nemesiis-writeup>

Background on CVE-2026-105519 (path equivalence, out-of-band IIS fix):
<https://www.cyber-defence.io/insights/anatomy-of-an-attack-cve-2026-105519-iis-path-equivalence> ·
<https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519>

---

## Install / build

Requires **Go 1.24+**. Zero third-party dependencies (standard library only).

```bash
git clone https://github.com/rom/Qiis
cd Qiis
make build                      # produces ./bin/qiis
make run ARGS="--mode deep example.com"   # build then run
# or:
go build -o bin/qiis ./cmd/qiis
```

## Quick start

```bash
# Deep mode (read-only active probes) is the default
qiis example.com
```

```bash
# Passive detection only (no active probes)
qiis --mode detect example.com
```

```bash
# Specific ports, HTML report
qiis --ports 80,443,8080 --format html --out report.html example.com
```

```bash
# TLS everywhere, JSON to a file, a /28 of hosts
qiis --tls on --format json --out scan.json 10.0.0.0/28
```

```bash
# Fail CI if any CISA-KEV finding is present
qiis --mode deep --fail-on kev https://intranet.example.com
```

```bash
# Browser GUI + JSON API on http://127.0.0.1:8088/
# In-browser settings for mode (deep by default), behaviour probes and theme
# (Dark, Light, Spring, Autumn, Sky, Garden, Green console, Amber console),
# plus a History tab of prior scans (add --history-file PATH to persist it).
qiis --web --history-file ./qiis-history.json
```

## How detection works

Detection is **evidence-based and additive**. Each matched signal contributes a
weighted `Evidence` record; the confidence is the capped sum (0–100), mapped to
bands: **confirmed ≥ 70**, **likely ≥ 50**, **possible ≥ 25**, else **none**. A
service is reported as IIS at the **likely** band or above, or on any single
confirmed signal, or on a conclusive indicator (an IIS-only product, classic
ASP, or ASP.NET Framework). This verdict is authoritative and gates the
IIS-specific vulnerability correlation, so a host we are not confident is IIS is
never credited with IIS CVEs.

Each finding carries a **match basis** (`version-correlation`, `config`,
`behavior`, `header`, …) and a **confidence** so you can tell a configuration
fact (e.g. an exposed `trace.axd`) from a version-correlation lead (e.g. "this
IIS/ASP.NET build *may* be affected by NemesIIS; confirm the KB").

See [`docs/DESIGN.md`](docs/DESIGN.md) for the architecture and
[`docs/USAGE.md`](docs/USAGE.md) for every flag.

## Output formats

`text` (default, coloured on a TTY), `json`, `xml`, `csv`, `sarif` (2.1.0),
`ndjson`, `html`. `--oA BASE` writes `BASE.{json,xml,csv,sarif,txt,html}` in one
run.

## External vulnerability feeds

Merge your own entries over the built-in catalogue:

```bash
qiis --vuln-feed ./my-feed.json --vuln-feed https://example.com/osv.json example.com
```

The native schema (`qiis-vuln-feed/1`) supports declarative applicability rules
(require IIS/ASP.NET, version ranges, required modules, front-layer match). OSV
records are also accepted and surface as version-correlation leads on IIS
services. See [`docs/vuln-feed.example.json`](docs/vuln-feed.example.json).

## Exit codes

| Code | Meaning |
|------|---------|
| `0`  | success |
| `2`  | usage / configuration / scan error |
| `3`  | a finding met the `--fail-on` threshold |

## License

MIT — see [`LICENSE`](LICENSE).
