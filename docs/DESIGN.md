# Qiis design

Qiis is a dependency-free Go tool (standard library only, Go 1.24+) that detects
Microsoft IIS / classic ASP / ASP.NET / .NET on web services and correlates the
result against a vulnerability catalogue. It follows the same philosophy as
Qphpscanner: evidence-based, additive, auditable detection, with one document
model feeding every output format.

## Package layout

```
cmd/qiis            CLI: flag parsing, config merge, feed loading, output, web mode
internal/version    build metadata and User-Agent
internal/target     target parsing/expansion (URL, host:port, IP, CIDR, range, wildcard)
internal/portspec   port-spec parsing ("80,443,8000-8100", named sets)
internal/probe      the HTTP(S) client framework: bounded, redirect-aware,
                    TLS capture, retries, a Recorder hook, and TCP connect checks
internal/webserver  front-layer detection (CDN / WAF / reverse proxy / load balancer)
internal/iis        the core: IIS/ASP.NET/.NET detection, fingerprinting,
                    module discovery, deep probes, and vulnerability correlation
internal/scanner    orchestration: worker pool, rate limiting, per-host gating,
                    aggregation into a ScanResult
internal/report     text / json / xml / csv / sarif / ndjson / html renderers
internal/config     small YAML-subset config parser (CLI parity)
internal/web        embedded single-page GUI plus JSON API
```

Dependencies flow one way: `iis` imports `probe` and `webserver`; `scanner`
imports `iis`, `probe`, `target`, `portspec`; `report` and `web` import
`scanner`; `cmd` wires everything together.

## Pipeline

```
targets ──target.Parse──▶ endpoints ──(× ports)──▶ jobs
  job ──probe.Connect──▶ (open?) ──client.Get(root)──▶ root response
      ──iis.Analyze / iis.AnalyzeDeep──▶ Result
  Results ──aggregate by host──▶ ScanResult ──report.Write──▶ output
```

A bounded worker pool (`--concurrency`) runs per-service work. A global token
bucket (`--rate`) and an optional per-host gate (`--per-host-concurrency`) keep
scans polite; `--jitter` adds a random pre-request delay. Redirects are followed
manually so every hop's headers and cookies become evidence.

## Detection model

Detection is evidence-based and additive. Each matched signal adds a weighted
`Evidence` record (signal id, source, where, data, snippet, tier, weight,
probe). Confidence is the capped sum of weights (0–100):

| Band | Score |
|------|-------|
| confirmed | ≥ 70 |
| likely | ≥ 50 |
| possible | ≥ 25 |
| none | < 25 |

The IIS verdict uses an **IIS-specific** score: only evidence that is
distinctive of IIS/Windows contributes (see `iisSignalWeight`). Generic or
cross-platform signals — Kestrel, `.AspNetCore.*` cookies, front-layer products
— contribute nothing, so an ASP.NET Core service on Kestrel/Linux is not
mislabelled as IIS. ASP.NET *Framework* signals contribute modestly because the
Framework only runs on Windows/IIS. A service is reported as IIS at IIS-score
≥ 50, or when any single confirming signal (weight ≥ 60, e.g. a
`Microsoft-IIS/x.y` banner, a canonical IIS error page, or a decoded NTLM
type-2) is present. Beyond the score, three indicators establish IIS on their
own because the technology only ever runs there, and they raise confidence to at
least "likely" so the verdict and the reported number agree: an IIS-hosted
product (Exchange, SharePoint, Outlook Web App), classic ASP, and ASP.NET
Framework. The verdict is **authoritative** — it is computed once in `finalize`
from the band and these indicators, and is deliberately *not* left set by the
weaker per-signal analyzers. So a server whose only evidence is circumstantial
(an IIS-shaped ETag, the header wire-order, a `Public` OPTIONS header) lands in
the `possible` band and is reported as **not IIS**, which in turn means the
IIS-specific vulnerability correlation does not fire against it. This keeps
false positives low: no IIS CVE is attributed to a host we are not actually
confident is IIS. (ASP.NET- and app-specific findings remain tied to their own
detection, since ASP.NET Framework and Exchange/SharePoint are themselves
conclusive IIS evidence.)

Each result's `iis_evidence` (`why IIS:` in text output) lists the
IIS-supporting signals, strongest first. The text report also attributes every
*other* conclusion to its evidence with a `└ why …:` line under the verdict,
OS, ASP.NET and hosted-app lines (`Result.WhyFor(kind)` filters the evidence
ledger by the signals that can support each conclusion). Verbose output (`-v`)
appends the full per-service evidence ledger — every signal with its tier,
weight, source, location, extracted value and originating probe — and the GUI
shows the same ledger in a collapsible "Evidence" block. The complete ledger is
always present in the JSON/structured formats.

Banner-independent IIS signals (useful when the `Server` header is stripped or
spoofed): the IIS static-file **ETag** format (`"<hex>:<hex>"`), the canonical
IIS **custom error page**, the IIS 7+ **detailed error page**, the http.sys
error/bad-request pages, the **`charset=us-ascii`** content type that the
http.sys/IIS error stack emits (nginx/Apache/Kestrel use other charsets), the
**Request Filtering** rejection pages (`404.5`–`404.18`, double-escape, URL/query
too long), the ASP.NET **HttpForbiddenHandler** "this type of page is not served"
response, the ASP.NET **cookieless-session** path behaviour (`/(S(token))/` is
stripped and served where a control path 404s), the IIS **`Public`** OPTIONS
header and classic static-file **verb set**, Windows auth offers, and an
**NTLM type-2 decode**. The
NTLM probe (deep mode) sends a standard, credential-free NTLM type-1 to
endpoints that may use Windows Integrated Authentication; if the server replies
with a type-2 CHALLENGE, Qiis decodes the NetBIOS/DNS names and the OS version
field, yielding a precise Windows build (e.g. `10.0.17763` → Windows Server
2019) that overrides the ambiguous IIS-version→OS guess.

### Signal sources

- **Headers** — `Server` (IIS version, Kestrel, Microsoft-HTTPAPI), `X-Powered-By`
  (ASP.NET, ARR, OWIN), `X-AspNet-Version`, `X-AspNetMvc-Version`,
  `X-SourceFiles`, `MS-Author-Via`/`DAV`, `WWW-Authenticate` (NTLM/Negotiate),
  `Content-Location` (IIS default document), and the `charset=us-ascii` error
  content type (http.sys).
- **Cookies** — `ASP.NET_SessionId`, `.ASPXAUTH`, `.ASPXANONYMOUS`,
  `__RequestVerificationToken`, `.AspNetCore.*`, `ASPSESSIONID*` (classic ASP).
- **Body / error pages** — `__VIEWSTATE`/`__EVENTVALIDATION`, the ASP.NET
  "Server Error in Application" Yellow Screen of Death (with .NET/ASP.NET
  versions), IIS default page titles and assets, http.sys error layouts.
- **Behaviour (deep mode)** — `OPTIONS`/`Allow` (and WebDAV methods, the `Public`
  header and the classic IIS verb set), a guaranteed-404 error-page harvest, the
  cookieless-session path test (`/(S(token))/` vs a control directory), a
  double-escape (`%252e`) and `/bin/` probe, over-long URL/query probes that trip
  Request Filtering, a `.aspx`/`.asp` handler-mapping differential (a mapped
  extension behaves unlike an unmapped one), a **header wire-order** fingerprint
  (see below), and read-only probes of `iisstart.htm`, `welcome.png`,
  `/aspnet_client/`, `trace.axd`, `elmah.axd`, `WebResource.axd`,
  `ScriptResource.axd`, `default.aspx`, `_vti_bin`. All probes are read-only
  GET/HEAD/OPTIONS; none sends an exploit payload. Toggle with
  `--no-behavior-probes`.
- **TLS** — certificate subject/issuer/validity captured by the probe client.

#### Header wire-order fingerprint

The order in which a server lists its response header fields is a strong,
banner-independent fingerprint. IIS emits the `Date` and `Server` general
headers *after* the entity headers (`Content-Type`/`Last-Modified`/`ETag`),
frequently with `Date` **last**, whereas Apache and nginx put `Date` **first**
and `Server` near the top. `analyzeHeaderOrder` emits the `iis-header-order`
signal when `Date` is last, or when `Server` follows an entity header and `Date`
follows `Server`; it never matches when `Date` is first (the Apache/nginx shape).

Go's `http.Transport` stores headers in a map, which discards order, and HTTP/2
(HPACK) lowercases and reorders header names, so the order is captured by a
dedicated probe (`probe.HeaderOrder`): it opens its own connection, offers only
`http/1.1` via ALPN, writes an ordinary HTTP/1.1 `GET`, and reads the raw header
block itself. It is one extra read-only request, runs in deep mode with the
behaviour probes, and is skipped when a proxy is configured (a proxy owns the
header order).

### Fingerprinting

- **IIS → Windows**: 6.0→2003, 7.0→2008/Vista, 7.5→2008 R2/7, 8.0→2012/8,
  8.5→2012 R2/8.1, 10.0→2016/2019/2022/2025 or Win 10/11 (ambiguous; candidates
  listed).
- **Windows build → IIS** (reverse, when the banner is stripped): a decoded NTLM
  OS build pins the IIS version (`iisForWindows`), since each Windows release
  ships exactly one IIS major.minor. The banner and the NTLM-implied version are
  cross-checked, and a mismatch is flagged as a possible spoof.
- **NTLM build → Windows release**: the type-2 OS version field is resolved to
  the exact feature update (`10.0.19045`→Win 10 22H2, `10.0.20348`→Server 2022,
  `10.0.26100`→Server 2025 / Win 11 24H2, …) and overrides the ambiguous
  IIS→Windows guess.
- **ASP.NET → .NET**: `1.1.4322`→1.1, `2.0.50727`→2.0/3.0/3.5, `4.0.30319`→4.x
  from the `X-AspNet-Version` header (all 4.x report the same string). The
  precise ASP.NET servicing build disclosed on the error page
  (`ASP.NET Version:4.8.4515.0`) is mapped to the exact Framework release
  (`preciseDotNetForASPNetBuild`: 4.6/4.6.1/4.6.2/4.7/4.7.1/4.7.2/4.8/4.8.1).
- **Transport → version/OS** (`inferVersionFromTransport`, only for a confirmed
  IIS that is *not* behind a front layer): a direct **HTTP/2** response implies
  IIS 10.0 / Windows Server 2016+ (HTTP/2 shipped in IIS 10); an HTTP/2 response
  that contradicts a sub-10 banner is flagged as a possible spoof. A **TLS 1.3**
  handshake implies Windows Server 2022 / Windows 11+ (Schannel gained TLS 1.3
  there), narrowing the OS candidates without overriding a precise NTLM pin.

## Vulnerability correlation

The catalogue (`internal/iis/catalog.go`) is a slice of `CatalogEntry`, each
with an `Applies(*Result)` predicate returning a match basis, a confidence, and
human reasons. `correlate()` evaluates every entry (built-in + merged feeds),
builds `Finding`s, and sorts them by severity then id.

Matches are **leads**, not confirmed exploits. Most rest on version correlation
(`Server`/`X-AspNet-Version` reveal the product, not the patch level) or on an
observed configuration (e.g. a live `trace.axd`). The `MatchBasis` and
`Confidence` fields make that explicit, and NemesIIS-class entries carry a note
that the patch level is not remotely observable.

**False-positive controls.** IIS-server CVEs gate on the authoritative
`r.IsIIS` verdict, so none fire unless the service actually reached the IIS
threshold (band ≥ likely or a conclusive indicator) — a host identified only by
circumstantial evidence gets no IIS findings at all. Beyond that, predicates are
written to match only affected products: Framework-only CVEs gate on
`isFramework()` (never ASP.NET Core), and version-range CVEs gate on the
detected IIS version. HTTP/2-specific entries
(e.g. Rapid Reset, CVE-2023-44487) require HTTP/2 to have actually been
negotiated rather than firing on any Microsoft stack. Finally, when a front
layer conceals the origin (`r.Concealed`), `correlate()` keeps findings whose
basis is a pure `version-correlation` but **demotes their confidence** one step
(`demoteConfidence`: confirmed→likely→possible→`unverified`) and appends an
evidence line explaining the banner may be the edge's, not the origin's;
findings anchored on an end-to-end observation (exposed config, live behaviour,
the hosted app, TLS, or a header) keep full confidence. A note names how many
leads were demoted, so nothing is silently dropped.

### External feeds

`ImportFeed` accepts the native `qiis-vuln-feed/1` schema (declarative
`matchSpec` rules) or OSV records. Imported entries are appended to the
catalogue and participate in correlation exactly like built-ins.

## Output

Every format serialises the one `ScanResult` (meta, hosts[].services[],
summary). `--oA` writes the whole bundle from a single scan. The HTML report and
the web GUI render from the same JSON the API returns. The web server also keeps
the most recent scans (an in-memory, bounded, mutex-guarded ring of
`ScanResult`s) and exposes them under `/api/history*`, which the GUI's History
tab lists and re-renders with the same renderer as a live scan.

## Safety posture

- Only GET / HEAD / OPTIONS are issued. No exploit payloads, no writes, no
  mutating methods.
- Deep-mode probes are a fixed, bounded list of well-known read-only endpoints.
- The `--log` decision trail and the `Recorder` hook make every request
  auditable.
