# Qiis usage

```
qiis [flags] <target> [target ...]
```

Authorised use only. Qiis issues read-only HTTP requests (GET/HEAD/OPTIONS) and
never sends exploit payloads. Findings are version/configuration leads, not
confirmed exploitation.

## Targets

| Form | Example |
|------|---------|
| bare host | `example.com` |
| host with port | `example.com:8080` |
| explicit URL | `https://example.com:8443/app` |
| single IP | `10.0.0.5` |
| CIDR | `10.0.0.0/28` |
| IP range | `10.0.0.1-10.0.0.9` or `10.0.0.1-9` |
| wildcard | `*.example.com` (needs external enumeration; skipped otherwise) |

Targets may also come from `--targets-file FILE` / `-iL FILE` (one per line,
`#` comments allowed) or from a config file's `target:` keys.

## Flags

### Scope & depth
| Flag | Default | Meaning |
|------|---------|---------|
| `--mode deep\|detect` | `deep` | read-only active probes (default), or passive detection only |
| `--ports SPEC` | common web ports | ports or named set (`web`, `iis`, `all-web`) |
| `--tls auto\|on\|off` | `auto` | scheme selection per port |
| `--follow` | off | follow HTTP redirects |
| `--insecure`, `-k` | off | skip TLS certificate verification |
| `--include-closed` | off | include unreachable services in output |
| `--targets-file`, `-iL FILE` | — | read targets from a file |

### Requests
| Flag | Meaning |
|------|---------|
| `--header`, `-H "K: V"` | add a request header (repeatable) |
| `--cookie STR` | `Cookie` header value |
| `--bearer TOKEN` | `Authorization: Bearer <token>` |
| `--basic user:pass` | HTTP Basic auth |
| `--vhost HOST` | override the `Host` header |
| `--proxy URL` | `http(s)://` or `socks5://` proxy |
| `--user-agent`, `-A STR` | custom User-Agent |
| `--timeout DUR` | per-request timeout (default `10s`) |
| `--retries N` | retry transient failures N times |

### Politeness
| Flag | Meaning |
|------|---------|
| `--rate N` | max requests/sec (0 = unlimited) |
| `--concurrency N` | worker pool size (default 50) |
| `--per-host-concurrency N` | cap simultaneous requests per host |
| `--jitter DUR` | random delay before each request |

### Vulnerabilities
| Flag | Meaning |
|------|---------|
| `--vuln-feed FILE\|URL` | merge an external feed (`qiis-vuln-feed/1` or OSV; repeatable) |
| `--fail-on LEVEL` | exit `3` if a finding at/above `low\|medium\|high\|critical`, or `kev` |

### Feature toggles (disable aspects of the check)
| Flag | Meaning |
|------|---------|
| `--no-vuln` | skip vulnerability correlation (no findings) |
| `--no-tls-checks` | skip TLS certificate/protocol inspection |
| `--no-app-detect` | skip hosted-app detection (Exchange, SharePoint) |
| `--no-front-layer` | skip CDN/WAF/proxy/load-balancer detection |
| `--no-config-probes` | deep mode: skip config-exposure probes (`web.config`, `global.asax`) |
| `--no-app-probes` | deep mode: skip app-endpoint probes (`/owa`, `/ecp`, `/_layouts`) |
| `--no-behavior-probes` | deep mode: skip runtime-behaviour probes (cookieless session, request filtering) |

Each toggle has a matching boolean config-file key (e.g. `no-vuln: true`).

### Output
| Flag | Meaning |
|------|---------|
| `--format FMT` | `text`, `json`, `xml`, `csv`, `sarif`, `ndjson`, `html` (default `text`) |
| `--out FILE` | write primary output to FILE |
| `--oA BASE` | write `BASE.{json,xml,csv,sarif,txt,html}` |
| `--log FILE` | write a per-service decision log |
| `--verbose`, `-v` | verbose per-service progress to stderr; in `text` output also appends the full per-service evidence ledger and the OS candidate list |
| `--quiet`, `-q` | suppress the banner and live progress |
| `--no-progress` | disable the live progress line |
| `--no-color` | disable ANSI colour |

A live progress line on stderr shows how many addresses have been scanned out of
the total, plus running counts of open ports, IIS/ASP.NET services, findings and
CISA-KEV hits, and the scan rate. It is shown by default and suppressed by
`--quiet`, `--no-progress`, `--verbose`, or when `--log` is set.

### Web GUI
| Flag | Meaning |
|------|---------|
| `--web` | serve the browser GUI + JSON API |
| `--listen ADDR` | listen address `host:port` (default `127.0.0.1:8088`) |
| `--web-port`, `--port N` | port for the web GUI (host defaults to `127.0.0.1`) |
| `--web-auth user:pass` | require HTTP Basic auth for the GUI |
| `--history-file PATH` | persist web scan history to PATH (survives restarts) |

The GUI has in-browser settings for the scan **mode** (deep by default),
**behaviour probes**, vulnerability checks and app detection (all persisted to
`localStorage`), and a **theme** picker: Dark, Light, Spring, Autumn, Sky,
Garden, Green console and Amber console.

A **History** tab lists prior scans run against this server instance (newest
first, with mode, targets and IIS/finding/KEV counts); selecting one re-renders
its full results. History is kept in memory (the most recent `50` scans) and is
exposed by the API: `GET /api/history`, `GET /api/history/item?id=N`, and
`POST /api/history/clear`. Pass `--history-file PATH` to persist it to disk
(written atomically after every scan and reloaded on startup) so it survives
server restarts.

### Misc
| Flag | Meaning |
|------|---------|
| `--config FILE` | load flags from a YAML-subset config file |
| `--completion bash` | print shell completion |
| `--version`, `-V` | print version |
| `--help`, `-h` | help |

## Web JSON API

`POST /api/scan` with a JSON body:

```json
{ "targets": "example.com\n10.0.0.0/30", "mode": "deep", "tls": "auto",
  "ports": "80,443", "follow": true, "insecure": false }
```

returns the same `ScanResult` document the CLI serialises. `GET /api/version`
returns the tool version. `GET /` serves the GUI.

## Examples

```bash
qiis example.com
qiis --mode deep --ports iis --format html --out report.html example.com
qiis --tls on --format json --out scan.json 10.0.0.0/28
qiis -iL targets.txt --rate 20 --concurrency 20 --fail-on high
qiis --vuln-feed feeds/iis-2026.json example.com
qiis --web --listen 0.0.0.0:8088 --web-auth admin:secret
qiis --mode deep -v example.com          # show the full evidence behind every conclusion
```

## Reading the output

The verdict line reads `IIS/<version> (conf N, band)` or `not IIS (conf N,
band)`. The IIS verdict is reached only at the `likely` band or above, or on a
conclusive indicator (an IIS-only product, classic ASP, or ASP.NET Framework);
a host backed only by circumstantial evidence is reported as **not IIS**, and
**no IIS-specific vulnerabilities are listed for it** — the IIS CVE correlation
is gated on the verdict to keep false positives low.

Each conclusion is explained by its own evidence:

- `why IIS:` — the IIS-supporting signals, strongest first.
- `└ why version:` / `└ why os:` / `└ why aspnet:` / `└ why app:` — the specific
  evidence behind each of those conclusions.
- `-v` appends the complete evidence ledger (tier, weight, source, location,
  value, probe) per service. The JSON/XML/SARIF formats always carry the full
  `evidence` array.
