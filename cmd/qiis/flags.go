package main

import (
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/rom/qiis/internal/config"
	"github.com/rom/qiis/internal/iis"
	"github.com/rom/qiis/internal/report"
	"github.com/rom/qiis/internal/version"
)

type kvSlice []string

func (s *kvSlice) add(v string) { *s = append(*s, v) }
func (s kvSlice) toHTTP() http.Header {
	h := http.Header{}
	for _, kv := range s {
		if i := strings.IndexByte(kv, ':'); i >= 0 {
			h.Add(strings.TrimSpace(kv[:i]), strings.TrimSpace(kv[i+1:]))
		}
	}
	return h
}

type flags struct {
	mode               string
	ports              string
	tls                string
	follow             bool
	insecure           bool
	includeClosed      bool
	targetsFile        string
	format             string
	outPath            string
	oaBase             string
	verbose            bool
	quiet              bool
	noColor            bool
	logPath            string
	rate               float64
	concurrency        int
	perHostConcurrency int
	jitter             time.Duration
	retries            int
	timeout            time.Duration
	maxBody            int64
	headers            kvSlice
	cookie             string
	bearer             string
	basic              string
	vhost              string
	proxy              string
	vulnFeeds          []string
	failOn             string
	configPath         string
	webMode            bool
	listen             string
	webPort            int
	webAuth            string
	historyFile        string
	userAgent          string
	completion         string
	noProgress         bool

	// Feature toggles (disable aspects of the check).
	noVuln           bool
	noTLSChecks      bool
	noAppDetect      bool
	noFrontLayer     bool
	noConfigProbes   bool
	noAppProbes      bool
	noBehaviorProbes bool

	showVersion bool
	showHelp    bool

	positional []string
	setFlags   map[string]bool
}

func newFlags() *flags {
	return &flags{
		mode:        "deep",
		tls:         "auto",
		format:      report.FormatText,
		concurrency: 50,
		timeout:     10 * time.Second,
		maxBody:     512 * 1024,
		setFlags:    map[string]bool{},
	}
}

// parse is a small hand-written parser so flags may appear before or after
// positional targets, and --header / --vuln-feed may repeat.
func (f *flags) parse(args []string) error {
	i := 0
	for i < len(args) {
		a := args[i]
		if a == "--" {
			f.positional = append(f.positional, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			f.positional = append(f.positional, a)
			i++
			continue
		}
		name := strings.TrimLeft(a, "-")
		var val string
		hasInline := false
		if j := strings.IndexByte(name, '='); j >= 0 {
			val = name[j+1:]
			name = name[:j]
			hasInline = true
		}
		// Normalise short aliases.
		switch name {
		case "iL":
			name = "targets-file"
		case "v":
			name = "verbose"
		case "q":
			name = "quiet"
		case "h":
			name = "help"
		}
		f.setFlags[name] = true

		need := func() (string, error) {
			if hasInline {
				return val, nil
			}
			if i+1 >= len(args) {
				return "", fmt.Errorf("flag --%s needs a value", name)
			}
			i++
			return args[i], nil
		}

		var err error
		switch name {
		case "mode":
			f.mode, err = need()
		case "ports":
			f.ports, err = need()
		case "tls":
			f.tls, err = need()
		case "follow":
			f.follow = true
		case "insecure", "k":
			f.insecure = true
		case "include-closed":
			f.includeClosed = true
		case "targets-file":
			f.targetsFile, err = need()
		case "format":
			f.format, err = need()
		case "out":
			f.outPath, err = need()
		case "oA":
			f.oaBase, err = need()
		case "verbose":
			f.verbose = true
		case "quiet":
			f.quiet = true
		case "no-color":
			f.noColor = true
		case "log":
			f.logPath, err = need()
		case "rate":
			var s string
			if s, err = need(); err == nil {
				f.rate, err = strconv.ParseFloat(s, 64)
			}
		case "concurrency":
			f.concurrency, err = needInt(need)
		case "per-host-concurrency":
			f.perHostConcurrency, err = needInt(need)
		case "jitter":
			f.jitter, err = needDur(need)
		case "retries":
			f.retries, err = needInt(need)
		case "timeout":
			f.timeout, err = needDur(need)
		case "max-body":
			var n int
			if n, err = needInt(need); err == nil {
				f.maxBody = int64(n)
			}
		case "header", "H":
			var s string
			if s, err = need(); err == nil {
				f.headers.add(s)
			}
		case "cookie":
			f.cookie, err = need()
		case "bearer":
			f.bearer, err = need()
		case "basic":
			f.basic, err = need()
		case "vhost":
			f.vhost, err = need()
		case "proxy":
			f.proxy, err = need()
		case "vuln-feed":
			var s string
			if s, err = need(); err == nil {
				f.vulnFeeds = append(f.vulnFeeds, s)
			}
		case "fail-on":
			f.failOn, err = need()
		case "config":
			f.configPath, err = need()
		case "web":
			f.webMode = true
		case "listen":
			f.listen, err = need()
		case "web-port", "port":
			f.webPort, err = needInt(need)
		case "web-auth":
			f.webAuth, err = need()
		case "history-file":
			f.historyFile, err = need()
		case "no-progress":
			f.noProgress = true
		case "no-vuln", "no-vulns":
			f.noVuln = true
		case "no-tls-checks":
			f.noTLSChecks = true
		case "no-app-detect":
			f.noAppDetect = true
		case "no-front-layer":
			f.noFrontLayer = true
		case "no-config-probes":
			f.noConfigProbes = true
		case "no-app-probes":
			f.noAppProbes = true
		case "no-behavior-probes":
			f.noBehaviorProbes = true
		case "user-agent", "A":
			f.userAgent, err = need()
		case "completion":
			f.completion, err = need()
		case "version", "V":
			f.showVersion = true
		case "help":
			f.showHelp = true
		default:
			return fmt.Errorf("unknown flag --%s", name)
		}
		if err != nil {
			return err
		}
		i++
	}
	return f.validate()
}

func needInt(need func() (string, error)) (int, error) {
	s, err := need()
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(s)
}

func needDur(need func() (string, error)) (time.Duration, error) {
	s, err := need()
	if err != nil {
		return 0, err
	}
	return time.ParseDuration(s)
}

func (f *flags) validate() error {
	switch f.mode {
	case "detect", "deep":
	default:
		return fmt.Errorf("invalid --mode %q (want detect or deep)", f.mode)
	}
	switch f.tls {
	case "auto", "on", "off":
	default:
		return fmt.Errorf("invalid --tls %q (want auto, on or off)", f.tls)
	}
	if !report.Valid(f.format) {
		return fmt.Errorf("invalid --format %q (want one of %s)", f.format, strings.Join(report.Formats, ", "))
	}
	return nil
}

// applyConfig fills in values from a config file for keys not set on the CLI.
func (f *flags) applyConfig(c *config.Values) {
	set := func(key string, apply func(string)) {
		if !f.setFlags[key] && c.Has(key) {
			apply(c.Get(key))
		}
	}
	set("mode", func(v string) { f.mode = v })
	set("ports", func(v string) { f.ports = v })
	set("tls", func(v string) { f.tls = v })
	set("format", func(v string) { f.format = v })
	set("out", func(v string) { f.outPath = v })
	set("proxy", func(v string) { f.proxy = v })
	set("vhost", func(v string) { f.vhost = v })
	set("user-agent", func(v string) { f.userAgent = v })
	set("fail-on", func(v string) { f.failOn = v })
	set("listen", func(v string) { f.listen = v })
	set("web-auth", func(v string) { f.webAuth = v })
	set("history-file", func(v string) { f.historyFile = v })
	if !f.setFlags["web-port"] && !f.setFlags["port"] && (c.Has("web-port") || c.Has("port")) {
		p := c.Get("web-port")
		if p == "" {
			p = c.Get("port")
		}
		if n, err := strconv.Atoi(p); err == nil {
			f.webPort = n
		}
	}
	setBool := func(key string, dst *bool) {
		if !f.setFlags[key] && c.Has(key) {
			*dst = truthy(c.Get(key))
		}
	}
	setBool("no-progress", &f.noProgress)
	setBool("no-vuln", &f.noVuln)
	setBool("no-tls-checks", &f.noTLSChecks)
	setBool("no-app-detect", &f.noAppDetect)
	setBool("no-front-layer", &f.noFrontLayer)
	setBool("no-config-probes", &f.noConfigProbes)
	setBool("no-app-probes", &f.noAppProbes)
	setBool("no-behavior-probes", &f.noBehaviorProbes)
	set("cookie", func(v string) { f.cookie = v })
	set("bearer", func(v string) { f.bearer = v })
	set("basic", func(v string) { f.basic = v })
	set("log", func(v string) { f.logPath = v })
	if !f.setFlags["follow"] && c.Has("follow") {
		f.follow = truthy(c.Get("follow"))
	}
	if !f.setFlags["insecure"] && c.Has("insecure") {
		f.insecure = truthy(c.Get("insecure"))
	}
	if !f.setFlags["timeout"] && c.Has("timeout") {
		if d, err := time.ParseDuration(c.Get("timeout")); err == nil {
			f.timeout = d
		}
	}
	if !f.setFlags["concurrency"] && c.Has("concurrency") {
		if n, err := strconv.Atoi(c.Get("concurrency")); err == nil {
			f.concurrency = n
		}
	}
	if !f.setFlags["rate"] && c.Has("rate") {
		if r, err := strconv.ParseFloat(c.Get("rate"), 64); err == nil {
			f.rate = r
		}
	}
	for _, h := range c.GetAll("header") {
		f.headers.add(h)
	}
	for _, vf := range c.GetAll("vuln-feed") {
		f.vulnFeeds = append(f.vulnFeeds, vf)
	}
	for _, t := range c.GetAll("target") {
		f.positional = append(f.positional, t)
	}
}

func truthy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func basicAuth(userpass string) string {
	return base64.StdEncoding.EncodeToString([]byte(userpass))
}

// features builds the iis.Features set from the --no-* toggles.
func (f *flags) features() iis.Features {
	return iis.Features{
		Vulns:          !f.noVuln,
		TLSChecks:      !f.noTLSChecks,
		AppDetect:      !f.noAppDetect,
		FrontLayer:     !f.noFrontLayer,
		ConfigProbes:   !f.noConfigProbes,
		AppProbes:      !f.noAppProbes,
		BehaviorProbes: !f.noBehaviorProbes,
	}
}

// webListenAddr resolves the web GUI listen address from --listen and
// --web-port. --listen wins when it includes a port; otherwise --web-port sets
// the port (default host 127.0.0.1); otherwise the built-in default is used.
func (f *flags) webListenAddr() string {
	const defHost = "127.0.0.1"
	const defAddr = defHost + ":8088"
	switch {
	case f.listen != "" && f.webPort > 0:
		// Combine: host from --listen, port from --web-port.
		host := f.listen
		if h, _, err := net.SplitHostPort(f.listen); err == nil {
			host = h
		}
		return net.JoinHostPort(host, strconv.Itoa(f.webPort))
	case f.listen != "":
		if _, _, err := net.SplitHostPort(f.listen); err != nil {
			// --listen given as host only: add the default port.
			return net.JoinHostPort(f.listen, "8088")
		}
		return f.listen
	case f.webPort > 0:
		return net.JoinHostPort(defHost, strconv.Itoa(f.webPort))
	default:
		return defAddr
	}
}

func isTTY(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

func printCompletion(w io.Writer, shell string) {
	switch shell {
	case "bash":
		fmt.Fprint(w, bashCompletion)
	default:
		fmt.Fprintf(w, "# completion for %q is not available; supported: bash\n", shell)
	}
}

const bashCompletion = `# qiis bash completion
_qiis() {
  local cur prev opts
  cur="${COMP_WORDS[COMP_CWORD]}"
  opts="--mode --ports --tls --follow --insecure --include-closed --targets-file -iL \
--format --out --oA --verbose -v --quiet -q --no-color --log --rate --concurrency \
--per-host-concurrency --jitter --retries --timeout --max-body --header -H --cookie \
--bearer --basic --vhost --proxy --vuln-feed --fail-on --config --web --listen \
--web-auth --history-file --web-port --port --user-agent --completion --version --help"
  COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
}
complete -F _qiis qiis
`

func (f *flags) usage(w io.Writer) {
	fmt.Fprintf(w, `%s — %s
%s

USAGE
  qiis [flags] <target> [target ...]

TARGETS
  example.com                 bare host           10.0.0.0/28        CIDR range
  https://host:8443/app       explicit URL        10.0.0.1-10        IP range
  host:8080                   host with port      *.example.com      wildcard (needs enumeration)

SCOPE & DEPTH
  --mode deep|detect          add read-only active probes (default), or passive detection only
  --ports SPEC                ports or named set (web, iis, all-web); default common web ports
  --tls auto|on|off           scheme selection per port (default auto)
  --follow                    follow HTTP redirects
  --insecure, -k              skip TLS certificate verification
  --include-closed            include unreachable services in output
  --targets-file, -iL FILE    read targets from a file (one per line)

REQUESTS
  --header, -H "K: V"         add a request header (repeatable)
  --cookie STR                Cookie header value
  --bearer TOKEN              Authorization: Bearer <token>
  --basic user:pass           HTTP Basic auth
  --vhost HOST                override the Host header
  --proxy URL                 http(s):// or socks5:// proxy
  --user-agent, -A STR        custom User-Agent
  --timeout DUR               per-request timeout (default 10s)
  --retries N                 retry transient failures N times

POLITENESS
  --rate N                    max requests per second (0 = unlimited)
  --concurrency N             worker pool size (default 50)
  --per-host-concurrency N    cap simultaneous requests per host
  --jitter DUR                random delay before each request

VULNERABILITIES
  --vuln-feed FILE|URL        merge an external feed (qiis-vuln-feed/1 or OSV; repeatable)
  --fail-on LEVEL             exit 3 if a finding at/above low|medium|high|critical, or kev

FEATURE TOGGLES (disable aspects of the check)
  --no-vuln                   skip vulnerability correlation (no findings)
  --no-tls-checks             skip TLS certificate/protocol inspection
  --no-app-detect             skip hosted-app detection (Exchange, SharePoint)
  --no-front-layer            skip CDN/WAF/proxy/load-balancer detection
  --no-config-probes          deep mode: skip config-exposure probes (web.config, …)
  --no-app-probes             deep mode: skip app-endpoint probes (/owa, /ecp, /_layouts)
  --no-behavior-probes        deep mode: skip runtime-behaviour probes (cookieless session, request filtering)

OUTPUT
  --format FMT                %s (default text)
  --out FILE                  write primary output to FILE
  --oA BASE                   write json,xml,csv,sarif,txt,html to BASE.*
  --log FILE                  write a per-service decision log
  --verbose, -v               verbose per-service progress to stderr
  --quiet, -q                 suppress progress banner and live progress
  --no-progress               disable the live progress line
  --no-color                  disable ANSI colour

WEB GUI
  --web                       serve the browser GUI + JSON API
  --listen ADDR               listen address host:port (default 127.0.0.1:8088)
  --web-port, --port N        port for the web GUI (host defaults to 127.0.0.1)
  --web-auth user:pass        require HTTP Basic auth for the GUI
  --history-file PATH         persist web scan history to PATH (survives restarts)

MISC
  --config FILE               load flags from a YAML-subset config file
  --completion bash           print shell completion
  --version, -V               print version
  --help, -h                  this help

Authorised use only. qiis issues read-only HTTP requests and never sends exploit
payloads; findings are version/configuration leads, not confirmed exploitation.
`, version.Name, version.Tagline, version.String(), strings.Join(report.Formats, ", "))
}
