// Command qiis detects Microsoft IIS, ASP.NET and the .NET runtime on web
// services and correlates findings against a vulnerability catalogue.
//
// Authorised use only. qiis issues ordinary, read-only HTTP requests and never
// sends exploit payloads; findings are leads, not confirmed exploitation.
package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/rom/qiis/internal/config"
	"github.com/rom/qiis/internal/iis"
	"github.com/rom/qiis/internal/portspec"
	"github.com/rom/qiis/internal/report"
	"github.com/rom/qiis/internal/scanner"
	"github.com/rom/qiis/internal/target"
	"github.com/rom/qiis/internal/version"
	"github.com/rom/qiis/internal/web"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := newFlags()
	if err := fs.parse(args); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}

	if fs.showVersion {
		fmt.Fprintln(stdout, version.String())
		return 0
	}
	if fs.showHelp {
		fs.usage(stdout)
		return 0
	}
	if fs.completion != "" {
		printCompletion(stdout, fs.completion)
		return 0
	}

	// Merge config file (flags take precedence where explicitly set).
	if fs.configPath != "" {
		cfg, err := config.Load(fs.configPath)
		if err != nil {
			fmt.Fprintln(stderr, "config error:", err)
			return 2
		}
		fs.applyConfig(cfg)
	}

	// Load vulnerability feeds.
	for _, feed := range fs.vulnFeeds {
		n, err := loadFeed(feed)
		if err != nil {
			fmt.Fprintf(stderr, "vuln-feed %q: %v\n", feed, err)
			return 2
		}
		if fs.verbose {
			fmt.Fprintf(stderr, "loaded %d entries from feed %q\n", n, feed)
		}
	}

	// Parse ports.
	ports, err := portspec.Parse(fs.ports)
	if err != nil {
		fmt.Fprintln(stderr, "ports error:", err)
		return 2
	}

	// Logger / recorder.
	var logf func(string, ...any)
	var logCloser io.Closer
	if fs.logPath != "" {
		lf, err := os.Create(fs.logPath)
		if err != nil {
			fmt.Fprintln(stderr, "log error:", err)
			return 2
		}
		logCloser = lf
		logf = func(format string, a ...any) { fmt.Fprintf(lf, format+"\n", a...) }
	} else if fs.verbose {
		logf = func(format string, a ...any) { fmt.Fprintf(stderr, format+"\n", a...) }
	}
	if logCloser != nil {
		defer logCloser.Close()
	}

	opts := scanner.Options{
		Ports:              ports,
		Mode:               scanner.Mode(fs.mode),
		TLS:                fs.tls,
		Follow:             fs.follow,
		Insecure:           fs.insecure,
		IncludeClosed:      fs.includeClosed,
		Concurrency:        fs.concurrency,
		PerHostConcurrency: fs.perHostConcurrency,
		RatePerSec:         fs.rate,
		Jitter:             fs.jitter,
		Timeout:            fs.timeout,
		Retries:            fs.retries,
		MaxBody:            fs.maxBody,
		Headers:            fs.headers.toHTTP(),
		Proxy:              fs.proxy,
		UserAgent:          firstNonEmpty(fs.userAgent, version.UserAgent()),
		VHost:              fs.vhost,
		Logf:               logf,
		Features:           fs.features(),
	}
	applyAuthHeaders(&opts, fs)

	// Live progress to stderr (unless quiet, verbose-logging, or disabled).
	if !fs.quiet && !fs.noProgress && fs.logPath == "" && !fs.verbose && !fs.webMode {
		opts.Progress = stderr
		opts.ShowProgress = true
	}

	// Web mode.
	if fs.webMode {
		return serveWeb(opts, fs, stdout, stderr)
	}

	// Gather targets.
	tokens, err := gatherTargets(fs)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	if len(tokens) == 0 {
		fs.usage(stderr)
		return 2
	}
	eps, perr := target.ParseList(tokens)
	for _, e := range perr {
		fmt.Fprintln(stderr, "warning:", e)
	}
	if len(eps) == 0 {
		fmt.Fprintln(stderr, "error: no valid targets")
		return 2
	}

	// Run scan.
	sc, err := scanner.New(opts)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}

	ctx, cancel := signalContext()
	defer cancel()

	start := time.Now()
	if !fs.quiet {
		fmt.Fprintf(stderr, "qiis %s — scanning %d target token(s) across %d port(s) [%s mode]\n",
			version.Version, len(tokens), len(ports), fs.mode)
	}
	res, err := sc.Run(ctx, eps, tokens)
	if err != nil {
		fmt.Fprintln(stderr, "scan error:", err)
		return 2
	}
	_ = start

	// Output.
	if err := emit(res, fs, stdout, stderr); err != nil {
		fmt.Fprintln(stderr, "output error:", err)
		return 2
	}

	// Fail-on gate.
	if code := failOnCode(res, fs.failOn); code != 0 {
		return code
	}
	return 0
}

func emit(res *scanner.ScanResult, fs *flags, stdout, stderr io.Writer) error {
	// --oA writes a bundle of formats sharing a base name.
	if fs.oaBase != "" {
		bundles := map[string]string{
			"json": report.FormatJSON, "xml": report.FormatXML, "csv": report.FormatCSV,
			"sarif": report.FormatSARIF, "txt": report.FormatText, "html": report.FormatHTML,
		}
		for ext, format := range bundles {
			path := fs.oaBase + "." + ext
			f, err := os.Create(path)
			if err != nil {
				return err
			}
			err = report.Write(f, res, format, false)
			_ = f.Close()
			if err != nil {
				return err
			}
			if !fs.quiet {
				fmt.Fprintln(stderr, "wrote", path)
			}
		}
	}

	// Primary output.
	if !report.Valid(fs.format) {
		return fmt.Errorf("unknown --format %q", fs.format)
	}
	out := stdout
	color := isTTY(stdout) && !fs.noColor
	if fs.outPath != "" {
		f, err := os.Create(fs.outPath)
		if err != nil {
			return err
		}
		defer f.Close()
		out = f
		color = false
	}
	if fs.oaBase != "" && fs.outPath == "" && fs.format == report.FormatText {
		// Already wrote a bundle; still print a text summary to stdout.
	}
	return report.WriteVerbose(out, res, fs.format, color, fs.verbose)
}

func gatherTargets(fs *flags) ([]string, error) {
	var tokens []string
	tokens = append(tokens, fs.positional...)
	if fs.targetsFile != "" {
		data, err := os.ReadFile(fs.targetsFile)
		if err != nil {
			return nil, fmt.Errorf("targets file: %w", err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") {
				tokens = append(tokens, line)
			}
		}
	}
	return tokens, nil
}

func applyAuthHeaders(opts *scanner.Options, fs *flags) {
	if opts.Headers == nil {
		opts.Headers = http.Header{}
	}
	if fs.cookie != "" {
		opts.Headers.Set("Cookie", fs.cookie)
	}
	if fs.bearer != "" {
		opts.Headers.Set("Authorization", "Bearer "+fs.bearer)
	}
	if fs.basic != "" {
		opts.Headers.Set("Authorization", "Basic "+basicAuth(fs.basic))
	}
}

func serveWeb(opts scanner.Options, fs *flags, stdout, stderr io.Writer) int {
	srv := web.NewServer(opts, fs.webAuth)
	if fs.historyFile != "" {
		if err := srv.SetHistoryFile(fs.historyFile); err != nil {
			fmt.Fprintln(stderr, "history file error:", err)
			return 1
		}
		fmt.Fprintf(stderr, "qiis web history persisted to %s\n", fs.historyFile)
	}
	addr := fs.webListenAddr()
	httpSrv := &http.Server{Addr: addr, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
	fmt.Fprintf(stderr, "qiis web GUI on http://%s/  (Ctrl-C to stop)\n", addr)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fmt.Fprintln(stderr, "web error:", err)
		return 1
	}
	return 0
}

func signalContext() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-ch
		cancel()
	}()
	return ctx, cancel
}

// failOnCode returns 3 when findings meet the --fail-on threshold.
func failOnCode(res *scanner.ScanResult, failOn string) int {
	failOn = strings.ToLower(strings.TrimSpace(failOn))
	if failOn == "" {
		return 0
	}
	if failOn == "kev" {
		if res.Summary.KEVFindings > 0 {
			return 3
		}
		return 0
	}
	want := map[string]int{"low": 2, "medium": 3, "high": 4, "critical": 5}[failOn]
	if want == 0 {
		return 0
	}
	ranks := map[string]int{"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
	for sev, n := range res.Summary.BySeverity {
		if n > 0 && ranks[sev] >= want {
			return 3
		}
	}
	return 0
}

func loadFeed(src string) (int, error) {
	var data []byte
	if strings.HasPrefix(src, "http://") || strings.HasPrefix(src, "https://") {
		client := &http.Client{Timeout: 20 * time.Second}
		resp, err := client.Get(src) //nolint:noctx
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return 0, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		data, err = io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		if err != nil {
			return 0, err
		}
	} else {
		b, err := os.ReadFile(src)
		if err != nil {
			return 0, err
		}
		data = b
	}
	return iis.ImportFeed(data)
}

func firstNonEmpty(xs ...string) string {
	for _, x := range xs {
		if x != "" {
			return x
		}
	}
	return ""
}
