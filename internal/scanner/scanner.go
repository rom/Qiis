package scanner

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/rom/qiis/internal/iis"
	"github.com/rom/qiis/internal/portspec"
	"github.com/rom/qiis/internal/probe"
	"github.com/rom/qiis/internal/target"
	"github.com/rom/qiis/internal/version"
)

// Mode selects scan depth.
type Mode string

const (
	ModeDetect Mode = "detect"
	ModeDeep   Mode = "deep"
)

// Options configure a scan.
type Options struct {
	Ports              []int
	Mode               Mode
	TLS                string // auto|on|off
	Follow             bool
	Insecure           bool
	IncludeClosed      bool
	Concurrency        int
	PerHostConcurrency int
	RatePerSec         float64
	Jitter             time.Duration
	Timeout            time.Duration
	Retries            int
	MaxBody            int64
	Headers            http.Header
	Proxy              string
	UserAgent          string
	VHost              string
	Recorder           probe.Recorder
	Logf               func(format string, args ...any)

	// Features toggles which aspects of each service check run.
	Features iis.Features

	// Progress, when non-nil and ShowProgress is set, receives a live
	// single-line progress indicator (typically os.Stderr).
	Progress     io.Writer
	ShowProgress bool
}

func (o *Options) withDefaults() {
	if o.Mode == "" {
		o.Mode = ModeDeep
	}
	if o.TLS == "" {
		o.TLS = "auto"
	}
	if len(o.Ports) == 0 {
		o.Ports = append([]int(nil), portspec.DefaultWebPorts...)
	}
	if o.Concurrency <= 0 {
		o.Concurrency = 50
	}
	if o.Timeout <= 0 {
		o.Timeout = 10 * time.Second
	}
	if o.MaxBody <= 0 {
		o.MaxBody = 512 * 1024
	}
	if o.UserAgent == "" {
		o.UserAgent = version.UserAgent()
	}
	if o.Features == (iis.Features{}) {
		o.Features = iis.DefaultFeatures()
	}
}

func (o *Options) logf(format string, args ...any) {
	if o.Logf != nil {
		o.Logf(format, args...)
	}
}

// Scanner runs scans.
type Scanner struct {
	opts    Options
	client  *probe.Client
	limiter *rateLimiter
}

// New builds a Scanner.
func New(opts Options) (*Scanner, error) {
	opts.withDefaults()
	client, err := probe.New(probe.Options{
		Timeout:        opts.Timeout,
		MaxBody:        opts.MaxBody,
		FollowRedirect: opts.Follow,
		Insecure:       opts.Insecure,
		UserAgent:      opts.UserAgent,
		ExtraHeaders:   headersWithVHost(opts.Headers, opts.VHost),
		Proxy:          opts.Proxy,
		Retries:        opts.Retries,
		Recorder:       opts.Recorder,
	})
	if err != nil {
		return nil, err
	}
	return &Scanner{
		opts:    opts,
		client:  client,
		limiter: newRateLimiter(opts.RatePerSec),
	}, nil
}

func headersWithVHost(h http.Header, vhost string) http.Header {
	out := http.Header{}
	for k, vs := range h {
		for _, v := range vs {
			out.Add(k, v)
		}
	}
	if vhost != "" {
		out.Set("Host", vhost)
	}
	return out
}

// RequestCount exposes total HTTP requests issued.
func (s *Scanner) RequestCount() int { return s.client.RequestCount() }

// Run scans the endpoints and returns the aggregated result.
func (s *Scanner) Run(ctx context.Context, endpoints []target.Endpoint, rawTargets []string) (*ScanResult, error) {
	start := time.Now()

	// Build concrete (endpoint, port) jobs.
	type job struct {
		ep   target.Endpoint
		port int
	}
	var jobs []job
	for _, ep := range endpoints {
		if ep.IsWildcard() {
			s.opts.logf("skipping unexpanded wildcard %q (DNS/CT enumeration not enabled)", ep.Raw)
			continue
		}
		ports := s.opts.Ports
		if ep.Port > 0 {
			ports = []int{ep.Port}
		}
		for _, p := range ports {
			jobs = append(jobs, job{ep: ep, port: p})
		}
	}

	results := make([]ServiceResult, len(jobs))
	sem := make(chan struct{}, s.opts.Concurrency)
	perHost := newPerHostGate(s.opts.PerHostConcurrency)
	prog := newProgress(s.opts.Progress, len(jobs), s.opts.ShowProgress)
	var wg sync.WaitGroup

	for i, j := range jobs {
		select {
		case <-ctx.Done():
			wg.Wait()
			prog.finish()
			return nil, ctx.Err()
		default:
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, jb job) {
			defer wg.Done()
			defer func() { <-sem }()
			perHost.acquire(jb.ep.Host)
			defer perHost.release(jb.ep.Host)

			if s.opts.Jitter > 0 {
				time.Sleep(jitter(s.opts.Jitter))
			}
			s.limiter.wait(ctx)
			results[idx] = s.scanService(ctx, jb.ep, jb.port)
			prog.completed(results[idx])
		}(i, j)
	}
	wg.Wait()
	prog.finish()

	return s.aggregate(results, rawTargets, start), nil
}

func (s *Scanner) scanService(ctx context.Context, ep target.Endpoint, port int) ServiceResult {
	scheme := s.schemeFor(ep, port)
	host := ep.Host
	sr := ServiceResult{Host: host, Port: port, Scheme: scheme}
	sr.URL = fmt.Sprintf("%s://%s%s", scheme, hostPort(host, port, scheme), normPath(ep.Path))

	// TCP liveness.
	ok, latency, err := probe.Connect(ctx, host, port, s.opts.Timeout)
	sr.LatencyMS = latency.Milliseconds()
	if !ok {
		sr.Error = fmt.Sprintf("tcp connect failed: %v", err)
		s.opts.logf("%s:%d closed/filtered (%v)", host, port, err)
		return sr
	}
	sr.Reachable = true

	// HTTP root fetch.
	base := fmt.Sprintf("%s://%s", scheme, hostPort(host, port, scheme))
	rootURL := base + normPath(ep.Path)
	resp, err := s.client.Get(ctx, rootURL)
	if err != nil {
		sr.Error = fmt.Sprintf("http: %v", err)
		s.opts.logf("%s: http error %v", rootURL, err)
		return sr
	}
	sr.HTTP = true
	sr.StatusCode = resp.StatusCode
	sr.Title = extractTitle(resp.BodyString())

	// Analyse.
	if s.opts.Mode == ModeDeep {
		sr.IIS = iis.AnalyzeDeepWith(ctx, base, &fetcher{c: s.client, lim: s.limiter}, resp, s.opts.Features)
	} else {
		sr.IIS = iis.AnalyzeWith(resp, s.opts.Features)
	}
	s.opts.logf("%s: IIS=%v band=%s conf=%d aspnet=%v findings=%d",
		rootURL, sr.IIS.IsIIS, sr.IIS.Band, sr.IIS.Confidence, sr.IIS.ASPNet, len(sr.IIS.Vulns))
	return sr
}

func (s *Scanner) schemeFor(ep target.Endpoint, port int) string {
	if ep.Scheme != "" {
		return ep.Scheme
	}
	switch s.opts.TLS {
	case "on":
		return "https"
	case "off":
		return "http"
	default:
		if portspec.IsTLSPort(port) {
			return "https"
		}
		return "http"
	}
}

func (s *Scanner) aggregate(results []ServiceResult, rawTargets []string, start time.Time) *ScanResult {
	finish := time.Now()
	byHost := map[string][]ServiceResult{}
	var order []string
	summary := Summary{BySeverity: map[string]int{}}

	for _, sr := range results {
		if sr.Host == "" {
			continue
		}
		if !sr.Reachable && !s.opts.IncludeClosed {
			// Still count closed services toward probed, but don't list them.
			summary.ServicesProbed++
			continue
		}
		if _, ok := byHost[sr.Host]; !ok {
			order = append(order, sr.Host)
		}
		byHost[sr.Host] = append(byHost[sr.Host], sr)
		summary.ServicesProbed++
		if sr.IIS != nil {
			if sr.IIS.IsIIS {
				summary.IISServices++
			}
			if sr.IIS.ASPNet {
				summary.ASPNetServices++
			}
			for _, f := range sr.IIS.Vulns {
				summary.Findings++
				summary.BySeverity[f.Severity]++
				if f.KEV {
					summary.KEVFindings++
				}
			}
		}
	}

	hosts := make([]HostResult, 0, len(order))
	for _, h := range order {
		svcs := byHost[h]
		sort.SliceStable(svcs, func(i, j int) bool { return svcs[i].Port < svcs[j].Port })
		hosts = append(hosts, HostResult{Host: h, Services: svcs})
	}
	summary.TargetsScanned = len(order)

	return &ScanResult{
		Meta: Meta{
			Tool:        version.Name,
			Version:     version.Version,
			StartedAt:   start,
			FinishedAt:  finish,
			DurationSec: finish.Sub(start).Seconds(),
			Mode:        string(s.opts.Mode),
			Targets:     rawTargets,
			Ports:       s.opts.Ports,
			Requests:    s.client.RequestCount(),
		},
		Hosts:   hosts,
		Summary: summary,
	}
}

// fetcher adapts the probe.Client to the iis.Fetcher interface, applying the
// rate limiter to every deep-probe request.
type fetcher struct {
	c   *probe.Client
	lim *rateLimiter
}

func (f *fetcher) Get(ctx context.Context, url string) (*probe.Response, error) {
	f.lim.wait(ctx)
	return f.c.Get(ctx, url)
}

func (f *fetcher) Options(ctx context.Context, url string) (*probe.Response, error) {
	f.lim.wait(ctx)
	return f.c.Options(ctx, url)
}

func (f *fetcher) Request(ctx context.Context, method, url string, header http.Header) (*probe.Response, error) {
	f.lim.wait(ctx)
	return f.c.Do(ctx, method, url, header)
}

func (f *fetcher) HeaderOrder(ctx context.Context, url string) ([]string, error) {
	f.lim.wait(ctx)
	order, _, err := f.c.HeaderOrder(ctx, url)
	return order, err
}

func hostPort(host string, port int, scheme string) string {
	def := 80
	if scheme == "https" {
		def = 443
	}
	if port == def || port == 0 {
		return host
	}
	return fmt.Sprintf("%s:%d", host, port)
}

func normPath(p string) string {
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		return "/" + p
	}
	return p
}

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func extractTitle(body string) string {
	m := titleRe.FindStringSubmatch(body)
	if len(m) < 2 {
		return ""
	}
	t := strings.TrimSpace(m[1])
	t = strings.ReplaceAll(t, "\n", " ")
	if len(t) > 120 {
		t = t[:120] + "…"
	}
	return t
}
