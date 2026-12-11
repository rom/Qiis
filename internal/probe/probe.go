// Package probe is the HTTP(S) client framework that Qiis uses to talk to
// targets. It provides:
//
//   - a bounded, redirect-aware HTTP client with per-request recording,
//   - TCP connect checks for port liveness,
//   - TLS certificate capture,
//   - a pluggable Recorder for an auditable request/response trail.
//
// Every request Qiis makes to a target goes through this package. It never
// sends exploit payloads; it issues ordinary, read-only HTTP requests (GET,
// HEAD, OPTIONS) and records what comes back.
package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Response is a captured HTTP response with bounded body.
type Response struct {
	URL         string
	Method      string
	Status      string
	StatusCode  int
	Proto       string
	Header      http.Header
	Body        []byte // truncated to the client's MaxBody
	BodyTrunc   bool
	Elapsed     time.Duration
	TLS         *TLSInfo
	Redirects   []string // chain of Location values followed
	RemoteAddr  string
	RequestedAt time.Time
}

// TLSInfo captures the negotiated TLS connection and leaf certificate.
type TLSInfo struct {
	Version     uint16
	CipherSuite uint16
	ServerName  string
	Subject     string
	Issuer      string
	DNSNames    []string
	NotBefore   time.Time
	NotAfter    time.Time
	SelfSigned  bool
}

// Header returns the first value of a header, case-insensitively.
func (r *Response) GetHeader(name string) string {
	if r == nil || r.Header == nil {
		return ""
	}
	return r.Header.Get(name)
}

// BodyString returns the captured body as a string.
func (r *Response) BodyString() string {
	if r == nil {
		return ""
	}
	return string(r.Body)
}

// Recorder receives every request/response pair for audit trails (e.g. a
// decision log or a synthesised pcap). A nil Recorder is a no-op.
type Recorder interface {
	Record(req RecordedRequest, resp *Response, err error)
}

// RecordedRequest holds the salient request fields for the audit trail.
type RecordedRequest struct {
	Method string
	URL    string
	Header http.Header
}

// Options configure a Client.
type Options struct {
	Timeout        time.Duration
	MaxBody        int64
	FollowRedirect bool
	MaxRedirects   int
	Insecure       bool // skip TLS verification
	UserAgent      string
	ExtraHeaders   http.Header
	Proxy          string // http(s):// or socks5:// URL
	Retries        int
	Recorder       Recorder
}

func (o *Options) withDefaults() {
	if o.Timeout <= 0 {
		o.Timeout = 10 * time.Second
	}
	if o.MaxBody <= 0 {
		o.MaxBody = 512 * 1024
	}
	if o.MaxRedirects <= 0 {
		o.MaxRedirects = 10
	}
	if o.UserAgent == "" {
		o.UserAgent = "qiis"
	}
	if o.Retries < 0 {
		o.Retries = 0
	}
}

// Client is a configured HTTP client wrapper.
type Client struct {
	opts Options
	hc   *http.Client

	mu      sync.Mutex
	reqSent int
}

// New builds a Client from Options.
func New(opts Options) (*Client, error) {
	opts.withDefaults()

	tr := &http.Transport{
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: opts.Timeout,
		DisableCompression:  false,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: opts.Insecure, //nolint:gosec // opt-in for scanning self-signed hosts
			MinVersion:         tls.VersionTLS10,
		},
		// Capture the peer address.
		DialContext: (&net.Dialer{Timeout: opts.Timeout, KeepAlive: 30 * time.Second}).DialContext,
	}

	if opts.Proxy != "" {
		pu, err := url.Parse(opts.Proxy)
		if err != nil {
			return nil, fmt.Errorf("invalid proxy URL: %w", err)
		}
		tr.Proxy = http.ProxyURL(pu)
	}

	hc := &http.Client{
		Transport: tr,
		Timeout:   opts.Timeout,
		// We manage redirects manually so every hop is recorded.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	return &Client{opts: opts, hc: hc}, nil
}

// RequestCount returns the number of HTTP requests issued so far.
func (c *Client) RequestCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reqSent
}

// Get issues a GET, following redirects per the client options.
func (c *Client) Get(ctx context.Context, rawURL string) (*Response, error) {
	return c.Do(ctx, http.MethodGet, rawURL, nil)
}

// Head issues a HEAD request (no body, no redirect following).
func (c *Client) Head(ctx context.Context, rawURL string) (*Response, error) {
	return c.once(ctx, http.MethodHead, rawURL, nil)
}

// Options issues an OPTIONS request to enumerate allowed methods.
func (c *Client) Options(ctx context.Context, rawURL string) (*Response, error) {
	return c.once(ctx, http.MethodOptions, rawURL, nil)
}

// Do issues a request and, when FollowRedirect is set, follows up to
// MaxRedirects hops, recording each.
func (c *Client) Do(ctx context.Context, method, rawURL string, extra http.Header) (*Response, error) {
	var chain []string
	cur := rawURL
	for hop := 0; ; hop++ {
		resp, err := c.once(ctx, method, cur, extra)
		if err != nil {
			return resp, err
		}
		resp.Redirects = append([]string(nil), chain...)
		if !c.opts.FollowRedirect || !isRedirect(resp.StatusCode) {
			return resp, nil
		}
		loc := resp.GetHeader("Location")
		if loc == "" || hop >= c.opts.MaxRedirects {
			return resp, nil
		}
		next, rerr := resolveRedirect(cur, loc)
		if rerr != nil {
			return resp, nil
		}
		chain = append(chain, next)
		cur = next
		// Only GET/HEAD follow by method; others degrade to GET like browsers.
		if method != http.MethodHead {
			method = http.MethodGet
		}
	}
}

func (c *Client) once(ctx context.Context, method, rawURL string, extra http.Header) (*Response, error) {
	var lastErr error
	for attempt := 0; attempt <= c.opts.Retries; attempt++ {
		resp, err := c.doOnce(ctx, method, rawURL, extra)
		if err == nil {
			return resp, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
		if attempt < c.opts.Retries {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(backoff(attempt)):
			}
		}
	}
	return nil, lastErr
}

func backoff(attempt int) time.Duration {
	d := time.Duration(200*(1<<attempt)) * time.Millisecond
	if d > 2*time.Second {
		d = 2 * time.Second
	}
	return d
}

func (c *Client) doOnce(ctx context.Context, method, rawURL string, extra http.Header) (*Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.opts.UserAgent)
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Encoding", "gzip, deflate")
	req.Header.Set("Connection", "close")
	for k, vs := range c.opts.ExtraHeaders {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	for k, vs := range extra {
		for _, v := range vs {
			req.Header.Set(k, v)
		}
	}

	rec := RecordedRequest{Method: method, URL: rawURL, Header: req.Header.Clone()}
	start := time.Now()

	c.mu.Lock()
	c.reqSent++
	c.mu.Unlock()

	httpResp, err := c.hc.Do(req)
	if err != nil {
		if c.opts.Recorder != nil {
			c.opts.Recorder.Record(rec, nil, err)
		}
		return nil, err
	}
	defer httpResp.Body.Close()

	limited := io.LimitReader(httpResp.Body, c.opts.MaxBody+1)
	body, _ := io.ReadAll(limited)
	trunc := int64(len(body)) > c.opts.MaxBody
	if trunc {
		body = body[:c.opts.MaxBody]
	}

	resp := &Response{
		URL:         rawURL,
		Method:      method,
		Status:      httpResp.Status,
		StatusCode:  httpResp.StatusCode,
		Proto:       httpResp.Proto,
		Header:      httpResp.Header,
		Body:        body,
		BodyTrunc:   trunc,
		Elapsed:     time.Since(start),
		RequestedAt: start,
	}
	if httpResp.TLS != nil {
		resp.TLS = extractTLS(httpResp.TLS)
	}

	if c.opts.Recorder != nil {
		c.opts.Recorder.Record(rec, resp, nil)
	}
	return resp, nil
}

func extractTLS(cs *tls.ConnectionState) *TLSInfo {
	ti := &TLSInfo{
		Version:     cs.Version,
		CipherSuite: cs.CipherSuite,
		ServerName:  cs.ServerName,
	}
	if len(cs.PeerCertificates) > 0 {
		leaf := cs.PeerCertificates[0]
		ti.Subject = leaf.Subject.String()
		ti.Issuer = leaf.Issuer.String()
		ti.DNSNames = leaf.DNSNames
		ti.NotBefore = leaf.NotBefore
		ti.NotAfter = leaf.NotAfter
		ti.SelfSigned = leaf.Subject.String() == leaf.Issuer.String() || selfSigned(leaf)
	}
	return ti
}

func selfSigned(c *x509.Certificate) bool {
	return c.CheckSignatureFrom(c) == nil
}

// Connect performs a bare TCP connect to host:port and reports reachability
// and the time taken.
func Connect(ctx context.Context, host string, port int, timeout time.Duration) (bool, time.Duration, error) {
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	d := net.Dialer{Timeout: timeout}
	start := time.Now()
	conn, err := d.DialContext(ctx, "tcp", addr)
	elapsed := time.Since(start)
	if err != nil {
		return false, elapsed, err
	}
	_ = conn.Close()
	return true, elapsed, nil
}

func isRedirect(code int) bool {
	switch code {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	}
	return false
}

func resolveRedirect(base, loc string) (string, error) {
	bu, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	lu, err := url.Parse(strings.TrimSpace(loc))
	if err != nil {
		return "", err
	}
	return bu.ResolveReference(lu).String(), nil
}

// TLSVersionName maps a TLS version constant to a human string.
func TLSVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionSSL30: //nolint:staticcheck
		return "SSL 3.0"
	}
	return fmt.Sprintf("0x%04x", v)
}
