package iis

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/rom/qiis/internal/probe"
)

// routeFetcher is a fake Fetcher that returns a response based on the first
// matching URL substring, falling back to a 404.
type routeFetcher struct {
	routes   map[string]*probe.Response // substring -> response
	fallback *probe.Response
	order    []string // returned by HeaderOrder
	calls    []string
}

func (f *routeFetcher) pick(url string) (*probe.Response, error) {
	f.calls = append(f.calls, url)
	for sub, r := range f.routes {
		if strings.Contains(url, sub) {
			return r, nil
		}
	}
	if f.fallback != nil {
		return f.fallback, nil
	}
	return resp(404, nil, nil, "Not Found"), nil
}

func (f *routeFetcher) Get(ctx context.Context, url string) (*probe.Response, error) {
	return f.pick(url)
}

func (f *routeFetcher) Options(ctx context.Context, url string) (*probe.Response, error) {
	return f.pick(url)
}

func (f *routeFetcher) Request(ctx context.Context, method, url string, h http.Header) (*probe.Response, error) {
	return f.pick(url)
}

func (f *routeFetcher) HeaderOrder(ctx context.Context, url string) ([]string, error) {
	return f.order, nil
}

func TestBehaviorCookielessSession(t *testing.T) {
	f := &routeFetcher{
		routes: map[string]*probe.Response{
			// Cookieless-session token path is stripped and served.
			"/(S(": resp(200, nil, nil, "<html>home</html>"),
		},
		// Everything else (control dir, double-escape, /bin/) 404s.
		fallback: resp(404, nil, nil, "Not Found"),
	}
	r := &Result{}
	ev := newEvset()
	behaviorProbe(context.Background(), "http://target", f, ev, r)

	if !ev.has("cookieless-session") {
		t.Fatalf("expected cookieless-session signal; calls=%v", f.calls)
	}
	if !r.IsIIS {
		t.Fatal("expected IsIIS true from cookieless-session")
	}
	if !r.ASPNet {
		t.Fatal("expected ASPNet true from cookieless-session")
	}
	if iisSignalWeight["cookieless-session"] == 0 {
		t.Fatal("cookieless-session has no IIS weight")
	}
}

func TestBehaviorCookielessNegative(t *testing.T) {
	// A server that 404s everything (including the token path) must NOT trigger
	// the cookieless-session signal.
	f := &routeFetcher{fallback: resp(404, nil, nil, "Not Found")}
	r := &Result{}
	ev := newEvset()
	behaviorProbe(context.Background(), "http://target", f, ev, r)
	if ev.has("cookieless-session") {
		t.Fatal("did not expect cookieless-session when token path also 404s")
	}
}

func TestBehaviorRequestFiltering(t *testing.T) {
	// The double-escape probe returns the IIS Request Filtering 404.11 page.
	rfBody := "<h2>HTTP Error 404.11 - Not Found</h2>" +
		"The request filtering module is configured to deny a request that contains a double escape sequence."
	f := &routeFetcher{
		routes: map[string]*probe.Response{
			"%252e": resp(404, map[string]string{"Content-Type": "text/html"}, nil, rfBody),
		},
		fallback: resp(404, nil, nil, "Not Found"),
	}
	r := &Result{}
	ev := newEvset()
	behaviorProbe(context.Background(), "http://target", f, ev, r)
	if !ev.has("iis-reqfilter") {
		t.Fatalf("expected iis-reqfilter signal; calls=%v", f.calls)
	}
}

func TestBehaviorLongURLRequestFiltering(t *testing.T) {
	// The over-long URL probe trips the IIS 404.14 Request Filtering page.
	body := "<h2>HTTP Error 404.14 - Not Found</h2> The request filtering module is configured to deny a request where the URL is too long."
	f := &routeFetcher{
		routes: map[string]*probe.Response{
			"QQQQQ": resp(404, map[string]string{"Content-Type": "text/html"}, nil, body),
		},
		fallback: resp(404, nil, nil, "Not Found"),
	}
	r := &Result{}
	ev := newEvset()
	behaviorProbe(context.Background(), "http://target", f, ev, r)
	if !ev.has("iis-reqfilter") {
		t.Fatalf("expected iis-reqfilter from long-url probe; calls=%v", f.calls)
	}
}

func TestHTTPSysASCIICharset(t *testing.T) {
	// A banner-less 404 whose Content-Type carries charset=us-ascii is a strong
	// http.sys tell.
	r := &Result{}
	ev := newEvset()
	analyzeHeaders(resp(404, map[string]string{"Content-Type": "text/html; charset=us-ascii"}, nil, "Not Found"), ev, r, "404 probe")
	if !ev.has("httpsys-ascii") {
		t.Fatal("expected httpsys-ascii signal")
	}
	if !r.IsIIS {
		t.Fatal("expected IsIIS true from httpsys-ascii")
	}
	// utf-8 charset must NOT trip it.
	r2 := &Result{}
	ev2 := newEvset()
	analyzeHeaders(resp(404, map[string]string{"Content-Type": "text/html; charset=utf-8"}, nil, "x"), ev2, r2, "404 probe")
	if ev2.has("httpsys-ascii") {
		t.Fatal("utf-8 charset must not trip httpsys-ascii")
	}
}

func TestBehaviorAspxExtMapped(t *testing.T) {
	// A nonexistent .aspx is handled by the ASP.NET module and leaks
	// X-AspNet-Version; the control .qxz is a plain static 404.
	f := &routeFetcher{
		routes: map[string]*probe.Response{
			".aspx": resp(404, map[string]string{"X-AspNet-Version": "4.0.30319"}, nil, "not found"),
		},
		fallback: resp(404, nil, nil, "Not Found"),
	}
	r := &Result{}
	ev := newEvset()
	behaviorProbe(context.Background(), "http://target", f, ev, r)
	if !ev.has("aspx-ext-mapped") {
		t.Fatalf("expected aspx-ext-mapped; calls=%v", f.calls)
	}
	if !r.ASPNet || r.ASPNetKind != "framework" {
		t.Fatalf("expected ASP.NET framework; aspnet=%v kind=%q", r.ASPNet, r.ASPNetKind)
	}
}

func TestContentLocationDefaultDoc(t *testing.T) {
	r := &Result{}
	ev := newEvset()
	analyzeHeaders(resp(200, map[string]string{"Content-Location": "http://host/Default.htm"}, nil, "x"), ev, r, "root")
	if !ev.has("content-location-default") {
		t.Fatal("expected content-location-default signal")
	}
	if !r.IsIIS {
		t.Fatal("expected IsIIS from content-location-default")
	}
}

func TestHeaderOrderIISLike(t *testing.T) {
	// IIS static-file ordering: entity headers first, Server then Date last.
	r := &Result{}
	ev := newEvset()
	analyzeHeaderOrder([]string{
		"Content-Type", "Last-Modified", "Accept-Ranges", "Etag", "Server", "X-Powered-By", "Date",
	}, ev, r, "wire")
	if !ev.has("iis-header-order") {
		t.Fatal("expected iis-header-order for IIS-like ordering")
	}
	if !r.IsIIS {
		t.Fatal("expected IsIIS from header order")
	}
}

func TestHeaderOrderNginxLike(t *testing.T) {
	// nginx/Apache put Date first — must NOT match.
	r := &Result{}
	ev := newEvset()
	analyzeHeaderOrder([]string{
		"Date", "Server", "Content-Type", "Last-Modified", "Etag", "Accept-Ranges",
	}, ev, r, "wire")
	if ev.has("iis-header-order") {
		t.Fatal("nginx/Apache ordering (Date first) must not match IIS")
	}
}

func TestHeaderOrderProbeIntegration(t *testing.T) {
	f := &routeFetcher{
		fallback: resp(404, nil, nil, "Not Found"),
		order:    []string{"Content-Type", "Etag", "Server", "Date"},
	}
	r := &Result{}
	ev := newEvset()
	behaviorProbe(context.Background(), "http://target", f, ev, r)
	if !ev.has("iis-header-order") {
		t.Fatal("expected header-order signal via behaviorProbe")
	}
}

func TestBehaviorNotServed(t *testing.T) {
	// The /bin/ probe returns the ASP.NET HttpForbiddenHandler page.
	body := "<h2>This type of page is not served.</h2>"
	f := &routeFetcher{
		routes: map[string]*probe.Response{
			"/bin/": resp(403, map[string]string{"Content-Type": "text/html"}, nil, body),
		},
		fallback: resp(404, nil, nil, "Not Found"),
	}
	r := &Result{}
	ev := newEvset()
	behaviorProbe(context.Background(), "http://target", f, ev, r)
	if !ev.has("aspnet-not-served") {
		t.Fatalf("expected aspnet-not-served signal; calls=%v", f.calls)
	}
}
