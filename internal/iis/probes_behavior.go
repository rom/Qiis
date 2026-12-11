package iis

import (
	"context"
	"strings"

	"github.com/rom/qiis/internal/probe"
)

// behaviorProbe issues read-only requests that trigger behaviour distinctive of
// IIS/ASP.NET, independent of any Server banner:
//
//   - ASP.NET cookieless-session path handling: "/(S(<token>))/" is stripped
//     and served as the root, where other servers 404 on the literal path.
//   - IIS Request Filtering: a double-escaped URL yields the "double escape
//     sequence" 404.11 response; "/bin/" yields the ASP.NET hidden-segment
//     response. The error-page analyzers pick up the distinctive strings.
func behaviorProbe(ctx context.Context, base string, f Fetcher, ev *evset, r *Result) {
	base = strings.TrimRight(base, "/")

	// --- Header wire-order fingerprint (dedicated HTTP/1.1 connection) ---
	headerOrderProbe(ctx, base, f, ev, r)

	// --- ASP.NET cookieless session token path ---
	// Control: a random directory that should 404 everywhere.
	control, cerr := f.Get(ctx, base+"/qiis"+nonce()+"x/")
	cookieless, serr := f.Get(ctx, base+"/(S(qiis0000000000000000000000))/")
	if cerr == nil && serr == nil && control != nil && cookieless != nil {
		// On ASP.NET the token segment is stripped, so the cookieless request is
		// served (not 404) while the control directory is not found.
		if control.StatusCode == 404 && cookieless.StatusCode != 404 && cookieless.StatusCode < 500 {
			ev.add(Evidence{
				Signal: "cookieless-session", Source: "behavior", Where: "/(S(...))/",
				Detail: "ASP.NET cookieless-session token path is stripped and served (not 404)",
				Data:   control.Status + " vs " + cookieless.Status,
				Tier:   TierStrong, Weight: 45, Probe: "/(S(...))/",
			})
			r.IsIIS = true
			r.ASPNet = true
			if r.ASPNetKind == "" || r.ASPNetKind == "unknown" {
				r.ASPNetKind = "framework"
			}
			r.addModule(Module{Name: "ASP.NET cookieless sessions", Source: "behavior", Tier: TierStrong})
		}
	}

	// --- IIS Request Filtering: double escape ---
	if resp, err := f.Get(ctx, base+"/qiis%252e%252e%252f"+nonce()); err == nil && resp != nil {
		analyzeHeaders(resp, ev, r, "double-escape probe")
		analyzeBody(resp, ev, r, "double-escape probe")
	}

	// --- ASP.NET protected segment ---
	if resp, err := f.Get(ctx, base+"/bin/"); err == nil && resp != nil {
		analyzeHeaders(resp, ev, r, "/bin/")
		analyzeBody(resp, ev, r, "/bin/")
	}

	// --- Request Filtering URL/query length limits ---
	// IIS enforces maxUrl (~4 KB) and maxQueryString (~2 KB) by default and
	// answers with its 404.14 / 404.15 Request Filtering page. Other servers
	// either serve or return a generic 414 without the IIS wording.
	if resp, err := f.Get(ctx, base+"/"+strings.Repeat("Q", 5000)); err == nil && resp != nil {
		analyzeHeaders(resp, ev, r, "long-url probe")
		analyzeBody(resp, ev, r, "long-url probe")
	}
	if resp, err := f.Get(ctx, base+"/?q="+strings.Repeat("Q", 4000)); err == nil && resp != nil {
		analyzeHeaders(resp, ev, r, "long-query probe")
		analyzeBody(resp, ev, r, "long-query probe")
	}

	// --- Handler-mapping probe: .aspx / .asp extensions ---
	// A nonexistent ".aspx" is routed to the ASP.NET handler on IIS and comes
	// back with ASP.NET headers or a .NET error page even when the Server banner
	// is stripped; a control request for an unmapped extension is served as a
	// plain static 404. A status or header difference between them proves a
	// Windows handler mapping. The analyzers also harvest any ASP.NET version
	// leaked by the handler.
	n := nonce()
	ctrl, cerr2 := f.Get(ctx, base+"/qiis"+n+".qxz")
	aspx, aerr := f.Get(ctx, base+"/qiis"+n+".aspx")
	if aerr == nil && aspx != nil {
		analyzeHeaders(aspx, ev, r, ".aspx probe")
		analyzeBody(aspx, ev, r, ".aspx probe")
		aspnetHandled := aspx.GetHeader("X-AspNet-Version") != "" ||
			strings.Contains(strings.ToLower(aspx.GetHeader("X-Powered-By")), "asp.net") ||
			reYSOD.MatchString(aspx.BodyString())
		differs := cerr2 == nil && ctrl != nil && ctrl.StatusCode != aspx.StatusCode
		if aspnetHandled || differs {
			ev.add(Evidence{
				Signal: "aspx-ext-mapped", Source: "behavior", Where: ".aspx",
				Detail: "The .aspx extension is mapped to the ASP.NET handler (Windows/IIS)",
				Data:   ctrlStatus(ctrl) + " (.qxz) vs " + aspx.Status + " (.aspx)",
				Tier:   TierStrong, Weight: 40, Probe: ".aspx probe",
			})
			r.IsIIS = true
			r.ASPNet = true
			if r.ASPNetKind == "" || r.ASPNetKind == "unknown" {
				r.ASPNetKind = "framework"
			}
		}
	}
	// Classic ASP (.asp) mapping — implies IIS, and classic ASP specifically.
	if resp, err := f.Get(ctx, base+"/qiis"+n+".asp"); err == nil && resp != nil {
		analyzeHeaders(resp, ev, r, ".asp probe")
		analyzeBody(resp, ev, r, ".asp probe")
		if ctrl != nil && cerr2 == nil && resp.StatusCode != ctrl.StatusCode &&
			resp.GetHeader("X-AspNet-Version") == "" {
			ev.add(Evidence{
				Signal: "asp-ext-mapped", Source: "behavior", Where: ".asp",
				Detail: "The .asp extension is handled differently from a static file (classic ASP on IIS)",
				Data:   ctrlStatus(ctrl) + " (.qxz) vs " + resp.Status + " (.asp)",
				Tier:   TierLikely, Weight: 25, Probe: ".asp probe",
			})
			r.IsIIS = true
		}
	}
}

// headerOrderProbe captures the response header wire-order over a dedicated
// HTTP/1.1 connection and fingerprints it.
func headerOrderProbe(ctx context.Context, base string, f Fetcher, ev *evset, r *Result) {
	order, err := f.HeaderOrder(ctx, base+"/")
	if err != nil || len(order) == 0 {
		return
	}
	analyzeHeaderOrder(order, ev, r, "header wire-order")
}

func ctrlStatus(r *probe.Response) string {
	if r == nil {
		return "no-response"
	}
	return r.Status
}
