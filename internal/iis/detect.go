package iis

import (
	"context"
	"net/http"
	"sort"
	"strings"

	"github.com/rom/qiis/internal/probe"
)

// Fetcher abstracts the HTTP client so the iis package can issue deep probes
// without importing the scanner. base is the service root URL (scheme://host[:port]).
type Fetcher interface {
	Get(ctx context.Context, url string) (*probe.Response, error)
	Options(ctx context.Context, url string) (*probe.Response, error)
	// Request issues one request with extra headers (used for the NTLM probe).
	Request(ctx context.Context, method, url string, header http.Header) (*probe.Response, error)
	// HeaderOrder returns the response header names in wire order (HTTP/1.1),
	// used for the header-ordering fingerprint.
	HeaderOrder(ctx context.Context, url string) ([]string, error)
}

// Analyze performs passive analysis with every feature enabled.
func Analyze(root *probe.Response) *Result {
	return AnalyzeWith(root, DefaultFeatures())
}

// AnalyzeWith performs passive analysis of a service's root response under the
// given feature toggles. It does not issue additional requests.
func AnalyzeWith(root *probe.Response, feats Features) *Result {
	r := &Result{}
	ev := newEvset()

	passive(root, ev, r, feats)

	finalize(r, ev, feats)
	return r
}

// AnalyzeDeep performs deep analysis with every feature enabled.
func AnalyzeDeep(ctx context.Context, base string, f Fetcher, root *probe.Response) *Result {
	return AnalyzeDeepWith(ctx, base, f, root, DefaultFeatures())
}

// AnalyzeDeepWith performs passive analysis plus a bounded set of read-only
// active probes (OPTIONS, known IIS/ASP.NET endpoints and default files), under
// the given feature toggles. base is the service root URL.
func AnalyzeDeepWith(ctx context.Context, base string, f Fetcher, root *probe.Response, feats Features) *Result {
	r := &Result{}
	ev := newEvset()

	passive(root, ev, r, feats)
	deepProbe(ctx, base, f, ev, r, feats)

	finalize(r, ev, feats)
	return r
}

// passive runs the response-only analyzers, each gated by its feature toggle.
func passive(root *probe.Response, ev *evset, r *Result, feats Features) {
	analyzeHeaders(root, ev, r, pathOf(root))
	analyzeCookies(root, ev, r, pathOf(root))
	analyzeBody(root, ev, r, pathOf(root))
	if feats.AppDetect {
		analyzeApp(root, ev, r, pathOf(root))
		analyzeAppBody(root, ev, r, pathOf(root))
	}
	if feats.FrontLayer {
		applyFrontLayer(root, r)
	}
	if feats.TLSChecks {
		analyzeTLS(root, r)
	}
	captureProto(root, r)
}

// captureProto records the negotiated HTTP protocol version.
func captureProto(resp *probe.Response, r *Result) {
	if resp != nil && resp.Proto != "" {
		r.Proto = resp.Proto
	}
}

// finalize folds evidence into the result: scores confidence, infers OS and
// .NET flavour, and (when enabled) runs vulnerability correlation.
func finalize(r *Result, ev *evset, feats Features) {
	// Fold any evidence collected during deep probing.
	r.Evidence = append(r.Evidence, ev.list...)

	// The IIS verdict rests on IIS-specific evidence only, so a cross-platform
	// ASP.NET Core service on Kestrel is not mislabelled as IIS.
	r.Confidence = ev.iisScore()

	// Definitive indicators: a single confirming signal (weight >= 60), a
	// product that only ever runs on IIS, classic ASP, or ASP.NET Framework.
	// Each of these establishes IIS on its own even when the additive generic
	// score is modest, so raise confidence to at least "likely" to keep the
	// verdict and the reported confidence in agreement.
	definitive := ev.hasConfirmedIIS() || isIISHostedApp(r.App) || r.ASPClassic || r.isFramework()
	if definitive && r.Confidence < 70 {
		r.Confidence = 70
	}
	r.Band = bandFor(r.Confidence)
	r.IISWhy = ev.iisReasons()

	// The IIS verdict is authoritative here: it reflects the confidence band
	// and the definitive indicators, and is deliberately NOT left set by the
	// weaker per-signal analyzers (an IIS-shaped ETag, header wire-order, a
	// Public header). When the evidence is only circumstantial — band below
	// "likely" with no definitive indicator — the verdict is "not IIS" and the
	// IIS-specific vulnerability correlation does not fire.
	r.IsIIS = definitive || r.Confidence >= 50

	// Protocol- and TLS-based version/OS inference. These only refine the
	// version once IIS is already established, and only when the origin is not
	// behind a front layer (which could terminate HTTP/2 or TLS itself).
	if r.IsIIS && !r.Concealed {
		inferVersionFromTransport(r, ev)
	}

	// OS inference from IIS version — but never clobber a precise OS already
	// pinned by an NTLM decode (which also sets r.OS and clears candidates).
	if r.IISVersion != "" && r.OS == "" {
		primary, cands := osForIIS(r.IISVersion)
		r.OS = primary
		r.OSCandidates = cands
	}

	// ASP.NET kind resolution.
	if r.ASPNet && r.ASPNetKind == "" {
		r.ASPNetKind = "unknown"
	}
	if r.KestrelFront && r.IsIIS {
		r.addNote("Both IIS and Kestrel signals seen — likely IIS reverse-proxying an ASP.NET Core app (ANCM).")
	}
	if r.Concealed {
		r.addNote("A front layer (CDN/WAF/proxy) was detected; origin IIS details may be filtered or spoofed.")
	}

	// De-duplicate and sort modules.
	sort.SliceStable(r.Modules, func(i, j int) bool { return r.Modules[i].Name < r.Modules[j].Name })

	// Vulnerability correlation.
	if feats.Vulns {
		correlate(r)
	}
}

func pathOf(resp *probe.Response) string {
	if resp == nil {
		return ""
	}
	return resp.URL
}

// deepProbe issues read-only active requests to surface modules, methods,
// extensions, and exposed diagnostics. Probe categories are gated by feats.
func deepProbe(ctx context.Context, base string, f Fetcher, ev *evset, r *Result, feats Features) {
	base = strings.TrimRight(base, "/")

	// OPTIONS for allowed methods and DAV detection.
	if resp, err := f.Options(ctx, base+"/"); err == nil && resp != nil {
		if allow := resp.GetHeader("Allow"); allow != "" {
			methods := splitMethods(allow)
			r.Methods = methods
			for _, m := range methods {
				switch m {
				case "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK":
					r.addModule(Module{Name: "WebDAV", Detail: "method " + m + " allowed", Source: "OPTIONS", Tier: TierStrong})
					ev.add(Evidence{Signal: "webdav-method", Source: "behavior", Where: "OPTIONS",
						Detail: "WebDAV method advertised: " + m, Tier: TierStrong, Weight: 10, Probe: base + "/"})
				}
			}
		}
		// Re-run header analysis on the OPTIONS response (Server, X-Powered-By).
		analyzeHeaders(resp, ev, r, base+"/ (OPTIONS)")
		if pub := resp.GetHeader("Public"); pub != "" && len(r.Methods) == 0 {
			r.Methods = splitMethods(pub)
		}
		// IIS advertises a characteristic static-file verb set for OPTIONS and
		// echoes it in both Allow and the IIS-specific "Public" header. The
		// presence of a Public header at all is an old IIS/http.sys habit that
		// modern cross-platform servers do not share.
		if resp.GetHeader("Public") != "" {
			ev.add(Evidence{Signal: "options-public", Source: "behavior", Where: "Public",
				Detail: "OPTIONS response carries a Public header (IIS/http.sys habit)",
				Data:   snippet(resp.GetHeader("Public"), 60), Tier: TierLikely, Weight: 15, Probe: base + "/ (OPTIONS)"})
			r.IsIIS = true
		}
		if m := r.Methods; sameSet(m, []string{"GET", "HEAD", "OPTIONS", "POST", "TRACE"}) {
			ev.add(Evidence{Signal: "options-iis-verbs", Source: "behavior", Where: "Allow",
				Detail: "OPTIONS advertises the classic IIS static-file verb set",
				Data:   strings.Join(m, ", "), Tier: TierLikely, Weight: 15, Probe: base + "/ (OPTIONS)"})
			r.IsIIS = true
		}
	}

	// Guaranteed-404 to harvest a clean IIS/ASP.NET error page.
	if resp, err := f.Get(ctx, base+"/qiis-does-not-exist-"+nonce()); err == nil && resp != nil {
		analyzeHeaders(resp, ev, r, "404 probe")
		analyzeBody(resp, ev, r, "404 probe")
	}

	// Known endpoint / extension probes, filtered by feature category.
	for _, p := range deepProbePaths {
		switch p.Category {
		case "app":
			if !feats.AppProbes {
				continue
			}
		case "config":
			if !feats.ConfigProbes {
				continue
			}
		}
		url := base + p.Path
		resp, err := f.Get(ctx, url)
		if err != nil || resp == nil {
			continue
		}
		analyzeHeaders(resp, ev, r, p.Path)
		analyzeCookies(resp, ev, r, p.Path)
		if feats.AppDetect {
			analyzeApp(resp, ev, r, p.Path)
		}
		p.Check(resp, ev, r)
	}

	// Banner-independent runtime-behaviour probes (cookieless session path,
	// request-filtering rejections).
	if feats.BehaviorProbes {
		behaviorProbe(ctx, base, f, ev, r)
	}

	// NTLM type-2 decode: confirms Windows and pins the exact OS build.
	ntlmProbe(ctx, base, f, ev, r)
}

// sameSet reports whether a and b contain the same elements (order-independent).
func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := make(map[string]bool, len(a))
	for _, x := range a {
		seen[x] = true
	}
	for _, x := range b {
		if !seen[x] {
			return false
		}
	}
	return true
}

func splitMethods(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	seen := map[string]bool{}
	for _, p := range parts {
		m := strings.ToUpper(strings.TrimSpace(p))
		if m == "" || seen[m] {
			continue
		}
		seen[m] = true
		out = append(out, m)
	}
	sort.Strings(out)
	return out
}

// nonce returns a short pseudo-random path suffix (deterministic-enough per
// process) to avoid caching on the 404 probe.
var nonceCounter int

func nonce() string {
	nonceCounter++
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	n := nonceCounter*2654435761 + 12345
	var b [8]byte
	for i := range b {
		b[i] = alphabet[(n>>(i*4))%36]
	}
	return string(b[:])
}
