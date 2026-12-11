// Package iis is the detection core of Qiis. It identifies Microsoft IIS,
// classic ASP, ASP.NET (Framework and Core), the underlying .NET runtime, the
// host OS, installed modules/extensions, and correlates findings against a
// vulnerability catalogue.
//
// Detection is evidence-based and additive: each matched signal contributes a
// weighted Evidence record. Confidence is the capped sum of weights mapped to
// bands. No signal relies on exploiting the target; every probe is a
// read-only HTTP request.
package iis

import (
	"sort"
	"strings"
)

// Tier is a coarse confidence label for a single piece of evidence.
type Tier string

const (
	TierConfirmed Tier = "confirmed" // definitive (e.g. explicit version header)
	TierStrong    Tier = "strong"    // highly indicative
	TierLikely    Tier = "likely"    // suggestive
	TierWeak      Tier = "weak"      // circumstantial
)

// Evidence is a single detection signal with provenance.
type Evidence struct {
	Signal  string `json:"signal"`            // short machine id, e.g. "server-header"
	Detail  string `json:"detail"`            // human description
	Source  string `json:"source"`            // "header", "body", "cookie", "tls", "behavior", "url", "error-page"
	Where   string `json:"where,omitempty"`   // location, e.g. header name or path
	Data    string `json:"data,omitempty"`    // extracted value
	Snippet string `json:"snippet,omitempty"` // matched excerpt
	Pattern string `json:"pattern,omitempty"` // matcher used
	Probe   string `json:"probe,omitempty"`   // request path that produced it
	Tier    Tier   `json:"tier"`
	Weight  int    `json:"weight"`
}

// Band is the overall confidence band for a detection.
type Band string

const (
	BandConfirmed Band = "confirmed"
	BandLikely    Band = "likely"
	BandPossible  Band = "possible"
	BandNone      Band = "none"
)

// bandFor maps a capped confidence score (0..100) to a band.
func bandFor(score int) Band {
	switch {
	case score >= 70:
		return BandConfirmed
	case score >= 50:
		return BandLikely
	case score >= 25:
		return BandPossible
	default:
		return BandNone
	}
}

// cap clamps a score to [0,100].
func capScore(n int) int {
	if n < 0 {
		return 0
	}
	if n > 100 {
		return 100
	}
	return n
}

// evset collects evidence while de-duplicating by signal so the same signal is
// counted once toward the score.
type evset struct {
	list []Evidence
	seen map[string]bool
}

func newEvset() *evset { return &evset{seen: map[string]bool{}} }

func (e *evset) add(ev Evidence) {
	key := ev.Signal + "|" + ev.Where + "|" + ev.Data
	if e.seen[key] {
		return
	}
	e.seen[key] = true
	e.list = append(e.list, ev)
}

func (e *evset) score() int {
	total := 0
	for _, ev := range e.list {
		total += ev.Weight
	}
	return capScore(total)
}

func (e *evset) has(signal string) bool {
	for _, ev := range e.list {
		if ev.Signal == signal {
			return true
		}
	}
	return false
}

// iisSignalWeight is the weight each evidence signal contributes specifically
// toward the "this is IIS" decision — as distinct from the generic detection
// score. Signals that are NOT distinctive of IIS (e.g. Kestrel, ASP.NET Core
// cookies, front-layer products) are deliberately absent, so a cross-platform
// ASP.NET Core service on Kestrel is not mislabelled as IIS. ASP.NET *Framework*
// signals carry modest weight because the Framework only runs on Windows/IIS.
var iisSignalWeight = map[string]int{
	// Definitive IIS / Windows HTTP stack.
	"server-header-version": 85,
	"server-header-iis":     60,
	"http-sys":              50,
	"ntlm-decoded":          80, // decoded NTLM type-2 proves Windows
	"windows-auth":          35, // NTLM/Negotiate offered
	"x-sourcefiles":         35,
	// Distinctive IIS pages / behaviour.
	"iis-default-page":    45,
	"iisstart-page":       50,
	"iis-welcome-asset":   25,
	"iis-welcome-png":     30,
	"iis-error-page":      55, // canonical IIS custom error page
	"iis-detailed-error":  60, // IIS 7+ "Detailed Error Information" page
	"http-sys-error":      30,
	"bad-request-httpsys": 30,
	"etag-iis":            25, // IIS static-file ETag format
	"dir-listing":         20,
	"arr":                 30,
	// Classic ASP implies IIS.
	"classic-asp-cookie": 60,
	// ASP.NET Framework implies Windows/IIS (Core does not).
	"x-aspnet-version":      45,
	"x-aspnetmvc-version":   20,
	"viewstate":             20,
	"aspnet-ysod":           18,
	"dotnet-version-body":   25,
	"webresource-axd":       15,
	"scriptresource-axd":    12,
	"default-aspx":          12,
	"trace-axd-open":        12,
	"x-powered-by-aspnet":   12,
	"aspnet-session-cookie": 18,
	"forms-auth-cookie":     15,
	"aspnet-client-dir":     12,
	"webdav-method":         10,
	"webdav-header":         10,
	// Distinctive IIS/ASP.NET runtime behaviour (banner-independent).
	"iis-reqfilter":            45, // IIS Request Filtering rejection page/code
	"aspnet-not-served":        35, // ASP.NET HttpForbiddenHandler ("not served")
	"cookieless-session":       45, // ASP.NET "/(S(token))/" path stripped and served
	"httpsys-ascii":            40, // Content-Type charset=us-ascii on a stack error page
	"options-public":           15, // OPTIONS Public header (IIS/http.sys habit)
	"options-iis-verbs":        15, // classic IIS static-file verb set in Allow
	"content-location-default": 15, // Content-Location names an IIS default document
	"aspx-ext-mapped":          40, // .aspx mapped to the ASP.NET handler
	"asp-ext-mapped":           25, // .asp handled differently from a static file
	"aspnet-build-body":        25, // precise ASP.NET build on the error page
	"iis-version-ntlm":         60, // IIS version inferred from NTLM-disclosed build
	"iis-header-order":         35, // response header wire-order matches IIS
	"arr-affinity-cookie":      30, // ARRAffinity cookie (ARR/Azure in front of IIS)
	"http2-iis10":              0,  // protocol-based version inference, not a verdict signal
	"tls13-schannel":           0,  // OS-narrowing inference, not a verdict signal
	// IIS-hosted applications (Windows-only products).
	"exchange-owa-version": 45,
	"exchange-feserver":    35,
	"exchange-owa-body":    25,
	"owa-endpoint":         35,
	"ecp-endpoint":         30,
	"sharepoint-version":   45,
	"sharepoint-header":    25,
	"sharepoint-body":      20,
	"sharepoint-layouts":   25,
	"webconfig-exposed":    10,
	"globalasax-exposed":   8,
}

// iisScore sums the IIS-specific weight of the collected evidence, counting
// each distinct signal id at most once.
func (e *evset) iisScore() int {
	total := 0
	counted := map[string]bool{}
	for _, ev := range e.list {
		if counted[ev.Signal] {
			continue
		}
		if w, ok := iisSignalWeight[ev.Signal]; ok {
			total += w
			counted[ev.Signal] = true
		}
	}
	return capScore(total)
}

// hasConfirmedIIS reports whether any single signal is strong enough on its own
// to confirm IIS (weight >= 60).
func (e *evset) hasConfirmedIIS() bool {
	for _, ev := range e.list {
		if iisSignalWeight[ev.Signal] >= 60 {
			return true
		}
	}
	return false
}

// iisReasons returns short human descriptions of the IIS-supporting evidence,
// most significant first, for the "why IIS" explanation.
func (e *evset) iisReasons() []string {
	type wr struct {
		w int
		s string
	}
	var items []wr
	seen := map[string]bool{}
	for _, ev := range e.list {
		w, ok := iisSignalWeight[ev.Signal]
		if !ok || seen[ev.Signal] {
			continue
		}
		seen[ev.Signal] = true
		d := ev.Detail
		if ev.Data != "" {
			d += " (" + ev.Data + ")"
		}
		items = append(items, wr{w: w, s: d})
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].w > items[j].w })
	out := make([]string, 0, len(items))
	for _, it := range items {
		out = append(out, it.s)
	}
	return out
}

// conclusionSignals groups evidence signal ids by the derived conclusion they
// support, most indicative first within each group. It lets a report show the
// specific evidence behind each conclusion rather than one undifferentiated
// list. A signal may back more than one conclusion (an NTLM decode pins both
// the IIS version and the OS build).
var conclusionSignals = map[string][]string{
	"version": {"server-header-version", "iis-version-ntlm", "server-header-iis", "http2-iis10"},
	"os":      {"ntlm-decoded", "iis-version-ntlm", "tls13-schannel", "http2-iis10"},
	"aspnet": {
		"x-aspnet-version", "dotnet-version-body", "aspnet-build-body",
		"x-powered-by-aspnet", "x-aspnetmvc-version", "aspnet-ysod",
		"aspnet-session-cookie", "forms-auth-cookie", "cookieless-session",
		"aspx-ext-mapped", "aspnet-not-served", "scriptresource-axd",
		"webresource-axd", "viewstate", "aspnet-client-dir", "machinekey-leak",
		"classic-asp-cookie", "asp-ext-mapped",
	},
	"app": {
		"exchange-owa-version", "exchange-feserver", "exchange-owa-body",
		"ecp-endpoint", "owa-endpoint", "sharepoint-version", "sharepoint-header",
		"sharepoint-body", "sharepoint-layouts",
	},
}

// WhyFor returns human descriptions of the evidence that supports a derived
// conclusion ("version", "os", "aspnet", "app"), most indicative first. Each
// distinct signal is listed once. It reads the already-folded r.Evidence, so
// it is valid only after finalize.
func (r *Result) WhyFor(kind string) []string {
	want := conclusionSignals[kind]
	if len(want) == 0 {
		return nil
	}
	rank := map[string]int{}
	for i, s := range want {
		rank[s] = len(want) - i
	}
	type wr struct {
		r int
		s string
	}
	var items []wr
	seen := map[string]bool{}
	for _, ev := range r.Evidence {
		pr, ok := rank[ev.Signal]
		if !ok || seen[ev.Signal] {
			continue
		}
		seen[ev.Signal] = true
		d := ev.Detail
		if ev.Data != "" {
			d += " (" + ev.Data + ")"
		}
		items = append(items, wr{r: pr, s: d})
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].r > items[j].r })
	out := make([]string, 0, len(items))
	for _, it := range items {
		out = append(out, it.s)
	}
	return out
}

// snippet trims and bounds a matched excerpt for inclusion in evidence.
func snippet(s string, max int) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	for strings.Contains(s, "  ") {
		s = strings.ReplaceAll(s, "  ", " ")
	}
	if len(s) > max {
		return s[:max] + "…"
	}
	return s
}
