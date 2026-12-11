package iis

import "sort"

// demoteConfidence lowers a finding's confidence by one step, used when a front
// layer makes a version-correlation lead less reliable. The lowest tier,
// "unverified", means the lead is plausible but the observed version could not
// be attributed to the origin.
func demoteConfidence(conf string) string {
	switch conf {
	case "confirmed":
		return "likely"
	case "likely":
		return "possible"
	case "possible":
		return "unverified"
	default:
		return "unverified"
	}
}

// isSpeculativeBasis reports whether a finding rests only on version inference
// (no end-to-end observed anchor). Such leads are suppressed behind a front
// layer, where the observed version may be the edge's rather than the origin's.
func isSpeculativeBasis(basis string) bool {
	switch basis {
	case "version-correlation":
		return true
	default:
		// "config+version", "app+version-correlation", "behavior", "tls",
		// "header", "front-layer-fingerprint", "config" all rest on something
		// observed end-to-end and are kept.
		return false
	}
}

// severityRank orders severities for sorting (higher = more severe).
func severityRank(s string) int {
	switch s {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "info":
		return 1
	}
	return 0
}

// extraEntries holds catalogue entries merged from external feeds. They are
// appended to the built-in Catalog at correlation time.
var extraEntries []CatalogEntry

// RegisterEntries adds entries from an imported feed. Later calls append.
func RegisterEntries(entries []CatalogEntry) {
	extraEntries = append(extraEntries, entries...)
}

// ResetFeeds clears any merged feed entries (used by tests).
func ResetFeeds() { extraEntries = nil }

// correlate evaluates every catalogue entry against the Result and appends
// matching Findings, sorted by severity then id.
func correlate(r *Result) {
	entries := make([]CatalogEntry, 0, len(Catalog)+len(extraEntries))
	entries = append(entries, Catalog...)
	entries = append(entries, extraEntries...)

	seen := map[string]bool{}
	demoted := 0
	for _, e := range entries {
		if e.Applies == nil {
			continue
		}
		matched, basis, conf, reasons := e.Applies(r)
		if !matched || seen[e.ID] {
			continue
		}
		seen[e.ID] = true
		// False-positive reduction: behind a front layer (CDN/WAF/proxy) the
		// version banners we see usually belong to the edge, not the origin, so
		// a pure version-correlation lead is unreliable. Rather than hide it, keep
		// it but demote its confidence one step and annotate why, so nothing is
		// silently dropped. Findings anchored on an end-to-end observation
		// (exposed config, live behaviour, the hosted app, TLS, or a header) are
		// left at full confidence.
		if r.Concealed && isSpeculativeBasis(basis) {
			conf = demoteConfidence(conf)
			reasons = append(reasons, "Behind a front layer (CDN/WAF/proxy): the version seen may be the edge's, not the origin's — confidence reduced; verify against the origin")
			demoted++
		}
		r.Vulns = append(r.Vulns, Finding{
			ID:          e.ID,
			Title:       e.Title,
			Severity:    e.Severity,
			CVSS:        e.CVSS,
			Component:   e.Component,
			Summary:     e.Summary,
			MatchBasis:  basis,
			Confidence:  conf,
			Exploited:   e.Exploited,
			KEV:         e.KEV,
			References:  e.References,
			Evidence:    reasons,
			Remediation: e.Remediation,
			Notes:       e.Notes,
		})
	}
	if demoted > 0 {
		r.addNote("A front layer was detected; " + itoa(demoted) +
			" version-correlation vulnerability lead(s) had their confidence reduced (the version seen may be the edge's, not the origin's). Re-scan with direct origin access to confirm them.")
	}

	sort.SliceStable(r.Vulns, func(i, j int) bool {
		ri, rj := severityRank(r.Vulns[i].Severity), severityRank(r.Vulns[j].Severity)
		if ri != rj {
			return ri > rj
		}
		return r.Vulns[i].ID < r.Vulns[j].ID
	})
}

// HighestSeverity returns the most severe finding severity, or "" when none.
func (r *Result) HighestSeverity() string {
	best := ""
	bestRank := 0
	for _, f := range r.Vulns {
		if rk := severityRank(f.Severity); rk > bestRank {
			bestRank = rk
			best = f.Severity
		}
	}
	return best
}

// CountBySeverity tallies findings by severity.
func (r *Result) CountBySeverity() map[string]int {
	m := map[string]int{}
	for _, f := range r.Vulns {
		m[f.Severity]++
	}
	return m
}
