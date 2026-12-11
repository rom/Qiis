package iis

import "sort"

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
	for _, e := range entries {
		if e.Applies == nil {
			continue
		}
		matched, basis, conf, reasons := e.Applies(r)
		if !matched || seen[e.ID] {
			continue
		}
		seen[e.ID] = true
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
