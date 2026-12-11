package iis

import (
	"encoding/json"
	"fmt"
	"strings"
)

// nativeFeed is the qiis-vuln-feed/1 schema.
type nativeFeed struct {
	Schema  string        `json:"schema"`
	Entries []nativeEntry `json:"entries"`
}

type nativeEntry struct {
	ID          string    `json:"id"`
	Title       string    `json:"title"`
	Severity    string    `json:"severity"`
	CVSS        float64   `json:"cvss"`
	Component   string    `json:"component"`
	Summary     string    `json:"summary"`
	References  []string  `json:"references"`
	Remediation string    `json:"remediation"`
	Notes       string    `json:"notes"`
	Exploited   bool      `json:"exploited"`
	KEV         bool      `json:"kev"`
	Match       matchSpec `json:"match"`
}

// matchSpec is a declarative applicability rule evaluated against a Result.
type matchSpec struct {
	RequiresIIS        bool     `json:"requires_iis"`
	RequiresASPNet     bool     `json:"requires_aspnet"`
	ASPNetKind         string   `json:"aspnet_kind"` // framework|core
	IISMin             string   `json:"iis_min"`
	IISMax             string   `json:"iis_max"`
	IISEquals          string   `json:"iis_equals"`
	RequiresModules    []string `json:"requires_modules"`
	FrontLayerContains string   `json:"front_layer_contains"`
	Basis              string   `json:"basis"`      // override match basis
	Confidence         string   `json:"confidence"` // override confidence
}

func (m matchSpec) toApplies() func(*Result) (bool, string, string, []string) {
	return func(r *Result) (bool, string, string, []string) {
		var reasons []string
		if m.RequiresIIS && !r.IsIIS {
			return false, "", "", nil
		}
		if m.RequiresIIS {
			reasons = append(reasons, "IIS detected")
		}
		if m.RequiresASPNet && !r.ASPNet {
			return false, "", "", nil
		}
		if m.ASPNetKind != "" && r.ASPNetKind != m.ASPNetKind {
			return false, "", "", nil
		}
		if m.ASPNetKind != "" {
			reasons = append(reasons, "ASP.NET "+m.ASPNetKind)
		}
		if m.IISEquals != "" {
			if !r.iisEquals(m.IISEquals) {
				return false, "", "", nil
			}
			reasons = append(reasons, "IIS == "+m.IISEquals)
		}
		if m.IISMin != "" {
			if !r.iisAtLeast(m.IISMin) {
				return false, "", "", nil
			}
		}
		if m.IISMax != "" {
			if !r.iisAtMost(m.IISMax) {
				return false, "", "", nil
			}
		}
		if m.IISMin != "" || m.IISMax != "" {
			reasons = append(reasons, "IIS "+r.IISVersion+" within affected range")
		}
		for _, mod := range m.RequiresModules {
			if !r.HasModule(mod) {
				return false, "", "", nil
			}
			reasons = append(reasons, "module present: "+mod)
		}
		if m.FrontLayerContains != "" {
			if !strings.Contains(strings.ToLower(r.FrontLayer), strings.ToLower(m.FrontLayerContains)) {
				return false, "", "", nil
			}
			reasons = append(reasons, "front layer matches "+m.FrontLayerContains)
		}
		basis := m.Basis
		if basis == "" {
			basis = "version-correlation"
		}
		conf := m.Confidence
		if conf == "" {
			conf = "possible"
		}
		if len(reasons) == 0 {
			reasons = []string{"feed rule matched"}
		}
		return true, basis, conf, reasons
	}
}

// osvFeed is a minimal subset of the OSV schema (single record or list).
type osvRecord struct {
	ID       string   `json:"id"`
	Summary  string   `json:"summary"`
	Details  string   `json:"details"`
	Aliases  []string `json:"aliases"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	References []struct {
		URL string `json:"url"`
	} `json:"references"`
}

// ImportFeed parses feed bytes (native or OSV) and registers the entries.
// It returns the number of entries imported.
func ImportFeed(data []byte) (int, error) {
	data = []byte(strings.TrimSpace(string(data)))
	if len(data) == 0 {
		return 0, fmt.Errorf("empty feed")
	}

	// Try native schema first.
	var nf nativeFeed
	if err := json.Unmarshal(data, &nf); err == nil && (nf.Schema == "qiis-vuln-feed/1" || len(nf.Entries) > 0) {
		var entries []CatalogEntry
		for _, e := range nf.Entries {
			if e.ID == "" {
				continue
			}
			entries = append(entries, CatalogEntry{
				ID: e.ID, Title: e.Title, Severity: defaultSeverity(e.Severity), CVSS: e.CVSS,
				Component: e.Component, Summary: e.Summary, References: e.References,
				Remediation: e.Remediation, Notes: e.Notes, Exploited: e.Exploited, KEV: e.KEV,
				Applies: e.Match.toApplies(),
			})
		}
		if len(entries) > 0 {
			RegisterEntries(entries)
			return len(entries), nil
		}
	}

	// Try OSV (object or array).
	entries, err := parseOSV(data)
	if err != nil {
		return 0, fmt.Errorf("feed is neither qiis-vuln-feed/1 nor OSV: %w", err)
	}
	RegisterEntries(entries)
	return len(entries), nil
}

func parseOSV(data []byte) ([]CatalogEntry, error) {
	var recs []osvRecord
	if data[0] == '[' {
		if err := json.Unmarshal(data, &recs); err != nil {
			return nil, err
		}
	} else {
		var r osvRecord
		if err := json.Unmarshal(data, &r); err != nil {
			return nil, err
		}
		if r.ID == "" {
			return nil, fmt.Errorf("no id in OSV record")
		}
		recs = []osvRecord{r}
	}
	var out []CatalogEntry
	for _, r := range recs {
		if r.ID == "" {
			continue
		}
		var refs []string
		for _, ref := range r.References {
			refs = append(refs, ref.URL)
		}
		sum := r.Summary
		if sum == "" {
			sum = r.Details
		}
		// OSV entries carry no IIS-specific applicability; default to requiring
		// IIS so they only surface on IIS services, as version-correlation leads.
		ms := matchSpec{RequiresIIS: true, Confidence: "possible", Basis: "feed (OSV)"}
		out = append(out, CatalogEntry{
			ID: r.ID, Title: firstNonEmpty(sum, r.ID), Severity: "info",
			Component: "IIS", Summary: sum, References: refs,
			Applies: ms.toApplies(),
		})
	}
	return out, nil
}

func defaultSeverity(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "critical", "high", "medium", "low", "info":
		return s
	}
	return "info"
}

func firstNonEmpty(xs ...string) string {
	for _, x := range xs {
		if strings.TrimSpace(x) != "" {
			return x
		}
	}
	return ""
}
