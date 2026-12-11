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

import "strings"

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
