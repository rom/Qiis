package report

import (
	"encoding/json"
	"io"

	"github.com/rom/qiis/internal/scanner"
	"github.com/rom/qiis/internal/version"
)

// Minimal SARIF 2.1.0 model.
type sarifDoc struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name,omitempty"`
	ShortDescription sarifText      `json:"shortDescription"`
	FullDescription  sarifText      `json:"fullDescription,omitempty"`
	HelpURI          string         `json:"helpUri,omitempty"`
	Properties       map[string]any `json:"properties,omitempty"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID     string          `json:"ruleId"`
	Level      string          `json:"level"`
	Message    sarifText       `json:"message"`
	Locations  []sarifLocation `json:"locations"`
	Properties map[string]any  `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation struct {
		ArtifactLocation struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
	} `json:"physicalLocation"`
}

func sarifLevel(sev string) string {
	switch sev {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}

func writeSARIF(w io.Writer, res *scanner.ScanResult) error {
	doc := sarifDoc{
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
		Version: "2.1.0",
	}
	run := sarifRun{
		Tool: sarifTool{Driver: sarifDriver{
			Name:           version.Name,
			Version:        version.Version,
			InformationURI: "https://github.com/rom/Qiis",
		}},
	}

	ruleSeen := map[string]bool{}
	for _, h := range res.Hosts {
		for _, s := range h.Services {
			if s.IIS == nil {
				continue
			}
			for _, f := range s.IIS.Vulns {
				if !ruleSeen[f.ID] {
					ruleSeen[f.ID] = true
					help := ""
					if len(f.References) > 0 {
						help = f.References[0]
					}
					run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, sarifRule{
						ID:               f.ID,
						Name:             f.Title,
						ShortDescription: sarifText{Text: f.Title},
						FullDescription:  sarifText{Text: f.Summary},
						HelpURI:          help,
						Properties: map[string]any{
							"severity":  f.Severity,
							"cvss":      f.CVSS,
							"component": f.Component,
							"cisa_kev":  f.KEV,
						},
					})
				}
				r := sarifResult{
					RuleID:  f.ID,
					Level:   sarifLevel(f.Severity),
					Message: sarifText{Text: f.Title + " — " + f.Summary},
					Properties: map[string]any{
						"match_basis": f.MatchBasis,
						"confidence":  f.Confidence,
						"evidence":    f.Evidence,
					},
				}
				r.Locations = []sarifLocation{{}}
				r.Locations[0].PhysicalLocation.ArtifactLocation.URI = s.URL
				run.Results = append(run.Results, r)
			}
		}
	}
	doc.Runs = []sarifRun{run}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}
