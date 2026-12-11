package report

import (
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"io"
	"strconv"

	"github.com/rom/qiis/internal/scanner"
)

func writeJSON(w io.Writer, res *scanner.ScanResult) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(res)
}

func writeXML(w io.Writer, res *scanner.ScanResult) error {
	if _, err := io.WriteString(w, xml.Header); err != nil {
		return err
	}
	enc := xml.NewEncoder(w)
	enc.Indent("", "  ")
	if err := enc.Encode(res); err != nil {
		return err
	}
	_, err := io.WriteString(w, "\n")
	return err
}

// writeNDJSON emits one JSON object per service, preceded by a meta line.
func writeNDJSON(w io.Writer, res *scanner.ScanResult) error {
	enc := json.NewEncoder(w)
	type metaLine struct {
		Type string       `json:"type"`
		Meta scanner.Meta `json:"meta"`
	}
	if err := enc.Encode(metaLine{Type: "meta", Meta: res.Meta}); err != nil {
		return err
	}
	type svcLine struct {
		Type    string                `json:"type"`
		Service scanner.ServiceResult `json:"service"`
	}
	for _, h := range res.Hosts {
		for _, s := range h.Services {
			if err := enc.Encode(svcLine{Type: "service", Service: s}); err != nil {
				return err
			}
		}
	}
	type sumLine struct {
		Type    string          `json:"type"`
		Summary scanner.Summary `json:"summary"`
	}
	return enc.Encode(sumLine{Type: "summary", Summary: res.Summary})
}

// writeCSV emits one row per finding, plus a row per IIS service with no
// findings, so every analysed service appears at least once.
func writeCSV(w io.Writer, res *scanner.ScanResult) error {
	cw := csv.NewWriter(w)
	defer cw.Flush()
	header := []string{
		"url", "host", "port", "scheme", "reachable", "status", "is_iis", "iis_version",
		"os", "aspnet", "aspnet_kind", "aspnet_version", "dotnet", "front_layer",
		"finding_id", "severity", "cvss", "component", "match_basis", "confidence", "kev", "title",
	}
	if err := cw.Write(header); err != nil {
		return err
	}
	for _, h := range res.Hosts {
		for _, s := range h.Services {
			base := serviceBase(s)
			if s.IIS == nil || len(s.IIS.Vulns) == 0 {
				if err := cw.Write(append(base, "", "", "", "", "", "", "", "")); err != nil {
					return err
				}
				continue
			}
			for _, f := range s.IIS.Vulns {
				row := append(append([]string(nil), base...),
					f.ID, f.Severity, cvssStr(f.CVSS), f.Component, f.MatchBasis,
					f.Confidence, strconv.FormatBool(f.KEV), f.Title)
				if err := cw.Write(row); err != nil {
					return err
				}
			}
		}
	}
	return cw.Error()
}

func serviceBase(s scanner.ServiceResult) []string {
	var isIIS, ver, os, aspnet, kind, aver, dotnet, front string
	if s.IIS != nil {
		isIIS = strconv.FormatBool(s.IIS.IsIIS)
		ver = s.IIS.IISVersion
		os = s.IIS.OS
		aspnet = strconv.FormatBool(s.IIS.ASPNet)
		kind = s.IIS.ASPNetKind
		aver = s.IIS.ASPNetVer
		dotnet = s.IIS.DotNetVer
		front = s.IIS.FrontLayer
	}
	return []string{
		s.URL, s.Host, strconv.Itoa(s.Port), s.Scheme, strconv.FormatBool(s.Reachable),
		strconv.Itoa(s.StatusCode), isIIS, ver, os, aspnet, kind, aver, dotnet, front,
	}
}

func cvssStr(f float64) string {
	if f == 0 {
		return ""
	}
	return strconv.FormatFloat(f, 'f', 1, 64)
}
