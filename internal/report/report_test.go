package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/rom/qiis/internal/iis"
	"github.com/rom/qiis/internal/scanner"
)

func sample() *scanner.ScanResult {
	return &scanner.ScanResult{
		Meta: scanner.Meta{Tool: "qiis", Version: "test", Mode: "detect", StartedAt: time.Now(), Requests: 3},
		Hosts: []scanner.HostResult{{
			Host: "t", Services: []scanner.ServiceResult{{
				Host: "t", Port: 443, Scheme: "https", URL: "https://t/", Reachable: true, HTTP: true, StatusCode: 200,
				IIS: &iis.Result{
					IsIIS: true, IISVersion: "10.0", Band: iis.BandConfirmed, Confidence: 100,
					ASPNet: true, ASPNetKind: "framework", ASPNetVer: "4.0.30319",
					Vulns: []iis.Finding{{
						ID: "CVE-2026-142748", Title: "NemesIIS", Severity: "critical", CVSS: 9.8,
						Component: "IIS", MatchBasis: "version-correlation", Confidence: "likely", KEV: true,
						Evidence: []string{"IIS + ASP.NET Framework"},
					}},
				},
			}},
		}},
		Summary: scanner.Summary{TargetsScanned: 1, ServicesProbed: 1, IISServices: 1, ASPNetServices: 1,
			Findings: 1, KEVFindings: 1, BySeverity: map[string]int{"critical": 1}},
	}
}

func TestAllFormatsRender(t *testing.T) {
	for _, f := range Formats {
		var buf bytes.Buffer
		if err := Write(&buf, sample(), f, false); err != nil {
			t.Fatalf("format %s: %v", f, err)
		}
		if buf.Len() == 0 {
			t.Fatalf("format %s produced no output", f)
		}
		if !strings.Contains(buf.String(), "CVE-2026-142748") {
			t.Errorf("format %s missing finding id", f)
		}
	}
}

func TestJSONRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, sample(), FormatJSON, false); err != nil {
		t.Fatal(err)
	}
	var back scanner.ScanResult
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil {
		t.Fatalf("json did not round-trip: %v", err)
	}
	if back.Summary.IISServices != 1 {
		t.Errorf("round-trip summary wrong: %+v", back.Summary)
	}
}

func TestInvalidFormat(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, sample(), "bogus", false); err == nil {
		t.Fatal("expected error for unknown format")
	}
}
