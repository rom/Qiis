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

func TestVerboseEvidenceTable(t *testing.T) {
	res := sample()
	r := res.Hosts[0].Services[0].IIS
	r.Evidence = []iis.Evidence{
		{Signal: "server-header-version", Detail: "IIS version from Server banner", Source: "header",
			Where: "Server", Data: "10.0", Tier: iis.TierConfirmed, Weight: 85, Probe: "https://t/"},
		{Signal: "x-aspnet-version", Detail: "ASP.NET Framework runtime version header", Source: "header",
			Where: "X-AspNet-Version", Data: "4.0.30319", Tier: iis.TierConfirmed, Weight: 55},
	}

	// Non-verbose: no full evidence ledger, but the per-conclusion why line shows.
	var plain bytes.Buffer
	if err := WriteVerbose(&plain, res, FormatText, false, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plain.String(), "evidence:") {
		t.Error("non-verbose text should not print the full evidence ledger")
	}
	if !strings.Contains(plain.String(), "why version:") {
		t.Error("expected per-conclusion 'why version' line in non-verbose output")
	}

	// Verbose: full ledger with source/where/value.
	var vb bytes.Buffer
	if err := WriteVerbose(&vb, res, FormatText, false, true); err != nil {
		t.Fatal(err)
	}
	out := vb.String()
	for _, want := range []string{"evidence:", "IIS version from Server banner", "header/Server", "4.0.30319"} {
		if !strings.Contains(out, want) {
			t.Errorf("verbose output missing %q", want)
		}
	}
}

func TestInvalidFormat(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, sample(), "bogus", false); err == nil {
		t.Fatal("expected error for unknown format")
	}
}
