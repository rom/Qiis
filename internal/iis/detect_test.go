package iis

import (
	"net/http"
	"testing"

	"github.com/rom/qiis/internal/probe"
)

func resp(status int, headers map[string]string, cookies []string, body string) *probe.Response {
	h := http.Header{}
	for k, v := range headers {
		h.Set(k, v)
	}
	for _, c := range cookies {
		h.Add("Set-Cookie", c)
	}
	return &probe.Response{
		URL:        "http://target/",
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     h,
		Body:       []byte(body),
	}
}

func findingByID(r *Result, id string) *Finding {
	for i := range r.Vulns {
		if r.Vulns[i].ID == id {
			return &r.Vulns[i]
		}
	}
	return nil
}

func TestDetectIISServerHeader(t *testing.T) {
	r := Analyze(resp(200, map[string]string{"Server": "Microsoft-IIS/10.0"}, nil, "<html></html>"))
	if !r.IsIIS {
		t.Fatal("expected IsIIS true")
	}
	if r.IISVersion != "10.0" {
		t.Fatalf("version = %q, want 10.0", r.IISVersion)
	}
	if r.Band != BandConfirmed {
		t.Fatalf("band = %q, want confirmed", r.Band)
	}
	if len(r.OSCandidates) == 0 {
		t.Fatal("expected IIS 10.0 OS candidates")
	}
}

func TestDetectASPNetFramework(t *testing.T) {
	r := Analyze(resp(200, map[string]string{
		"Server":           "Microsoft-IIS/8.5",
		"X-AspNet-Version": "4.0.30319",
		"X-Powered-By":     "ASP.NET",
	}, []string{"ASP.NET_SessionId=x; path=/"}, ""))
	if !r.ASPNet || r.ASPNetKind != "framework" {
		t.Fatalf("aspnet=%v kind=%q, want framework", r.ASPNet, r.ASPNetKind)
	}
	if r.ASPNetVer != "4.0.30319" {
		t.Fatalf("aspnet ver = %q", r.ASPNetVer)
	}
	if r.OS != "Windows Server 2012 R2 / Windows 8.1" {
		t.Fatalf("os = %q", r.OS)
	}
}

func TestNemesIISCorrelation(t *testing.T) {
	r := Analyze(resp(200, map[string]string{
		"Server":           "Microsoft-IIS/10.0",
		"X-AspNet-Version": "4.0.30319",
	}, nil, ""))
	f := findingByID(r, "CVE-2026-142748")
	if f == nil {
		t.Fatal("expected NemesIIS CVE-2026-142748 finding")
	}
	if !f.KEV || !f.Exploited {
		t.Error("NemesIIS should be marked KEV and exploited")
	}
	if f.Severity != "critical" {
		t.Errorf("severity = %q, want critical", f.Severity)
	}
}

func TestNemesIISNotFlaggedForCore(t *testing.T) {
	r := Analyze(resp(200, map[string]string{"Server": "Kestrel"},
		[]string{".AspNetCore.Session=abc; path=/"}, ""))
	if r.ASPNetKind != "core" {
		t.Fatalf("kind = %q, want core", r.ASPNetKind)
	}
	if findingByID(r, "CVE-2026-142748") != nil {
		t.Error("NemesIIS must not be flagged for a pure ASP.NET Core app")
	}
}

func TestPathEquivalenceFormsAuth(t *testing.T) {
	r := Analyze(resp(200, map[string]string{"Server": "Microsoft-IIS/10.0"},
		[]string{".ASPXAUTH=deadbeef; path=/"}, ""))
	f := findingByID(r, "CVE-2026-105519")
	if f == nil {
		t.Fatal("expected CVE-2026-105519 finding")
	}
	if f.Confidence != "likely" {
		t.Errorf("confidence = %q, want likely (Forms Auth present)", f.Confidence)
	}
}

func TestPathEquivalencePre2016Caveat(t *testing.T) {
	// IIS 7.5 (Server 2008 R2) is outside Microsoft's listed affected set for
	// CVE-2026-105519 (Server 2016+), so even with Forms Auth the finding is
	// kept but downgraded to "possible" with an applicability caveat.
	r := Analyze(resp(200, map[string]string{"Server": "Microsoft-IIS/7.5"},
		[]string{".ASPXAUTH=deadbeef; path=/"}, ""))
	f := findingByID(r, "CVE-2026-105519")
	if f == nil {
		t.Fatal("expected CVE-2026-105519 finding")
	}
	if f.Confidence != "possible" {
		t.Errorf("confidence = %q, want possible for pre-2016 IIS", f.Confidence)
	}
	found := false
	for _, e := range f.Evidence {
		if contains(e, "outside Microsoft's listed affected set") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected the pre-2016 applicability caveat, got %v", f.Evidence)
	}
}

func TestF5CVEOnlyWhenFrontLayerF5(t *testing.T) {
	// No F5 -> not flagged.
	r := Analyze(resp(200, map[string]string{"Server": "Microsoft-IIS/10.0"}, nil, ""))
	if findingByID(r, "CVE-2026-145717") != nil {
		t.Error("145717 should not flag without an F5 front layer")
	}
	// With F5 cookie -> flagged.
	r2 := Analyze(resp(200, map[string]string{"Server": "Microsoft-IIS/10.0"},
		[]string{"BIGipServerpool=123.456.0; path=/"}, ""))
	if findingByID(r2, "CVE-2026-145717") == nil {
		t.Error("145717 should flag when F5 BIG-IP is in front")
	}
}

func TestNegativeNonIIS(t *testing.T) {
	r := Analyze(resp(200, map[string]string{
		"Server":       "nginx/1.24.0",
		"X-Powered-By": "PHP/8.2",
	}, nil, "<html><title>hi</title></html>"))
	if r.IsIIS {
		t.Error("nginx/PHP must not be detected as IIS")
	}
	if len(r.Vulns) != 0 {
		t.Errorf("expected no findings for non-IIS, got %d", len(r.Vulns))
	}
}

func TestClassicASP(t *testing.T) {
	r := Analyze(resp(200, map[string]string{"Server": "Microsoft-IIS/6.0"},
		[]string{"ASPSESSIONIDQABBCCDD=abc; path=/"}, ""))
	if !r.ASPClassic {
		t.Error("expected classic ASP detection")
	}
	if findingByID(r, "CVE-2017-7269") == nil {
		t.Error("IIS 6.0 should surface the WebDAV RCE lead")
	}
}

func TestSeverityOrdering(t *testing.T) {
	r := Analyze(resp(200, map[string]string{
		"Server":           "Microsoft-IIS/10.0",
		"X-AspNet-Version": "4.0.30319",
	}, nil, ""))
	last := 6
	for _, f := range r.Vulns {
		rk := severityRank(f.Severity)
		if rk > last {
			t.Fatalf("findings not sorted by severity: %s after rank %d", f.Severity, last)
		}
		last = rk
	}
}
