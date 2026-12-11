package iis

import "testing"

// correlated builds a Result, runs correlation, and returns it.
func correlated(mut func(r *Result)) *Result {
	r := &Result{}
	mut(r)
	correlate(r)
	return r
}

func TestRapidResetRequiresHTTP2(t *testing.T) {
	// HTTP/1.1-only IIS must NOT be flagged for Rapid Reset.
	r1 := correlated(func(r *Result) { r.IsIIS = true; r.Proto = "HTTP/1.1" })
	if findingByID(r1, "CVE-2023-44487") != nil {
		t.Error("Rapid Reset must not fire without HTTP/2")
	}
	// HTTP/2 IIS should be flagged.
	r2 := correlated(func(r *Result) { r.IsIIS = true; r.Proto = "HTTP/2.0" })
	if findingByID(r2, "CVE-2023-44487") == nil {
		t.Error("Rapid Reset expected when HTTP/2 negotiated")
	}
}

func TestConcealedDemotesVersionCorrelation(t *testing.T) {
	// Baseline (not concealed) confidence of IIS2Bleed, for comparison.
	base := correlated(func(r *Result) { r.IsIIS = true })
	baseConf := findingByID(base, "IIS2Bleed").Confidence // "possible"

	r := correlated(func(r *Result) {
		r.IsIIS = true
		r.IISVersion = "10.0"
		r.Concealed = true
		r.FrontLayer = "Cloudflare"
		// An end-to-end observed exposure that must stay at full confidence.
		r.addModule(Module{Name: "ASP.NET Tracing (trace.axd exposed)"})
	})
	// Pure version-correlation leads are KEPT but demoted, not dropped.
	f := findingByID(r, "IIS2Bleed")
	if f == nil {
		t.Fatal("version-correlation lead should still be reported (demoted, not withheld)")
	}
	if f.Confidence == baseConf {
		t.Errorf("confidence should be demoted from %q behind a front layer, got %q", baseConf, f.Confidence)
	}
	if f.Confidence != "unverified" {
		t.Errorf("possible lead should demote to unverified, got %q", f.Confidence)
	}
	// An evidence line should explain the demotion.
	hasReason := false
	for _, e := range f.Evidence {
		if containsFold(e, "front layer") {
			hasReason = true
		}
	}
	if !hasReason {
		t.Error("demoted finding should carry a front-layer evidence reason")
	}
	// The observed-config finding keeps full confidence.
	tf := findingByID(r, "QIIS-TRACE-AXD")
	if tf == nil {
		t.Fatal("behavior-basis finding must still be reported")
	}
	if tf.Confidence != "confirmed" {
		t.Errorf("behavior-basis finding should keep full confidence, got %q", tf.Confidence)
	}
	// A note should explain the demotion.
	found := false
	for _, n := range r.Notes {
		if containsFold(n, "confidence reduced") {
			found = true
		}
	}
	if !found {
		t.Error("expected a note about reduced-confidence version-correlation leads")
	}
}

func TestNotConcealedKeepsVersionCorrelation(t *testing.T) {
	r := correlated(func(r *Result) { r.IsIIS = true })
	if findingByID(r, "IIS2Bleed") == nil || findingByID(r, "CVE-2026-105519") == nil {
		t.Error("version-correlation leads should appear for a directly-observed IIS")
	}
}

func TestExchangeProxyLogon(t *testing.T) {
	r := Analyze(resp(200, map[string]string{
		"Server":        "Microsoft-IIS/10.0",
		"X-OWA-Version": "15.2.1118.7",
	}, nil, ""))
	if !r.IsApp("Exchange") {
		t.Fatalf("expected Exchange app, got %q", r.App)
	}
	for _, id := range []string{"CVE-2021-26855", "CVE-2021-34473", "CVE-2022-41082"} {
		if findingByID(r, id) == nil {
			t.Errorf("expected Exchange finding %s", id)
		}
	}
}

func TestSharePointToolShell(t *testing.T) {
	r := Analyze(resp(200, map[string]string{
		"MicrosoftSharePointTeamServices": "16.0.0.10417",
	}, nil, ""))
	if !r.IsApp("SharePoint") {
		t.Fatalf("expected SharePoint app, got %q", r.App)
	}
	if findingByID(r, "CVE-2025-53770") == nil {
		t.Error("expected ToolShell CVE-2025-53770 finding")
	}
	if findingByID(r, "CVE-2019-0604") == nil {
		t.Error("expected SharePoint CVE-2019-0604 finding")
	}
}

func TestConfigExposureFindings(t *testing.T) {
	r := correlated(func(r *Result) {
		r.IsIIS = true
		r.ASPNet = true
		r.ASPNetKind = "framework"
		r.addModule(Module{Name: "web.config exposed"})
		r.addModule(Module{Name: "machineKey disclosed"})
	})
	if findingByID(r, "QIIS-WEBCONFIG") == nil {
		t.Error("expected QIIS-WEBCONFIG")
	}
	mk := findingByID(r, "QIIS-MACHINEKEY")
	if mk == nil || mk.Severity != "critical" {
		t.Error("expected critical QIIS-MACHINEKEY")
	}
}

func TestDangerousMethods(t *testing.T) {
	r := correlated(func(r *Result) {
		r.IsIIS = true
		r.Methods = []string{"GET", "PUT", "DELETE", "TRACE"}
	})
	if findingByID(r, "QIIS-TRACE-METHOD") == nil {
		t.Error("expected TRACE finding")
	}
	if findingByID(r, "QIIS-WRITE-METHODS") == nil {
		t.Error("expected write-methods finding")
	}
}

func TestTLSFindings(t *testing.T) {
	legacy := correlated(func(r *Result) {
		r.IsIIS = true
		r.TLSVersion = "TLS 1.0"
	})
	if findingByID(legacy, "QIIS-TLS-LEGACY") == nil {
		t.Error("expected legacy TLS finding")
	}

	expired := correlated(func(r *Result) {
		r.IsIIS = true
		r.TLSExpired = true
		r.CertNotAfter = "2020-01-01"
	})
	if findingByID(expired, "QIIS-TLS-EXPIRED") == nil {
		t.Error("expected expired-cert finding")
	}

	selfSigned := correlated(func(r *Result) {
		r.TLSSelfSigned = true
	})
	if findingByID(selfSigned, "QIIS-TLS-SELFSIGNED") == nil {
		t.Error("expected self-signed finding")
	}
}

func TestHTTP2RapidReset(t *testing.T) {
	r := correlated(func(r *Result) {
		r.IsIIS = true
		r.Proto = "HTTP/2.0"
	})
	if findingByID(r, "CVE-2023-44487") == nil {
		t.Error("expected HTTP/2 Rapid Reset finding")
	}
}
