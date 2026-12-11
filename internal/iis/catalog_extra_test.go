package iis

import "testing"

// correlated builds a Result, runs correlation, and returns it.
func correlated(mut func(r *Result)) *Result {
	r := &Result{}
	mut(r)
	correlate(r)
	return r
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
