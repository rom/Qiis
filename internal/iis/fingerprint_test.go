package iis

import "testing"

func TestPreciseDotNetForASPNetBuild(t *testing.T) {
	cases := map[string]string{
		"4.8.4515.0":      ".NET Framework 4.8",
		"4.8.9037.0":      ".NET Framework 4.8.1",
		"4.7.3282.0":      ".NET Framework 4.7.2",
		"4.7.2650.0":      ".NET Framework 4.7.1",
		"4.7.2046.0":      ".NET Framework 4.7",
		"4.6.1590.0":      ".NET Framework 4.6.2",
		"4.6.1055.0":      ".NET Framework 4.6.1",
		"4.0.30319.42000": ".NET Framework 4.x",
		"2.0.50727.8762":  ".NET Framework 2.0/3.0/3.5",
	}
	for in, want := range cases {
		if got := preciseDotNetForASPNetBuild(in); got != want {
			t.Errorf("preciseDotNetForASPNetBuild(%q)=%q want %q", in, got, want)
		}
	}
}

func TestIISForWindows(t *testing.T) {
	cases := map[string]string{
		"10.0.17763": "10.0",
		"6.3.9600":   "8.5",
		"6.2.9200":   "8.0",
		"6.1.7601":   "7.5",
		"6.0.6002":   "7.0",
		"5.2.3790":   "6.0",
		"4.4.4":      "",
	}
	for in, want := range cases {
		if got := iisForWindows(in); got != want {
			t.Errorf("iisForWindows(%q)=%q want %q", in, got, want)
		}
	}
}

func TestFinalizeAppliesTransportInference(t *testing.T) {
	// Banner-less-versioned IIS (no x.y) over HTTP/2 should be pinned to 10.0.
	root := resp(200, map[string]string{"Server": "Microsoft-IIS"}, nil, "")
	root.Proto = "HTTP/2.0"
	r := AnalyzeWith(root, DefaultFeatures())
	if !r.IsIIS {
		t.Fatal("expected IIS")
	}
	if r.IISVersion != "10.0" {
		t.Fatalf("IISVersion=%q want 10.0 inferred from HTTP/2", r.IISVersion)
	}
}

func TestInferHTTP2PinsIIS10(t *testing.T) {
	r := &Result{IsIIS: true, Proto: "HTTP/2.0"}
	ev := newEvset()
	inferVersionFromTransport(r, ev)
	if r.IISVersion != "10.0" {
		t.Fatalf("IISVersion=%q want 10.0 from HTTP/2", r.IISVersion)
	}
	if !ev.has("http2-iis10") {
		t.Fatal("expected http2-iis10 evidence")
	}
}

func TestInferTLS13NarrowsOS(t *testing.T) {
	r := &Result{IsIIS: true, TLSVersion: "TLS 1.3"}
	ev := newEvset()
	inferVersionFromTransport(r, ev)
	if len(r.OSCandidates) != 3 || r.OSCandidates[0] != "Windows Server 2022" {
		t.Fatalf("OSCandidates=%v want narrowed to 2022/2025/11", r.OSCandidates)
	}
	if !ev.has("tls13-schannel") {
		t.Fatal("expected tls13-schannel evidence")
	}
}

func TestInferTLS13DoesNotClobberNTLM(t *testing.T) {
	// A precise NTLM-pinned OS must not be overwritten by the TLS 1.3 narrowing.
	r := &Result{IsIIS: true, TLSVersion: "TLS 1.3", OS: "Windows Server 2019 (NTLM 10.0.17763)"}
	inferVersionFromTransport(r, newEvset())
	if r.OS != "Windows Server 2019 (NTLM 10.0.17763)" {
		t.Fatalf("precise NTLM OS was clobbered: %q", r.OS)
	}
}

func TestARRAffinityCookie(t *testing.T) {
	r := &Result{}
	ev := newEvset()
	analyzeCookies(resp(200, nil, []string{"ARRAffinity=abc123; path=/; HttpOnly"}, ""), ev, r, "/")
	if !ev.has("arr-affinity-cookie") {
		t.Fatal("expected arr-affinity-cookie signal")
	}
	if !r.IsIIS {
		t.Fatal("ARRAffinity should mark IIS")
	}
}

// recordNTLM should pin the IIS version from the Windows build when no Server
// banner gave one.
func TestNTLMInfersIISVersion(t *testing.T) {
	r := &Result{}
	ev := newEvset()
	recordNTLM(ntlmInfo{OSVersion: "10.0.20348", NetBIOSComputer: "WEB01"}, ev, r, "/")
	if r.IISVersion != "10.0" {
		t.Fatalf("IISVersion=%q want 10.0", r.IISVersion)
	}
	if !ev.has("iis-version-ntlm") {
		t.Fatal("expected iis-version-ntlm signal")
	}
	if iisSignalWeight["iis-version-ntlm"] < 50 {
		t.Fatal("iis-version-ntlm should carry confirming weight")
	}
}
