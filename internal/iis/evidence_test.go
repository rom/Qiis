package iis

import "testing"

func TestIISConfidenceIsIISSpecific(t *testing.T) {
	// A pure ASP.NET Core service on Kestrel must NOT be judged IIS, even though
	// its ASP.NET signals would score highly under a generic model.
	r := Analyze(resp(200, map[string]string{"Server": "Kestrel"},
		[]string{".AspNetCore.Session=abc; path=/"}, ""))
	if r.IsIIS {
		t.Errorf("Kestrel/ASP.NET Core must not be IIS (confidence=%d)", r.Confidence)
	}
	if r.Confidence != 0 {
		t.Errorf("expected 0 IIS confidence for Kestrel, got %d", r.Confidence)
	}
}

func TestIISWhyPopulated(t *testing.T) {
	r := Analyze(resp(200, map[string]string{
		"Server":           "Microsoft-IIS/10.0",
		"X-AspNet-Version": "4.0.30319",
	}, nil, ""))
	if len(r.IISWhy) == 0 {
		t.Fatal("expected IISWhy reasons to be populated")
	}
	// Strongest reason first (server header).
	if !contains(r.IISWhy[0], "Server banner") {
		t.Errorf("expected server banner as top reason, got %q", r.IISWhy[0])
	}
}

func TestIISETagEvidence(t *testing.T) {
	// An IIS-format ETag is recorded as evidence, but it is a weak, spoofable
	// signal: on its own it only reaches the "possible" band and must NOT
	// declare the IIS verdict, otherwise IIS-specific vulnerabilities would
	// fire against a server we are not actually confident is IIS.
	r := Analyze(resp(200, map[string]string{"ETag": `"570f1f2e9b1d61:0"`}, nil, ""))
	foundEtag := false
	for _, e := range r.Evidence {
		if e.Signal == "etag-iis" {
			foundEtag = true
		}
	}
	if !foundEtag {
		t.Error("expected etag-iis evidence to be recorded")
	}
	if r.IsIIS {
		t.Errorf("a lone IIS-format ETag (conf %d, %s) must not assert the IIS verdict", r.Confidence, r.Band)
	}
	if r.Band != BandPossible {
		t.Errorf("expected 'possible' band from a lone ETag, got %q (conf %d)", r.Band, r.Confidence)
	}
}

func TestIISErrorPageEvidence(t *testing.T) {
	body := `<!DOCTYPE html><html><head><title>404 - File or directory not found.</title></head>
<body><div id="header"><h1>Server Error</h1></div>
<h2>404 - File or directory not found.</h2>
<h3>The resource you are looking for might have been removed...</h3></body></html>`
	r := Analyze(resp(404, map[string]string{}, nil, body))
	if !r.IsIIS {
		t.Error("canonical IIS 404 page should identify IIS even without a Server header")
	}
}

func TestIISDetailedErrorEvidence(t *testing.T) {
	body := `<html><body><h3>HTTP Error 500.19</h3>
<fieldset><legend>Detailed Error Information</legend>
<table><tr><th>Module</th><td>IIS Web Core</td></tr>
<tr><th>Requested URL</th><td>http://x:80/</td></tr>
<tr><th>Physical Path</th><td>C:\inetpub\wwwroot\</td></tr></table></fieldset></body></html>`
	r := Analyze(resp(500, map[string]string{}, nil, body))
	if !r.IsIIS {
		t.Error("IIS detailed error page should identify IIS")
	}
}

func TestParseNTLMType2(t *testing.T) {
	// Decode a real-world NTLM type-2 blob and check the fields.
	// Target: domain "WORKGROUP"/computer, OS version 10.0 build 17763 (Server 2019).
	raw := buildType2(t)
	info, ok := parseNTLMType2(raw)
	if !ok {
		t.Fatal("failed to parse synthesised type-2")
	}
	if info.OSVersion != "10.0.17763" {
		t.Errorf("OSVersion=%q want 10.0.17763", info.OSVersion)
	}
	if info.NetBIOSComputer != "WIN-SRV" {
		t.Errorf("NetBIOSComputer=%q want WIN-SRV", info.NetBIOSComputer)
	}
	if got := osFromNTLM(info.OSVersion); got != "Windows Server 2019 / Windows 10 1809" {
		t.Errorf("osFromNTLM=%q", got)
	}
}

// buildType2 constructs a minimal valid NTLM type-2 message with a version
// field (10.0.17763) and one AV pair (NetBIOS computer = "WIN-SRV").
func buildType2(t *testing.T) []byte {
	t.Helper()
	av := []byte{}
	name := utf16leBytes("WIN-SRV")
	av = append(av, 0x01, 0x00)                          // AvId = MsvAvNbComputerName
	av = append(av, byte(len(name)), byte(len(name)>>8)) // AvLen
	av = append(av, name...)                             // value
	av = append(av, 0x00, 0x00, 0x00, 0x00)              // MsvAvEOL

	b := make([]byte, 56)
	copy(b[0:8], "NTLMSSP\x00")
	b[8] = 2 // type 2
	// NegotiateFlags with NEGOTIATE_VERSION (0x02000000) at offset 20.
	putLE32(b[20:24], 0x02000000)
	// TargetInfo fields at 40..47: len, maxlen, offset (=56).
	putLE16(b[40:42], uint16(len(av)))
	putLE16(b[42:44], uint16(len(av)))
	putLE32(b[44:48], 56)
	// Version at 48..55: major=10, minor=0, build=17763.
	b[48] = 10
	b[49] = 0
	putLE16(b[50:52], 17763)
	b[55] = 0x0f // NTLM revision
	b = append(b, av...)
	return b
}

func utf16leBytes(s string) []byte {
	out := make([]byte, 0, len(s)*2)
	for _, r := range s {
		out = append(out, byte(r), byte(uint16(r)>>8))
	}
	return out
}
func putLE16(b []byte, v uint16) { b[0] = byte(v); b[1] = byte(v >> 8) }
func putLE32(b []byte, v uint32) {
	b[0] = byte(v)
	b[1] = byte(v >> 8)
	b[2] = byte(v >> 16)
	b[3] = byte(v >> 24)
}

func contains(s, sub string) bool { return len(s) >= len(sub) && indexOf(s, sub) >= 0 }
func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
