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
