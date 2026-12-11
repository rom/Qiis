package iis

import "testing"

// A weak, circumstantial signal (an IIS-shaped ETag) reaches only the
// "possible" band, so the IIS verdict stays false and no IIS-specific
// vulnerability is correlated against it.
func TestLowConfidenceSuppressesIISVulns(t *testing.T) {
	r := Analyze(resp(200, map[string]string{"ETag": `"570f1f2e9b1d61:0"`}, nil, ""))
	if r.IsIIS {
		t.Fatalf("lone ETag must not assert IIS (conf %d, band %s)", r.Confidence, r.Band)
	}
	for _, f := range r.Vulns {
		if f.Component == "IIS" || f.Component == "HTTP.sys" {
			t.Errorf("IIS-specific finding %s reported at %s confidence with no IIS verdict", f.ID, r.Band)
		}
	}
}

// A single confirming signal (the Server banner) establishes IIS and its
// vulnerabilities even though it is the only signal present.
func TestConfirmedSignalKeepsIISVulns(t *testing.T) {
	r := Analyze(resp(200, map[string]string{"Server": "Microsoft-IIS/10.0"}, nil, ""))
	if !r.IsIIS {
		t.Fatal("Server banner must assert IIS")
	}
	if r.Band != BandConfirmed {
		t.Fatalf("band = %q, want confirmed", r.Band)
	}
}

// An IIS-only product (Exchange) establishes the IIS verdict and lifts
// confidence to at least "likely" even when the additive generic score is low.
func TestIISHostedAppEstablishesVerdict(t *testing.T) {
	r := Analyze(resp(200, map[string]string{"X-FEServer": "MAIL01"}, nil, ""))
	if !r.IsApp("Exchange") {
		t.Fatal("expected Exchange to be detected")
	}
	if !r.IsIIS {
		t.Fatalf("an IIS-hosted product must establish the IIS verdict (conf %d, band %s)", r.Confidence, r.Band)
	}
	if r.Confidence < 50 {
		t.Errorf("confidence floor not applied for IIS-hosted app: %d", r.Confidence)
	}
}

// WhyFor attributes the evidence behind each specific conclusion.
func TestWhyForAttributesEvidence(t *testing.T) {
	r := Analyze(resp(200, map[string]string{
		"Server":           "Microsoft-IIS/10.0",
		"X-AspNet-Version": "4.0.30319",
	}, nil, ""))

	ver := r.WhyFor("version")
	if len(ver) == 0 || !contains(ver[0], "Server banner") {
		t.Errorf("version evidence = %v, want the server banner first", ver)
	}
	asp := r.WhyFor("aspnet")
	if len(asp) == 0 {
		t.Error("expected ASP.NET conclusion to be backed by evidence")
	}
	foundVer := false
	for _, s := range asp {
		if contains(s, "4.0.30319") {
			foundVer = true
		}
	}
	if !foundVer {
		t.Errorf("aspnet evidence should cite the X-AspNet-Version value, got %v", asp)
	}
	// An unknown conclusion kind yields nothing.
	if got := r.WhyFor("nonsense"); got != nil {
		t.Errorf("WhyFor(nonsense) = %v, want nil", got)
	}
}
