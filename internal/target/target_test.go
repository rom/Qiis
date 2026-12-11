package target

import "testing"

func TestParseURL(t *testing.T) {
	eps, err := Parse("https://example.com:8443/app")
	if err != nil {
		t.Fatal(err)
	}
	if len(eps) != 1 {
		t.Fatalf("got %d endpoints", len(eps))
	}
	e := eps[0]
	if e.Host != "example.com" || e.Scheme != "https" || e.Port != 8443 || e.Path != "/app" {
		t.Fatalf("parsed wrong: %+v", e)
	}
}

func TestParseHostPort(t *testing.T) {
	eps, _ := Parse("host.local:8080")
	if eps[0].Host != "host.local" || eps[0].Port != 8080 {
		t.Fatalf("got %+v", eps[0])
	}
}

func TestParseCIDR(t *testing.T) {
	eps, err := Parse("10.0.0.0/30")
	if err != nil {
		t.Fatal(err)
	}
	if len(eps) != 4 {
		t.Fatalf("expected 4 hosts, got %d", len(eps))
	}
}

func TestParseRange(t *testing.T) {
	eps, err := Parse("10.0.0.1-10.0.0.5")
	if err != nil {
		t.Fatal(err)
	}
	if len(eps) != 5 {
		t.Fatalf("expected 5 hosts, got %d", len(eps))
	}
	short, err := Parse("10.0.0.1-3")
	if err != nil {
		t.Fatal(err)
	}
	if len(short) != 3 {
		t.Fatalf("short range expected 3, got %d", len(short))
	}
}

func TestWildcard(t *testing.T) {
	eps, _ := Parse("*.example.com")
	if !eps[0].IsWildcard() || eps[0].Host != "example.com" {
		t.Fatalf("got %+v", eps[0])
	}
}

func TestParseList(t *testing.T) {
	eps, errs := ParseList([]string{"example.com", "# comment", "", "bad::port::x/foo"})
	if len(eps) < 1 {
		t.Fatal("expected at least one endpoint")
	}
	_ = errs
}
