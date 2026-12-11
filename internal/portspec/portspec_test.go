package portspec

import (
	"reflect"
	"testing"
)

func TestParseList(t *testing.T) {
	got, err := Parse("443,80,8080")
	if err != nil {
		t.Fatal(err)
	}
	want := []int{80, 443, 8080}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestParseRange(t *testing.T) {
	got, err := Parse("8000-8002")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, []int{8000, 8001, 8002}) {
		t.Fatalf("got %v", got)
	}
}

func TestParseNamed(t *testing.T) {
	got, err := Parse("iis")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) == 0 {
		t.Fatal("named set empty")
	}
}

func TestParseEmptyDefaults(t *testing.T) {
	got, _ := Parse("")
	if !reflect.DeepEqual(got, DefaultWebPorts) {
		t.Fatalf("empty should give defaults, got %v", got)
	}
}

func TestParseInvalid(t *testing.T) {
	if _, err := Parse("70000"); err == nil {
		t.Fatal("expected out-of-range error")
	}
	if _, err := Parse("abc"); err == nil {
		t.Fatal("expected parse error")
	}
}

func TestIsTLSPort(t *testing.T) {
	if !IsTLSPort(443) || IsTLSPort(80) {
		t.Fatal("TLS port classification wrong")
	}
}
