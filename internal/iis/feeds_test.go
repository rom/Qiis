package iis

import (
	"net/http"
	"testing"

	"github.com/rom/qiis/internal/probe"
)

func TestImportNativeFeed(t *testing.T) {
	ResetFeeds()
	defer ResetFeeds()

	feed := `{"schema":"qiis-vuln-feed/1","entries":[
	  {"id":"CVE-2099-9999","title":"Feed test","severity":"high","cvss":7.0,
	   "component":"IIS","summary":"x","match":{"requires_iis":true,"iis_equals":"10.0"}}]}`
	n, err := ImportFeed([]byte(feed))
	if err != nil || n != 1 {
		t.Fatalf("import: n=%d err=%v", n, err)
	}

	r := Analyze(&probe.Response{
		URL: "http://t/", StatusCode: 200,
		Header: http.Header{"Server": []string{"Microsoft-IIS/10.0"}},
	})
	if findingByID(r, "CVE-2099-9999") == nil {
		t.Error("expected merged feed entry to match IIS 10.0")
	}
}

func TestImportOSVFeed(t *testing.T) {
	ResetFeeds()
	defer ResetFeeds()

	osv := `{"id":"GHSA-xxxx","summary":"example","references":[{"url":"https://e/"}]}`
	n, err := ImportFeed([]byte(osv))
	if err != nil || n != 1 {
		t.Fatalf("osv import: n=%d err=%v", n, err)
	}
	r := Analyze(&probe.Response{
		URL: "http://t/", StatusCode: 200,
		Header: http.Header{"Server": []string{"Microsoft-IIS/7.5"}},
	})
	if findingByID(r, "GHSA-xxxx") == nil {
		t.Error("expected OSV entry to surface on an IIS service")
	}
}

func TestVersionCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"10.0", "8.5", 1},
		{"7.0", "7.5", -1},
		{"8.5", "8.5", 0},
		{"6.0", "10.0", -1},
	}
	for _, c := range cases {
		if got := cmpVersion(c.a, c.b); got != c.want {
			t.Errorf("cmpVersion(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}
