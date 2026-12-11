package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/rom/qiis/internal/target"
)

func mockIIS() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Microsoft-IIS/10.0")
		w.Header().Set("X-AspNet-Version", "4.0.30319")
		w.Header().Add("Set-Cookie", "ASP.NET_SessionId=x; path=/")
		if r.Method == http.MethodOptions {
			w.Header().Set("Allow", "GET, HEAD, OPTIONS")
			return
		}
		_, _ = w.Write([]byte("<html><title>IIS</title></html>"))
	}))
}

func hostPortOf(t *testing.T, raw string) (string, int) {
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := strconv.Atoi(u.Port())
	return u.Hostname(), p
}

func TestScannerPipeline(t *testing.T) {
	srv := mockIIS()
	defer srv.Close()
	host, port := hostPortOf(t, srv.URL)

	sc, err := New(Options{
		Ports:   []int{port},
		TLS:     "off",
		Mode:    ModeDeep,
		Timeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	eps, _ := target.ParseList([]string{host})
	res, err := sc.Run(context.Background(), eps, []string{host})
	if err != nil {
		t.Fatal(err)
	}
	if res.Summary.IISServices != 1 {
		t.Fatalf("IISServices = %d, want 1", res.Summary.IISServices)
	}
	if len(res.Hosts) != 1 || len(res.Hosts[0].Services) != 1 {
		t.Fatalf("unexpected host/service layout: %+v", res.Hosts)
	}
	svc := res.Hosts[0].Services[0]
	if svc.IIS == nil || !svc.IIS.IsIIS {
		t.Fatal("service not detected as IIS")
	}
	found := false
	for _, f := range svc.IIS.Vulns {
		if f.ID == "CVE-2026-142748" {
			found = true
		}
	}
	if !found {
		t.Error("expected NemesIIS finding in pipeline result")
	}
	if res.Meta.Requests == 0 {
		t.Error("expected request count > 0")
	}
}

func TestScannerClosedPort(t *testing.T) {
	sc, err := New(Options{Ports: []int{1}, TLS: "off", Timeout: 500 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	eps, _ := target.ParseList([]string{"127.0.0.1"})
	res, err := sc.Run(context.Background(), eps, []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Summary.IISServices != 0 {
		t.Error("closed port should not yield IIS services")
	}
}
