package probe

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestHeaderOrderRaw starts a bare TCP server that replies with a fixed header
// order and checks HeaderOrder reports exactly that order.
func TestHeaderOrderRaw(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// Canonical MIME form: "ETag" normalises to "Etag".
	want := []string{"Content-Type", "Last-Modified", "Accept-Ranges", "Etag", "Server", "X-Powered-By", "Date"}
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		// Drain the request line + headers.
		br := bufio.NewReader(conn)
		for {
			line, err := br.ReadString('\n')
			if err != nil || strings.TrimRight(line, "\r\n") == "" {
				break
			}
		}
		resp := "HTTP/1.1 200 OK\r\n" +
			"Content-Type: text/html\r\n" +
			"Last-Modified: Wed, 01 Jan 2025 00:00:00 GMT\r\n" +
			"Accept-Ranges: bytes\r\n" +
			"ETag: \"abc123:0\"\r\n" +
			"Server: Microsoft-IIS/10.0\r\n" +
			"X-Powered-By: ASP.NET\r\n" +
			"Date: Wed, 01 Jan 2025 00:00:01 GMT\r\n" +
			"Content-Length: 2\r\n\r\nhi"
		_, _ = conn.Write([]byte(resp))
	}()

	c, err := New(Options{Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	order, status, err := c.HeaderOrder(context.Background(), "http://"+ln.Addr().String()+"/")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(status, "HTTP/1.1 200") {
		t.Fatalf("status=%q", status)
	}
	// Content-Length is also present but order of the interesting prefix must match.
	for i, w := range want {
		if i >= len(order) || order[i] != w {
			t.Fatalf("order=%v want prefix %v", order, want)
		}
	}
	if c.RequestCount() != 1 {
		t.Fatalf("RequestCount=%d want 1", c.RequestCount())
	}
}

func TestHeaderOrderTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("X-Test", "1")
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	c, err := New(Options{Timeout: 3 * time.Second, Insecure: true})
	if err != nil {
		t.Fatal(err)
	}
	order, status, err := c.HeaderOrder(context.Background(), srv.URL+"/")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(status, "HTTP/1.1 200") {
		t.Fatalf("status=%q", status)
	}
	if len(order) == 0 {
		t.Fatal("expected captured header order over TLS")
	}
}

func TestHeaderOrderProxyRefused(t *testing.T) {
	c, err := New(Options{Timeout: time.Second, Proxy: "http://127.0.0.1:9"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.HeaderOrder(context.Background(), "http://example.com/"); err == nil {
		t.Fatal("expected error when a proxy is configured")
	}
}
