package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/textproto"
	"net/url"
	"strings"
	"time"
)

// HeaderOrder opens a dedicated connection, speaks HTTP/1.1 directly, and
// returns the response header field names in the exact order the server put
// them on the wire, together with the status line.
//
// It is deliberately separate from the normal client path: Go's http.Transport
// stores headers in a map, which discards order, and HTTP/2 (HPACK) lowercases
// and reorders header names so wire-order is only meaningful for HTTP/1.x. This
// probe therefore offers only "http/1.1" via ALPN and reads the raw header
// block itself. It is a single, read-only GET of the given URL.
//
// Header *ordering* is a strong, banner-independent server fingerprint: IIS
// emits the Date and Server general headers after the entity headers (often
// with Date last), whereas Apache/nginx send Date first. A configured proxy is
// not supported here (it would reorder/own the headers), so the call returns an
// error when one is set.
func (c *Client) HeaderOrder(ctx context.Context, rawURL string) (order []string, status string, err error) {
	if c.opts.Proxy != "" {
		return nil, "", fmt.Errorf("header-order probe not supported through a proxy")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, "", err
	}
	host := u.Hostname()
	if host == "" {
		return nil, "", fmt.Errorf("no host in URL %q", rawURL)
	}
	https := u.Scheme == "https"
	port := u.Port()
	if port == "" {
		if https {
			port = "443"
		} else {
			port = "80"
		}
	}
	path := u.RequestURI()
	if path == "" {
		path = "/"
	}

	c.mu.Lock()
	c.reqSent++
	c.mu.Unlock()

	deadline := time.Now().Add(c.opts.Timeout)
	d := net.Dialer{Timeout: c.opts.Timeout}
	raw, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, "", err
	}
	defer raw.Close()
	_ = raw.SetDeadline(deadline)

	var conn net.Conn = raw
	if https {
		tconn := tls.Client(raw, &tls.Config{
			ServerName:         host,
			InsecureSkipVerify: c.opts.Insecure, //nolint:gosec // opt-in for scanning self-signed hosts
			MinVersion:         tls.VersionTLS10,
			NextProtos:         []string{"http/1.1"}, // force HTTP/1.1; avoid HPACK reordering
		})
		if err := tconn.HandshakeContext(ctx); err != nil {
			return nil, "", err
		}
		conn = tconn
	}

	// Minimal, ordinary HTTP/1.1 GET. Connection: close so the server completes
	// and hangs up, and we never reuse this socket.
	hostHeader := u.Host
	if hostHeader == "" {
		hostHeader = host
	}
	req := "GET " + path + " HTTP/1.1\r\n" +
		"Host: " + hostHeader + "\r\n" +
		"User-Agent: " + c.opts.UserAgent + "\r\n" +
		"Accept: */*\r\n" +
		"Connection: close\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		return nil, "", err
	}

	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		return nil, "", err
	}
	status = strings.TrimRight(statusLine, "\r\n")

	// Read header field names in order until the blank line. Cap the count to
	// bound work on a hostile peer.
	const maxHeaders = 100
	for i := 0; i < maxHeaders; i++ {
		line, rerr := br.ReadString('\n')
		if rerr != nil {
			break
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break // end of header block
		}
		// Continuation (obs-fold) lines belong to the previous header; skip.
		if line[0] == ' ' || line[0] == '\t' {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		order = append(order, textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(line[:colon])))
	}
	return order, status, nil
}
