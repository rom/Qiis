// Package target parses and expands scan targets into concrete endpoints.
//
// Accepted forms:
//
//	https://example.com/path     explicit URL (scheme + optional port + path)
//	example.com                  bare hostname
//	example.com:8443             hostname with port
//	10.0.0.1                     single IPv4
//	10.0.0.0/28                  CIDR range
//	10.0.0.1-10.0.0.9            inclusive IPv4 range
//	10.0.0.1-9                   short inclusive range (last octet)
//	*.example.com                wildcard (expanded elsewhere via DNS/CT enumeration)
package target

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Kind classifies an endpoint's origin.
type Kind int

const (
	KindHost Kind = iota // a hostname (DNS name)
	KindIP               // a literal IP address
)

// Endpoint is a single resolvable scan target before port assignment.
type Endpoint struct {
	Raw      string // the original token this endpoint came from
	Host     string // hostname or IP literal
	Kind     Kind
	Scheme   string // "http", "https", or "" when unspecified
	Port     int    // explicit port, or 0 when unspecified
	Path     string // request path, defaults to "/"
	Wildcard bool   // true for *.domain tokens that need enumeration
}

// IsWildcard reports whether the endpoint is an unexpanded wildcard.
func (e Endpoint) IsWildcard() bool { return e.Wildcard }

// DisplayHost returns host[:port] for logging.
func (e Endpoint) DisplayHost() string {
	if e.Port > 0 {
		return net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
	}
	return e.Host
}

// Parse turns a single target token into one or more endpoints. CIDR and
// range tokens expand to many; most tokens expand to exactly one.
func Parse(token string) ([]Endpoint, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, fmt.Errorf("empty target")
	}

	// Explicit URL with scheme.
	if strings.Contains(token, "://") {
		return parseURL(token)
	}

	// Wildcard domain.
	if strings.HasPrefix(token, "*.") {
		return []Endpoint{{
			Raw:      token,
			Host:     strings.TrimPrefix(token, "*."),
			Kind:     KindHost,
			Path:     "/",
			Wildcard: true,
		}}, nil
	}

	// CIDR.
	if strings.Contains(token, "/") && !strings.Contains(token, ".php") {
		if _, _, err := net.ParseCIDR(token); err == nil {
			return expandCIDR(token)
		}
	}

	// IPv4 range a.b.c.d-e.f.g.h or a.b.c.d-e.
	if r, ok := splitRange(token); ok {
		return expandRange(r.lo, r.hi, token)
	}

	// host[:port] with optional path.
	return parseHostPort(token)
}

// ParseList parses many tokens and concatenates the resulting endpoints.
// Parse errors are collected and returned together; valid endpoints are still
// returned so a single bad token does not abort a scan.
func ParseList(tokens []string) ([]Endpoint, []error) {
	var out []Endpoint
	var errs []error
	for _, t := range tokens {
		t = strings.TrimSpace(t)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		eps, err := Parse(t)
		if err != nil {
			errs = append(errs, fmt.Errorf("%q: %w", t, err))
			continue
		}
		out = append(out, eps...)
	}
	return out, errs
}

func parseURL(token string) ([]Endpoint, error) {
	u, err := url.Parse(token)
	if err != nil {
		return nil, fmt.Errorf("invalid URL: %w", err)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("URL has no host")
	}
	host := u.Hostname()
	port := 0
	if ps := u.Port(); ps != "" {
		port, err = strconv.Atoi(ps)
		if err != nil {
			return nil, fmt.Errorf("invalid port %q", ps)
		}
	}
	path := u.Path
	if path == "" {
		path = "/"
	}
	k := KindHost
	if net.ParseIP(host) != nil {
		k = KindIP
	}
	return []Endpoint{{
		Raw:    token,
		Host:   host,
		Kind:   k,
		Scheme: u.Scheme,
		Port:   port,
		Path:   path,
	}}, nil
}

func parseHostPort(token string) ([]Endpoint, error) {
	path := "/"
	hostport := token
	if i := strings.IndexByte(token, '/'); i >= 0 {
		hostport = token[:i]
		path = token[i:]
	}

	host := hostport
	port := 0
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		host = h
		pn, perr := strconv.Atoi(p)
		if perr != nil {
			return nil, fmt.Errorf("invalid port %q", p)
		}
		port = pn
	} else if strings.Count(hostport, ":") >= 2 && net.ParseIP(hostport) != nil {
		// Bare IPv6 literal without brackets/port.
		host = hostport
	}

	if host == "" {
		return nil, fmt.Errorf("empty host")
	}
	k := KindHost
	if net.ParseIP(host) != nil {
		k = KindIP
	}
	return []Endpoint{{
		Raw:  token,
		Host: host,
		Kind: k,
		Port: port,
		Path: path,
	}}, nil
}

func expandCIDR(cidr string) ([]Endpoint, error) {
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}
	if ip.To4() == nil {
		return nil, fmt.Errorf("only IPv4 CIDR expansion is supported")
	}
	var out []Endpoint
	for cur := ip.Mask(ipnet.Mask); ipnet.Contains(cur); cur = nextIP(cur) {
		out = append(out, Endpoint{
			Raw:  cidr,
			Host: cur.String(),
			Kind: KindIP,
			Path: "/",
		})
		if len(out) > maxExpansion {
			return nil, fmt.Errorf("CIDR expands to more than %d hosts", maxExpansion)
		}
	}
	return out, nil
}

const maxExpansion = 65536

type ipRange struct{ lo, hi net.IP }

func splitRange(token string) (ipRange, bool) {
	// Strip any path.
	hp := token
	if i := strings.IndexByte(token, '/'); i >= 0 {
		hp = token[:i]
	}
	i := strings.IndexByte(hp, '-')
	if i < 0 {
		return ipRange{}, false
	}
	loStr := hp[:i]
	hiStr := hp[i+1:]
	lo := net.ParseIP(loStr)
	if lo == nil || lo.To4() == nil {
		return ipRange{}, false
	}
	// Short form: last-octet only, e.g. 10.0.0.1-9
	if !strings.Contains(hiStr, ".") {
		last, err := strconv.Atoi(hiStr)
		if err != nil || last < 0 || last > 255 {
			return ipRange{}, false
		}
		hi := make(net.IP, len(lo.To4()))
		copy(hi, lo.To4())
		hi[3] = byte(last)
		return ipRange{lo: lo.To4(), hi: hi}, true
	}
	hi := net.ParseIP(hiStr)
	if hi == nil || hi.To4() == nil {
		return ipRange{}, false
	}
	return ipRange{lo: lo.To4(), hi: hi.To4()}, true
}

func expandRange(lo, hi net.IP, raw string) ([]Endpoint, error) {
	if ipLess(hi, lo) {
		return nil, fmt.Errorf("range end precedes start")
	}
	var out []Endpoint
	for cur := dup(lo); ; cur = nextIP(cur) {
		out = append(out, Endpoint{Raw: raw, Host: cur.String(), Kind: KindIP, Path: "/"})
		if cur.Equal(hi) {
			break
		}
		if len(out) > maxExpansion {
			return nil, fmt.Errorf("range expands to more than %d hosts", maxExpansion)
		}
	}
	return out, nil
}

func dup(ip net.IP) net.IP {
	b := make(net.IP, len(ip))
	copy(b, ip)
	return b
}

func nextIP(ip net.IP) net.IP {
	n := dup(ip)
	for i := len(n) - 1; i >= 0; i-- {
		n[i]++
		if n[i] != 0 {
			break
		}
	}
	return n
}

func ipLess(a, b net.IP) bool {
	a4, b4 := a.To4(), b.To4()
	if a4 == nil || b4 == nil {
		return false
	}
	for i := 0; i < 4; i++ {
		if a4[i] != b4[i] {
			return a4[i] < b4[i]
		}
	}
	return false
}
