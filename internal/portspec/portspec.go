// Package portspec parses port specifications such as "80,443,8000-8100".
package portspec

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// DefaultWebPorts are the ports scanned when no --ports flag is given. They
// cover the common plaintext and TLS web ports used by IIS deployments.
var DefaultWebPorts = []int{80, 443, 8080, 8443, 8000, 8008, 8888, 5985, 5986}

// Named shortcuts expand to a port list.
var named = map[string][]int{
	"web": {80, 443, 8080, 8443, 8000, 8008, 8888},
	"iis": {80, 443, 8080, 8443, 5985, 5986}, // incl. WinRM/WSMan management
	"all-web": {80, 81, 443, 591, 1080, 2080, 2443, 3000, 4443, 5000, 5985, 5986,
		7001, 8000, 8008, 8080, 8081, 8088, 8090, 8443, 8880, 8888, 9000, 9080, 9443},
}

// Parse turns a spec string into a sorted, de-duplicated list of ports.
// An empty spec yields DefaultWebPorts.
func Parse(spec string) ([]int, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return append([]int(nil), DefaultWebPorts...), nil
	}
	if ports, ok := named[strings.ToLower(spec)]; ok {
		return append([]int(nil), ports...), nil
	}

	set := map[int]struct{}{}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if ports, ok := named[strings.ToLower(part)]; ok {
			for _, p := range ports {
				set[p] = struct{}{}
			}
			continue
		}
		if i := strings.IndexByte(part, '-'); i >= 0 {
			lo, err := parsePort(part[:i])
			if err != nil {
				return nil, err
			}
			hi, err := parsePort(part[i+1:])
			if err != nil {
				return nil, err
			}
			if hi < lo {
				lo, hi = hi, lo
			}
			if hi-lo > 65535 {
				return nil, fmt.Errorf("port range too large: %s", part)
			}
			for p := lo; p <= hi; p++ {
				set[p] = struct{}{}
			}
			continue
		}
		p, err := parsePort(part)
		if err != nil {
			return nil, err
		}
		set[p] = struct{}{}
	}

	out := make([]int, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Ints(out)
	return out, nil
}

func parsePort(s string) (int, error) {
	s = strings.TrimSpace(s)
	p, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	if p < 1 || p > 65535 {
		return 0, fmt.Errorf("port out of range: %d", p)
	}
	return p, nil
}

// IsTLSPort reports whether a port is conventionally TLS-wrapped.
func IsTLSPort(p int) bool {
	switch p {
	case 443, 8443, 4443, 2443, 9443, 5986:
		return true
	}
	return false
}
