package iis

import (
	"strconv"
	"strings"
)

// cmpVersion compares dotted numeric versions. Returns -1, 0, or 1.
func cmpVersion(a, b string) int {
	as := splitVer(a)
	bs := splitVer(b)
	for i := 0; i < len(as) || i < len(bs); i++ {
		var ai, bi int
		if i < len(as) {
			ai = as[i]
		}
		if i < len(bs) {
			bi = bs[i]
		}
		if ai != bi {
			if ai < bi {
				return -1
			}
			return 1
		}
	}
	return 0
}

func splitVer(v string) []int {
	v = strings.TrimSpace(v)
	parts := strings.Split(v, ".")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		n, err := strconv.Atoi(strings.TrimFunc(p, func(r rune) bool { return r < '0' || r > '9' }))
		if err != nil {
			n = 0
		}
		out = append(out, n)
	}
	return out
}

// iisAtMost reports whether the detected IIS version is <= ceiling.
func (r *Result) iisAtMost(ceiling string) bool {
	if r.IISVersion == "" {
		return false
	}
	return cmpVersion(r.IISVersion, ceiling) <= 0
}

// iisAtLeast reports whether the detected IIS version is >= floor.
func (r *Result) iisAtLeast(floor string) bool {
	if r.IISVersion == "" {
		return false
	}
	return cmpVersion(r.IISVersion, floor) >= 0
}

// iisEquals reports an exact IIS version match.
func (r *Result) iisEquals(v string) bool {
	return r.IISVersion != "" && cmpVersion(r.IISVersion, v) == 0
}

// isFramework reports whether ASP.NET Framework (not Core) was identified.
func (r *Result) isFramework() bool {
	return r.ASPNet && r.ASPNetKind == "framework"
}

// containsFold reports whether s contains sub, ignoring case.
func containsFold(s, sub string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(sub))
}
