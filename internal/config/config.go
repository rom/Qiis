// Package config parses a small YAML-subset configuration file that mirrors the
// command-line flags, so a scan can be driven entirely from a file. Only flat
// "key: value" pairs, inline [a, b] lists, and repeated keys are supported.
package config

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

// Values holds parsed config as ordered multi-maps. Scalar lookups use Get;
// list lookups use GetAll.
type Values struct {
	m map[string][]string
}

// Load reads and parses a config file.
func Load(path string) (*Values, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	v := &Values{m: map[string][]string{}}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// List item continuation: "- value"
		if strings.HasPrefix(line, "- ") {
			return nil, fmt.Errorf("line %d: block list syntax not supported; use inline [a, b]", lineNo)
		}
		i := strings.IndexByte(line, ':')
		if i < 0 {
			return nil, fmt.Errorf("line %d: expected key: value", lineNo)
		}
		key := strings.TrimSpace(line[:i])
		val := strings.TrimSpace(line[i+1:])
		val = stripComment(val)
		val = unquote(val)
		if key == "" {
			return nil, fmt.Errorf("line %d: empty key", lineNo)
		}
		if strings.HasPrefix(val, "[") && strings.HasSuffix(val, "]") {
			inner := strings.TrimSuffix(strings.TrimPrefix(val, "["), "]")
			for _, part := range strings.Split(inner, ",") {
				p := unquote(strings.TrimSpace(part))
				if p != "" {
					v.m[key] = append(v.m[key], p)
				}
			}
			continue
		}
		v.m[key] = append(v.m[key], val)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return v, nil
}

// Get returns the last scalar value for key, or "".
func (v *Values) Get(key string) string {
	if v == nil {
		return ""
	}
	xs := v.m[key]
	if len(xs) == 0 {
		return ""
	}
	return xs[len(xs)-1]
}

// GetAll returns all values for key.
func (v *Values) GetAll(key string) []string {
	if v == nil {
		return nil
	}
	return v.m[key]
}

// Has reports whether key is present.
func (v *Values) Has(key string) bool {
	if v == nil {
		return false
	}
	_, ok := v.m[key]
	return ok
}

// Keys lists all keys present (unordered).
func (v *Values) Keys() []string {
	if v == nil {
		return nil
	}
	out := make([]string, 0, len(v.m))
	for k := range v.m {
		out = append(out, k)
	}
	return out
}

func stripComment(s string) string {
	// Only strip an unquoted trailing comment.
	if strings.HasPrefix(s, "\"") || strings.HasPrefix(s, "'") {
		return s
	}
	if i := strings.Index(s, " #"); i >= 0 {
		return strings.TrimSpace(s[:i])
	}
	return s
}

func unquote(s string) string {
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}
