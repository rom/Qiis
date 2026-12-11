// Package webserver identifies the front layer in front of (or instead of) an
// IIS origin: CDNs, WAFs, reverse proxies and load balancers. A detected front
// layer means the origin's own IIS/ASP.NET headers may be stripped, rewritten,
// or spoofed, so detection confidence should be read with that caveat.
package webserver

import (
	"sort"
	"strings"

	"github.com/rom/qiis/internal/probe"
)

// Info summarises front-layer detection.
type Info struct {
	Product   string   `json:"product,omitempty"` // generic server product if not IIS
	CDN       []string `json:"cdn,omitempty"`
	WAF       []string `json:"waf,omitempty"`
	Proxy     []string `json:"proxy,omitempty"`
	LoadBal   []string `json:"load_balancer,omitempty"`
	Concealed bool     `json:"concealed"`
	Evidence  []string `json:"evidence,omitempty"`
}

// Summary renders a one-line description, or "".
func (i Info) Summary() string {
	var parts []string
	add := func(label string, xs []string) {
		if len(xs) > 0 {
			parts = append(parts, label+": "+strings.Join(xs, ", "))
		}
	}
	add("CDN", i.CDN)
	add("WAF", i.WAF)
	add("proxy", i.Proxy)
	add("LB", i.LoadBal)
	return strings.Join(parts, "; ")
}

type sig struct {
	kind   string // cdn|waf|proxy|lb
	name   string
	header string // header name to check (empty = any)
	needle string // case-insensitive substring in header value, cookie, or body
	where  string // "header"|"cookie"|"body"
}

var signatures = []sig{
	// CDNs
	{"cdn", "Cloudflare", "Server", "cloudflare", "header"},
	{"cdn", "Cloudflare", "CF-RAY", "", "header"},
	{"cdn", "Akamai", "", "akamai", "header"},
	{"cdn", "Akamai", "X-Akamai-Transformed", "", "header"},
	{"cdn", "Fastly", "", "fastly", "header"},
	{"cdn", "Amazon CloudFront", "", "cloudfront", "header"},
	{"cdn", "Amazon CloudFront", "X-Amz-Cf-Id", "", "header"},
	{"cdn", "Azure Front Door", "X-Azure-Ref", "", "header"},
	{"cdn", "Azure CDN", "", "windows-azure", "header"},
	{"cdn", "Sucuri", "X-Sucuri-ID", "", "header"},
	{"cdn", "StackPath/Highwinds", "", "highwinds", "header"},

	// WAFs
	{"waf", "Cloudflare WAF", "cf-mitigated", "", "header"},
	{"waf", "Sucuri CloudProxy", "Server", "sucuri", "header"},
	{"waf", "Imperva Incapsula", "X-Iinfo", "", "header"},
	{"waf", "Imperva Incapsula", "Set-Cookie", "incap_ses", "cookie"},
	{"waf", "Imperva Incapsula", "Set-Cookie", "visid_incap", "cookie"},
	{"waf", "F5 BIG-IP ASM", "", "bigipserver", "cookie"},
	{"waf", "ModSecurity", "Server", "mod_security", "header"},
	{"waf", "ModSecurity", "", "mod_security", "body"},
	{"waf", "Barracuda", "Set-Cookie", "barra_counter_session", "cookie"},
	{"waf", "Citrix NetScaler", "Set-Cookie", "ns_af", "cookie"},
	{"waf", "Citrix NetScaler", "Via", "ns-cache", "header"},
	{"waf", "Wordfence", "", "wordfence", "body"},
	{"waf", "FortiWeb", "Set-Cookie", "cookiesession1", "cookie"},

	// Reverse proxies
	{"proxy", "nginx", "Server", "nginx", "header"},
	{"proxy", "Apache", "Server", "apache", "header"},
	{"proxy", "HAProxy", "", "haproxy", "header"},
	{"proxy", "Varnish", "", "varnish", "header"},
	{"proxy", "Squid", "Via", "squid", "header"},
	{"proxy", "Envoy", "Server", "envoy", "header"},
	{"proxy", "IIS ARR", "X-Powered-By", "arr", "header"},

	// Load balancers
	{"lb", "F5 BIG-IP", "", "bigipserver", "cookie"},
	{"lb", "F5 BIG-IP", "Server", "big-ip", "header"},
	{"lb", "AWS ELB", "Set-Cookie", "awsalb", "cookie"},
	{"lb", "AWS ELB", "Set-Cookie", "awselb", "cookie"},
	{"lb", "Citrix NetScaler", "Set-Cookie", "citrix_ns_id", "cookie"},
}

// Detect inspects a response for front-layer products.
func Detect(resp *probe.Response) Info {
	var info Info
	if resp == nil {
		return info
	}
	cdn := map[string]bool{}
	waf := map[string]bool{}
	proxy := map[string]bool{}
	lb := map[string]bool{}

	cookies := strings.ToLower(strings.Join(resp.Header.Values("Set-Cookie"), "\n"))
	body := strings.ToLower(resp.BodyString())

	for _, s := range signatures {
		matched := false
		switch s.where {
		case "cookie":
			matched = strings.Contains(cookies, strings.ToLower(s.needle))
		case "body":
			matched = s.needle != "" && strings.Contains(body, strings.ToLower(s.needle))
		default: // header
			if s.header != "" {
				val := resp.Header.Get(s.header)
				if s.needle == "" {
					matched = val != ""
				} else {
					matched = strings.Contains(strings.ToLower(val), strings.ToLower(s.needle))
				}
			} else if s.needle != "" {
				// any header value
				for _, vs := range resp.Header {
					for _, v := range vs {
						if strings.Contains(strings.ToLower(v), strings.ToLower(s.needle)) {
							matched = true
						}
					}
				}
			}
		}
		if !matched {
			continue
		}
		switch s.kind {
		case "cdn":
			cdn[s.name] = true
		case "waf":
			waf[s.name] = true
		case "proxy":
			proxy[s.name] = true
		case "lb":
			lb[s.name] = true
		}
		info.Evidence = append(info.Evidence, s.name+" ("+s.where+")")
	}

	info.CDN = keys(cdn)
	info.WAF = keys(waf)
	info.Proxy = keys(proxy)
	info.LoadBal = keys(lb)
	info.Concealed = len(info.CDN) > 0 || len(info.WAF) > 0 ||
		containsNonIISProxy(info.Proxy)

	// Generic non-IIS product from Server header when IIS is not the server.
	server := resp.Header.Get("Server")
	ls := strings.ToLower(server)
	if server != "" && !strings.Contains(ls, "iis") && !strings.Contains(ls, "httpapi") {
		info.Product = server
	}
	return info
}

func containsNonIISProxy(ps []string) bool {
	for _, p := range ps {
		if p != "IIS ARR" {
			return true
		}
	}
	return false
}

func keys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
