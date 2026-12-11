package iis

import (
	"github.com/rom/qiis/internal/probe"
	"github.com/rom/qiis/internal/webserver"
)

// applyFrontLayer runs front-layer (CDN/WAF/proxy/LB) detection and records the
// summary on the Result. It must run before correlate() so that front-layer
// dependent catalogue entries (e.g. the F5-attributed CVE) can match.
func applyFrontLayer(resp *probe.Response, r *Result) {
	info := webserver.Detect(resp)
	if s := info.Summary(); s != "" {
		r.FrontLayer = s
	}
	if info.Concealed {
		r.Concealed = true
	}
	for _, name := range info.WAF {
		r.addModule(Module{Name: "Front: WAF — " + name, Source: "front-layer", Tier: TierLikely})
	}
	for _, name := range info.CDN {
		r.addModule(Module{Name: "Front: CDN — " + name, Source: "front-layer", Tier: TierLikely})
	}
	for _, name := range info.LoadBal {
		r.addModule(Module{Name: "Front: LB — " + name, Source: "front-layer", Tier: TierLikely})
	}
}
