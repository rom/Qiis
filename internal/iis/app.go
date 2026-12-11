package iis

import (
	"regexp"
	"strings"

	"github.com/rom/qiis/internal/probe"
)

// analyzeApp identifies well-known IIS-hosted applications (Microsoft Exchange,
// SharePoint, and others) from passive response signals. These products carry
// large, frequently-exploited CVE histories, so pinning them sharply improves
// vulnerability correlation.
func analyzeApp(resp *probe.Response, ev *evset, r *Result, probePath string) {
	if resp == nil || resp.Header == nil {
		return
	}
	h := resp.Header

	// --- Microsoft Exchange / Outlook Web Access ---
	if v := h.Get("X-OWA-Version"); v != "" {
		setApp(r, "Microsoft Exchange", v)
		ev.add(Evidence{Signal: "exchange-owa-version", Source: "header", Where: "X-OWA-Version",
			Detail: "Exchange OWA version header", Data: v, Tier: TierConfirmed, Weight: 30, Probe: probePath})
		r.IsIIS = true
	}
	if fe := h.Get("X-FEServer"); fe != "" && r.App == "" {
		setApp(r, "Microsoft Exchange", "")
		ev.add(Evidence{Signal: "exchange-feserver", Source: "header", Where: "X-FEServer",
			Detail: "Exchange front-end server header", Data: snippet(fe, 40), Tier: TierStrong, Weight: 20, Probe: probePath})
		r.IsIIS = true
	}
	if dav := h.Get("X-OWA-DiagnosticsInfo"); dav != "" {
		setApp(r, "Microsoft Exchange", r.AppVersion)
	}

	// --- Microsoft SharePoint ---
	if v := h.Get("MicrosoftSharePointTeamServices"); v != "" {
		setApp(r, "Microsoft SharePoint", v)
		ev.add(Evidence{Signal: "sharepoint-version", Source: "header", Where: "MicrosoftSharePointTeamServices",
			Detail: "SharePoint team services version header", Data: v, Tier: TierConfirmed, Weight: 30, Probe: probePath})
		r.IsIIS = true
		r.ASPNet = true
	}
	if h.Get("X-SharePointHealthScore") != "" || h.Get("SPRequestGuid") != "" || h.Get("X-SharePointHealthScore") != "" {
		if r.App == "" {
			setApp(r, "Microsoft SharePoint", "")
		}
		ev.add(Evidence{Signal: "sharepoint-header", Source: "header", Where: "SPRequestGuid/X-SharePointHealthScore",
			Detail: "SharePoint runtime header present", Tier: TierStrong, Weight: 20, Probe: probePath})
		r.IsIIS = true
	}

	// --- Other common IIS-hosted products ---
	if v := h.Get("X-OWA-Version"); v == "" {
		if rb := h.Get("RTSP-Server"); rb != "" { // rare; ignore
			_ = rb
		}
	}
	if v := h.Get("X-Powered-By-Plesk"); v != "" {
		r.addModule(Module{Name: "Plesk (control panel)", Source: "header", Tier: TierLikely})
	}
}

func setApp(r *Result, name, ver string) {
	r.App = name
	if ver != "" {
		r.AppVersion = ver
	}
}

var reSharePointBody = regexp.MustCompile(`(?i)_spPageContextInfo|SharePoint\.Portal|/_layouts/15/`)

// analyzeAppBody adds body-based app signals (login pages, layout paths).
func analyzeAppBody(resp *probe.Response, ev *evset, r *Result, probePath string) {
	if resp == nil || len(resp.Body) == 0 {
		return
	}
	body := resp.BodyString()
	if reSharePointBody.MatchString(body) && !r.IsApp("SharePoint") {
		setApp(r, "Microsoft SharePoint", r.AppVersion)
		ev.add(Evidence{Signal: "sharepoint-body", Source: "body", Where: "body",
			Detail: "SharePoint client context / layout markers in body", Tier: TierStrong, Weight: 20, Probe: probePath})
		r.ASPNet = true
	}
	if strings.Contains(body, "Outlook Web App") || strings.Contains(body, "owaLogin") || strings.Contains(body, "/owa/auth/") {
		if !r.IsApp("Exchange") {
			setApp(r, "Microsoft Exchange", r.AppVersion)
		}
		ev.add(Evidence{Signal: "exchange-owa-body", Source: "body", Where: "body",
			Detail: "Outlook Web App login markers in body", Tier: TierStrong, Weight: 20, Probe: probePath})
	}
}
