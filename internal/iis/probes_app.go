package iis

import (
	"strings"

	"github.com/rom/qiis/internal/probe"
)

// init appends application-discovery and configuration-exposure probes to the
// deep-probe set. All are plain read-only GETs.
func init() {
	deepProbePaths = append(deepProbePaths, appProbePaths...)
}

var appProbePaths = []deepProbeDef{
	{
		Path: "/owa/", Desc: "Exchange Outlook Web App", Category: "app",
		Check: func(resp *probe.Response, ev *evset, r *Result) {
			body := resp.BodyString()
			if resp.StatusCode != 404 && (strings.Contains(body, "Outlook") ||
				strings.Contains(resp.GetHeader("Location"), "/owa/auth") || resp.GetHeader("X-OWA-Version") != "") {
				setApp(r, "Microsoft Exchange", r.AppVersion)
				ev.add(Evidence{Signal: "owa-endpoint", Source: "behavior", Where: "/owa/",
					Detail: "Exchange OWA endpoint responded", Tier: TierStrong, Weight: 25, Probe: "/owa/"})
				r.IsIIS = true
			}
		},
	},
	{
		Path: "/ecp/", Desc: "Exchange Control Panel", Category: "app",
		Check: func(resp *probe.Response, ev *evset, r *Result) {
			if resp.StatusCode != 404 && (strings.Contains(resp.GetHeader("Location"), "/owa/auth") ||
				strings.Contains(resp.GetHeader("Location"), "/ecp") || resp.GetHeader("X-OWA-Version") != "") {
				setApp(r, "Microsoft Exchange", r.AppVersion)
				r.addModule(Module{Name: "Exchange Control Panel (/ecp)", Source: "behavior", Tier: TierStrong})
				ev.add(Evidence{Signal: "ecp-endpoint", Source: "behavior", Where: "/ecp/",
					Detail: "Exchange Control Panel endpoint present (ProxyLogon/ProxyShell surface)",
					Tier:   TierStrong, Weight: 20, Probe: "/ecp/"})
				r.IsIIS = true
			}
		},
	},
	{
		Path: "/_layouts/15/start.aspx", Desc: "SharePoint layouts", Category: "app",
		Check: func(resp *probe.Response, ev *evset, r *Result) {
			if resp.StatusCode != 404 || resp.GetHeader("MicrosoftSharePointTeamServices") != "" {
				if resp.GetHeader("MicrosoftSharePointTeamServices") != "" || resp.StatusCode == 200 || resp.StatusCode == 302 || resp.StatusCode == 401 {
					setApp(r, "Microsoft SharePoint", r.AppVersion)
					ev.add(Evidence{Signal: "sharepoint-layouts", Source: "behavior", Where: "/_layouts/15/",
						Detail: "SharePoint /_layouts/ endpoint present", Tier: TierStrong, Weight: 20, Probe: "/_layouts/15/start.aspx"})
					r.IsIIS = true
					r.ASPNet = true
				}
			}
		},
	},
	{
		Path: "/_vti_inf.html", Desc: "FrontPage/SharePoint info", Category: "app",
		Check: func(resp *probe.Response, ev *evset, r *Result) {
			if resp.StatusCode == 200 && strings.Contains(resp.BodyString(), "FrontPage") {
				r.addModule(Module{Name: "FrontPage/SharePoint (_vti_inf)", Source: "behavior", Tier: TierLikely})
				r.IsIIS = true
			}
		},
	},
	{
		Path: "/web.config", Desc: "exposed web.config", Category: "config",
		Check: func(resp *probe.Response, ev *evset, r *Result) {
			body := resp.BodyString()
			if resp.StatusCode == 200 && strings.Contains(body, "<configuration") {
				ev.add(Evidence{Signal: "webconfig-exposed", Source: "behavior", Where: "/web.config",
					Detail: "web.config is readable over HTTP — leaks connection strings, keys and config",
					Tier:   TierConfirmed, Weight: 10, Probe: "/web.config"})
				r.addModule(Module{Name: "web.config exposed", Source: "behavior", Tier: TierConfirmed})
				r.ASPNet = true
				if strings.Contains(body, "machineKey") || strings.Contains(body, "validationKey") {
					r.addModule(Module{Name: "machineKey disclosed", Source: "web.config", Tier: TierConfirmed})
				}
			}
		},
	},
	{
		Path: "/global.asax", Desc: "exposed global.asax", Category: "config",
		Check: func(resp *probe.Response, ev *evset, r *Result) {
			if resp.StatusCode == 200 && strings.Contains(strings.ToLower(resp.BodyString()), "application") &&
				strings.Contains(resp.BodyString(), "<%@") {
				ev.add(Evidence{Signal: "globalasax-exposed", Source: "behavior", Where: "/global.asax",
					Detail: "global.asax source is readable", Tier: TierConfirmed, Weight: 8, Probe: "/global.asax"})
				r.addModule(Module{Name: "global.asax exposed", Source: "behavior", Tier: TierConfirmed})
				r.ASPNet = true
			}
		},
	},
}
