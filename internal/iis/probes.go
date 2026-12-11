package iis

import (
	"strings"

	"github.com/rom/qiis/internal/probe"
)

// deepProbeDef is a single read-only endpoint probe with a checker.
type deepProbeDef struct {
	Path     string
	Desc     string
	Category string // "" / "handler" (always), "app", or "config" — gated by Features
	Check    func(resp *probe.Response, ev *evset, r *Result)
}

// deepProbePaths are the extra endpoints fetched in deep mode. Each is a plain
// GET; none carries an exploit payload. They surface IIS/ASP.NET artefacts,
// handlers, and exposed diagnostics.
var deepProbePaths = []deepProbeDef{
	{
		Path: "/iisstart.htm", Desc: "IIS default start page",
		Check: func(resp *probe.Response, ev *evset, r *Result) {
			if resp.StatusCode == 200 && (strings.Contains(resp.BodyString(), "iisstart") ||
				reIISTitle.MatchString(resp.BodyString())) {
				ev.add(Evidence{Signal: "iisstart-page", Source: "behavior", Where: "/iisstart.htm",
					Detail: "Default IIS start page present", Tier: TierStrong, Weight: 40, Probe: "/iisstart.htm"})
				r.IsIIS = true
			}
		},
	},
	{
		Path: "/welcome.png", Desc: "IIS welcome image",
		Check: func(resp *probe.Response, ev *evset, r *Result) {
			if resp.StatusCode == 200 && strings.HasPrefix(resp.GetHeader("Content-Type"), "image/png") {
				ev.add(Evidence{Signal: "iis-welcome-png", Source: "behavior", Where: "/welcome.png",
					Detail: "IIS default welcome.png served", Tier: TierLikely, Weight: 20, Probe: "/welcome.png"})
				r.IsIIS = true
			}
		},
	},
	{
		Path: "/aspnet_client/", Desc: "ASP.NET client-script directory",
		Check: func(resp *probe.Response, ev *evset, r *Result) {
			if resp.StatusCode == 200 || resp.StatusCode == 403 {
				ev.add(Evidence{Signal: "aspnet-client-dir", Source: "behavior", Where: "/aspnet_client/",
					Detail: "/aspnet_client/ directory present (ASP.NET runtime scaffolding)",
					Tier:   TierLikely, Weight: 20, Probe: "/aspnet_client/"})
				r.ASPNet = true
			}
		},
	},
	{
		Path: "/trace.axd", Desc: "ASP.NET application trace viewer",
		Check: func(resp *probe.Response, ev *evset, r *Result) {
			body := resp.BodyString()
			if resp.StatusCode == 200 && strings.Contains(body, "Application Trace") {
				ev.add(Evidence{Signal: "trace-axd-open", Source: "behavior", Where: "/trace.axd",
					Detail: "trace.axd is ENABLED and readable — leaks requests, headers, and state",
					Tier:   TierConfirmed, Weight: 35, Probe: "/trace.axd"})
				r.ASPNet = true
				r.ASPNetKind = "framework"
				r.addModule(Module{Name: "ASP.NET Tracing (trace.axd exposed)", Source: "behavior", Tier: TierConfirmed})
			} else if resp.StatusCode == 403 && strings.Contains(body, "Trace") {
				r.ASPNet = true
			}
		},
	},
	{
		Path: "/elmah.axd", Desc: "ELMAH error log handler",
		Check: func(resp *probe.Response, ev *evset, r *Result) {
			body := resp.BodyString()
			if resp.StatusCode == 200 && (strings.Contains(body, "Error Log for") || strings.Contains(body, "ELMAH")) {
				ev.add(Evidence{Signal: "elmah-open", Source: "behavior", Where: "/elmah.axd",
					Detail: "ELMAH error log is readable — may leak exceptions and stack traces",
					Tier:   TierConfirmed, Weight: 25, Probe: "/elmah.axd"})
				r.ASPNet = true
				r.addModule(Module{Name: "ELMAH (exposed)", Source: "behavior", Tier: TierConfirmed})
			}
		},
	},
	{
		Path: "/WebResource.axd", Desc: "ASP.NET WebForms resource handler",
		Check: func(resp *probe.Response, ev *evset, r *Result) {
			// A bare request yields 404/500 from the axd handler itself, which still
			// proves the handler is registered.
			if resp.StatusCode == 404 || resp.StatusCode == 500 {
				if r.ASPNet || resp.GetHeader("X-AspNet-Version") != "" || reYSOD.MatchString(resp.BodyString()) {
					ev.add(Evidence{Signal: "webresource-axd", Source: "behavior", Where: "/WebResource.axd",
						Detail: "WebResource.axd handler registered — ASP.NET Web Forms",
						Tier:   TierStrong, Weight: 20, Probe: "/WebResource.axd"})
					r.ASPNet = true
					r.ASPNetKind = "framework"
				}
			}
		},
	},
	{
		Path: "/ScriptResource.axd", Desc: "ASP.NET AJAX script resource handler",
		Check: func(resp *probe.Response, ev *evset, r *Result) {
			if (resp.StatusCode == 404 || resp.StatusCode == 500) &&
				(reYSOD.MatchString(resp.BodyString()) || resp.GetHeader("X-AspNet-Version") != "") {
				ev.add(Evidence{Signal: "scriptresource-axd", Source: "behavior", Where: "/ScriptResource.axd",
					Detail: "ScriptResource.axd handler registered — ASP.NET AJAX",
					Tier:   TierStrong, Weight: 15, Probe: "/ScriptResource.axd"})
				r.ASPNet = true
				r.addModule(Module{Name: "ASP.NET AJAX (ScriptResource)", Source: "behavior", Tier: TierStrong})
			}
		},
	},
	{
		Path: "/default.aspx", Desc: "ASP.NET Web Forms default document",
		Check: func(resp *probe.Response, ev *evset, r *Result) {
			if resp.StatusCode == 200 || resp.StatusCode == 500 {
				if reViewState.MatchString(resp.BodyString()) || resp.GetHeader("X-AspNet-Version") != "" {
					ev.add(Evidence{Signal: "default-aspx", Source: "behavior", Where: "/default.aspx",
						Detail: "default.aspx present (ASP.NET Web Forms)", Tier: TierStrong, Weight: 20, Probe: "/default.aspx"})
					r.ASPNet = true
					r.ASPNetKind = "framework"
				}
			}
		},
	},
	{
		Path: "/_vti_bin/", Desc: "FrontPage/SharePoint vti_bin",
		Check: func(resp *probe.Response, ev *evset, r *Result) {
			if resp.StatusCode != 404 {
				r.addModule(Module{Name: "FrontPage/SharePoint (_vti_bin)", Detail: "status " + resp.Status, Source: "behavior", Tier: TierLikely})
				r.IsIIS = true
			}
		},
	},
	{
		Path: "/remote/", Desc: "generic directory",
		Check: func(resp *probe.Response, ev *evset, r *Result) {
			detectDirListing(resp, ev, r, "/remote/")
		},
	},
}

// detectDirListing flags the IIS directory-browsing listing format.
func detectDirListing(resp *probe.Response, ev *evset, r *Result, path string) {
	body := resp.BodyString()
	if resp.StatusCode == 200 && strings.Contains(body, "<pre>") &&
		(strings.Contains(body, "[To Parent Directory]") || strings.Contains(body, "Directory Listing")) {
		ev.add(Evidence{Signal: "dir-listing", Source: "behavior", Where: path,
			Detail: "IIS directory browsing is enabled", Tier: TierStrong, Weight: 15, Probe: path})
		r.addModule(Module{Name: "Directory Browsing (enabled)", Source: "behavior", Tier: TierStrong})
		r.IsIIS = true
	}
}
