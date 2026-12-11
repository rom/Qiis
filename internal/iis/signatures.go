package iis

import (
	"regexp"
	"strings"

	"github.com/rom/qiis/internal/probe"
)

// ---- Header signals -------------------------------------------------------

// analyzeHeaders inspects response headers and adds evidence/results.
func analyzeHeaders(resp *probe.Response, ev *evset, r *Result, probePath string) {
	if resp == nil || resp.Header == nil {
		return
	}
	h := resp.Header

	server := h.Get("Server")
	if server != "" {
		if v := parseIISVersion(server); v != "" {
			ev.add(Evidence{
				Signal: "server-header-version", Source: "header", Where: "Server",
				Detail: "Server banner identifies IIS with version", Data: v,
				Snippet: snippet(server, 80), Tier: TierConfirmed, Weight: 80, Probe: probePath,
			})
			r.IISVersion = v
			r.IsIIS = true
		} else if strings.Contains(strings.ToLower(server), "iis") {
			ev.add(Evidence{
				Signal: "server-header-iis", Source: "header", Where: "Server",
				Detail: "Server banner mentions IIS", Snippet: snippet(server, 80),
				Tier: TierStrong, Weight: 55, Probe: probePath,
			})
			r.IsIIS = true
		}
		if isCoreServerBanner(server) {
			ev.add(Evidence{
				Signal: "kestrel", Source: "header", Where: "Server",
				Detail: "Kestrel server banner indicates ASP.NET Core", Snippet: snippet(server, 80),
				Tier: TierStrong, Weight: 40, Probe: probePath,
			})
			r.KestrelFront = true
			r.ASPNet = true
			r.ASPNetKind = "core"
		}
		if httpAPIBanner(server) {
			ev.add(Evidence{
				Signal: "http-sys", Source: "header", Where: "Server",
				Detail:  "Microsoft-HTTPAPI banner — request served by the http.sys kernel driver",
				Snippet: snippet(server, 80), Tier: TierStrong, Weight: 45, Probe: probePath,
			})
			r.addModule(Module{Name: "HTTP.sys", Detail: "kernel-mode HTTP stack", Source: "Server header", Tier: TierStrong})
			// http.sys is the Windows HTTP stack; IIS sits on top of it.
			r.IsIIS = true
		}
	}

	if xp := h.Get("X-Powered-By"); xp != "" {
		lxp := strings.ToLower(xp)
		if strings.Contains(lxp, "asp.net") {
			ev.add(Evidence{
				Signal: "x-powered-by-aspnet", Source: "header", Where: "X-Powered-By",
				Detail: "X-Powered-By declares ASP.NET", Snippet: snippet(xp, 80),
				Tier: TierStrong, Weight: 55, Probe: probePath,
			})
			r.ASPNet = true
		}
		if strings.Contains(lxp, "arr") {
			ev.add(Evidence{
				Signal: "arr", Source: "header", Where: "X-Powered-By",
				Detail: "Application Request Routing (ARR) reverse proxy", Snippet: snippet(xp, 80),
				Tier: TierStrong, Weight: 20, Probe: probePath,
			})
			r.addModule(Module{Name: "Application Request Routing (ARR)", Detail: "reverse proxy / load balancer", Source: "X-Powered-By", Tier: TierStrong})
			r.IsIIS = true
		}
		if strings.Contains(lxp, "owin") {
			ev.add(Evidence{
				Signal: "owin", Source: "header", Where: "X-Powered-By",
				Detail: "OWIN middleware pipeline", Snippet: snippet(xp, 80),
				Tier: TierLikely, Weight: 10, Probe: probePath,
			})
			r.addModule(Module{Name: "OWIN", Source: "X-Powered-By", Tier: TierLikely})
			r.ASPNet = true
		}
	}

	if av := h.Get("X-AspNet-Version"); av != "" {
		m := aspNetVerRe.FindString(av)
		ev.add(Evidence{
			Signal: "x-aspnet-version", Source: "header", Where: "X-AspNet-Version",
			Detail: "Explicit ASP.NET (Framework) runtime version", Data: m, Snippet: snippet(av, 80),
			Tier: TierConfirmed, Weight: 60, Probe: probePath,
		})
		r.ASPNet = true
		r.ASPNetKind = "framework"
		r.ASPNetVer = m
		if d := dotNetForASPNet(m); d != "" {
			r.DotNetVer = d
		}
	}

	if mv := h.Get("X-AspNetMvc-Version"); mv != "" {
		ev.add(Evidence{
			Signal: "x-aspnetmvc-version", Source: "header", Where: "X-AspNetMvc-Version",
			Detail: "ASP.NET MVC version", Data: strings.TrimSpace(mv), Snippet: snippet(mv, 80),
			Tier: TierConfirmed, Weight: 20, Probe: probePath,
		})
		r.ASPNet = true
		if r.ASPNetKind == "" {
			r.ASPNetKind = "framework"
		}
		r.MVCVersion = strings.TrimSpace(mv)
		r.addModule(Module{Name: "ASP.NET MVC", Version: strings.TrimSpace(mv), Source: "X-AspNetMvc-Version", Tier: TierConfirmed})
	}

	if sf := h.Get("X-SourceFiles"); sf != "" {
		ev.add(Evidence{
			Signal: "x-sourcefiles", Source: "header", Where: "X-SourceFiles",
			Detail:  "X-SourceFiles present — IIS/ASP.NET developer diagnostics header",
			Snippet: snippet(sf, 60), Tier: TierStrong, Weight: 30, Probe: probePath,
		})
		r.IsIIS = true
	}

	if mav := h.Get("MS-Author-Via"); mav != "" {
		lmav := strings.ToLower(mav)
		if strings.Contains(lmav, "dav") {
			r.addModule(Module{Name: "WebDAV", Detail: "MS-Author-Via: DAV", Source: "header", Tier: TierStrong})
			ev.add(Evidence{Signal: "webdav-header", Source: "header", Where: "MS-Author-Via",
				Detail: "WebDAV advertised via MS-Author-Via", Snippet: snippet(mav, 60),
				Tier: TierStrong, Weight: 15, Probe: probePath})
		}
		if strings.Contains(lmav, "ms-fp") {
			r.addModule(Module{Name: "FrontPage Server Extensions", Source: "header", Tier: TierLikely})
		}
	}

	if dav := h.Get("DAV"); dav != "" {
		r.addModule(Module{Name: "WebDAV", Detail: "DAV compliance classes: " + snippet(dav, 40), Source: "header", Tier: TierStrong})
	}

	if wa := h.Get("WWW-Authenticate"); wa != "" {
		lwa := strings.ToLower(wa)
		if strings.Contains(lwa, "ntlm") || strings.Contains(lwa, "negotiate") {
			r.addModule(Module{Name: "Windows Authentication", Detail: snippet(wa, 60), Source: "WWW-Authenticate", Tier: TierStrong})
			ev.add(Evidence{Signal: "windows-auth", Source: "header", Where: "WWW-Authenticate",
				Detail:  "NTLM/Negotiate authentication offered (Windows Integrated Auth)",
				Snippet: snippet(wa, 60), Tier: TierStrong, Weight: 30, Probe: probePath})
			r.IsIIS = true
		}
	}
	if h.Get("Persistent-Auth") != "" {
		r.addModule(Module{Name: "Windows Authentication", Detail: "Persistent-Auth header", Source: "header", Tier: TierLikely})
	}
}

// ---- Cookie signals -------------------------------------------------------

func analyzeCookies(resp *probe.Response, ev *evset, r *Result, probePath string) {
	if resp == nil {
		return
	}
	for _, sc := range resp.Header.Values("Set-Cookie") {
		name := cookieName(sc)
		upper := strings.ToUpper(name)
		switch {
		case name == "ASP.NET_SessionId":
			ev.add(Evidence{Signal: "aspnet-session-cookie", Source: "cookie", Where: "Set-Cookie",
				Detail: "ASP.NET_SessionId session cookie", Data: name,
				Tier: TierStrong, Weight: 45, Probe: probePath})
			r.ASPNet = true
			if r.ASPNetKind == "" {
				r.ASPNetKind = "framework"
			}
		case name == ".ASPXAUTH":
			ev.add(Evidence{Signal: "forms-auth-cookie", Source: "cookie", Where: "Set-Cookie",
				Detail: ".ASPXAUTH cookie — ASP.NET Forms Authentication in use", Data: name,
				Tier: TierStrong, Weight: 25, Probe: probePath})
			r.ASPNet = true
			r.ASPNetKind = "framework"
			r.addModule(Module{Name: "Forms Authentication", Source: "cookie", Tier: TierStrong})
		case name == ".ASPXANONYMOUS":
			r.ASPNet = true
			r.addModule(Module{Name: "Anonymous Identification", Source: "cookie", Tier: TierLikely})
		case name == "__RequestVerificationToken":
			r.ASPNet = true
			r.addModule(Module{Name: "ASP.NET Anti-Forgery", Source: "cookie", Tier: TierLikely})
		case strings.HasPrefix(name, ".AspNetCore."):
			ev.add(Evidence{Signal: "aspnetcore-cookie", Source: "cookie", Where: "Set-Cookie",
				Detail: "ASP.NET Core cookie prefix", Data: name,
				Tier: TierStrong, Weight: 35, Probe: probePath})
			r.ASPNet = true
			r.ASPNetKind = "core"
		case strings.HasPrefix(upper, "ASPSESSIONID"):
			ev.add(Evidence{Signal: "classic-asp-cookie", Source: "cookie", Where: "Set-Cookie",
				Detail: "ASPSESSIONID cookie — classic ASP session", Data: name,
				Tier: TierStrong, Weight: 45, Probe: probePath})
			r.ASPClassic = true
			r.IsIIS = true
		}
	}
}

func cookieName(setCookie string) string {
	sc := strings.TrimSpace(setCookie)
	if i := strings.IndexByte(sc, '='); i >= 0 {
		return strings.TrimSpace(sc[:i])
	}
	return sc
}

// ---- Body / error-page signals -------------------------------------------

var (
	reViewState   = regexp.MustCompile(`(?i)id="__VIEWSTATE"|name="__VIEWSTATE"`)
	reEventValid  = regexp.MustCompile(`(?i)id="__EVENTVALIDATION"`)
	reYSOD        = regexp.MustCompile(`(?i)Server Error in '[^']*' Application`)
	reDotNetVer   = regexp.MustCompile(`(?i)\.NET Framework Version:\s*</b>?\s*([0-9][0-9.]+)`)
	reASPNetVerB  = regexp.MustCompile(`(?i)ASP\.NET Version:\s*</b>?\s*([0-9][0-9.]+)`)
	reIISTitle    = regexp.MustCompile(`(?i)<title>\s*(IIS[^<]*|Microsoft Internet Information Services[^<]*)</title>`)
	reIISWelcome  = regexp.MustCompile(`(?i)iisstart\.(htm|png)|welcome\.png`)
	reHTTPSysErr  = regexp.MustCompile(`(?i)<h2>\s*<i>HTTP Error`)
	reRuntimeErr  = regexp.MustCompile(`(?i)Runtime Error`)
	reBadRequest  = regexp.MustCompile(`(?i)Bad Request\s*-\s*Invalid`)
	reDetailedErr = regexp.MustCompile(`(?i)An unhandled exception|Exception Details:`)
	reMachineKey  = regexp.MustCompile(`(?i)(validationKey|decryptionKey)\s*=\s*["'][0-9A-Fa-f]{16,}`)
)

func analyzeBody(resp *probe.Response, ev *evset, r *Result, probePath string) {
	if resp == nil || len(resp.Body) == 0 {
		return
	}
	body := resp.BodyString()

	if reViewState.MatchString(body) {
		ev.add(Evidence{Signal: "viewstate", Source: "body", Where: "__VIEWSTATE",
			Detail: "__VIEWSTATE hidden field — ASP.NET Web Forms", Snippet: "__VIEWSTATE",
			Tier: TierStrong, Weight: 45, Probe: probePath})
		r.ASPNet = true
		r.ASPNetKind = "framework"
		r.addModule(Module{Name: "ASP.NET Web Forms", Source: "body (__VIEWSTATE)", Tier: TierStrong})
	}
	if reEventValid.MatchString(body) {
		r.addModule(Module{Name: "ASP.NET Web Forms", Detail: "__EVENTVALIDATION", Source: "body", Tier: TierStrong})
		r.ASPNet = true
	}
	if reYSOD.MatchString(body) {
		ev.add(Evidence{Signal: "aspnet-ysod", Source: "error-page", Where: "body",
			Detail:  "ASP.NET 'Server Error in Application' page (Yellow Screen of Death)",
			Snippet: snippet(reYSOD.FindString(body), 80), Tier: TierStrong, Weight: 45, Probe: probePath})
		r.ASPNet = true
		r.ASPNetKind = "framework"
	}
	if m := reDotNetVer.FindStringSubmatch(body); len(m) == 2 {
		ev.add(Evidence{Signal: "dotnet-version-body", Source: "error-page", Where: "body",
			Detail: ".NET Framework version disclosed in error page", Data: m[1],
			Tier: TierConfirmed, Weight: 50, Probe: probePath})
		r.DotNetVer = ".NET Framework " + m[1]
		r.ASPNet = true
		r.ASPNetKind = "framework"
	}
	if m := reASPNetVerB.FindStringSubmatch(body); len(m) == 2 && r.ASPNetVer == "" {
		r.ASPNetVer = m[1]
		r.ASPNet = true
	}
	if m := reIISTitle.FindStringSubmatch(body); len(m) >= 2 {
		ev.add(Evidence{Signal: "iis-default-page", Source: "body", Where: "<title>",
			Detail: "IIS default/start page title", Snippet: snippet(m[1], 60),
			Tier: TierStrong, Weight: 40, Probe: probePath})
		r.IsIIS = true
	}
	if reIISWelcome.MatchString(body) {
		ev.add(Evidence{Signal: "iis-welcome-asset", Source: "body", Where: "body",
			Detail: "Reference to IIS start-page assets (iisstart/welcome.png)",
			Tier:   TierLikely, Weight: 25, Probe: probePath})
		r.IsIIS = true
	}
	if reHTTPSysErr.MatchString(body) || reBadRequest.MatchString(body) {
		ev.add(Evidence{Signal: "http-sys-error", Source: "error-page", Where: "body",
			Detail: "http.sys / IIS kernel error page layout",
			Tier:   TierLikely, Weight: 20, Probe: probePath})
		r.IsIIS = true
	}
	if reRuntimeErr.MatchString(body) && strings.Contains(body, "customErrors") {
		r.ASPNet = true
		r.ASPNetKind = "framework"
	}
	// Detailed/unhandled exception page (customErrors="Off") leaking a stack trace
	// and server-side source paths.
	if reDetailedErr.MatchString(body) && (strings.Contains(body, "Stack Trace:") || strings.Contains(body, "[") && strings.Contains(body, ".cs:line")) {
		ev.add(Evidence{Signal: "detailed-errors", Source: "error-page", Where: "body",
			Detail: "Detailed ASP.NET exception page (customErrors Off) leaking a stack trace",
			Tier:   TierStrong, Weight: 20, Probe: probePath})
		r.addModule(Module{Name: "Detailed errors (customErrors Off)", Source: "error-page", Tier: TierStrong})
		r.ASPNet = true
		r.ASPNetKind = "framework"
	}
	// machineKey / validation-decryption key leaked in a response body.
	if reMachineKey.MatchString(body) {
		ev.add(Evidence{Signal: "machinekey-leak", Source: "body", Where: "body",
			Detail: "ASP.NET machineKey (validation/decryption key) disclosed in response",
			Tier:   TierConfirmed, Weight: 15, Probe: probePath})
		r.addModule(Module{Name: "machineKey disclosed", Source: "body", Tier: TierConfirmed})
		r.ASPNet = true
	}
}
