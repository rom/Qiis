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

	// IIS static-file ETags have a distinctive "<hex>:<hex>" form (file
	// timestamp : change number), e.g. "570f1f2e9b1d61:0". This is a strong
	// banner-independent signal because few other servers emit this format.
	if et := h.Get("ETag"); et != "" && reIISETag.MatchString(et) {
		ev.add(Evidence{Signal: "etag-iis", Source: "header", Where: "ETag",
			Detail: "ETag uses the IIS static-file format", Data: snippet(et, 40),
			Tier: TierStrong, Weight: 25, Probe: probePath})
		r.IsIIS = true
	}

	// Exchange front/back-end routing headers (Windows/IIS only).
	for _, hn := range []string{"X-FEServer", "X-CalculatedBETarget", "X-BEServer", "X-DiagInfo"} {
		if v := h.Get(hn); v != "" {
			ev.add(Evidence{Signal: "exchange-feserver", Source: "header", Where: hn,
				Detail: "Exchange routing header", Data: snippet(v, 40), Tier: TierStrong, Weight: 20, Probe: probePath})
			r.IsIIS = true
			break
		}
	}

	// IIS serves a directory's default document and echoes its name in a
	// Content-Location header (e.g. "http://host/Default.htm"). Few other
	// servers emit Content-Location for default documents, and the Windows
	// default-document names (Default.htm/.asp/.aspx, iisstart.htm) are
	// distinctive.
	if cl := h.Get("Content-Location"); cl != "" && reDefaultDoc.MatchString(cl) {
		ev.add(Evidence{Signal: "content-location-default", Source: "header", Where: "Content-Location",
			Detail: "Content-Location names an IIS default document", Data: snippet(cl, 60),
			Tier: TierLikely, Weight: 15, Probe: probePath})
		r.IsIIS = true
	}

	// http.sys kernel error pages and IIS default static error pages use the
	// content type "text/html; charset=us-ascii". nginx emits no charset or
	// utf-8, Apache iso-8859-1, Kestrel utf-8 — so a us-ascii charset is a
	// strong, banner-independent Windows/http.sys tell, especially on an error
	// status where the body was produced by the stack itself.
	if ct := strings.ToLower(h.Get("Content-Type")); strings.Contains(ct, "charset=us-ascii") {
		w, tier := 25, TierLikely
		if resp.StatusCode >= 400 {
			w, tier = 40, TierStrong
		}
		ev.add(Evidence{Signal: "httpsys-ascii", Source: "header", Where: "Content-Type",
			Detail: "Content-Type charset=us-ascii — characteristic of the Windows http.sys / IIS error stack",
			Data:   snippet(h.Get("Content-Type"), 50), Tier: tier, Weight: w, Probe: probePath})
		r.IsIIS = true
	}
}

// reIISETag matches the IIS static-file ETag format: an optionally weak,
// quoted value of hex, a colon, then hex (usually ":0").
var reIISETag = regexp.MustCompile(`^(W/)?"[0-9a-fA-F]{6,}:[0-9a-fA-F]+"$`)

// reDefaultDoc matches the classic Windows/IIS default-document file names when
// echoed in a Content-Location header.
var reDefaultDoc = regexp.MustCompile(`(?i)/(Default\.(htm|html|asp|aspx)|iisstart\.htm|index\.(htm|html))(\?|$)`)

// analyzeHeaderOrder fingerprints the response by the wire-order of its header
// fields. IIS emits the Date and Server general headers *after* the entity
// headers (Content-Type/Last-Modified/ETag), and Date is frequently the last
// header; Apache and nginx send Date first and Server near the top. The order
// is captured over a dedicated HTTP/1.1 connection (see probe.HeaderOrder),
// because HTTP/2 (HPACK) and Go's header map both discard it.
func analyzeHeaderOrder(order []string, ev *evset, r *Result, probePath string) {
	if len(order) < 3 {
		return
	}
	// First position of each header of interest (case already canonical).
	pos := func(name string) int {
		for i, h := range order {
			if h == name {
				return i
			}
		}
		return -1
	}
	n := len(order)
	date := pos("Date")
	server := pos("Server")
	ct := pos("Content-Type")
	etag := pos("Etag") // canonical MIME form of "ETag"
	lm := pos("Last-Modified")

	// Classic Apache/nginx ordering puts Date first — never emit the IIS signal
	// for that, even if other conditions coincide.
	if date == 0 {
		return
	}
	// First entity header position.
	entity := -1
	for _, p := range []int{ct, etag, lm} {
		if p >= 0 && (entity < 0 || p < entity) {
			entity = p
		}
	}

	dateLast := date == n-1
	serverAfterEntity := server >= 0 && entity >= 0 && server > entity
	dateAfterServer := date >= 0 && server >= 0 && date > server

	if dateLast || (serverAfterEntity && dateAfterServer) {
		detail := "Response header order matches IIS (Date/Server emitted after entity headers"
		if dateLast {
			detail += "; Date last"
		}
		detail += ")"
		ev.add(Evidence{
			Signal: "iis-header-order", Source: "behavior", Where: "header wire-order",
			Detail: detail, Data: snippet(strings.Join(order, ", "), 160),
			Tier: TierStrong, Weight: 35, Probe: probePath,
		})
		r.IsIIS = true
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
		case upper == "ARRAFFINITY" || upper == "ARRAFFINITYSAMESITE":
			// Application Request Routing / Azure App Service affinity cookie,
			// set by the ARR load balancer in front of IIS worker instances.
			ev.add(Evidence{Signal: "arr-affinity-cookie", Source: "cookie", Where: "Set-Cookie",
				Detail: "ARRAffinity cookie — IIS Application Request Routing / Azure App Service affinity", Data: name,
				Tier: TierStrong, Weight: 30, Probe: probePath})
			r.addModule(Module{Name: "Application Request Routing (ARR)", Detail: "affinity cookie", Source: "cookie", Tier: TierStrong})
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
	// Canonical IIS custom error pages: "404 - File or directory not found.",
	// "403 - Forbidden: Access is denied.", "500 - Internal server error.", etc.
	reIISErrorPage = regexp.MustCompile(`(?i)<h[12][^>]*>\s*(400|401|403|404|405|500|502|503)\s*-\s*(File or directory not found|Forbidden|Unauthorized|Internal server error|Service Unavailable|Bad Gateway|The page cannot be displayed|Access is denied)`)
	// IIS 7+ detailed error information page.
	reIISDetailed = regexp.MustCompile(`(?i)Detailed Error Information|<th>\s*Module\s*</th>|Requested URL</(th|div)>|Physical Path</(th|div)>|Logon Method</(th|div)>`)
	// http.sys HTTP 400 error body.
	reHTTPSysBad = regexp.MustCompile(`(?i)HTTP Error 400\.|Bad Request</h2>|request has an invalid header name`)
	// IIS Request Filtering responses (sub-status codes and messages).
	reReqFilter = regexp.MustCompile(`(?i)request filtering module is configured to deny|double escape sequence|HTTP Error 404\.(5|6|7|10|11|12|13|14|15|18)|(URL|query string).{0,20}(denied|too long)`)
	// ASP.NET HttpForbiddenHandler message for protected file types/segments.
	reNotServed = regexp.MustCompile(`(?i)This type of page is not served`)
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
	if m := reASPNetVerB.FindStringSubmatch(body); len(m) == 2 {
		if r.ASPNetVer == "" {
			r.ASPNetVer = m[1]
		}
		r.ASPNet = true
		r.ASPNetKind = "framework"
		// The precise ASP.NET servicing build pins the .NET Framework release
		// (e.g. 4.8.4515.0 → 4.8) that the X-AspNet-Version header hides.
		if p := preciseDotNetForASPNetBuild(m[1]); p != "" {
			r.DotNetVer = p
			ev.add(Evidence{Signal: "aspnet-build-body", Source: "error-page", Where: "body",
				Detail: "Precise ASP.NET build pins the .NET Framework release", Data: m[1] + " → " + p,
				Tier: TierConfirmed, Weight: 50, Probe: probePath})
		}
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
	// Canonical IIS custom error page, e.g. "<h2>404 - File or directory not
	// found.</h2>" with the explanatory "<h3>" line. Highly distinctive of IIS.
	if m := reIISErrorPage.FindStringSubmatch(body); m != nil {
		ev.add(Evidence{Signal: "iis-error-page", Source: "error-page", Where: "body",
			Detail: "Canonical IIS custom error page", Snippet: snippet(m[0], 80),
			Tier: TierStrong, Weight: 55, Probe: probePath})
		r.IsIIS = true
	}
	// IIS 7+ detailed error page ("Detailed Error Information" with Module,
	// Notification, Handler, Physical Path, Logon Method/User fields). This also
	// leaks the server-side physical path.
	if reIISDetailed.MatchString(body) {
		ev.add(Evidence{Signal: "iis-detailed-error", Source: "error-page", Where: "body",
			Detail: "IIS detailed error page (leaks handler/module and physical path)",
			Tier:   TierStrong, Weight: 60, Probe: probePath})
		r.IsIIS = true
		r.addModule(Module{Name: "Detailed errors (IIS, leaks physical path)", Source: "error-page", Tier: TierStrong})
	}
	// http.sys bad-request page ("HTTP Error 400. The request ...").
	if reHTTPSysBad.MatchString(body) {
		ev.add(Evidence{Signal: "bad-request-httpsys", Source: "error-page", Where: "body",
			Detail: "http.sys HTTP 400 error page", Tier: TierStrong, Weight: 30, Probe: probePath})
		r.IsIIS = true
	}
	// IIS Request Filtering / hidden-handler responses. Strings such as
	// "request filtering module is configured to deny", "double escape
	// sequence", sub-status "404.7/404.11/…", or the ASP.NET
	// "This type of page is not served." are strongly IIS-specific.
	if reReqFilter.MatchString(body) {
		ev.add(Evidence{Signal: "iis-reqfilter", Source: "error-page", Where: "body",
			Detail: "IIS Request Filtering / hidden-segment response", Snippet: snippet(reReqFilter.FindString(body), 80),
			Tier: TierStrong, Weight: 45, Probe: probePath})
		r.IsIIS = true
	}
	if reNotServed.MatchString(body) {
		ev.add(Evidence{Signal: "aspnet-not-served", Source: "error-page", Where: "body",
			Detail: "ASP.NET HttpForbiddenHandler ('This type of page is not served')",
			Tier:   TierStrong, Weight: 35, Probe: probePath})
		r.IsIIS = true
		r.ASPNet = true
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
