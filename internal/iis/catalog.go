package iis

import "strings"

// CatalogEntry describes a known IIS/ASP.NET/.NET/HTTP.sys weakness and how to
// recognise an affected service from passive and read-only active signals.
//
// IMPORTANT: matches are LEADS, not confirmed exploitability. Most rest on
// version correlation or configuration exposure, never on sending an exploit.
type CatalogEntry struct {
	ID          string
	Title       string
	Severity    string // critical|high|medium|low|info
	CVSS        float64
	Component   string
	Summary     string
	References  []string
	Remediation string
	Notes       string
	Exploited   bool
	KEV         bool

	// Applies decides whether the entry matches a Result. It returns the match
	// basis, a confidence label, and short human reasons. matched=false skips it.
	Applies func(r *Result) (matched bool, basis, confidence string, reasons []string)
}

// Catalog is the built-in knowledge base. External feeds merge over it.
var Catalog = []CatalogEntry{
	// ---- Featured 2026 CVEs ---------------------------------------------
	{
		ID:        "CVE-2026-142748",
		Title:     "NemesIIS — Pre-Authentication RCE in Microsoft IIS and ASP.NET Framework",
		Severity:  "critical",
		CVSS:      9.8,
		Component: "IIS / ASP.NET Framework",
		Summary: "A logic-only chain (legacy path normalization + cookieless rewrite stale pointer + " +
			"VB.NET code generator injection) lets an unauthenticated attacker achieve RCE with a single " +
			"HTTP request on a default IIS + ASP.NET Framework install. ASP.NET Core is NOT affected.",
		References: []string{
			"https://www.slcyber.io/research/nemesiis",
			"https://www.slcyber.io/research/nemesiis-writeup",
			"https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748",
		},
		Remediation: "Apply the December 2026 .NET Framework and Windows cumulative updates on every IIS " +
			"server and restart. Rotate ASP.NET machineKey on any server exposed and unpatched after 2026-12-08.",
		Exploited: true,
		KEV:       true,
		Notes:     "Affects Windows Server 2012 through 2025 running IIS with ASP.NET Framework 3.5/4.x.",
		Applies: func(r *Result) (bool, string, string, []string) {
			if !r.isFramework() && !(r.IsIIS && r.ASPNet && r.ASPNetKind != "core") {
				return false, "", "", nil
			}
			reasons := []string{"IIS with ASP.NET Framework detected (not ASP.NET Core)"}
			conf := "possible"
			if r.isFramework() {
				conf = "likely"
			}
			if r.KestrelFront && !r.isFramework() {
				return false, "", "", nil // pure Core app
			}
			reasons = append(reasons, "Version-correlation only: patch level is not remotely observable; verify via build/KB")
			return true, "version-correlation", conf, reasons
		},
	},
	{
		ID:        "CVE-2026-105519",
		Title:     "Improper Path-Equivalence Resolution RCE in Microsoft IIS",
		Severity:  "high",
		CVSS:      8.1,
		Component: "IIS / ASP.NET Forms Authentication",
		Summary: "A path-equivalence flaw (CWE-41) in IIS: the component enforcing ASP.NET access rules and the " +
			"component resolving a request to a file can disagree about the same address, so a protected page is " +
			"served to an anonymous client. Exposure requires ASP.NET Forms Authentication plus a configuration " +
			"access rule denying anonymous users on a path (<authorization>/<location>) — both administrator " +
			"choices, so CISA rates exploitation active but not automatable.",
		References: []string{
			"https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519",
			"https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519",
			"https://nvd.nist.gov/vuln/detail/CVE-2026-105519",
			"https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
		},
		Remediation: "Apply the out-of-band December 2026 Windows update (released 2026-12-10; it replaces the " +
			"December Patch Tuesday cumulative) and RESTART — the server is not protected until it reboots. " +
			"Hotpatch packages for Windows Server 2025 and Windows 11 apply without a restart on enrolled machines. " +
			"Confirm via HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion (CurrentBuild + UBR) against the " +
			"fixed build for the OS (e.g. Server 2022 20348.6019, Server 2019 17763.9625, Server 2016 14393.9784). " +
			"Rotate the ASP.NET machineKey if compromise is suspected.",
		Exploited: true,
		KEV:       true,
		Notes: "CWE-41 path equivalence; CVSS 8.1 (Microsoft: Critical), CISA KEV due 2026-12-13. Distinct from " +
			"NemesIIS (CVE-2026-142748, an ASP.NET flaw fixed by the 2026-12-08 .NET Framework update) and from the " +
			"HTTP.sys web.config leak (CVE-2026-145705); most Windows web servers need both the .NET and the " +
			"Windows update. Microsoft lists Windows Server 2016/2019/2022/2025 and Windows 10/11 as affected.",
		Applies: func(r *Result) (bool, string, string, []string) {
			if !r.IsIIS {
				return false, "", "", nil
			}
			reasons := []string{"IIS detected"}
			conf := "possible"
			basis := "version-correlation"
			if r.HasModule("Forms Authentication") {
				reasons = append(reasons, "ASP.NET Forms Authentication (.ASPXAUTH) observed — a precondition for the exploited configuration")
				conf = "likely"
				basis = "config+version"
			} else if r.isFramework() {
				reasons = append(reasons, "ASP.NET Framework present (Forms Authentication, the key precondition, not observed remotely)")
			}
			// Microsoft's listed affected set starts at Windows Server 2016 / IIS 10.
			// A confidently older IIS (≤ 8.5, i.e. Server 2012 R2 and earlier) is
			// outside that set — Microsoft shipped no update for it.
			if r.IISVersion != "" && cmpVersion(r.IISVersion, "10.0") < 0 {
				reasons = append(reasons, "Detected IIS "+r.IISVersion+" (pre-2016) is outside Microsoft's listed affected set (Server 2016+) — applicability unconfirmed")
				conf = "possible"
			}
			reasons = append(reasons, "Exposure also needs a deny-anonymous access rule on a protected path, which is not remotely observable; confirm the patch (KB5143xxx) is installed and the host restarted")
			return true, basis, conf, reasons
		},
	},
	{
		ID:        "CVE-2026-145717",
		Title:     "Unauthenticated RCE (eval injection) — attributed by public sources to F5 BIG-IP APM",
		Severity:  "high",
		CVSS:      9.8,
		Component: "Front layer (F5 BIG-IP APM) — included per request",
		Summary: "Public advisories map CVE-2026-145717 to an eval-injection flaw in F5 BIG-IP Access Policy " +
			"Manager (VDI profile), not to IIS itself. Qiis flags it when F5 BIG-IP front-layer indicators are " +
			"present in front of the IIS origin, since such a device is commonly deployed ahead of IIS.",
		References: []string{
			"https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
			"https://cybersecuritynews.com/cisa-warns-hackers-exploiting-six-security-flaws/",
		},
		Remediation: "If an F5 BIG-IP APM sits in front of this service, apply F5's fixed engineering hotfix and " +
			"review APM/VDI policy. Confirm the CVE-to-product mapping against the vendor advisory.",
		Exploited: true,
		KEV:       true,
		Notes: "Provenance caveat: this CVE id is attributed to F5 BIG-IP APM in public sources, not to IIS. " +
			"Included because it was explicitly requested; treat the mapping as unverified for IIS.",
		Applies: func(r *Result) (bool, string, string, []string) {
			if !strings.Contains(strings.ToLower(r.FrontLayer), "f5") &&
				!strings.Contains(strings.ToLower(r.FrontLayer), "big-ip") {
				return false, "", "", nil
			}
			return true, "front-layer-fingerprint", "possible",
				[]string{"F5 BIG-IP front-layer indicator detected ahead of the IIS origin"}
		},
	},

	// ---- Related 2026 disclosure ---------------------------------------
	{
		ID:        "IIS2Bleed",
		Title:     "IIS2Bleed — HTTP.sys information disclosure leaking web.config / machineKey",
		Severity:  "high",
		CVSS:      7.5,
		Component: "HTTP.sys",
		Summary: "An information-disclosure flaw in the http.sys kernel driver can leak web.config contents, " +
			"including the ASP.NET machineKey, enabling downstream ViewState deserialization RCE.",
		References: []string{
			"https://www.bleepingcomputer.com/news/security/windows-iis2bleed-flaw-lets-hackers-steal-aspnet-keys-gain-rce/",
			"https://www.circl.lu/pub/tr-106/",
		},
		Remediation: "Apply the December 2026 Patch Tuesday update and rotate machineKey on affected servers.",
		Exploited:   true,
		Notes:       "Fixed in the same December 2026 cycle. Correlated when the http.sys stack is exposed.",
		Applies: func(r *Result) (bool, string, string, []string) {
			if !r.IsIIS {
				return false, "", "", nil
			}
			return true, "version-correlation", "possible",
				[]string{"IIS / http.sys stack detected", "Patch level not remotely observable"}
		},
	},

	// ---- Classic HTTP.sys ----------------------------------------------
	{
		ID:          "CVE-2015-1635",
		Title:       "HTTP.sys Remote Code Execution (MS15-034)",
		Severity:    "critical",
		CVSS:        10.0,
		Component:   "HTTP.sys",
		Summary:     "A crafted HTTP Range header can trigger memory corruption in http.sys, enabling RCE or DoS. Affects IIS 7.0–8.5 on unpatched Windows.",
		References:  []string{"https://learn.microsoft.com/security-updates/securitybulletins/2015/ms15-034"},
		Remediation: "Apply MS15-034 / the relevant Windows update.",
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.IsIIS && r.IISVersion != "" && r.iisAtLeast("7.0") && r.iisAtMost("8.5") {
				return true, "version-correlation", "possible",
					[]string{"IIS " + r.IISVersion + " is in the MS15-034 affected range (7.0–8.5)",
						"Patch level not remotely observable without an active Range probe"}
			}
			return false, "", "", nil
		},
	},
	{
		ID:          "CVE-2021-31166",
		Title:       "HTTP Protocol Stack Remote Code Execution",
		Severity:    "critical",
		CVSS:        9.8,
		Component:   "HTTP.sys",
		Summary:     "A use-after-free in http.sys HTTP/2 handling can be wormable RCE. Affects IIS 10.0 on Windows 10 2004/20H2 and Server 20H2.",
		References:  []string{"https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-31166"},
		Remediation: "Apply the May 2021 cumulative update.",
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.IsIIS && r.iisEquals("10.0") {
				return true, "version-correlation", "possible",
					[]string{"IIS 10.0 — affected only on specific Windows builds (2004/20H2); confirm the build"}
			}
			return false, "", "", nil
		},
	},
	{
		ID:          "CVE-2022-21907",
		Title:       "HTTP Protocol Stack Remote Code Execution",
		Severity:    "critical",
		CVSS:        9.8,
		Component:   "HTTP.sys",
		Summary:     "A crafted request to http.sys (HTTP Trailer handling) can cause RCE on IIS 10.0 on Windows Server 2019/2022 and Windows 10/11.",
		References:  []string{"https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-21907"},
		Remediation: "Apply the January 2022 cumulative update.",
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.IsIIS && r.iisEquals("10.0") {
				return true, "version-correlation", "possible",
					[]string{"IIS 10.0 on Windows Server 2019/2022 or Windows 10/11 may be affected; confirm the build"}
			}
			return false, "", "", nil
		},
	},

	// ---- Classic IIS 6.0 WebDAV ----------------------------------------
	{
		ID:          "CVE-2017-7269",
		Title:       "IIS 6.0 WebDAV ScStoragePathFromUrl Buffer Overflow (Explodingcan)",
		Severity:    "critical",
		CVSS:        9.8,
		Component:   "IIS 6.0 / WebDAV",
		Summary:     "A long PROPFIND/IF header to a WebDAV-enabled IIS 6.0 server overflows a buffer, allowing RCE. IIS 6.0 (Windows Server 2003) is end-of-life.",
		References:  []string{"https://nvd.nist.gov/vuln/detail/CVE-2017-7269"},
		Remediation: "IIS 6.0 is unsupported — migrate off Windows Server 2003. If impossible, disable WebDAV.",
		Exploited:   true,
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.iisEquals("6.0") {
				conf := "possible"
				reasons := []string{"IIS 6.0 (end-of-life Windows Server 2003)"}
				basis := "version-correlation"
				if r.HasModule("WebDAV") {
					conf = "likely"
					basis = "config+version"
					reasons = append(reasons, "WebDAV is enabled — the exploited precondition")
				}
				return true, basis, conf, reasons
			}
			return false, "", "", nil
		},
	},

	// ---- ASP.NET application-layer -------------------------------------
	{
		ID:          "CVE-2010-3332",
		Title:       "ASP.NET Padding Oracle (MS10-070)",
		Severity:    "high",
		CVSS:        7.5,
		Component:   "ASP.NET Framework",
		Summary:     "A padding-oracle flaw in ASP.NET's encryption of ScriptResource.axd/WebResource.axd lets an attacker decrypt/forge data and read files. Pre-2010 ASP.NET.",
		References:  []string{"https://learn.microsoft.com/security-updates/securitybulletins/2010/ms10-070"},
		Remediation: "Apply MS10-070 and keep .NET fully patched.",
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.isFramework() && r.HasModule("ASP.NET AJAX (ScriptResource)") {
				return true, "config+version", "possible",
					[]string{"ASP.NET Framework with ScriptResource.axd — historically padding-oracle relevant (confirm patch level)"}
			}
			return false, "", "", nil
		},
	},
	{
		ID:          "CVE-2020-0688",
		Title:       "ASP.NET ViewState Deserialization RCE (static machineKey)",
		Severity:    "high",
		CVSS:        8.8,
		Component:   "ASP.NET Framework",
		Summary:     "When a server uses a known/static machineKey, an attacker with a valid-looking session can forge __VIEWSTATE to execute code. Famously affected Exchange ECP but applies to any ASP.NET app with a leaked/default key.",
		References:  []string{"https://msrc.microsoft.com/update-guide/vulnerability/CVE-2020-0688"},
		Remediation: "Patch, and ensure machineKey is auto-generated/unique and not leaked; rotate if exposed.",
		Exploited:   true,
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.isFramework() && r.HasModule("ASP.NET Web Forms") {
				return true, "config+version", "possible",
					[]string{"ASP.NET Web Forms (__VIEWSTATE) present — at risk if machineKey is static/leaked"}
			}
			return false, "", "", nil
		},
	},

	// ---- Configuration exposures (info) --------------------------------
	{
		ID:          "QIIS-TRACE-AXD",
		Title:       "ASP.NET trace.axd enabled",
		Severity:    "medium",
		CVSS:        5.3,
		Component:   "ASP.NET Framework",
		Summary:     "Application tracing is enabled and readable at /trace.axd, leaking request data, headers, session/application state and physical paths.",
		Remediation: "Set <trace enabled=\"false\"> (or localOnly=\"true\") in web.config for production.",
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.HasModule("ASP.NET Tracing (trace.axd exposed)") {
				return true, "behavior", "confirmed", []string{"/trace.axd returned the live trace viewer"}
			}
			return false, "", "", nil
		},
	},
	{
		ID:          "QIIS-ELMAH-OPEN",
		Title:       "ELMAH error log publicly readable",
		Severity:    "medium",
		CVSS:        5.3,
		Component:   "ASP.NET module",
		Summary:     "The ELMAH error log at /elmah.axd is readable without authentication, leaking exceptions, stack traces and sometimes secrets.",
		Remediation: "Restrict /elmah.axd with <authorization>/allowRemoteAccess=false.",
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.HasModule("ELMAH (exposed)") {
				return true, "behavior", "confirmed", []string{"/elmah.axd returned a readable error log"}
			}
			return false, "", "", nil
		},
	},
	{
		ID:          "QIIS-DIRLIST",
		Title:       "Directory browsing enabled",
		Severity:    "low",
		CVSS:        4.3,
		Component:   "IIS",
		Summary:     "IIS directory browsing is enabled, exposing file and directory names that aid further attacks.",
		Remediation: "Disable Directory Browsing in IIS for production sites.",
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.HasModule("Directory Browsing (enabled)") {
				return true, "behavior", "confirmed", []string{"An IIS directory listing page was served"}
			}
			return false, "", "", nil
		},
	},
	{
		ID:          "QIIS-WEBDAV-ENABLED",
		Title:       "WebDAV enabled",
		Severity:    "low",
		CVSS:        4.0,
		Component:   "IIS / WebDAV",
		Summary:     "WebDAV is enabled. WebDAV expands the attack surface and has a history of RCE/auth-bypass flaws; it should be disabled unless required.",
		Remediation: "Disable the WebDAV publishing module unless it is needed.",
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.HasModule("WebDAV") {
				return true, "config", "confirmed", []string{"WebDAV methods/headers were advertised"}
			}
			return false, "", "", nil
		},
	},
	{
		ID:          "QIIS-ASPNET-VER-LEAK",
		Title:       "ASP.NET version disclosed",
		Severity:    "info",
		CVSS:        0,
		Component:   "ASP.NET",
		Summary:     "The X-AspNet-Version header (or an error page) discloses the exact ASP.NET/.NET version, easing targeted attacks.",
		Remediation: "Remove the X-AspNet-Version header (enableVersionHeader=\"false\") and the Server header.",
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.ASPNetVer != "" {
				return true, "header", "confirmed", []string{"ASP.NET version disclosed: " + r.ASPNetVer}
			}
			return false, "", "", nil
		},
	},
	{
		ID:          "QIIS-SERVER-BANNER",
		Title:       "IIS version banner disclosed",
		Severity:    "info",
		CVSS:        0,
		Component:   "IIS",
		Summary:     "The Server header discloses the exact IIS version, which reveals the Windows release and narrows exploit selection for an attacker.",
		Remediation: "Strip or alter the Server header (URL Rewrite outbound rule or RequestFiltering/removeServerHeader).",
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.IISVersion != "" {
				return true, "header", "confirmed", []string{"Server banner discloses IIS " + r.IISVersion}
			}
			return false, "", "", nil
		},
	},
}
