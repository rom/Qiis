package iis

import "strings"

// This file greatly expands the built-in catalogue with additional
// IIS / ASP.NET / .NET / HTTP.sys weaknesses, IIS-hosted application CVEs
// (Microsoft Exchange, SharePoint), TLS/transport weaknesses, dangerous HTTP
// methods, and configuration-exposure checks. Entries are appended to Catalog
// at package init so correlation treats them exactly like the core entries.
//
// As everywhere in Qiis, matches are LEADS (version correlation / observed
// configuration), not confirmed exploitation.

func init() {
	Catalog = append(Catalog, extraCatalog...)
}

// yes is a tiny helper for building reason slices.
func reasons(xs ...string) []string { return xs }

var extraCatalog = []CatalogEntry{
	// ===================================================================
	// HTTP.sys / HTTP/2
	// ===================================================================
	{
		ID: "CVE-2023-44487", Title: "HTTP/2 Rapid Reset denial of service",
		Severity: "high", CVSS: 7.5, Component: "HTTP.sys / Kestrel",
		Summary:     "The HTTP/2 'Rapid Reset' technique (stream open + immediate RST_STREAM) lets a client exhaust server resources. Affects IIS/http.sys and Kestrel HTTP/2 endpoints among many others.",
		References:  []string{"https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-44487"},
		Remediation: "Apply the October 2023 updates; enforce HTTP/2 stream/reset rate limits.",
		Exploited:   true, KEV: true,
		Applies: func(r *Result) (bool, string, string, []string) {
			// Only a lead when HTTP/2 was actually negotiated: the Rapid Reset
			// surface is HTTP/2-specific, so flagging an HTTP/1.1-only service
			// would be a false positive.
			if (r.IsIIS || r.KestrelFront) && strings.HasPrefix(r.Proto, "HTTP/2") {
				return true, "behavior", "possible",
					reasons("Service negotiated HTTP/2 on a Microsoft stack — exposes the Rapid Reset surface")
			}
			return false, "", "", nil
		},
	},

	// ===================================================================
	// IIS server / WebDAV / FastCGI
	// ===================================================================
	{
		ID: "CVE-2010-2730", Title: "IIS 7.5 FastCGI Request Header Buffer Overflow (MS10-065)",
		Severity: "high", CVSS: 7.6, Component: "IIS / FastCGI",
		Summary:     "A crafted request to a FastCGI-enabled IIS 7.5 server can overflow a buffer and execute code.",
		References:  []string{"https://learn.microsoft.com/security-updates/securitybulletins/2010/ms10-065"},
		Remediation: "Apply MS10-065.",
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.iisEquals("7.5") {
				return true, "version-correlation", "possible", reasons("IIS 7.5 — MS10-065 affected if FastCGI is enabled")
			}
			return false, "", "", nil
		},
	},
	{
		ID: "CVE-2010-1256", Title: "IIS Authentication Memory Corruption RCE (MS10-040)",
		Severity: "high", CVSS: 8.5, Component: "IIS",
		Summary:     "A memory-corruption flaw in IIS authentication (token checking) can allow authenticated RCE on IIS 6.0/7.0/7.5.",
		References:  []string{"https://learn.microsoft.com/security-updates/securitybulletins/2010/ms10-040"},
		Remediation: "Apply MS10-040.",
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.IsIIS && (r.iisEquals("6.0") || r.iisEquals("7.0") || r.iisEquals("7.5")) {
				return true, "version-correlation", "possible", reasons("IIS " + r.IISVersion + " in MS10-040 range")
			}
			return false, "", "", nil
		},
	},
	{
		ID: "CVE-2009-1535", Title: "IIS 6.0 WebDAV Authentication/ACL Bypass",
		Severity: "high", CVSS: 7.5, Component: "IIS 6.0 / WebDAV",
		Summary:     "A Unicode/encoding trick in WebDAV requests bypasses authentication and directory ACLs on IIS 6.0, exposing protected files.",
		References:  []string{"https://nvd.nist.gov/vuln/detail/CVE-2009-1535"},
		Remediation: "IIS 6.0 is end-of-life; migrate off Windows Server 2003 or disable WebDAV.",
		Exploited:   true,
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.iisEquals("6.0") {
				conf := "possible"
				rs := reasons("IIS 6.0 (end-of-life)")
				if r.HasModule("WebDAV") {
					conf = "likely"
					rs = append(rs, "WebDAV enabled")
				}
				return true, "config+version", conf, rs
			}
			return false, "", "", nil
		},
	},
	{
		ID: "CVE-2014-4078", Title: "IIS IP/Domain Restriction Security Bypass (MS14-076)",
		Severity: "medium", CVSS: 5.8, Component: "IIS",
		Summary:     "IIS 8.0/8.5 'IP and Domain Restrictions' could be bypassed, granting access that should have been blocked.",
		References:  []string{"https://learn.microsoft.com/security-updates/securitybulletins/2014/ms14-076"},
		Remediation: "Apply MS14-076.",
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.iisEquals("8.0") || r.iisEquals("8.5") {
				return true, "version-correlation", "possible", reasons("IIS " + r.IISVersion + " — MS14-076 affected")
			}
			return false, "", "", nil
		},
	},

	// ===================================================================
	// ASP.NET Framework
	// ===================================================================
	{
		ID: "CVE-2017-8759", Title: ".NET Framework SOAP WSDL Parser RCE",
		Severity: "high", CVSS: 7.8, Component: ".NET Framework",
		Summary:     "A code-injection flaw in the .NET SOAP WSDL parser (wsdl: moniker) allows RCE; exploited in the wild via malicious documents and web services.",
		References:  []string{"https://msrc.microsoft.com/update-guide/vulnerability/CVE-2017-8759"},
		Remediation: "Apply the September 2017 .NET Framework updates.",
		Exploited:   true, KEV: true,
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.isFramework() {
				return true, "version-correlation", "possible", reasons("ASP.NET Framework present; confirm .NET patch level")
			}
			return false, "", "", nil
		},
	},
	{
		ID: "CVE-2011-3416", Title: "ASP.NET Forms Authentication Bypass (MS11-100)",
		Severity: "high", CVSS: 8.5, Component: "ASP.NET Framework",
		Summary:     "A flaw in ASP.NET Forms Authentication allowed an attacker to gain the privileges of an existing user (including elevation).",
		References:  []string{"https://learn.microsoft.com/security-updates/securitybulletins/2011/ms11-100"},
		Remediation: "Apply MS11-100.",
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.isFramework() && r.HasModule("Forms Authentication") {
				return true, "config+version", "possible", reasons("ASP.NET Forms Authentication present")
			}
			return false, "", "", nil
		},
	},
	{
		ID: "CVE-2011-3414", Title: "ASP.NET Hash Collision Denial of Service (MS11-100)",
		Severity: "high", CVSS: 7.8, Component: "ASP.NET Framework",
		Summary:     "Predictable hash-table collisions let a single crafted POST consume excessive CPU, causing denial of service on unpatched ASP.NET.",
		References:  []string{"https://learn.microsoft.com/security-updates/securitybulletins/2011/ms11-100"},
		Remediation: "Apply MS11-100 (adds maxRequestLength / collision mitigation).",
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.isFramework() {
				return true, "version-correlation", "possible", reasons("ASP.NET Framework present; pre-MS11-100 builds affected")
			}
			return false, "", "", nil
		},
	},
	{
		ID: "CVE-2020-1147", Title: ".NET / SharePoint DataSet/DataTable Deserialization RCE",
		Severity: "high", CVSS: 7.8, Component: ".NET Framework / Core",
		Summary:     "Unsafe deserialization of DataSet/DataTable XML lets an attacker run code. Affects .NET Framework, .NET Core and SharePoint.",
		References:  []string{"https://msrc.microsoft.com/update-guide/vulnerability/CVE-2020-1147"},
		Remediation: "Apply the July 2020 .NET/SharePoint updates.",
		Exploited:   true,
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.ASPNet {
				rs := reasons("ASP.NET present")
				if r.IsApp("SharePoint") {
					rs = append(rs, "SharePoint detected (primary target)")
					return true, "app+version-correlation", "likely", rs
				}
				return true, "version-correlation", "possible", rs
			}
			return false, "", "", nil
		},
	},
	{
		ID: "CVE-2019-0820", Title: ".NET Regular-Expression Denial of Service",
		Severity: "medium", CVSS: 6.5, Component: ".NET Framework / Core",
		Summary:     "Certain regular expressions cause excessive backtracking, enabling DoS against ASP.NET apps on unpatched .NET.",
		References:  []string{"https://msrc.microsoft.com/update-guide/vulnerability/CVE-2019-0820"},
		Remediation: "Apply the May 2019 .NET updates.",
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.ASPNet {
				return true, "version-correlation", "possible", reasons("ASP.NET present; confirm .NET patch level")
			}
			return false, "", "", nil
		},
	},
	{
		ID: "CVE-2023-36560", Title: "ASP.NET Security Feature Bypass (ViewState)",
		Severity: "medium", CVSS: 6.5, Component: "ASP.NET Framework",
		Summary:     "A flaw in ViewState handling could let an attacker bypass a security feature on ASP.NET Web Forms apps.",
		References:  []string{"https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-36560"},
		Remediation: "Apply the November 2023 .NET Framework updates.",
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.isFramework() && r.HasModule("ASP.NET Web Forms") {
				return true, "config+version", "possible", reasons("ASP.NET Web Forms (__VIEWSTATE) present")
			}
			return false, "", "", nil
		},
	},

	// ===================================================================
	// ASP.NET Core / Kestrel
	// ===================================================================
	{
		ID: "CVE-2017-11770", Title: "ASP.NET Core / Kestrel Denial of Service",
		Severity: "medium", CVSS: 7.5, Component: "ASP.NET Core / Kestrel",
		Summary:     "A malformed-request DoS in Kestrel / ASP.NET Core request handling on unpatched runtimes.",
		References:  []string{"https://github.com/dotnet/announcements/issues/239"},
		Remediation: "Update to a patched ASP.NET Core runtime.",
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.KestrelFront || r.ASPNetKind == "core" {
				return true, "version-correlation", "possible", reasons("ASP.NET Core / Kestrel present; confirm runtime patch level")
			}
			return false, "", "", nil
		},
	},
	{
		ID: "CVE-2024-30105", Title: ".NET Core System.Text.Json Denial of Service",
		Severity: "medium", CVSS: 7.5, Component: ".NET / ASP.NET Core",
		Summary:     "A DoS in System.Text.Json async parsing affects ASP.NET Core services on unpatched .NET.",
		References:  []string{"https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-30105"},
		Remediation: "Update to a patched .NET runtime.",
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.KestrelFront || r.ASPNetKind == "core" {
				return true, "version-correlation", "possible", reasons("ASP.NET Core present; confirm runtime patch level")
			}
			return false, "", "", nil
		},
	},

	// ===================================================================
	// Microsoft Exchange (IIS-hosted)
	// ===================================================================
	{
		ID: "CVE-2021-26855", Title: "ProxyLogon — Exchange Pre-Auth SSRF (RCE chain)",
		Severity: "critical", CVSS: 9.8, Component: "Microsoft Exchange",
		Summary:     "A pre-auth SSRF in Exchange (chained with CVE-2021-26857/26858/27065) yields RCE as SYSTEM. Mass-exploited in 2021.",
		References:  []string{"https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-26855"},
		Remediation: "Apply the March 2021 Exchange security updates and investigate for compromise.",
		Exploited:   true, KEV: true,
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.IsApp("Exchange") {
				return true, "app+version-correlation", "possible", reasons("Exchange detected; confirm CU/SU level (ProxyLogon)")
			}
			return false, "", "", nil
		},
	},
	{
		ID: "CVE-2021-34473", Title: "ProxyShell — Exchange Pre-Auth RCE chain",
		Severity: "critical", CVSS: 9.8, Component: "Microsoft Exchange",
		Summary:     "The ProxyShell chain (CVE-2021-34473/34523/31207) gives unauthenticated RCE on Exchange via the Autodiscover/PowerShell backend.",
		References:  []string{"https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-34473"},
		Remediation: "Apply the May/July 2021 Exchange security updates.",
		Exploited:   true, KEV: true,
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.IsApp("Exchange") {
				return true, "app+version-correlation", "possible", reasons("Exchange detected; confirm CU/SU level (ProxyShell)")
			}
			return false, "", "", nil
		},
	},
	{
		ID: "CVE-2022-41040", Title: "ProxyNotShell — Exchange Pre-Auth SSRF",
		Severity: "high", CVSS: 8.8, Component: "Microsoft Exchange",
		Summary:     "An authenticated SSRF (CVE-2022-41040) chained with CVE-2022-41082 enables RCE on Exchange (ProxyNotShell).",
		References:  []string{"https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-41040"},
		Remediation: "Apply the November 2022 Exchange security updates.",
		Exploited:   true, KEV: true,
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.IsApp("Exchange") {
				return true, "app+version-correlation", "possible", reasons("Exchange detected; confirm SU level (ProxyNotShell SSRF)")
			}
			return false, "", "", nil
		},
	},
	{
		ID: "CVE-2022-41082", Title: "ProxyNotShell — Exchange RCE",
		Severity: "high", CVSS: 8.8, Component: "Microsoft Exchange",
		Summary:     "A deserialization RCE in Exchange PowerShell backend, chained with CVE-2022-41040 (ProxyNotShell).",
		References:  []string{"https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-41082"},
		Remediation: "Apply the November 2022 Exchange security updates.",
		Exploited:   true, KEV: true,
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.IsApp("Exchange") {
				return true, "app+version-correlation", "possible", reasons("Exchange detected; confirm SU level (ProxyNotShell RCE)")
			}
			return false, "", "", nil
		},
	},

	// ===================================================================
	// Microsoft SharePoint (IIS-hosted)
	// ===================================================================
	{
		ID: "CVE-2019-0604", Title: "SharePoint XML Deserialization RCE",
		Severity: "critical", CVSS: 9.8, Component: "Microsoft SharePoint",
		Summary:     "Unsafe deserialization in SharePoint (CheckOperation/ItemPicker) allows unauthenticated RCE. Widely exploited.",
		References:  []string{"https://msrc.microsoft.com/update-guide/vulnerability/CVE-2019-0604"},
		Remediation: "Apply the relevant SharePoint security updates.",
		Exploited:   true, KEV: true,
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.IsApp("SharePoint") {
				return true, "app+version-correlation", "possible", reasons("SharePoint detected; confirm patch level")
			}
			return false, "", "", nil
		},
	},
	{
		ID: "CVE-2023-29357", Title: "SharePoint Privilege Escalation (JWT spoofing)",
		Severity: "critical", CVSS: 9.8, Component: "Microsoft SharePoint",
		Summary:     "A spoofed JWT auth token grants admin privileges on SharePoint Server, chainable to RCE (with CVE-2023-24955).",
		References:  []string{"https://msrc.microsoft.com/update-guide/vulnerability/CVE-2023-29357"},
		Remediation: "Apply the June 2023 SharePoint updates.",
		Exploited:   true, KEV: true,
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.IsApp("SharePoint") {
				return true, "app+version-correlation", "possible", reasons("SharePoint detected; confirm patch level")
			}
			return false, "", "", nil
		},
	},
	{
		ID: "CVE-2024-38094", Title: "SharePoint Deserialization RCE",
		Severity: "high", CVSS: 7.2, Component: "Microsoft SharePoint",
		Summary:     "A deserialization flaw in SharePoint Server allows authenticated RCE; added to CISA KEV.",
		References:  []string{"https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-38094"},
		Remediation: "Apply the July 2024 SharePoint updates.",
		Exploited:   true, KEV: true,
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.IsApp("SharePoint") {
				return true, "app+version-correlation", "possible", reasons("SharePoint detected; confirm patch level")
			}
			return false, "", "", nil
		},
	},
	{
		ID: "CVE-2025-53770", Title: "ToolShell — SharePoint ViewState Deserialization RCE",
		Severity: "critical", CVSS: 9.8, Component: "Microsoft SharePoint",
		Summary:     "Unauthenticated RCE in on-prem SharePoint Server via the ToolPane/ViewState path ('ToolShell', with CVE-2025-49706/53771). Actively exploited at scale in 2025.",
		References:  []string{"https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-53770"},
		Remediation: "Apply the emergency July 2025 SharePoint updates, rotate machine keys, and hunt for web shells.",
		Exploited:   true, KEV: true,
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.IsApp("SharePoint") {
				return true, "app+version-correlation", "possible", reasons("On-prem SharePoint detected; confirm ToolShell patch + machineKey rotation")
			}
			return false, "", "", nil
		},
	},

	// ===================================================================
	// Configuration exposures (observed, confirmed)
	// ===================================================================
	{
		ID: "QIIS-WEBCONFIG", Title: "web.config readable over HTTP",
		Severity: "high", CVSS: 7.5, Component: "IIS / ASP.NET",
		Summary:     "The application's web.config is served to clients, disclosing connection strings, app settings and possibly the machineKey.",
		Remediation: "Ensure static file handlers never serve .config; this normally indicates a handler/mapping misconfiguration.",
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.HasModule("web.config exposed") {
				return true, "behavior", "confirmed", reasons("/web.config returned configuration XML")
			}
			return false, "", "", nil
		},
	},
	{
		ID: "QIIS-MACHINEKEY", Title: "ASP.NET machineKey disclosed",
		Severity: "critical", CVSS: 9.8, Component: "ASP.NET",
		Summary:     "A validation/decryption key was disclosed. A known machineKey enables ViewState deserialization RCE and auth-cookie forgery.",
		Remediation: "Rotate the machineKey immediately and remove whatever exposed it.",
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.HasModule("machineKey disclosed") {
				return true, "behavior", "confirmed", reasons("A machineKey (validation/decryption key) was observed")
			}
			return false, "", "", nil
		},
	},
	{
		ID: "QIIS-GLOBALASAX", Title: "global.asax source readable",
		Severity: "medium", CVSS: 5.3, Component: "ASP.NET",
		Summary:     "global.asax source is served, leaking application startup logic and possibly secrets.",
		Remediation: "Ensure .asax files are handled by ASP.NET, not the static file handler.",
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.HasModule("global.asax exposed") {
				return true, "behavior", "confirmed", reasons("/global.asax returned source")
			}
			return false, "", "", nil
		},
	},
	{
		ID: "QIIS-DETAILED-ERRORS", Title: "Detailed ASP.NET errors enabled",
		Severity: "medium", CVSS: 5.3, Component: "ASP.NET Framework",
		Summary:     "customErrors is Off: full exception details, stack traces and server-side source paths are returned to clients.",
		Remediation: "Set <customErrors mode=\"RemoteOnly\"> (or On) and <compilation debug=\"false\"> in production.",
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.HasModule("Detailed errors (customErrors Off)") {
				return true, "behavior", "confirmed", reasons("A detailed exception page with a stack trace was returned")
			}
			return false, "", "", nil
		},
	},

	// ===================================================================
	// Dangerous HTTP methods
	// ===================================================================
	{
		ID: "QIIS-TRACE-METHOD", Title: "HTTP TRACE method enabled (Cross-Site Tracing)",
		Severity: "low", CVSS: 4.3, Component: "IIS",
		Summary:     "The TRACE method is enabled, which can facilitate Cross-Site Tracing (XST) to read headers/cookies.",
		Remediation: "Disable TRACE/TRACK at the server or via request filtering.",
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.HasMethod("TRACE") || r.HasMethod("TRACK") {
				return true, "behavior", "confirmed", reasons("OPTIONS advertised TRACE/TRACK")
			}
			return false, "", "", nil
		},
	},
	{
		ID: "QIIS-WRITE-METHODS", Title: "Write-capable HTTP methods enabled",
		Severity: "medium", CVSS: 6.5, Component: "IIS",
		Summary:     "PUT/DELETE (and/or WebDAV write verbs) are advertised, which may allow file upload/deletion if authorization is weak.",
		Remediation: "Disable write verbs unless required; enforce authentication/authorization on them.",
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.HasMethod("PUT") || r.HasMethod("DELETE") {
				var which []string
				if r.HasMethod("PUT") {
					which = append(which, "PUT")
				}
				if r.HasMethod("DELETE") {
					which = append(which, "DELETE")
				}
				return true, "behavior", "confirmed", reasons("OPTIONS advertised write verbs: " + joinComma(which))
			}
			return false, "", "", nil
		},
	},

	// ===================================================================
	// TLS / transport
	// ===================================================================
	{
		ID: "QIIS-TLS-LEGACY", Title: "Legacy TLS protocol negotiated",
		Severity: "medium", CVSS: 5.9, Component: "TLS",
		Summary:     "The service negotiated SSL 3.0 / TLS 1.0 / TLS 1.1, which are deprecated and vulnerable (POODLE, BEAST, etc.).",
		Remediation: "Disable SSL 3.0 / TLS 1.0 / TLS 1.1; require TLS 1.2+.",
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.tlsLegacy() {
				return true, "tls", "confirmed", reasons("Negotiated " + r.TLSVersion)
			}
			return false, "", "", nil
		},
	},
	{
		ID: "QIIS-TLS-EXPIRED", Title: "TLS certificate expired",
		Severity: "high", CVSS: 7.4, Component: "TLS",
		Summary:     "The server's TLS certificate has expired, breaking trust and often indicating neglected maintenance.",
		Remediation: "Renew and deploy a valid certificate.",
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.TLSExpired {
				return true, "tls", "confirmed", reasons("Certificate notAfter " + r.CertNotAfter + " is in the past")
			}
			return false, "", "", nil
		},
	},
	{
		ID: "QIIS-TLS-SELFSIGNED", Title: "Self-signed TLS certificate",
		Severity: "low", CVSS: 3.7, Component: "TLS",
		Summary:     "The server presents a self-signed certificate, so clients cannot verify its identity against a trusted CA.",
		Remediation: "Use a certificate from a trusted CA for internet-facing services.",
		Applies: func(r *Result) (bool, string, string, []string) {
			if r.TLSSelfSigned {
				return true, "tls", "confirmed", reasons("Certificate is self-signed")
			}
			return false, "", "", nil
		},
	},
	{
		ID: "QIIS-TLS-EXPIRING", Title: "TLS certificate expiring soon",
		Severity: "info", CVSS: 0, Component: "TLS",
		Summary:     "The server's TLS certificate expires within three weeks.",
		Remediation: "Schedule certificate renewal.",
		Applies: func(r *Result) (bool, string, string, []string) {
			if !r.TLSExpired && r.TLSExpiringIn > 0 {
				return true, "tls", "confirmed", reasons("Certificate expires in " + itoa(r.TLSExpiringIn) + " day(s)")
			}
			return false, "", "", nil
		},
	},
}
