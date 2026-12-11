package iis

import (
	"regexp"
	"strings"
)

// iisVersionRe extracts the version from a Microsoft-IIS server banner.
var iisVersionRe = regexp.MustCompile(`(?i)Microsoft-IIS/([0-9]+\.[0-9]+)`)

// aspNetVerRe matches an X-AspNet-Version value.
var aspNetVerRe = regexp.MustCompile(`([0-9]+\.[0-9]+\.[0-9]+)`)

// osForIIS maps an IIS version to the host Windows release(s). IIS 10.0 shipped
// across many Windows versions, so it returns several candidates.
func osForIIS(ver string) (primary string, candidates []string) {
	switch ver {
	case "4.0":
		return "Windows NT 4.0 Option Pack", nil
	case "5.0":
		return "Windows 2000 Server", nil
	case "5.1":
		return "Windows XP Professional", nil
	case "6.0":
		return "Windows Server 2003 / 2003 R2", nil
	case "7.0":
		return "Windows Server 2008 / Windows Vista", nil
	case "7.5":
		return "Windows Server 2008 R2 / Windows 7", nil
	case "8.0":
		return "Windows Server 2012 / Windows 8", nil
	case "8.5":
		return "Windows Server 2012 R2 / Windows 8.1", nil
	case "10.0":
		return "Windows Server 2016/2019/2022/2025 or Windows 10/11", []string{
			"Windows Server 2016",
			"Windows Server 2019",
			"Windows Server 2022",
			"Windows Server 2025",
			"Windows 10",
			"Windows 11",
		}
	}
	return "", nil
}

// dotNetForASPNet maps an X-AspNet-Version string to the .NET branch. All 4.x
// releases report 4.0.30319 in the X-AspNet-Version header, so the branch
// cannot be narrowed from that header alone — but the ASP.NET build string that
// appears on the Yellow-Screen-of-Death ("ASP.NET Version:4.8.4515.0") is
// precise; preciseDotNetForASPNetBuild resolves those.
func dotNetForASPNet(aspVer string) string {
	switch {
	case strings.HasPrefix(aspVer, "1.0."):
		return ".NET Framework 1.0"
	case strings.HasPrefix(aspVer, "1.1."):
		return ".NET Framework 1.1"
	case strings.HasPrefix(aspVer, "2.0.50727"):
		return ".NET Framework 2.0/3.0/3.5"
	case strings.HasPrefix(aspVer, "4.0.30319"):
		return ".NET Framework 4.x"
	case aspVer != "":
		return ".NET Framework " + aspVer
	}
	return ""
}

// preciseDotNetForASPNetBuild maps the ASP.NET runtime build string disclosed on
// the ASP.NET error page (e.g. "4.8.4515.0", "4.7.3282.0", "4.0.30319.42000")
// to the precise .NET Framework release. The 4.x servicing build encodes the
// in-place-upgraded Framework version, which the X-AspNet-Version header hides.
func preciseDotNetForASPNetBuild(build string) string {
	if strings.HasPrefix(build, "4.8.") {
		// 4.8.9xxx is 4.8.1 (Server 2022+/Win11), 4.8.3xxx–4.8.4xxx is 4.8.
		if n := thirdField(build); n >= 9000 {
			return ".NET Framework 4.8.1"
		}
		return ".NET Framework 4.8"
	}
	if strings.HasPrefix(build, "4.7.") {
		switch {
		case thirdField(build) >= 3000:
			return ".NET Framework 4.7.2"
		case thirdField(build) >= 2500:
			return ".NET Framework 4.7.1"
		default:
			return ".NET Framework 4.7"
		}
	}
	if strings.HasPrefix(build, "4.6.") {
		switch {
		case thirdField(build) >= 1500:
			return ".NET Framework 4.6.2"
		case thirdField(build) >= 1000:
			return ".NET Framework 4.6.1"
		default:
			return ".NET Framework 4.6"
		}
	}
	if strings.HasPrefix(build, "4.5.") {
		return ".NET Framework 4.5.x"
	}
	// A leading "4.0.30319.xxxxx" servicing build still cannot be pinned beyond 4.x.
	if strings.HasPrefix(build, "4.0.30319") {
		return ".NET Framework 4.x"
	}
	if d := dotNetForASPNet(build); d != "" {
		return d
	}
	return ""
}

// thirdField returns the integer value of the third dotted field of a version
// string ("4.8.4515.0" → 4515), or 0.
func thirdField(v string) int {
	parts := strings.Split(v, ".")
	if len(parts) < 3 {
		return 0
	}
	n := 0
	for _, c := range parts[2] {
		if c < '0' || c > '9' {
			break
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// iisForWindows maps a Windows release/build (as revealed by an NTLM type-2 OS
// version field, e.g. "10.0.17763", or a resolved OS name) to the bundled IIS
// version. Each Windows release ships exactly one IIS major.minor, so a decoded
// OS build pins the IIS version even when the Server banner is stripped.
func iisForWindows(ntlmVer string) string {
	switch {
	case strings.HasPrefix(ntlmVer, "10.0."):
		return "10.0"
	case strings.HasPrefix(ntlmVer, "6.3."):
		return "8.5"
	case strings.HasPrefix(ntlmVer, "6.2."):
		return "8.0"
	case strings.HasPrefix(ntlmVer, "6.1."):
		return "7.5"
	case strings.HasPrefix(ntlmVer, "6.0."):
		return "7.0"
	case strings.HasPrefix(ntlmVer, "5.2."):
		return "6.0"
	case strings.HasPrefix(ntlmVer, "5.1."):
		return "5.1"
	case strings.HasPrefix(ntlmVer, "5.0."):
		return "5.0"
	}
	return ""
}

// parseIISVersion extracts an IIS version from a Server banner, or "".
func parseIISVersion(server string) string {
	m := iisVersionRe.FindStringSubmatch(server)
	if len(m) == 2 {
		return m[1]
	}
	return ""
}

// isCoreServerBanner reports whether a Server banner indicates ASP.NET Core
// (Kestrel) rather than full IIS.
func isCoreServerBanner(server string) bool {
	s := strings.ToLower(server)
	return strings.Contains(s, "kestrel")
}

// httpAPIBanner reports whether a Server banner is Microsoft-HTTPAPI, which
// means the request was served by the http.sys kernel driver directly (e.g. a
// self-hosted WCF/HttpListener service or an error before IIS worker handoff).
func httpAPIBanner(server string) bool {
	return strings.Contains(strings.ToLower(server), "microsoft-httpapi")
}
