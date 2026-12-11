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
// releases report 4.0.30319, so the branch cannot be narrowed from the header
// alone.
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
