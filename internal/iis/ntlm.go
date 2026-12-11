package iis

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"

	"github.com/rom/qiis/internal/probe"
)

// ntlmType1 is a standard NTLM NEGOTIATE (type-1) message, base64-encoded. It
// requests Unicode + target info so the server's type-2 reply includes the
// computer/domain names and OS version. Sending it is a benign, read-only step
// in the normal HTTP NTLM handshake — no credentials are offered.
const ntlmType1 = "TlRMTVNTUAABAAAAB4IIogAAAAAAAAAAAAAAAAAAAAAGAbEdAAAADw=="

// ntlmInfo holds the fields decoded from an NTLM type-2 (CHALLENGE) message.
type ntlmInfo struct {
	NetBIOSComputer string
	NetBIOSDomain   string
	DNSComputer     string
	DNSDomain       string
	DNSForest       string
	OSVersion       string // e.g. "10.0.17763"
}

// ntlmProbe sends an NTLM type-1 to endpoints that may use Windows auth and, if
// a type-2 comes back, decodes it. A successful decode is strong proof of
// Windows/IIS and yields a precise OS build.
func ntlmProbe(ctx context.Context, base string, f Fetcher, ev *evset, r *Result) {
	base = strings.TrimRight(base, "/")

	candidates := []string{"/"}
	// Endpoints that commonly require Windows Integrated Authentication.
	if r.IsApp("Exchange") {
		candidates = append(candidates, "/ews/", "/rpc/", "/oab/", "/autodiscover/autodiscover.xml")
	} else {
		candidates = append(candidates, "/ews/", "/aspnet_client/")
	}

	hdr := http.Header{}
	hdr.Set("Authorization", "NTLM "+ntlmType1)

	tried := 0
	for _, p := range candidates {
		if tried >= 4 {
			break
		}
		tried++
		resp, err := f.Request(ctx, http.MethodGet, base+p, hdr)
		if err != nil || resp == nil {
			continue
		}
		blob := ntlmChallenge(resp)
		if blob == "" {
			continue
		}
		raw, derr := base64.StdEncoding.DecodeString(blob)
		if derr != nil {
			continue
		}
		info, ok := parseNTLMType2(raw)
		if !ok {
			continue
		}
		recordNTLM(info, ev, r, p)
		return
	}
}

// ntlmChallenge extracts the base64 blob from a "WWW-Authenticate: NTLM <blob>"
// header, if present.
func ntlmChallenge(resp *probe.Response) string {
	for _, v := range resp.Header.Values("WWW-Authenticate") {
		f := strings.Fields(v)
		if len(f) == 2 && strings.EqualFold(f[0], "NTLM") {
			return f[1]
		}
	}
	return ""
}

func recordNTLM(info ntlmInfo, ev *evset, r *Result, probePath string) {
	var parts []string
	if info.NetBIOSDomain != "" {
		parts = append(parts, "domain "+info.NetBIOSDomain)
	}
	if info.NetBIOSComputer != "" {
		parts = append(parts, "host "+info.NetBIOSComputer)
	}
	if info.DNSComputer != "" {
		parts = append(parts, "fqdn "+info.DNSComputer)
	}
	detail := "NTLM challenge decoded — Windows Integrated Authentication"
	if len(parts) > 0 {
		detail += " (" + strings.Join(parts, ", ") + ")"
	}
	ev.add(Evidence{
		Signal: "ntlm-decoded", Source: "behavior", Where: probePath,
		Detail: detail, Data: info.OSVersion, Tier: TierConfirmed, Weight: 70, Probe: probePath,
	})
	r.IsIIS = true

	// Precise OS from the NTLM version field overrides the IIS-version guess.
	if info.OSVersion != "" {
		if name := osFromNTLM(info.OSVersion); name != "" {
			r.OS = name + " (NTLM " + info.OSVersion + ")"
			r.OSCandidates = nil
		}
		// Each Windows release ships exactly one IIS version, so a decoded OS
		// build pins the IIS version even when the Server banner was stripped.
		if iv := iisForWindows(info.OSVersion); iv != "" {
			if r.IISVersion == "" {
				r.IISVersion = iv
				ev.add(Evidence{
					Signal: "iis-version-ntlm", Source: "behavior", Where: probePath,
					Detail: "IIS version inferred from the NTLM-disclosed Windows build",
					Data:   info.OSVersion + " → IIS " + iv, Tier: TierConfirmed, Weight: 60, Probe: probePath,
				})
			} else if r.IISVersion != iv {
				r.addNote("Server banner IIS/" + r.IISVersion + " disagrees with NTLM-implied IIS/" + iv + " (banner may be spoofed)")
			}
		}
	}
	if info.NetBIOSComputer != "" || info.NetBIOSDomain != "" {
		r.addModule(Module{
			Name:   "Windows Integrated Auth (NTLM)",
			Detail: strings.Join(parts, ", "),
			Source: "NTLM type-2", Tier: TierConfirmed,
		})
	}
	if info.DNSDomain != "" {
		r.addNote("NTLM disclosed AD domain: " + info.DNSDomain)
	}
}

// parseNTLMType2 decodes the salient fields of an NTLM CHALLENGE message.
func parseNTLMType2(b []byte) (ntlmInfo, bool) {
	var info ntlmInfo
	if len(b) < 48 || string(b[0:8]) != "NTLMSSP\x00" {
		return info, false
	}
	if le32(b[8:12]) != 2 {
		return info, false
	}
	flags := le32(b[20:24])

	// Optional 8-byte Version structure at offset 48 when NEGOTIATE_VERSION set.
	const negotiateVersion = 0x02000000
	if flags&negotiateVersion != 0 && len(b) >= 56 {
		major := b[48]
		minor := b[49]
		build := le16(b[50:52])
		info.OSVersion = fmt.Sprintf("%d.%d.%d", major, minor, build)
	}

	// Target Info (AV pairs) block.
	tiLen := int(le16(b[40:42]))
	tiOff := int(le32(b[44:48]))
	if tiOff > 0 && tiLen > 0 && tiOff+tiLen <= len(b) {
		p := b[tiOff : tiOff+tiLen]
		for len(p) >= 4 {
			avID := le16(p[0:2])
			avLen := int(le16(p[2:4]))
			p = p[4:]
			if avLen > len(p) {
				break
			}
			val := utf16le(p[:avLen])
			p = p[avLen:]
			switch avID {
			case 1:
				info.NetBIOSComputer = val
			case 2:
				info.NetBIOSDomain = val
			case 3:
				info.DNSComputer = val
			case 4:
				info.DNSDomain = val
			case 5:
				info.DNSForest = val
			case 0:
				p = nil // MsvAvEOL
			}
		}
	}
	return info, true
}

// osFromNTLM maps an NTLM OS version string to a Windows release name.
func osFromNTLM(ver string) string {
	switch ver {
	case "5.1.2600":
		return "Windows XP"
	case "5.2.3790":
		return "Windows Server 2003 / 2003 R2"
	case "6.0.6002", "6.0.6001", "6.0.6000":
		return "Windows Server 2008 / Vista"
	case "6.1.7601", "6.1.7600":
		return "Windows Server 2008 R2 / Windows 7"
	case "6.2.9200":
		return "Windows Server 2012 / Windows 8"
	case "6.3.9600":
		return "Windows Server 2012 R2 / Windows 8.1"
	}
	// Windows 10/11 and Server 2016+ share 10.0.<build>.
	if strings.HasPrefix(ver, "10.0.") {
		switch ver {
		case "10.0.10240":
			return "Windows 10 1507"
		case "10.0.10586":
			return "Windows 10 1511"
		case "10.0.14393":
			return "Windows Server 2016 / Windows 10 1607"
		case "10.0.15063":
			return "Windows 10 1703"
		case "10.0.16299":
			return "Windows Server 1709 / Windows 10 1709"
		case "10.0.17134":
			return "Windows Server 1803 / Windows 10 1803"
		case "10.0.17763":
			return "Windows Server 2019 / Windows 10 1809"
		case "10.0.18362":
			return "Windows 10 1903"
		case "10.0.18363":
			return "Windows Server 1909 / Windows 10 1909"
		case "10.0.19041":
			return "Windows Server 2004 / Windows 10 2004"
		case "10.0.19042":
			return "Windows 10 20H2"
		case "10.0.19043":
			return "Windows 10 21H1"
		case "10.0.19044":
			return "Windows 10 21H2"
		case "10.0.19045":
			return "Windows 10 22H2"
		case "10.0.20348":
			return "Windows Server 2022 (21H2)"
		case "10.0.22000":
			return "Windows 11 21H2"
		case "10.0.22621":
			return "Windows 11 22H2"
		case "10.0.22631":
			return "Windows 11 23H2"
		case "10.0.25398":
			return "Windows Server 23H2"
		case "10.0.26100":
			return "Windows Server 2025 / Windows 11 24H2"
		case "10.0.26200":
			return "Windows 11 25H2"
		}
		return "Windows 10 / 11 or Server 2016+ (build " + strings.TrimPrefix(ver, "10.0.") + ")"
	}
	if ver != "" {
		return "Windows (NT " + ver + ")"
	}
	return ""
}

// ---- little-endian + UTF-16LE helpers ------------------------------------

func le16(b []byte) uint16 {
	if len(b) < 2 {
		return 0
	}
	return uint16(b[0]) | uint16(b[1])<<8
}

func le32(b []byte) uint32 {
	if len(b) < 4 {
		return 0
	}
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}

func utf16le(b []byte) string {
	if len(b)%2 != 0 {
		b = b[:len(b)-1]
	}
	runes := make([]rune, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		runes = append(runes, rune(uint16(b[i])|uint16(b[i+1])<<8))
	}
	return string(runes)
}
