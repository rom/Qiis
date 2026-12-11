package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/rom/qiis/internal/scanner"
)

// ANSI colour codes (used only when color is true).
const (
	cReset  = "\033[0m"
	cBold   = "\033[1m"
	cDim    = "\033[2m"
	cRed    = "\033[31m"
	cGreen  = "\033[32m"
	cYellow = "\033[33m"
	cBlue   = "\033[34m"
	cCyan   = "\033[36m"
	cMag    = "\033[35m"
)

type painter struct{ on bool }

func (p painter) c(code, s string) string {
	if !p.on {
		return s
	}
	return code + s + cReset
}

func sevColor(p painter, sev string) string {
	switch sev {
	case "critical":
		return p.c(cRed+cBold, strings.ToUpper(sev))
	case "high":
		return p.c(cRed, strings.ToUpper(sev))
	case "medium":
		return p.c(cYellow, strings.ToUpper(sev))
	case "low":
		return p.c(cBlue, strings.ToUpper(sev))
	default:
		return p.c(cDim, strings.ToUpper(sev))
	}
}

func writeText(w io.Writer, res *scanner.ScanResult, color, verbose bool) error {
	p := painter{on: color}
	bw := &errWriter{w: w}

	bw.printf("%s  %s\n", p.c(cBold+cCyan, "qiis"), p.c(cDim, res.Meta.Version))
	bw.printf("%s %s  •  mode %s  •  %d request(s)  •  %.2fs\n\n",
		p.c(cDim, "scanned"), res.Meta.StartedAt.Format("2006-01-02 15:04:05"),
		res.Meta.Mode, res.Meta.Requests, res.Meta.DurationSec)

	for _, host := range res.Hosts {
		for _, svc := range host.Services {
			printService(bw, p, svc, verbose)
		}
	}

	printSummary(bw, p, res.Summary)
	return bw.err
}

// whyLine prints an indented, dimmed "why" line attributing a conclusion to
// the evidence behind it (capped unless verbose shows the full table anyway).
func whyLine(bw *errWriter, p painter, label string, reasons []string, verbose bool) {
	if len(reasons) == 0 {
		return
	}
	n := len(reasons)
	if !verbose && n > 3 {
		n = 3
	}
	bw.printf("    %s %s\n", p.c(cDim, "└ why "+label+":"), p.c(cDim, strings.Join(reasons[:n], "; ")))
}

func printService(bw *errWriter, p painter, svc scanner.ServiceResult, verbose bool) {
	title := fmt.Sprintf("%s://%s:%d", svc.Scheme, svc.Host, svc.Port)
	bw.printf("%s %s\n", p.c(cBold, "▶"), p.c(cBold, title))

	if !svc.Reachable {
		bw.printf("  %s %s\n\n", p.c(cDim, "closed/filtered"), p.c(cDim, svc.Error))
		return
	}
	if !svc.HTTP {
		bw.printf("  %s %s\n\n", p.c(cYellow, "open, no HTTP:"), svc.Error)
		return
	}

	r := svc.IIS
	if r == nil {
		bw.printf("  (no analysis)\n\n")
		return
	}

	// IIS verdict line.
	verdict := p.c(cDim, "not IIS")
	if r.IsIIS {
		v := "IIS"
		if r.IISVersion != "" {
			v = "IIS/" + r.IISVersion
		}
		verdict = p.c(cGreen+cBold, v)
	}
	bw.printf("  %s  %s(conf %d, %s)%s  status %d\n", verdict,
		p.c(cDim, ""), r.Confidence, r.Band, "", svc.StatusCode)

	if r.IsIIS && len(r.IISWhy) > 0 {
		max := len(r.IISWhy)
		if !verbose && max > 4 {
			max = 4
		}
		bw.printf("  %s %s\n", p.c(cDim, "why IIS:"), p.c(cDim, strings.Join(r.IISWhy[:max], "; ")))
	}
	if r.IsIIS && r.IISVersion != "" {
		whyLine(bw, p, "version", r.WhyFor("version"), verbose)
	}
	if r.OS != "" {
		os := r.OS
		if verbose && len(r.OSCandidates) > 1 {
			os += p.c(cDim, "  (candidates: "+strings.Join(r.OSCandidates, ", ")+")")
		}
		bw.printf("  %s %s\n", p.c(cDim, "os:"), os)
		whyLine(bw, p, "os", r.WhyFor("os"), verbose)
	}
	if r.ASPNet {
		line := "ASP.NET"
		if r.ASPNetKind != "" && r.ASPNetKind != "unknown" {
			line += " (" + r.ASPNetKind + ")"
		}
		if r.ASPNetVer != "" {
			line += " " + r.ASPNetVer
		}
		if r.DotNetVer != "" {
			line += " — " + r.DotNetVer
		}
		bw.printf("  %s %s\n", p.c(cDim, "aspnet:"), p.c(cMag, line))
		whyLine(bw, p, "aspnet", r.WhyFor("aspnet"), verbose)
	}
	if r.ASPClassic {
		bw.printf("  %s %s\n", p.c(cDim, "classic-asp:"), "detected")
	}
	if r.App != "" {
		app := r.App
		if r.AppVersion != "" {
			app += " " + r.AppVersion
		}
		bw.printf("  %s %s\n", p.c(cDim, "app:"), p.c(cMag, app))
		whyLine(bw, p, "app", r.WhyFor("app"), verbose)
	}
	if r.FrontLayer != "" {
		bw.printf("  %s %s\n", p.c(cDim, "front:"), r.FrontLayer)
	}
	if len(r.Methods) > 0 {
		bw.printf("  %s %s\n", p.c(cDim, "methods:"), strings.Join(r.Methods, " "))
	}
	if len(r.Modules) > 0 {
		var names []string
		for _, m := range r.Modules {
			n := m.Name
			if m.Version != "" {
				n += " " + m.Version
			}
			names = append(names, n)
		}
		bw.printf("  %s %s\n", p.c(cDim, "modules:"), strings.Join(names, ", "))
	}
	if svc.Title != "" {
		bw.printf("  %s %s\n", p.c(cDim, "title:"), svc.Title)
	}

	// Findings.
	if len(r.Vulns) > 0 {
		bw.printf("  %s\n", p.c(cBold, "findings:"))
		for _, f := range r.Vulns {
			tags := ""
			if f.KEV {
				tags += " " + p.c(cRed+cBold, "[CISA-KEV]")
			}
			if f.Exploited {
				tags += " " + p.c(cRed, "[exploited]")
			}
			id := f.ID
			if f.CVSS > 0 {
				id = fmt.Sprintf("%s CVSS %.1f", f.ID, f.CVSS)
			}
			bw.printf("    %s %s  %s%s\n", sevColor(p, f.Severity), p.c(cBold, id),
				p.c(cDim, "["+f.Confidence+"/"+f.MatchBasis+"]"), tags)
			bw.printf("      %s\n", f.Title)
			for _, e := range f.Evidence {
				bw.printf("      %s %s\n", p.c(cDim, "·"), p.c(cDim, e))
			}
			if f.Notes != "" {
				bw.printf("      %s %s\n", p.c(cYellow, "note:"), p.c(cDim, f.Notes))
			}
		}
	}

	// Verbose: the complete evidence ledger, every signal that contributed to
	// any conclusion, with its source, location, extracted value and weight.
	if verbose && len(r.Evidence) > 0 {
		bw.printf("  %s\n", p.c(cBold, "evidence:"))
		for _, e := range r.Evidence {
			loc := e.Source
			if e.Where != "" {
				loc += "/" + e.Where
			}
			head := fmt.Sprintf("[%s w%d] %s", e.Tier, e.Weight, e.Detail)
			bw.printf("    %s %s\n", p.c(cDim, "·"), head)
			meta := loc
			if e.Data != "" {
				meta += "  =  " + e.Data
			}
			if e.Probe != "" {
				meta += "  @ " + e.Probe
			}
			bw.printf("      %s\n", p.c(cDim, meta))
		}
	}

	for _, n := range r.Notes {
		bw.printf("  %s %s\n", p.c(cYellow, "⚠"), p.c(cDim, n))
	}
	bw.printf("\n")
}

func printSummary(bw *errWriter, p painter, s scanner.Summary) {
	bw.printf("%s\n", p.c(cBold, "── summary ──"))
	bw.printf("  targets: %d   services: %d   IIS: %d   ASP.NET: %d\n",
		s.TargetsScanned, s.ServicesProbed, s.IISServices, s.ASPNetServices)
	if s.Findings == 0 {
		bw.printf("  findings: %s\n", p.c(cGreen, "none"))
		return
	}
	parts := []string{}
	for _, sev := range []string{"critical", "high", "medium", "low", "info"} {
		if n := s.BySeverity[sev]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", sevColor(p, sev), n))
		}
	}
	bw.printf("  findings: %d  (%s)\n", s.Findings, strings.Join(parts, "  "))
	if s.KEVFindings > 0 {
		bw.printf("  %s %d finding(s) are in the CISA Known Exploited Vulnerabilities catalog\n",
			p.c(cRed+cBold, "KEV:"), s.KEVFindings)
	}
}

// errWriter swallows write errors until the end.
type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) printf(format string, args ...any) {
	if e.err != nil {
		return
	}
	_, e.err = fmt.Fprintf(e.w, format, args...)
}
