package scanner

import (
	"encoding/xml"
	"sort"
	"time"

	"github.com/rom/qiis/internal/iis"
)

// ScanResult is the top-level document produced by a scan. All output formats
// serialise from this one model.
type ScanResult struct {
	Meta    Meta         `json:"meta"`
	Hosts   []HostResult `json:"hosts"`
	Summary Summary      `json:"summary"`
}

// Meta captures scan-wide metadata.
type Meta struct {
	Tool        string    `json:"tool"`
	Version     string    `json:"version"`
	StartedAt   time.Time `json:"started_at"`
	FinishedAt  time.Time `json:"finished_at"`
	DurationSec float64   `json:"duration_seconds"`
	Mode        string    `json:"mode"`
	Targets     []string  `json:"targets"`
	Ports       []int     `json:"ports"`
	Requests    int       `json:"http_requests"`
}

// HostResult aggregates all services found on a single host.
type HostResult struct {
	Host     string          `json:"host"`
	Services []ServiceResult `json:"services"`
}

// ServiceResult is the analysis of one host:port[/scheme] endpoint.
type ServiceResult struct {
	Host       string      `json:"host"`
	Port       int         `json:"port"`
	Scheme     string      `json:"scheme"`
	URL        string      `json:"url"`
	Reachable  bool        `json:"reachable"`
	HTTP       bool        `json:"http_responded"`
	StatusCode int         `json:"status_code,omitempty"`
	Title      string      `json:"title,omitempty"`
	Error      string      `json:"error,omitempty"`
	LatencyMS  int64       `json:"latency_ms,omitempty"`
	IIS        *iis.Result `json:"iis,omitempty"`
}

// Summary tallies the scan.
type Summary struct {
	TargetsScanned int            `json:"targets_scanned"`
	ServicesProbed int            `json:"services_probed"`
	IISServices    int            `json:"iis_services"`
	ASPNetServices int            `json:"aspnet_services"`
	Findings       int            `json:"findings"`
	BySeverity     map[string]int `json:"findings_by_severity" xml:"-"`
	KEVFindings    int            `json:"kev_findings"`
}

// MarshalXML renders Summary with BySeverity flattened into repeated elements,
// since encoding/xml cannot marshal a map.
func (s Summary) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	type sevCount struct {
		Severity string `xml:"severity,attr"`
		Count    int    `xml:",chardata"`
	}
	aux := struct {
		TargetsScanned int        `xml:"targets_scanned"`
		ServicesProbed int        `xml:"services_probed"`
		IISServices    int        `xml:"iis_services"`
		ASPNetServices int        `xml:"aspnet_services"`
		Findings       int        `xml:"findings"`
		BySeverity     []sevCount `xml:"findings_by_severity"`
		KEVFindings    int        `xml:"kev_findings"`
	}{
		TargetsScanned: s.TargetsScanned,
		ServicesProbed: s.ServicesProbed,
		IISServices:    s.IISServices,
		ASPNetServices: s.ASPNetServices,
		Findings:       s.Findings,
		KEVFindings:    s.KEVFindings,
	}
	keys := make([]string, 0, len(s.BySeverity))
	for k := range s.BySeverity {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		aux.BySeverity = append(aux.BySeverity, sevCount{Severity: k, Count: s.BySeverity[k]})
	}
	return e.EncodeElement(aux, start)
}
