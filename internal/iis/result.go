package iis

// Result is the full IIS/ASP.NET/.NET analysis of a single HTTP service.
type Result struct {
	// IIS detection.
	IsIIS      bool     `json:"is_iis"`
	Band       Band     `json:"band"`
	Confidence int      `json:"confidence"` // 0..100, IIS-specific
	IISVersion string   `json:"iis_version,omitempty"`
	IISWhy     []string `json:"iis_evidence,omitempty"` // why the IIS verdict was reached

	// Operating system inference.
	OS           string   `json:"os,omitempty"`            // best guess, e.g. "Windows Server 2019"
	OSCandidates []string `json:"os_candidates,omitempty"` // when ambiguous (IIS 10.0)

	// ASP.NET / .NET.
	ASPClassic   bool   `json:"asp_classic"`              // classic ASP (.asp) present
	ASPNet       bool   `json:"aspnet"`                   // ASP.NET present (any flavour)
	ASPNetKind   string `json:"aspnet_kind,omitempty"`    // "framework", "core", "unknown"
	ASPNetVer    string `json:"aspnet_version,omitempty"` // X-AspNet-Version value
	DotNetVer    string `json:"dotnet_version,omitempty"` // inferred .NET runtime/branch
	MVCVersion   string `json:"mvc_version,omitempty"`
	KestrelFront bool   `json:"kestrel_front,omitempty"` // Kestrel (ASP.NET Core) seen

	// Hosted application (IIS-hosted products with notable CVE histories).
	App        string `json:"app,omitempty"`         // e.g. "Microsoft Exchange", "Microsoft SharePoint"
	AppVersion string `json:"app_version,omitempty"` // best-effort version/build

	// HTTP transport facts.
	Proto string `json:"proto,omitempty"` // negotiated HTTP version, e.g. "HTTP/2.0"

	// TLS facts (from the service's own certificate, when TLS was used).
	TLSVersion    string `json:"tls_version,omitempty"`
	TLSCipher     string `json:"tls_cipher,omitempty"`
	CertSubject   string `json:"cert_subject,omitempty"`
	CertNotAfter  string `json:"cert_not_after,omitempty"`
	TLSExpired    bool   `json:"tls_expired,omitempty"`
	TLSSelfSigned bool   `json:"tls_self_signed,omitempty"`
	TLSExpiringIn int    `json:"tls_expiring_in_days,omitempty"` // days until expiry (>=0), when soon

	// Modules / extensions / features.
	Modules    []Module `json:"modules,omitempty"`
	Methods    []string `json:"allowed_methods,omitempty"` // from OPTIONS/Allow
	FrontLayer string   `json:"front_layer,omitempty"`     // CDN/WAF/proxy summary
	Concealed  bool     `json:"concealed,omitempty"`       // a front layer may hide the origin

	// Vulnerability correlation.
	Vulns []Finding `json:"vulnerabilities,omitempty"`

	// All collected evidence (deduplicated).
	Evidence []Evidence `json:"evidence,omitempty"`

	// Notes carries caveats (e.g. ambiguity, concealment).
	Notes []string `json:"notes,omitempty"`
}

// Module is a detected IIS module, ISAPI extension, or feature.
type Module struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Detail  string `json:"detail,omitempty"`
	Source  string `json:"source"` // how it was detected
	Tier    Tier   `json:"tier"`
}

// Finding is a correlated vulnerability lead for a service. It is a lead, not a
// confirmed exploit: MatchBasis says what the match rests on.
type Finding struct {
	ID          string   `json:"id"` // CVE / advisory id
	Title       string   `json:"title"`
	Severity    string   `json:"severity"` // critical|high|medium|low|info
	CVSS        float64  `json:"cvss,omitempty"`
	Component   string   `json:"component"` // IIS | ASP.NET | .NET | HTTP.sys | module
	Summary     string   `json:"summary"`
	MatchBasis  string   `json:"match_basis"` // version-correlation | behavior | header | config
	Confidence  string   `json:"confidence"`  // confirmed|likely|possible
	Exploited   bool     `json:"known_exploited,omitempty"`
	KEV         bool     `json:"cisa_kev,omitempty"`
	References  []string `json:"references,omitempty"`
	Evidence    []string `json:"evidence,omitempty"` // short human reasons
	Remediation string   `json:"remediation,omitempty"`
	Notes       string   `json:"notes,omitempty"`
}

// addNote appends a note if not already present.
func (r *Result) addNote(n string) {
	for _, e := range r.Notes {
		if e == n {
			return
		}
	}
	r.Notes = append(r.Notes, n)
}

// addModule appends a module, de-duplicating by name.
func (r *Result) addModule(m Module) {
	for i, e := range r.Modules {
		if e.Name == m.Name {
			if e.Version == "" && m.Version != "" {
				r.Modules[i].Version = m.Version
			}
			return
		}
	}
	r.Modules = append(r.Modules, m)
}

// HasModule reports whether a module with the given name was detected.
func (r *Result) HasModule(name string) bool {
	for _, m := range r.Modules {
		if m.Name == name {
			return true
		}
	}
	return false
}

// HasMethod reports whether an HTTP method is in the allowed-methods list.
func (r *Result) HasMethod(m string) bool {
	for _, x := range r.Methods {
		if x == m {
			return true
		}
	}
	return false
}

// IsApp reports whether the hosted application name contains sub (case-folded).
func (r *Result) IsApp(sub string) bool {
	return r.App != "" && containsFold(r.App, sub)
}

// isIISHostedApp reports whether the named product only ever runs on IIS, so
// that detecting it establishes the IIS verdict on its own.
func isIISHostedApp(app string) bool {
	if app == "" {
		return false
	}
	return containsFold(app, "Exchange") ||
		containsFold(app, "SharePoint") ||
		containsFold(app, "Outlook Web")
}
