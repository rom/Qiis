package iis

// Features toggles which parts of the analysis run. A false field disables that
// aspect of the check. DefaultFeatures enables everything.
type Features struct {
	Vulns          bool // correlate the vulnerability catalogue into findings
	TLSChecks      bool // inspect the TLS certificate / protocol
	AppDetect      bool // identify hosted apps (Exchange, SharePoint, …)
	FrontLayer     bool // identify CDN / WAF / proxy / load balancer
	ConfigProbes   bool // deep mode: probe for exposed config (web.config, global.asax)
	AppProbes      bool // deep mode: probe app endpoints (/owa, /ecp, /_layouts)
	BehaviorProbes bool // deep mode: probe IIS/ASP.NET runtime behaviour (cookieless session, request filtering)
}

// DefaultFeatures returns a Features with every aspect enabled.
func DefaultFeatures() Features {
	return Features{
		Vulns:          true,
		TLSChecks:      true,
		AppDetect:      true,
		FrontLayer:     true,
		ConfigProbes:   true,
		AppProbes:      true,
		BehaviorProbes: true,
	}
}
