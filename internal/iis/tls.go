package iis

import (
	"time"

	"github.com/rom/qiis/internal/probe"
)

// analyzeTLS records TLS/certificate facts from the service's own connection so
// the catalogue can flag transport weaknesses (legacy protocols, expired or
// self-signed certificates, imminent expiry).
func analyzeTLS(resp *probe.Response, r *Result) {
	if resp == nil || resp.TLS == nil {
		return
	}
	t := resp.TLS
	r.TLSVersion = probe.TLSVersionName(t.Version)
	r.CertSubject = t.Subject
	r.TLSSelfSigned = t.SelfSigned
	if !t.NotAfter.IsZero() {
		r.CertNotAfter = t.NotAfter.UTC().Format("2006-01-02")
		now := time.Now()
		if t.NotAfter.Before(now) {
			r.TLSExpired = true
		} else {
			days := int(t.NotAfter.Sub(now).Hours() / 24)
			if days <= 21 {
				r.TLSExpiringIn = days
			}
		}
	}
}

// tlsLegacy reports whether the negotiated protocol is SSL 3.0 / TLS 1.0 / 1.1.
func (r *Result) tlsLegacy() bool {
	switch r.TLSVersion {
	case "SSL 3.0", "TLS 1.0", "TLS 1.1":
		return true
	}
	return false
}
