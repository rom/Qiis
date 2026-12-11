// Package version carries build metadata for Qiis.
package version

import "fmt"

// These are overridden at build time with -ldflags, e.g.:
//
//	go build -ldflags "-X github.com/rom/qiis/internal/version.Version=1.2.3 \
//	  -X github.com/rom/qiis/internal/version.Commit=$(git rev-parse --short HEAD) \
//	  -X github.com/rom/qiis/internal/version.Date=$(date -u +%Y-%m-%d)"
var (
	// Version is the semantic version of the build.
	Version = "0.1.0-dev"
	// Commit is the short git commit the build was made from.
	Commit = "unknown"
	// Date is the UTC build date.
	Date = "unknown"
)

// Name is the program name.
const Name = "qiis"

// Tagline is the one-line description.
const Tagline = "Quick IIS / ASP.NET / .NET detection and vulnerability checker"

// String returns a human-readable version line.
func String() string {
	return fmt.Sprintf("%s %s (commit %s, built %s)", Name, Version, Commit, Date)
}

// UserAgent returns the default User-Agent string. It deliberately does not
// leak any information about the operator of the scanner.
func UserAgent() string {
	return fmt.Sprintf("%s/%s", Name, Version)
}
