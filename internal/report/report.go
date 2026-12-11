// Package report renders a scanner.ScanResult into the supported output
// formats. Every format serialises from the same document model.
package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/rom/qiis/internal/scanner"
)

// Format identifiers.
const (
	FormatText   = "text"
	FormatJSON   = "json"
	FormatXML    = "xml"
	FormatCSV    = "csv"
	FormatSARIF  = "sarif"
	FormatNDJSON = "ndjson"
	FormatHTML   = "html"
)

// Formats lists the supported output formats.
var Formats = []string{FormatText, FormatJSON, FormatXML, FormatCSV, FormatSARIF, FormatNDJSON, FormatHTML}

// Valid reports whether f is a supported format.
func Valid(f string) bool {
	for _, x := range Formats {
		if x == f {
			return true
		}
	}
	return false
}

// Write renders res to w in the given format.
func Write(w io.Writer, res *scanner.ScanResult, format string, color bool) error {
	switch strings.ToLower(format) {
	case FormatText, "":
		return writeText(w, res, color)
	case FormatJSON:
		return writeJSON(w, res)
	case FormatXML:
		return writeXML(w, res)
	case FormatCSV:
		return writeCSV(w, res)
	case FormatSARIF:
		return writeSARIF(w, res)
	case FormatNDJSON:
		return writeNDJSON(w, res)
	case FormatHTML:
		return writeHTML(w, res)
	default:
		return fmt.Errorf("unknown format %q (want one of %s)", format, strings.Join(Formats, ", "))
	}
}
