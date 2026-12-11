package iis

import (
	"strconv"
	"strings"
)

func itoa(n int) string { return strconv.Itoa(n) }

func joinComma(xs []string) string { return strings.Join(xs, ", ") }
