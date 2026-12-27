// Package csm holds the data files the binary carries. It sits at the module
// root because go:embed cannot reach a parent directory.
package csm

import _ "embed"

// ShippedYARARules is the YARA rule file this build was released with. The
// copy on disk can be edited, so the daemon compares it with this one before
// a match may act on a file.
//
//go:embed configs/malware.yar
var ShippedYARARules string
