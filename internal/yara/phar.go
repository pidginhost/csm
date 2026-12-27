package yara

import (
	"time"

	"github.com/pidginhost/csm/internal/phar"
)

// Tests shorten the budget for additional rule passes.
var pharScanBudget = phar.ScanBudget

// ScanPhar scans the original archive and adds evidence from its members.
// An incomplete split leaves the original verdict intact.
func ScanPhar(data []byte, scan func([]byte) ([]Match, error)) ([]Match, error) {
	deadline := time.Now().Add(pharScanBudget)
	parts, ok := phar.Split(data)
	if !ok {
		return scan(data)
	}
	return phar.Scan(data, parts, deadline,
		func(b []byte, _ string) ([]Match, error) { return scan(b) },
		func(m Match) string { return m.RuleName },
		func(m *Match, part string) { m.Part = part })
}
