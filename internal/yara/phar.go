package yara

import (
	"time"

	"github.com/pidginhost/csm/internal/phar"
)

// pharScanBudget bounds the scans of one archive's parts. It leaves half of
// the worker's request timeout for the scan of the whole file that follows.
// Tests shorten it.
var pharScanBudget = 15 * time.Second

// ScanPhar runs scan on each part of the PHP archive in data, so strings from
// two bundled files never add up to one match. It reports a rule once, with
// the first part it matched. An archive that cannot be split, or whose parts
// take too long, is scanned as one piece: a forged list hides nothing.
func ScanPhar(data []byte, scan func([]byte) ([]Match, error)) ([]Match, error) {
	parts, ok := phar.Split(data)
	if !ok {
		return scan(data)
	}
	var matches []Match
	seen := map[string]bool{}
	deadline := time.Now().Add(pharScanBudget)
	for _, p := range parts {
		if time.Now().After(deadline) {
			return scan(data)
		}
		found, err := scan(p.Content(data))
		if err != nil {
			return nil, err
		}
		for _, m := range found {
			if !seen[m.RuleName] {
				seen[m.RuleName] = true
				m.Part = p.Label
				matches = append(matches, m)
			}
		}
	}
	return matches, nil
}
