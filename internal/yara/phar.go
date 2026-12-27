package yara

import (
	"time"

	"github.com/pidginhost/csm/internal/phar"
)

// pharScanBudget bounds the scans of one archive's parts. It leaves half of
// the worker's request timeout for the scan of the whole file that follows.
// Tests shorten it.
var pharScanBudget = 15 * time.Second

// pharSpare is what a small archive may unpack to. Code behind more padding
// than that stays unseen, as the worker also serves realtime scans.
const pharSpare = 8 << 20

// ScanPhar runs scan on each part of the PHP archive in data, so strings from
// two bundled files never add up to one match. It scans the archive as one
// piece as well when whole is set, when it cannot be split completely, or when
// the parts take too long: a forged list hides nothing.
func ScanPhar(data []byte, whole bool, scan func([]byte) ([]Match, error)) ([]Match, error) {
	return scanPhar(data, whole, func(b []byte, _ string, _ time.Time) ([]Match, error) { return scan(b) })
}

func scanPhar(data []byte, whole bool, scan func([]byte, string, time.Time) ([]Match, error)) ([]Match, error) {
	deadline := time.Now().Add(min(pharScanBudget, phar.ScanBudget(len(data))))
	parts, complete := phar.Split(data, pharSpare)
	return phar.Scan(data, parts, whole || !complete, deadline, scan,
		func(m Match) string { return m.RuleName },
		func(m *Match, part string) { m.Part = part })
}
