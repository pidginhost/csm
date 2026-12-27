package signatures

import (
	"slices"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/phar"
)

// pharScanBudget bounds the scans of the parts of an archive of size bytes. It
// grows with the archive, as the scan in one piece does and takes about as
// long: a fixed budget would send large tools back to that scan.
func pharScanBudget(size int) time.Duration {
	return 2*time.Second + time.Duration(size)*10*time.Microsecond
}

// PharSplitter runs phar.Split outside this process. It reports false for any
// failure of its own too.
type PharSplitter interface {
	SplitPhar(data []byte) (parts []phar.Part, complete bool)
}

var pharSplitter atomic.Pointer[PharSplitter]

// SetPharSplitter installs the splitter all scanners use, or removes it with
// nil. Without one a PHP archive is scanned as one piece: this package never
// unpacks a tenant's archive itself.
func SetPharSplitter(s PharSplitter) {
	defer cacheGeneration.Add(1)
	if s == nil {
		pharSplitter.Store(nil)
		return
	}
	pharSplitter.Store(&s)
}

func splitPhar(data []byte) (parts []phar.Part, complete bool) {
	if s := pharSplitter.Load(); s != nil {
		return (*s).SplitPhar(data)
	}
	return nil, false
}

// scanPhar judges the parts of a PHP archive alone, and the archive as one
// piece with whole or when it cannot be split completely.
func scanPhar(rules []Rule, content []byte, whole bool, extLower string, exts []string) []Match {
	deadline := time.Now().Add(pharScanBudget(len(content)))
	parts, complete := splitPhar(content)
	type ruleHit struct {
		Match
		index int
	}
	scan := func(data []byte, memberExt string) ([]ruleHit, error) {
		var hits []ruleHit
		types := exts
		if memberExt != "" {
			types = append(slices.Clip(exts), memberExt)
		}
		scanContent(rules, data, extLower, int64(len(data)), types, func(i int, m Match) {
			hits = append(hits, ruleHit{m, i})
		})
		return hits, nil
	}
	// The YAML matcher has no failure result.
	hits, _ := phar.Scan(content, parts, whole || !complete, deadline, scan,
		func(m ruleHit) int { return m.index },
		func(m *ruleHit, part string) { m.Part = part })
	var matches []Match
	for _, hit := range hits {
		matches = append(matches, hit.Match)
	}
	return matches
}
