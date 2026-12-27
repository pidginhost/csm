package signatures

import (
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/phar"
)

// PharSplitter splits a PHP archive outside this process, or reports false.
type PharSplitter interface {
	SplitPhar(data []byte) ([]phar.Part, bool)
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

func splitPhar(data []byte) ([]phar.Part, bool) {
	if s := pharSplitter.Load(); s != nil {
		return (*s).SplitPhar(data)
	}
	return nil, false
}

func scanParts(rules []Rule, content []byte, parts []phar.Part, deadline time.Time, extLower string, exts []string) []Match {
	type ruleHit struct {
		Match
		index int
	}
	scan := func(data []byte, memberExt string) ([]ruleHit, error) {
		var hits []ruleHit
		types := exts
		if memberExt != "" {
			types = append(types, memberExt)
		}
		scanContent(rules, data, extLower, int64(len(data)), types, func(i int, m Match) {
			hits = append(hits, ruleHit{m, i})
		})
		return hits, nil
	}
	// The YAML matcher has no failure result.
	hits, _ := phar.Scan(content, parts, deadline, scan,
		func(m ruleHit) int { return m.index },
		func(m *ruleHit, part string) { m.Part = part })
	var matches []Match
	for _, hit := range hits {
		matches = append(matches, hit.Match)
	}
	return matches
}
