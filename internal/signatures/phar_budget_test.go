package signatures

import (
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pidginhost/csm/internal/phar"
	"github.com/pidginhost/csm/internal/phar/phartest"
)

func TestPharBudgetBetweenRules(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rule := Rule{Patterns: []string{"text"}, MinMatch: 1}
		for _, bounded := range []bool{true, false} {
			var deadline time.Time
			want := []int{0, 1}
			if bounded {
				deadline = time.Now().Add(time.Second)
				want = []int{0}
			}
			var hits []int
			scanContent([]Rule{rule, rule}, []byte("text"), ".php", 4, nil, deadline, func(i int, _ Match) {
				hits = append(hits, i)
				time.Sleep(time.Second)
			})
			if !slices.Equal(hits, want) {
				t.Errorf("bounded %v: got %v, want %v", bounded, hits, want)
			}
		}
	})
}

type slowSplitter struct{ inProcessSplitter }

func (s slowSplitter) SplitPhar(data []byte) ([]phar.Part, bool) {
	time.Sleep(3 * time.Second) // As long as the parse worker may take.
	return s.inProcessSplitter.SplitPhar(data)
}

func TestPharBudgetStartsAfterTheSplit(t *testing.T) {
	SetPharSplitter(slowSplitter{})
	t.Cleanup(func() { SetPharSplitter(nil) })
	s := &Scanner{rules: []Rule{{Name: "text", Patterns: []string{"text"}, MinMatch: 1}}}
	data := phartest.Archive{Members: []phartest.Member{{Name: "b.txt", Data: "text", Gzip: true}}}.Bytes()
	synctest.Test(t, func(t *testing.T) {
		if m := s.ScanContent(data, ".php"); len(m) != 1 || m[0].Part != `member "b.txt"` {
			t.Errorf("matches = %+v", m)
		}
	})
}
