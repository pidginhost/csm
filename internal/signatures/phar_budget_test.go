package signatures

import (
	"slices"
	"testing"
	"testing/synctest"
	"time"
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
