package checks

import (
	"strings"
	"testing"
)

func TestAutoSSLHistoryBudgetAppliesOnlyOnce(t *testing.T) {
	previous := autoSSLReadBudget
	t.Cleanup(func() { autoSSLReadBudget = previous })
	autoSSLReadBudget = 1000
	h := autoSSLHost(t)
	// Complete lines exactly fill each budget. Even an empty domain map
	// must distinguish a saved baseline from a first scan.
	const run = "2026-01-01T00:00:00Z"
	h.run(run, strings.Repeat("x\n", 9000))
	for _, want := range []int64{16000, 17000, 18000} {
		got, _, gap := h.certificates()
		if read := autoSSLStored(t, h).Runs[run].Read; read != want || gap != (want < 18000) || len(got) != 0 {
			t.Fatalf("read %d, gap %v, domains %q at expected offset %d", read, gap, got, want)
		}
	}
}
