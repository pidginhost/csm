package daemon

import (
	"fmt"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/store"
)

// The web server keeps the old numbers until it reloads, and a log read after
// the upgrade still holds them. Both must count as CSM rules, with the first
// hit and exclusion settings of the current number.
func TestOldRuleNumbersKeepTheirMeaning(t *testing.T) {
	line := func(rule int, ip string) string {
		return fmt.Sprintf(`[%s] [security2:error] [pid 1:tid 1] [client %s:4000] ModSecurity: Access denied with code 403 (phase 1). [id "%d"] [msg "x"] [hostname "example.com"] [uri "/"]`, time.Now().Format("Mon Jan 02 15:04:05.000000 2006"), ip, rule)
	}
	escalates := func(t *testing.T, line string) bool {
		t.Helper()
		for _, f := range parseModSecLogLineDeduped(line, &config.Config{}) {
			if f.Check == "modsec_csm_block_escalation" {
				return true
			}
		}
		return false
	}
	db, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	prev := store.Global()
	store.SetGlobal(db)
	t.Cleanup(func() { store.SetGlobal(prev); _ = db.Close() })

	for i, rule := range []int{900122, 9900122} {
		if !escalates(t, line(rule, fmt.Sprintf("203.0.113.%d", 20+i))) {
			t.Errorf("rule %d: first hit did not escalate", rule)
		}
	}
	for i, rule := range []int{900112, 9900112} {
		for range 5 {
			if escalates(t, line(rule, fmt.Sprintf("203.0.113.%d", 30+i))) {
				t.Errorf("rule %d is excluded from escalation by default but escalated", rule)
			}
		}
	}
}
