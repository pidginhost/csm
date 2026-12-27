package daemon

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/store"
)

// The access log check answers a login or XML-RPC flood, with a challenge
// first. Requests the limits refuse are more of the same flood and must not
// turn that challenge into a block. Batch requests have no other check.
func TestRequestLimitRefusalsAndTheFirewall(t *testing.T) {
	for _, tc := range []struct {
		rule      int
		path      string
		limit     int
		flood     string
		escalates bool
	}{
		{9900114, "/wp-login.php", 10, "wp_login_bruteforce", false},
		{9900114, "/wp-login.ph%70/x", 10, "wp_login_bruteforce", false},
		{9900007, "/xmlrpc.php", 100, "xmlrpc_abuse", false},
		{9900007, "/xmlrpc.ph%70", 100, "xmlrpc_abuse", false},
		{9900124, "/wp-json/batch/v1", 20, "", true},
	} {
		t.Run(tc.path, func(t *testing.T) {
			resetModSecState()
			resetAccessLogTrackerState()
			t.Cleanup(resetModSecState)
			t.Cleanup(resetAccessLogTrackerState)
			withGlobalStore(t, func(*store.DB) {
				const ip = "203.0.113.77"
				cfg := &config.Config{}
				cfg.Thresholds.XMLRPCThreshold = config.DefaultXMLRPCThreshold
				line := strings.Replace(modsecApacheLine(ip, strconv.Itoa(tc.rule), "limit", ""), "code 403", "code 429", 1)
				var got []string
				for i := 1; i <= tc.limit+10; i++ {
					for _, f := range parseAccessLogBruteForce(makeAccessLogLine(ip, "POST", tc.path), cfg) {
						got = append(got, f.Check)
					}
					if i <= tc.limit {
						continue
					}
					for _, f := range parseModSecLogLineDeduped(line, cfg) {
						got = append(got, f.Check)
					}
				}
				want := []string{"modsec_block_realtime"}
				if tc.flood != "" {
					want = append([]string{tc.flood}, want...)
				}
				if tc.escalates {
					want = append(want, "modsec_csm_block_escalation")
				}
				if !slices.Equal(got, want) {
					t.Errorf("findings = %q, want %q", got, want)
				}
			})
		})
	}
}
