//go:build linux && bpf

package daemon

import (
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/checks"
)

func TestSensitiveStartupReportsOnlyUnreadCron(t *testing.T) {
	const path = "/etc/cron.daily/example"
	current := map[string]checks.SensitiveFileState{
		path:                    {OversizedVersion: "first"},
		"/etc/cron.daily/other": {ContentDigest: "read"},
	}
	got := initialSensitiveFindings(current)
	if len(got) != 1 || got[0].FilePath != path || !strings.Contains(got[0].Message, "too large") {
		t.Fatalf("startup findings = %+v", got)
	}
	if len(current) != 2 {
		t.Fatal("startup changed the baseline")
	}
}
