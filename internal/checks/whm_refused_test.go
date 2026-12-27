package checks

import (
	"context"
	"testing"

	"github.com/pidginhost/csm/internal/config"
)

func TestWHMRefusedRequestsAreNotActions(t *testing.T) {
	line := func(target, rest string) string {
		return `198.51.100.7 - - [11/09/2026:12:00:00 -0000] "GET ` + target + ` HTTP/1.1" ` + rest + ` 2087`
	}
	const tail = ` 0 "-" "agent" "-" "-"`
	for _, tc := range []struct {
		name, line string
		want       int
	}{
		{"403", line("/json-api/passwd", "403"+tail), 0},
		{"401 traversal probe", line("/cgi/../../etc/passwd", "401"+tail), 0},
		{"401 account action", line("/json-api/createacct", "401"+tail), 0},
		{"200", line("/json-api/passwd", "200"+tail), 1},
		{"forged status in agent", line("/json-api/passwd", `200 0 "-" "x" 401 0 "-" "-" "-"`), 1},
		{"forged status in target", line(`/json-api/passwd" 401 0 "x`, "200"+tail), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cpanelScanLog(t, []string{tc.line})
			got := CheckWHMAccess(context.Background(), &config.Config{}, nil)
			if len(got) != tc.want {
				t.Errorf("got %d findings, want %d: %+v", len(got), tc.want, got)
			}
		})
	}
}
