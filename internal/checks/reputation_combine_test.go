package checks

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/threatintel"
)

type fixedScore int

func (fixedScore) Name() string                                 { return "upstream" }
func (s fixedScore) Score(context.Context, string) (int, error) { return int(s), nil }

// Mail seen by rspamd never clears an address another source lists, and a
// low upstream score does not hide a sender rspamd keeps rejecting. On its
// own rspamd still needs two fresh rejections and little clean mail.
func TestReputationSourcesNeverLowerEachOther(t *testing.T) {
	const ip = "203.0.113.7"
	for _, tc := range []struct {
		name                string
		upstream, spam, ham int
		want                int
	}{
		{"no mail", 90, 0, 0, 90},
		{"clean mail", 90, 0, 10, 90},
		{"one rejection among clean mail", 90, 1, 10, 90},
		{"one rejection", 60, 1, 0, 60},
		{"rejections under a low upstream score", 20, 3, 0, 60},
		{"rspamd alone, one rejection", 0, 1, 0, 0},
		{"rspamd alone, two rejections", 0, 2, 0, 50},
		{"rspamd alone, two rejections among clean mail", 0, 2, 1, 0},
		{"shared sender", 20, 3, 30, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows := []map[string]any{}
			for i := range tc.spam + tc.ham {
				action := "no action"
				if i < tc.spam {
					action = "reject"
				}
				rows = append(rows, map[string]any{"ip": ip, "action": action, "unix_time": time.Now().Unix()})
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{"rows": rows})
			}))
			defer srv.Close()
			agg := threatintel.NewAggregator()
			agg.Register(threatintel.NewRspamdSource(srv.URL, "", ""))
			agg.Register(fixedScore(tc.upstream))
			got := supplementalThreatScore(t.Context(), agg, ip)
			var findings []alert.Finding
			got.appendIfListed(&findings, ip, "HTTP request")
			if tc.want == 0 {
				if len(findings) != 0 {
					t.Fatalf("score %d listed: %+v", got.score, findings)
				}
				return
			}
			if got.score != tc.want || len(findings) != 1 {
				t.Fatalf("score %d with %d findings, want %d and one", got.score, len(findings), tc.want)
			}
		})
	}
}
