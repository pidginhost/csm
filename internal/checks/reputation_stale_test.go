package checks

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
)

// accessLogStamp is the time layout of a Combined Log Format access log.
const accessLogStamp = "02/Jan/2006:15:04:05 -0700"

// recentStamp is a minute before now in layout: a fixture record dated with
// it falls inside the reputation sighting window.
func recentStamp(layout string) string { return time.Now().Add(-time.Minute).Format(layout) }

// A record its log dates more than a day before the scan puts no address in
// the scan on any surface, rewritten web logs included; the same record a
// minute old does.
func TestReputationStaleRecordNominatesNothing(t *testing.T) {
	now := time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC)
	const ip = "203.0.113.120"
	rewrites := map[string]HTTPRewrite{"rewritten HTTP request": activeRewrite}
	for kind := range sightingLines(ip, now) {
		rewrites[kind] = HTTPRewrite{State: RewriteNone}
	}
	for name, rw := range rewrites {
		kind := strings.TrimPrefix(name, "rewritten ")
		for _, age := range []time.Duration{time.Minute, 24*time.Hour + time.Minute} {
			t.Run(name+"/"+age.String(), func(t *testing.T) {
				withHTTPRewrite(t, rw)
				sightingLogs(t, map[string]string{logPathFor[kind]: sightingLines(ip, now.Add(-age))[kind] + "\n"})
				cfg := &config.Config{}
				cfg.MailLogs.File = "/var/log/maillog"
				ips, records, rewritten := collectRecentSightings(context.Background(), cfg, now)
				recent := age <= 24*time.Hour
				_, nominated := ips[ip]
				_, recorded := records[ip]
				wantRewrite := recent && rw.State != RewriteNone
				if nominated != recent || recorded != (recent && !wantRewrite) || rewritten[ip] != wantRewrite {
					t.Fatalf("age %v: nominated %v, recorded %v, rewritten %v", age, nominated, recorded, rewritten[ip])
				}
			})
		}
	}
}

// Where admission does not take the block, the legacy path blocks a listed
// address an Exim failure names. It never blocks one only a day-old failure
// names.
func TestReputationStaleEximFailureIsNotBlocked(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	const ip = "203.0.113.121"
	for _, age := range []time.Duration{time.Minute, 24*time.Hour + time.Minute} {
		t.Run(age.String(), func(t *testing.T) {
			cfg := listIPs(t, ip)
			sightingLogs(t, map[string]string{reputationEximMainlog: sightingLines(ip, now.Add(-age))["SMTP zoned"] + "\n"})
			cfg.AutoResponse.Enabled = true
			cfg.AutoResponse.BlockIPs = true
			setAutoResponseLive(cfg)
			blocker := &recordingIPBlocker{}
			previous := getIPBlocker()
			SetIPBlocker(blocker)
			t.Cleanup(func() { SetIPBlocker(previous) })

			AutoBlockIPs(cfg, CheckIPReputation(context.Background(), cfg, nil))
			if blocked := slices.Contains(blocker.blocked, ip); blocked != (age <= 24*time.Hour) {
				t.Fatalf("failure %v old: blocked = %v", age, blocker.blocked)
			}
		})
	}
}
