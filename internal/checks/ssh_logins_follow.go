package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
)

const sshLoginFollowKey = "_ssh_login_follow"

// sshLoginLookback bounds how far back a first run or a large read gap
// reports accepted logins. Anything older is history, not a new login, and
// ssh_login_unknown_ip is a critical, always-block finding.
const sshLoginLookback = time.Hour

var sshLoginMu sync.Mutex

type sshLoginFollow struct {
	Follow followState `json:"follow"`
}

func loadSSHLoginFollow(store *state.Store) followState {
	raw, ok := store.GetRaw(sshLoginFollowKey)
	if !ok || raw == "" {
		return followState{}
	}
	var decoded sshLoginFollow
	if err := json.Unmarshal([]byte(raw), &decoded); err != nil || invalidFollowState(decoded.Follow) {
		return followState{}
	}
	return decoded.Follow
}

func saveSSHLoginFollow(store *state.Store, previous, st followState) {
	b, err := json.Marshal(sshLoginFollow{Follow: st})
	if err != nil {
		return
	}
	sshLoginMu.Lock()
	if loadSSHLoginFollow(store) != previous {
		sshLoginMu.Unlock()
		return
	}
	store.SetRaw(sshLoginFollowKey, string(b))
	sshLoginMu.Unlock()
	if err := store.Flush(); err != nil {
		fmt.Fprintf(os.Stderr, "state: error saving SSH login follow state: %v\n", err)
	}
}

// checkSSHLoginsFollow reads the auth log forward from the stored offset, so
// a login is seen however much brute-force noise follows it before the next
// cycle, and skips logins older than sshLoginLookback (first-run catch-up).
func checkSSHLoginsFollow(ctx context.Context, cfg *config.Config, store *state.Store) []alert.Finding {
	st := loadSSHLoginFollow(store)
	records, next, _, err := readNewSyslogRecords(authLogPath(), st)
	if err != nil {
		markScanReadError(ctx, "ssh_logins", err)
		return nil // leave stored state untouched
	}
	now := time.Now()
	cutoff := now.Add(-sshLoginLookback)

	var findings []alert.Finding
	for _, rec := range records {
		if !strings.Contains(rec.text, "Accepted") {
			continue
		}
		at, ok := syslogLineTime(rec.text, now)
		if ok && at.Before(cutoff) {
			continue
		}
		if !ok {
			at = now
		}
		if f, ok := SSHAcceptedLoginFinding(rec.text, cfg); ok {
			f.Observation = rec.observation(checkpolicy.ProducerSSHLoginScan, at)
			findings = append(findings, f)
		}
	}
	accept := func() { saveSSHLoginFollow(store, st, next) }
	if len(findings) > 0 {
		onScanDelivery(ctx, store, accept)
	} else if ctx == nil || ctx.Err() == nil {
		accept()
	}
	return findings
}
