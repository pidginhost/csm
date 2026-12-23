package daemon

import (
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/stalwartlog"
	"github.com/pidginhost/csm/internal/store"
)

const (
	// stalwartSessionTTL is how long a login names the sends on its
	// connection; each send refreshes it.
	stalwartSessionTTL = time.Hour
	// stalwartSessionMax bounds the connections remembered.
	stalwartSessionMax = 4096
)

// What CSM did about a compromised Stalwart mailbox, for staff reading the
// finding.
const (
	stalwartSuspendedContext    = "CSM stopped this mailbox's sign-ins; release it on the Email page, Suspended tab."
	stalwartNoKeyContext        = "CSM has no Stalwart API key, so this mailbox stays active; run csm stalwart setup, or change the mailbox password in Stalwart."
	stalwartNotSuspendedContext = "CSM did not suspend this mailbox (see the CSM log); change its password in Stalwart if it is still in use."
)

// stalwartPTR is the reverse DNS name of an address. var so tests can stand
// in for DNS.
var stalwartPTR = func(ip string) string {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ""
	}
	return rdnsCache().Lookup(parsed)
}

// stalwartSessions remembers which account logged in on each connection.
// Stalwart logs a queued message with the connection but not the account,
// so the login on the same listener, local port, client address and client
// port names the sender.
type stalwartSessions struct {
	mu sync.Mutex
	m  map[string]stalwartSession
}

type stalwartSession struct {
	account string
	at      time.Time
}

func newStalwartSessions() *stalwartSessions {
	return &stalwartSessions{m: map[string]stalwartSession{}}
}

func stalwartSessionKey(s stalwartlog.Session) string {
	return s.Listener + "|" + strconv.Itoa(int(s.LocalPort)) + "|" + s.RemoteIP.String() + "|" + strconv.Itoa(int(s.RemotePort))
}

func (s *stalwartSessions) size() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.m)
}

// remember records that account logged in on the connection key at at.
func (s *stalwartSessions) remember(key, account string, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[key]; !ok && len(s.m) >= stalwartSessionMax {
		s.evictLocked(at)
	}
	s.m[key] = stalwartSession{account: account, at: at}
}

// account returns the account logged in on key, refreshing its age.
func (s *stalwartSessions) account(key string, now time.Time) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[key]
	if !ok || now.Sub(e.at) >= stalwartSessionTTL {
		return "", false
	}
	if now.After(e.at) {
		e.at = now
		s.m[key] = e
	}
	return e.account, true
}

// evictLocked drops expired connections, then the oldest tenth if the map
// is still full, so a burst of logins costs one sort per tenth of the cap.
func (s *stalwartSessions) evictLocked(now time.Time) {
	for k, e := range s.m {
		if now.Sub(e.at) >= stalwartSessionTTL {
			delete(s.m, k)
		}
	}
	if len(s.m) < stalwartSessionMax {
		return
	}
	keys := make([]string, 0, len(s.m))
	for k := range s.m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return s.m[keys[i]].at.Before(s.m[keys[j]].at) })
	for _, k := range keys[:len(keys)-stalwartSessionMax*9/10] {
		delete(s.m, k)
	}
}

// stalwartCarriesSends reports whether sends on a listener are matched to
// its logins: SMTP, and unmapped ports such as a local submission listener.
// An HTTP connection from the web server's proxy can carry several webmail
// users, and IMAP, POP3 and ManageSieve never send.
func stalwartCarriesSends(p stalwartlog.Protocol) bool {
	return p == stalwartlog.ProtoSMTP || p == stalwartlog.ProtoUnknown
}

// stalwartSend feeds one authenticated send to the rate, sender-profile and
// cloud-relay detectors. Only a send on an SMTP listener from a public
// address carries an address signal; a local send or one on an unmapped
// listener counts toward volume and recipients only.
func (d *Daemon) stalwartSend(ev stalwartlog.Event, s stalwartlog.Session, cfg *config.Config) []alert.Finding {
	st := d.stalwart
	proto := st.ports.Of(s.LocalPort)
	if !stalwartCarriesSends(proto) {
		return nil
	}
	smtp := proto == stalwartlog.ProtoSMTP
	account, ok := st.sessions.account(stalwartSessionKey(s), ev.Time)
	if !ok {
		// An SMTP send always follows a login on its own connection; the
		// health check reports a burst of sends CSM cannot name.
		if smtp {
			st.stats.unattributed.Add(1)
		}
		return nil
	}
	signalIP := ""
	if ip := s.RemoteIP.String(); smtp && !skipSourceAddress(ip) && !isInfraIPDaemon(ip, cfg.InfraIPs) {
		signalIP = ip
	}
	now := logNow()
	findings := checkEmailRate(account, cfg)
	for _, f := range senderProfileObserve(cfg, account, signalIP, ev.Lists["to"], now) {
		if f.Severity == alert.Critical {
			f.Context = respondToStalwartCompromise(cfg, account, "email_compromised_account", "authenticated sends outside the mailbox's own source and recipient history", ev.Time)
		} else if !hostHasMailBackend() {
			f.Context = stalwartNoKeyContext
		}
		findings = append(findings, f)
	}
	if signalIP != "" {
		for _, f := range cloudRelayObserve(cfg, account, signalIP, stalwartPTR(signalIP), now) {
			f.Context = respondToStalwartCompromise(cfg, account, "email_cloud_relay_abuse", "authenticated sends from several cloud-provider addresses", ev.Time)
			findings = append(findings, f)
		}
	}
	return findings
}

// respondToStalwartCompromise responds to a compromised Stalwart account and
// returns the finding's context saying what CSM did. A bare account name has
// no domain to mark, and the envelope sender is the sender's own choice:
// marking its domain would only quiet other mailboxes' rate alerts. The
// finding stands either way.
func respondToStalwartCompromise(cfg *config.Config, account, check, reason string, at time.Time) string {
	if replayTooOldToAct(at) {
		return ""
	}
	stopped := false
	if extractDomainFromEmail(account) != "" {
		stopped = respondToMailboxCompromise(cfg, account, check, reason, at)
	} else if hostHasMailBackend() {
		fmt.Fprintf(os.Stderr, "[%s] auto-suspend: Stalwart account %s has no domain; not suspended\n",
			time.Now().Format("2006-01-02 15:04:05"), account)
	}
	switch {
	case stopped && holdsStalwartSuspension(account):
		return stalwartSuspendedContext
	case !hostHasMailBackend():
		return stalwartNoKeyContext
	default:
		return stalwartNotSuspendedContext
	}
}

// holdsStalwartSuspension reports whether CSM holds an unreleased suspension
// of subject. Sign-ins stopped outside CSM also count as stopped, but leave
// nothing to release.
func holdsStalwartSuspension(subject string) bool {
	db := store.Global()
	if db == nil {
		return false
	}
	backend, ok := activeMailBackend.(stalwartMailBackend)
	if !ok {
		return false
	}
	ref, err := backend.resolve(subject)
	if err != nil {
		return false
	}
	rec, ok, err := db.GetMailboxSuspension(stalwartSuspensionID(ref))
	return err == nil && ok && rec.ReleasedAt == nil
}
