package daemon

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/atomicio"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/maillog"
	"github.com/pidginhost/csm/internal/obs"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/processctx"
)

// journalSource is a service log the daemon reads from the journal when
// syslog goes through journald. Only entries the service wrote reach its
// handler; a syslog file would take any local user's lines.
type journalSource struct {
	// name is the source's watcher and queue name.
	name  string
	units []string
	// identifiers also select entries, for instance units of a template.
	identifiers []string
	rules       []maillog.SenderRule
	// senders, when set, replaces rules for a service whose user can appear
	// while the daemon runs.
	senders  func() []maillog.SenderRule
	producer admission.ProducerID
	handler  LogLineHandler
	// session, when set, takes the entries its rules accept and rules do
	// not: lines the service wrote under a user's uid. That user can forge
	// one, so its producer must only alert.
	session *journalSource
}

// journalUsable probes the host once at start; a variable for tests.
var journalUsable = maillog.JournalUsable

// sshJournal reads the sshd entries checks.SSHJournal selects and trusts.
var sshJournal = func() journalSource {
	units, identifiers, rules := checks.SSHJournal()
	return journalSource{
		name:        "ssh_journal",
		units:       units,
		identifiers: identifiers,
		rules:       rules,
		producer:    checkpolicy.ProducerSSHJournal,
		handler:     parseSecureLogLine,
	}
}()

// ftpJournal reads pure-ftpd's entries. It logs a failure as root before
// login and a session's lines, the login among them, as the logged-in user.
var ftpJournal = journalSource{
	name:        "ftp_journal",
	units:       []string{"pure-ftpd"},
	identifiers: []string{"pure-ftpd"},
	rules:       []maillog.SenderRule{{Units: []string{"pure-ftpd"}, UIDs: []uint32{0}}},
	producer:    checkpolicy.ProducerFTPJournal,
	session: &journalSource{
		rules:    []maillog.SenderRule{{Units: []string{"pure-ftpd"}, Executables: []string{"pure-ftpd"}}},
		producer: checkpolicy.ProducerFTPLog,
	},
}

// pureFTPDNumericPeers reports whether every known configuration source
// disables DNS and the running server read them as they are now. A variable
// for tests.
var pureFTPDNumericPeers = newFTPNumericPeerProbe(platform.PureFTPDDontResolve)

func newFTPNumericPeerProbe(probe func() ([]string, []string)) func() bool {
	var stale atomic.Bool
	return func() bool {
		// A cached approval would survive an operator disabling DontResolve
		// and restarting pure-ftpd, admitting attacker-chosen PTR names.
		configs, missing := probe()
		if len(configs) == 0 || len(missing) > 0 {
			stale.Store(false)
			return false
		}
		// pure-ftpd reads DontResolve only when it starts: a server that has
		// not read this configuration may still log reverse DNS names.
		if !pureFTPDServerFresh(configs) {
			if !stale.Swap(true) {
				csmlog.Warn("pure-ftpd started before its configuration last changed or is not running; FTP failures only alert until it restarts")
			}
			return false
		}
		// Scanning can overlap a config edit and restart. Do not combine an
		// earlier enabled setting with a newly started process.
		current, missing := probe()
		if len(missing) > 0 || !slices.Equal(configs, current) {
			stale.Store(false)
			return false
		}
		stale.Store(false)
		return true
	}
}

// pureFTPDServerFresh reports whether a pure-ftpd server runs and read what
// configs hold now. A variable for tests.
var pureFTPDServerFresh = newPureFTPDFreshness(processctx.NewProcReader("/proc", time.Second), func() (int, time.Time, bool) {
	return processctx.EarliestRootStart("/proc", platform.PureFTPDBinaries(), platform.PureFTPDServerTitle)
}, func(pid int) (time.Time, bool) {
	return processctx.NewProcReader("/proc", time.Second).ReadRootServerStart(pid, platform.PureFTPDBinaries(), platform.PureFTPDServerTitle)
}, time.Now, func() string {
	if cfg := config.Active(); cfg != nil {
		return platform.PureFTPDRecordPath(cfg.StatePath)
	}
	return ""
})

// rememberPureFTPDConfig records what the running server read while that can
// still be proven. A quiet server may log nothing between its start and the
// next rewrite of its configuration.
func rememberPureFTPDConfig() {
	if configs, missing := platform.PureFTPDDontResolve(); len(configs) > 0 && len(missing) == 0 {
		pureFTPDServerFresh(configs)
	}
}

// pureFTPDRescanEvery bounds process table scans while no remembered server
// runs, as under inetd, where each connection is a new process.
const pureFTPDRescanEvery = 10 * time.Second

// newPureFTPDFreshness checks the configuration on every call but scans the
// process table only once the server process it remembers is gone, and at
// most once per pureFTPDRescanEvery: each FTP journal entry asks, and a flood
// of entries must not rescan /proc. Until a scan finds a server, it answers
// no. What a server read is also kept at recordPath, when it names a file, for
// CSM's next run.
func newPureFTPDFreshness(proc *processctx.ProcReader, scan func() (int, time.Time, bool), startedAt func(pid int) (time.Time, bool), now func() time.Time, recordPath func() string) func(configs []string) bool {
	var (
		record   platform.PureFTPDRecord
		loaded   string
		retryAt  time.Time
		mu       sync.Mutex
		pid      int
		started  time.Time
		nextScan time.Time
	)
	return func(configs []string) bool {
		mu.Lock()
		defer mu.Unlock()
		// A pid and its start time name one process; a reused pid has another.
		if pid != 0 {
			if at, alive := startedAt(pid); !alive || !at.Equal(started) {
				pid = 0
			}
		}
		if at := now(); pid == 0 && !at.Before(nextScan) {
			nextScan = at.Add(pureFTPDRescanEvery)
			var found bool
			if pid, started, found = scan(); !found {
				pid = 0
			}
		}
		if pid == 0 {
			return false
		}
		path := recordPath()
		if loaded != path {
			record, loaded = platform.LoadPureFTPDRecord(path), path
			retryAt = time.Time{}
		}
		// A scan may take long enough for a source to change or disappear.
		latest, ok := platform.PureFTPDReadConfig(record, proc, pid, started, configs)
		if at, alive := startedAt(pid); !alive || !at.Equal(started) {
			pid = 0
			return false
		}
		// Keep the proof in memory on a failed write, but retry so doctor
		// can use it once storage recovers. Bound retries on busy servers.
		if latest != record || !retryAt.IsZero() && !now().Before(retryAt) {
			record = latest
			retryAt = time.Time{}
			if path != "" {
				if err := atomicio.AtomicWriteJSON(path, 0o600, record); err != nil {
					retryAt = now().Add(pureFTPDRescanEvery)
					csmlog.Warn("cannot save which configuration pure-ftpd read; a rewrite of it after CSM restarts makes FTP failures only alert", "err", err)
				}
			}
		}
		return ok
	}
}

// ftpJournalSource is ftpJournal with the daemon's handlers: root entries
// also count failures toward an FTP brute force.
func (d *Daemon) ftpJournalSource() journalSource {
	src := ftpJournal
	src.handler = d.handleFTPJournalLine
	session := *src.session
	session.handler = d.handleFTPSessionLine
	src.session = &session
	return src
}

// handleFTPSessionLine reports a pure-ftpd failure or login, a login after a
// brute force from its address at Critical.
func (d *Daemon) handleFTPSessionLine(line string, cfg *config.Config) []alert.Finding {
	findings := parseFTPLogLine(line, cfg)
	for i, f := range findings {
		if f.Check == "ftp_login" {
			if login, ok := d.ftpFails.LoginFinding(line, logNow(), cfg); ok {
				findings[i] = login
			}
		}
	}
	return findings
}

// handleFTPJournalLine reports a pure-ftpd root entry and raises an FTP
// brute force when an address reaches the threshold, as the scan of the
// system log file does where the journal is not used.
func (d *Daemon) handleFTPJournalLine(line string, cfg *config.Config) []alert.Finding {
	findings := d.handleFTPSessionLine(line, cfg)
	for _, f := range findings {
		if f.Check != "ftp_auth_failure_realtime" || skipSourceAddress(f.SourceIP) {
			continue
		}
		now := logNow()
		at := customerLoginTime(line, now)
		n, windowMin, report := d.ftpFails.Failure(f.SourceIP, at, now, cfg)
		if report {
			findings = append(findings, alert.Finding{
				Severity: alert.High, Check: "ftp_bruteforce", SourceIP: f.SourceIP,
				Message:     fmt.Sprintf("FTP brute force from %s: %d failed attempts in %dm", f.SourceIP, n, windowMin),
				Attribution: admission.AttributionPeer,
			})
		}
		break
	}
	return findings
}

// haproxyJournalSource reads the requests the packaged haproxy logs.
func haproxyJournalSource() journalSource {
	units, senders := checks.HAProxyJournal()
	return journalSource{
		name:     "haproxy_journal",
		units:    units,
		senders:  senders,
		producer: checkpolicy.ProducerHAProxyJournal,
	}
}

// haproxyRewriteEvery bounds how often haproxy's configuration is read under
// a flood of login attempts.
const haproxyRewriteEvery = 10 * time.Second

// haproxyRewrite names the setting that can replace the client address
// haproxy logs, or why that is unknown; empty when the logged address is the
// one that connected. A variable for tests.
var haproxyRewrite = newHAProxyRewrite(checks.DetectHAProxy, time.Now)

func newHAProxyRewrite(probe func() checks.HAProxyHost, now func() time.Time) func(maillog.Line) string {
	var (
		mu   sync.Mutex
		next time.Time
		host checks.HAProxyHost
	)
	return func(line maillog.Line) string {
		mu.Lock()
		if at := now(); !at.Before(next) {
			next = at.Add(haproxyRewriteEvery)
			host = probe()
		}
		snapshot := host
		mu.Unlock()
		return snapshot.RewriteFor(line)
	}
}

// startJournalSource follows src's units from where the previous run stopped,
// or from the journal tail.
func (d *Daemon) startJournalSource(src journalSource) {
	d.MarkWatcher(src.name, false)
	queue := maillog.NewQueue()
	d.registerQueueSource(src.name, queue)
	consume := func(line maillog.Line) bool { return d.dispatchJournalLine(src, line) }
	start := d.resumeJournal(src.name, src.units, src.identifiers, src.trusted, consume)
	ctx, cancel := context.WithCancel(context.Background())
	d.wg.Add(2)
	obs.Go(src.name+"-stop", func() {
		defer d.wg.Done()
		select {
		case <-d.stopCh:
		case <-ctx.Done():
		}
		cancel()
	})
	obs.Go(src.name+"-supervisor", func() {
		defer d.wg.Done()
		defer cancel()
		defer d.MarkWatcher(src.name, false)
		d.waitLogsLive()
		maillog.Supervise(ctx, func() (maillog.Reader, error) {
			reader := maillog.NewJournalReaderFor(src.units, src.identifiers, queue)
			start.apply(reader)
			return reader, nil
		}, func(err error) {
			if err != nil {
				csmlog.Warn("journal source unavailable; retrying", "source", src.name, "err", err)
			}
			d.MarkWatcher(src.name, err == nil)
		}, start.claimed(consume))
	})
}

// trusted lists every sender whose entries src hands to a handler.
func (src journalSource) trusted() []maillog.SenderRule {
	rules := src.rules
	if src.senders != nil {
		rules = src.senders()
	}
	if src.session != nil {
		rules = slices.Concat(rules, src.session.rules)
	}
	return rules
}

// dispatchJournalLine hands an entry src's service wrote to its handler, or
// to src's session handler under its producer; any other entry is dropped,
// which is not a delivery failure.
func (d *Daemon) dispatchJournalLine(src journalSource, line maillog.Line) bool {
	rules := src.rules
	if src.senders != nil {
		rules = src.senders()
	}
	if !maillog.TrustedLine(line, rules) {
		if src.session == nil || !maillog.TrustedLine(line, src.session.rules) {
			return true
		}
		src = *src.session
	}
	if (src.producer == checkpolicy.ProducerFTPJournal || src.producer == checkpolicy.ProducerFTPLog) && (logReplaying() || !pureFTPDNumericPeers()) {
		// A numeric PTR name is not a peer: it must neither add failures nor
		// borrow a real peer's earlier failures to escalate a login. The
		// configuration read now says nothing about a line logged before.
		src.producer = checkpolicy.ProducerFTPLog
		src.handler = parseFTPLogLine
	}
	var rewrite string
	if src.producer == checkpolicy.ProducerHAProxyJournal {
		// A load balancer logs every request; only a login attempt is worth
		// a look at haproxy's configuration.
		if !strings.Contains(line.Message, `"POST `) {
			return true
		}
		client, method, uri, ok := checks.HAProxyRequest(line.Message)
		if !ok || method != "POST" {
			return true
		}
		if rewrite = haproxyRewrite(line); rewrite != "" {
			src.producer = checkpolicy.ProducerHAProxyRewritten
		}
		// Keep replaced and direct addresses in separate counters.
		src.handler = func(_ string, cfg *config.Config) []alert.Finding {
			return webLoginFindings(src.producer, client.String(), method, uri, cfg, false)
		}
	}
	return d.dispatchLogLine(src.producer, line, func(msg string, _ alert.Observation, cfg *config.Config) []alert.Finding {
		findings := src.handler(msg, cfg)
		for i := range findings {
			if src.producer == checkpolicy.ProducerFTPJournal {
				// Root FTP entries must not share notification history with
				// user-uid entries or file alerts saved before journal use.
				findings[i].DedupKey = "journal:" + findings[i].Key()
			}
			if src.producer == checkpolicy.ProducerHAProxyRewritten {
				// An address someone else chose must not use up the alert
				// for one that connected.
				findings[i].DedupKey = "haproxy-rewritten:" + findings[i].Key()
				findings[i].Details += "\nNot blocked: haproxy may replace the client address it logs (" + rewrite + ")"
			}
			if findings[i].Check == "ssh_login_unknown_ip" && line.Position.Cursor != "" {
				// PIDs and client ports can be reused; the journal cursor
				// names the login independently of its message text.
				findings[i].DedupKey = "journal:" + line.Position.Cursor
			}
		}
		return findings
	})
}
