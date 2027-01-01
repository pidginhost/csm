package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/admissionowner"
	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/antispam"
	"github.com/pidginhost/csm/internal/antispam/reconcile"
	"github.com/pidginhost/csm/internal/atomicio"
	"github.com/pidginhost/csm/internal/attackdb"
	"github.com/pidginhost/csm/internal/auditd"
	"github.com/pidginhost/csm/internal/blockdigest"
	"github.com/pidginhost/csm/internal/blockop"
	"github.com/pidginhost/csm/internal/broadcast"
	"github.com/pidginhost/csm/internal/challenge"
	"github.com/pidginhost/csm/internal/checkpolicy"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/crashsample"
	"github.com/pidginhost/csm/internal/emailav"
	"github.com/pidginhost/csm/internal/emailspool"
	"github.com/pidginhost/csm/internal/eximlog"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/firewall/rollback"
	"github.com/pidginhost/csm/internal/geoip"
	"github.com/pidginhost/csm/internal/health"
	"github.com/pidginhost/csm/internal/incident"
	"github.com/pidginhost/csm/internal/integration/webserver"
	"github.com/pidginhost/csm/internal/integrity"
	"github.com/pidginhost/csm/internal/ipmap"
	"github.com/pidginhost/csm/internal/kmitigation"
	"github.com/pidginhost/csm/internal/kmitigation/catalog/afalgblock"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/maillog"
	"github.com/pidginhost/csm/internal/mailranges"
	"github.com/pidginhost/csm/internal/mailstats"
	"github.com/pidginhost/csm/internal/mcp"
	"github.com/pidginhost/csm/internal/metrics"
	"github.com/pidginhost/csm/internal/obs"
	"github.com/pidginhost/csm/internal/parseworker"
	"github.com/pidginhost/csm/internal/phptaintworker"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/queuehealth"
	"github.com/pidginhost/csm/internal/sdnotify"
	"github.com/pidginhost/csm/internal/sharedsenders"
	"github.com/pidginhost/csm/internal/signatures"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
	"github.com/pidginhost/csm/internal/threatintel"
	"github.com/pidginhost/csm/internal/updatecheck"
	"github.com/pidginhost/csm/internal/verdict"
	"github.com/pidginhost/csm/internal/webmfa"
	"github.com/pidginhost/csm/internal/webui"
	"github.com/pidginhost/csm/internal/yara"
	"github.com/pidginhost/csm/internal/yaraworker"
	"golang.org/x/sync/semaphore"
)

const eximMainlogPath = platform.EximMainLog

// Daemon is the main persistent monitoring process.
type Daemon struct {
	cfg        *config.Config
	store      *state.Store
	lock       *state.LockFile
	binaryPath string
	binaryHash binaryHashCache

	logWatchers      []*LogWatcher
	logWatchersMu    sync.Mutex
	webPeer          *webPeerLog
	fileMonitor      *FileMonitor
	fileMonitorMu    sync.RWMutex
	hijackDetector   *PasswordHijackDetector
	staleSession401  *staleSession401s
	pamListener      *PAMListener
	controlListener  *ControlListener
	spoolWatcher     *SpoolWatcher
	spoolWatcherMu   sync.Mutex
	forwarderWatcher *ForwarderWatcher
	emailQuarantine  *emailav.Quarantine
	emailClamd       *emailav.ClamdScanner
	webServer        *webui.Server
	challengeServer  *challenge.Server
	ipList           *challenge.IPList
	challengeGate    challenge.PortGate
	fwEngine         *firewall.Engine
	operatorFW       blockop.Firewall // fwEngine for operator block and unblock; nil while the firewall is off
	// blockEngine is fwEngine published for the admission owner, which
	// starts before the firewall and reads it on its own goroutine.
	blockEngine atomic.Pointer[firewall.Engine]
	// challengeGatePort is the port challengeGate narrows, 0 without a gate.
	challengeGatePort int
	challengeGateOnce sync.Once
	challengeGateErr  error
	// dynDNS resolves the hostnames of the firewall configuration in force.
	// dynDNSRestored is set when a rollback replaced the saved allows it
	// tracks. Both are guarded by firewallDeadmanMu.
	dynDNS         *firewall.DynDNSResolver
	dynDNSRestored bool
	// mfaWebServer is webServer published for the control listener, which
	// starts before the Web UI and reads it on its own goroutines.
	mfaWebServer atomic.Pointer[webui.Server]
	// webMFA is set before the control listener and the Web UI start.
	webMFA *webmfa.Manager
	// firewallStarted is set once the firewall's first start has ended,
	// with or without an engine.
	firewallStarted atomic.Bool
	fwJournal       firewallJournal
	fwSettlement    *firewall.JournalSettlement // used only by the start
	fwCompared      bool
	fwRowsLost      bool   // damaged rows were replaced by empty ones
	fwStartupError  string // finalized before status servers start
	fwStateAsideMu  sync.RWMutex
	fwStateAside    string
	// fwSettledFinding is what startup reports about damaged saved rows.
	fwSettledFinding *alert.Finding
	// The dumped rules can be restored at startup even without an engine.
	// Keep their configuration for comparison with the settings on disk.
	fwRestored     atomic.Pointer[firewall.FirewallConfig]
	fwSavedMu      sync.Mutex
	fwSavedKey     string
	fwSavedYAML    []byte
	baselineMu     sync.Mutex // serialises CmdBaseline handler runs
	geoipDB        *geoip.DB
	geoipMu        sync.Mutex // protects geoipDB for publishGeoIP
	version        string
	blockDigest    *blockdigest.Collector
	knownCustomers *knownCustomers
	// loginStanding is the trusted mail and SMTP trackers' shared login
	// standing; loginStandingSaveMu runs one save at a time.
	loginStanding       *loginStanding
	loginStandingSaveMu sync.Mutex
	blockCauses         blockCauses
	alertCh             chan alert.Finding
	alertQueue          *queuehealth.Tracker
	queueSourcesMu      sync.RWMutex
	queueSources        map[string]queueSource
	// alertHold, while open, keeps the dispatcher draining alertCh into its
	// batch without dispatching, so realtime producers (which never block)
	// lose nothing during the synchronous startup baseline. The ingest queue
	// health is held with it, so the baseline is not reported as a stall. Closed by
	// releaseAlertDispatch once the baseline has published; nil means the
	// dispatcher never holds.
	alertHold chan struct{}
	// logPositions and logReplay are set when the log watchers start.
	logPositions     *logPositions
	logReplay        *logReplay
	alertReleaseOnce sync.Once
	droppedAlerts    int64 // atomic counter for alert channel backpressure drops
	// emailFailureMu guards lastEmailFailure, when the last
	// alert_email_failed finding was queued.
	emailFailureMu   sync.Mutex
	lastEmailFailure time.Time
	stopCh           chan struct{}
	phpEscalations   chan alert.Finding
	preloadChanges   chan alert.Finding
	scanCtx          context.Context
	scanCancel       context.CancelFunc // cancels in-flight periodic scans on shutdown
	modsecReload     checks.ModSecReloadReconciler
	// modsecRegistry carries what the last rule-action refresh learned, so a
	// refresh that changes nothing costs content hashing instead of a
	// platform probe plus a full reparse of the vendor rule tree.
	modsecRegistry   modsecRegistryState
	abuseReportStop  chan struct{}
	abuseReportDone  chan struct{}
	appliedBlocks    appliedBlockQueue
	wg               sync.WaitGroup
	smtpAuthTracker  *smtpAuthTracker
	smtpProbeTracker *smtpProbeTracker
	mailAuthTracker  *mailAuthTracker
	mailSpray        *mailSpray
	mailboxes        mailboxResolver // nil off cPanel
	dovecotSessions  *dovecotSessionVerdicts

	// File alerts have separate counters, pairing and outage state. They must
	// never supply or suppress evidence from a service-owned source.
	fileMailAuthTracker *mailAuthTracker
	fileSMTPAuthTracker *smtpAuthTracker
	fileDovecotSessions *dovecotSessionVerdicts
	fileMailSpray       *mailSpray
	authBackend         *authBackendHealth

	// stalwart is the Stalwart log state; nil unless this host's mail server
	// is Stalwart.
	stalwart *stalwartState
	// stalwartUnban lifts Stalwart's bans of released addresses; nil unless
	// this host's mail server is Stalwart.
	stalwartUnban *stalwartUnban

	// syslogFromJournal is set once before the log readers start: SSH and
	// FTP logins then come from the journal, not from syslog files any
	// local user can write.
	syslogFromJournal bool

	// ftpFails counts pure-ftpd failures read from the journal.
	ftpFails *checks.FTPFailWindow

	// mailSenders caches the journal sender rules for the configured mail
	// units; building them looks up the postfix user.
	mailSenders atomic.Pointer[mailSenderSet]

	// smtpAuthFromExim is set before the log readers start when the Exim
	// mainlog feeds smtpAuthTracker; Postfix pairing is then skipped so one
	// attempt is not counted twice.
	smtpAuthFromExim bool
	startTime        time.Time

	// mailStats counts mail decisions for the Email Security page on the
	// clock mailStatsNow, which also times its restore, saves and pruning.
	mailStats    *mailstats.Counter
	mailStatsNow func() time.Time
	// mailStatsLoadFailing is set from a logged load failure until a retry
	// merges, so each outcome is logged once.
	mailStatsLoadFailing atomic.Bool

	// antispamLoop runs antispam reconcile passes on a host antispam
	// supports. It stays nil elsewhere and until startup reaches it.
	// antispamStarted records that startup reached antispam, after which a
	// reload may start the loop; antispamClaimed lets only one start win.
	antispamLoop    atomic.Pointer[reconcile.Loop]
	antispamStarted atomic.Bool
	antispamClaimed atomic.Bool
	// Namespace replacement must wait for passes that can still create keys
	// or publish a learner target. Reloads can still stop learning at once.
	antispamReconcileMu sync.Mutex
	// antispamLearner is the running learning engine, nil while learning is
	// stopped.
	antispamLearner atomic.Pointer[learnerRunner]
	// antispamLearnerMu serializes reloads, pass results and shutdown.
	antispamLearnerMu sync.Mutex
	// antispamWatchReset keeps a failed disable reset pending before any
	// re-enable. Protected by antispamLearnerMu.
	antispamWatchReset bool
	// antispamHealth tracks rspamd's scan socket and Exim's scan markers
	// while antispam is enabled.
	antispamHealth antispamHealthState
	// ipmapWriter writes the CSM IP map; the Exim log path reads its last
	// map before startAntispam sets it, so it is atomic.
	ipmapWriter atomic.Pointer[ipmap.Writer]
	// ipmapMu orders refreshes with reconciliation's writes and removals.
	// A removed map stays absent until reconciliation requests it again.
	ipmapMu      sync.Mutex
	ipmapRemoved atomic.Bool
	// Canary failures belong to one tracking period and socket; ipmapMu guards both.
	ipmapCanaryMisses int
	ipmapCanarySocket string
	// antispamFeeds is also read by the mail log path before startup finishes.
	antispamFeeds atomic.Pointer[reconcile.FeedState]
	// rspamdStats is written by reconcile passes and read by web UI requests.
	rspamdStats atomic.Pointer[rspamdStatsSource]
	// antispamScanSource is written by reconcile passes and read by the mail
	// log and rspamd log watchers; nil until a pass says.
	antispamScanSource atomic.Pointer[antispam.ScanSource]
	// spamSources is set by startAbuseReporting after the log watchers that
	// read it have started.
	spamSources atomic.Pointer[spamSourceRunner]
	// spamSourceDNS is the resolver of the spam source detector; nil means
	// the system resolver. Tests set it before startAbuseReporting.
	spamSourceDNS sharedsenders.Resolver
	// forwardGuardMu prevents overlapping attempts from applying stale config.
	forwardGuardMu sync.Mutex
	// forwardGuardRetry retains failed or deferred reconcile requests.
	forwardGuardRetry atomic.Bool
	// forwardGuardWake hands reload requests to the forward-guard loop.
	forwardGuardWake chan struct{}

	// yaraSup is the supervised YARA-X worker, wired up when
	// yaraWorkerOn(cfg) is true (the default).
	// Nil when the in-process scanner is in use
	// (cfg.Signatures.YaraWorkerEnabled explicitly set to false).
	yaraSup            *yaraworker.Backend
	yaraCrashMu        sync.Mutex
	yaraLastCrashAlert time.Time
	realtimeRulesMu    sync.Mutex
	realtimeRulesState string

	// phpTaintSup is the mandatory process boundary around the PHP taint
	// parser. It starts its child lazily on the first admitted source.
	phpTaintSup *phptaintworker.Supervisor

	// zipLister lists tenant zips for the phishing-kit check in a locked-down
	// parse worker unit, started on first use.
	zipLister *parseworker.Lister

	// remoteReader parses replies of remote services in parse worker units, one
	// per kind of reply.
	remoteReader *parseworker.RemoteReader
	// geoipReader parses GeoIP content in workers; nil without them.
	geoipReader geoip.Reader

	// mailExtractor unpacks email attachments for the spool watcher in
	// locked-down parse worker units, one per scan goroutine. Nil when email
	// AV is off or the workers could not be set up.
	mailExtractor *parseworker.Extractor
	// crashSamples is the parse crash sample store; it is swept even when
	// email_av.keep_crash_samples is off. Nil without a state path.
	crashSamples *crashsample.Store
	// parseFindings rate-limits parse worker findings across the daemon and
	// its spool watchers, so one condition raises one finding an hour.
	parseFindings findingLimiter

	// policies holds the email PHP-relay pattern policies
	// (suspicious/safe x-mailer classes, HTTP proxy ranges) loaded
	// from EmailProtection.PHPRelay.PoliciesDir. Initialised in O2
	// (daemon wiring); stays nil until then. The SIGHUP path
	// nil-guards the Reload call so this commit is a no-op at
	// runtime until O2 lands.
	policies *emailspool.Policies

	// botVerifier is the async rDNS bot verifier. Retained so the SIGHUP
	// path can push reloaded reputation.verified_bots into it. nil when
	// bot verification is disabled or no store is available.
	botVerifier *threatintel.AsyncBotVerifier

	// bpfEnforcer is the connection tracker that holds the kernel deny
	// policy. Nil until it starts, and when the tracker does not use BPF.
	bpfEnforcer atomic.Pointer[bpfEnforcer]

	// PHP-relay components wired by startPHPRelay (Linux only). The fields are
	// declared cross-platform but stay nil on non-cPanel or non-Linux hosts.
	autoFreezer      atomic.Pointer[autoFreezer]
	phpRelayShutdown []func() // ordered shutdown hooks

	// watcherStatus tracks which top-level watchers have successfully attached.
	// Keys are short stable names ("fanotify", "audit", "spool", "modsec",
	// "afalg"). Values flip from false-to-true when the watcher's setup
	// function completes without error. Used by /api/v1/status and the
	// sd_notify gate.
	//
	// watcherChangedAt records the wall-clock time of the most recent state
	// transition for the same key. Driven from MarkWatcher; consumed by the
	// /api/v1/components endpoint so operators can see how long a watcher
	// has been in its current state.
	watcherMu        sync.RWMutex
	watcherStatus    map[string]bool
	watcherChangedAt map[string]time.Time
	// watcherUpstream maps a watcher name to a probe function that reports
	// whether the upstream feeding the watcher is still active. The probe
	// runs at most once per /api/v1/components scrape; results compose with
	// WatcherStatuses to surface "deaf" (attached but no upstream traffic)
	// distinct from "idle" (attached and quiet) in the dashboard.
	watcherUpstream map[string]UpstreamProbe

	// findingBus fans out dispatched findings to passive observers like
	// the SSE event stream. Initialized in Run(); closed on shutdown.
	findingBus *broadcast.Bus

	// updateChecker polls upstream for new CSM releases. Wired in Run()
	// when updates.check_enabled is true (default). Nil when disabled
	// or before Run starts; UpdateInfo() handles that.
	updateChecker *updatecheck.Checker

	// scanJobs is the full-scan job manager. Wired in Run() after the global
	// bbolt store is open. Nil when the store is unavailable at startup.
	scanJobs *ScanJobManager

	// admission owns the admission ledger in the state database. Wired in
	// Run() before any detector starts; nil without a state database.
	admission *admissionowner.Owner

	// lastAutomationActionCache memoises the newest automation-emitted
	// finding so /api/v1/status does not run a 100-row history cursor on
	// every poll. Invalidated after lastAutomationActionTTL elapses.
	automationActionMu     sync.Mutex
	automationActionCache  *health.AutomationAction
	automationActionCached time.Time

	// removedFileSeq is the last file removal whose alert state was cleared.
	removedFileSeq atomic.Uint64
}

const lastAutomationActionTTL = 5 * time.Second

var logWatcherRetryInterval = 60 * time.Second

// New creates a new daemon instance.
func New(cfg *config.Config, store *state.Store, lock *state.LockFile, binaryPath string) *Daemon {
	d := &Daemon{
		cfg:        cfg,
		store:      store,
		lock:       lock,
		binaryPath: binaryPath,
		alertCh:    make(chan alert.Finding, 500),
		stopCh:     make(chan struct{}),

		appliedBlocks: appliedBlockQueue{wake: make(chan struct{}, 1)},

		forwardGuardWake: make(chan struct{}, 1),

		mailStats:    mailstats.New(time.Now),
		mailStatsNow: logNow,
		webPeer:      newWebPeerLog(),
	}
	d.phpEscalations = make(chan alert.Finding, cap(d.alertCh))
	d.preloadChanges = make(chan alert.Finding, 1)
	// Remediation records what it wrote here, so the sensitive-file detectors
	// can tell CSM's own change from a third party's after a restart.
	checks.SetSelfWriteStore(store)
	checks.ObserveSiteDiscovery(newSiteProblemLog().observe)
	if store != nil {
		d.registerQueueSource("state", store)
	}
	d.initMailTrackers(cfg)
	// Historical replay builds private trackers. Only the live daemon
	// publishes its customer logins to the block paths.
	checks.SetCustomerStanding(d.knownCustomers.blockStanding)
	mailboxResponseStanding.Store(d.loginStanding)
	liveMailRules.Store(store)

	// Mail auth backend (cpdoveauthd) health: an active socket probe drives
	// brute-force suppression for both trackers and optional self-heal restart.
	// The probe goroutine only runs on cPanel (see Start); elsewhere Degraded()
	// stays false, so the trackers behave exactly as before.
	graceDur := 10 * time.Minute
	if g, perr := time.ParseDuration(cfg.AutoResponse.MailAuthRecovery.DownGrace); perr == nil && g > 0 {
		graceDur = g
	}
	restartCmd := cfg.AutoResponse.MailAuthRecovery.RestartCommand
	d.authBackend = newAuthBackendHealth(
		time.Now,
		dialMailAuthBackend,
		func() error { return restartMailAuthBackend(restartCmd) },
		cfg.AutoResponse.MailAuthRecovery.RestartEnabled,
		graceDur,
		mailAuthRestartCooldown,
		cfg.AutoResponse.MailAuthRecovery.MaxRestartsPerHour,
	)
	d.mailAuthTracker.SetBackendDownCheck(d.authBackend.Degraded)
	d.smtpAuthTracker.SetBackendDownCheck(d.authBackend.Degraded)
	return d
}

func (d *Daemon) initMailTrackers(cfg *config.Config) {
	d.smtpAuthTracker = newSMTPAuthTracker(
		cfg.Thresholds.SMTPBruteForceThreshold,
		cfg.Thresholds.SMTPBruteForceSubnetThresh,
		cfg.Thresholds.SMTPAccountSprayThreshold,
		time.Duration(cfg.Thresholds.SMTPBruteForceWindowMin)*time.Minute,
		time.Duration(cfg.Thresholds.SMTPBruteForceSuppressMin)*time.Minute,
		cfg.Thresholds.SMTPBruteForceSlowThreshold,
		time.Duration(cfg.Thresholds.SMTPBruteForceSlowWindowMin)*time.Minute,
		cfg.Thresholds.SMTPBruteForceMaxTracked,
		logNow,
	)
	d.fileSMTPAuthTracker = newSMTPAuthTracker(
		cfg.Thresholds.SMTPBruteForceThreshold,
		cfg.Thresholds.SMTPBruteForceSubnetThresh,
		cfg.Thresholds.SMTPAccountSprayThreshold,
		time.Duration(cfg.Thresholds.SMTPBruteForceWindowMin)*time.Minute,
		time.Duration(cfg.Thresholds.SMTPBruteForceSuppressMin)*time.Minute,
		cfg.Thresholds.SMTPBruteForceSlowThreshold,
		time.Duration(cfg.Thresholds.SMTPBruteForceSlowWindowMin)*time.Minute,
		cfg.Thresholds.SMTPBruteForceMaxTracked,
		logNow,
	)
	d.smtpProbeTracker = newSMTPProbeTracker(
		cfg.Thresholds.SMTPProbeThreshold,
		time.Duration(cfg.Thresholds.SMTPProbeWindowMin)*time.Minute,
		time.Duration(cfg.Thresholds.SMTPProbeSuppressMin)*time.Minute,
		cfg.Thresholds.SMTPProbeMaxTracked,
		logNow,
		smtpProbeBlockExpiryString,
	)
	d.mailAuthTracker = newMailAuthTracker(
		cfg.Thresholds.MailBruteForceThreshold,
		cfg.Thresholds.MailBruteForceSubnetThresh,
		cfg.Thresholds.MailAccountSprayThreshold,
		time.Duration(cfg.Thresholds.MailBruteForceWindowMin)*time.Minute,
		time.Duration(cfg.Thresholds.MailBruteForceSuppressMin)*time.Minute,
		cfg.Thresholds.MailBruteForceSlowThreshold,
		time.Duration(cfg.Thresholds.MailBruteForceSlowWindowMin)*time.Minute,
		cfg.Thresholds.MailBruteForceMaxTracked,
		logNow,
	)
	d.fileMailAuthTracker = newMailAuthTracker(
		cfg.Thresholds.MailBruteForceThreshold,
		cfg.Thresholds.MailBruteForceSubnetThresh,
		cfg.Thresholds.MailAccountSprayThreshold,
		time.Duration(cfg.Thresholds.MailBruteForceWindowMin)*time.Minute,
		time.Duration(cfg.Thresholds.MailBruteForceSuppressMin)*time.Minute,
		cfg.Thresholds.MailBruteForceSlowThreshold,
		time.Duration(cfg.Thresholds.MailBruteForceSlowWindowMin)*time.Minute,
		cfg.Thresholds.MailBruteForceMaxTracked,
		logNow,
	)
	// logNow is lock-free; mailSpray calls it under its own mutex while a
	// tracker may hold its lock.
	d.mailSpray = newMailSpray(sprayConfigFromThresholds(cfg), logNow)
	d.smtpAuthTracker.SetSpray(d.mailSpray)
	d.mailAuthTracker.SetSpray(d.mailSpray)
	d.dovecotSessions = newDovecotSessionVerdicts()
	d.fileDovecotSessions = newDovecotSessionVerdicts()
	// Lines read from a mail log file keep a spray memory of their own, in
	// memory only: they raise alert-only verdicts and never touch trusted
	// spray state.
	d.fileMailSpray = newMailSpray(sprayConfigFromThresholds(cfg), logNow)
	d.fileSMTPAuthTracker.SetSpray(d.fileMailSpray)
	d.fileMailAuthTracker.SetSpray(d.fileMailSpray)
	d.fileSMTPAuthTracker.SetFileLines()
	d.fileMailAuthTracker.SetFileLines()
	d.knownCustomers = newKnownCustomers(time.Now)
	d.ftpFails = checks.NewFTPFailWindow()
	d.knownCustomers.isInfra = func(ip string) bool { return isInfraIPDaemon(ip, d.currentCfg().InfraIPs) }
	d.smtpAuthTracker.SetKnownCustomers(d.knownCustomers)
	d.mailAuthTracker.SetKnownCustomers(d.knownCustomers)
	d.mailSpray.SetCustomerStanding(d.knownCustomers.hasStanding)
	// Only the trackers of the services' own logs share login standing:
	// lines from a log file any local user can write never earn or use it.
	d.loginStanding = newLoginStanding(time.Now)
	d.smtpAuthTracker.SetLoginStanding(d.loginStanding)
	d.mailAuthTracker.SetLoginStanding(d.loginStanding)
	d.smtpAuthTracker.SetMailTracker(d.mailAuthTracker)
	d.fileSMTPAuthTracker.SetMailTracker(d.fileMailAuthTracker)
}

// Historical login windows can still report a burst. They must never
// contribute to a later block, trusted login or suspended mailbox. Only
// the serial replay calls this method before live readers are released.
func (d *Daemon) mailTrackersAt(at time.Time) *Daemon {
	if d.logReplay == nil || !replayTooOldToAct(at) {
		return d
	}
	r := d.logReplay
	if r.history == nil {
		h := &Daemon{cfg: d.cfg, smtpAuthFromExim: d.smtpAuthFromExim, mailboxes: d.mailboxes}
		h.initMailTrackers(d.currentCfg())
		if d.stalwart != nil {
			h.stalwart = newStalwartState(d.stalwart.ports, at)
		}
		r.history = h
	}
	return r.history
}

// reconcileBruteThresholds pushes the live config's SMTP/mail brute-force
// thresholds into the running trackers. The `thresholds` block is tagged
// hotreload:"safe", so a SIGHUP that only changes those fields reports success;
// without this push the trackers would keep their startup values until a full
// restart. Called from the reload success path, mirroring reconcileVerifiedBots.
func (d *Daemon) reconcileBruteThresholds() {
	cfg := d.activeOrStartupCfg()
	if cfg == nil {
		return
	}
	th := cfg.Thresholds
	if d.smtpAuthTracker != nil {
		d.smtpAuthTracker.SetThresholds(
			th.SMTPBruteForceThreshold,
			th.SMTPBruteForceSubnetThresh,
			th.SMTPAccountSprayThreshold,
			time.Duration(th.SMTPBruteForceWindowMin)*time.Minute,
			time.Duration(th.SMTPBruteForceSuppressMin)*time.Minute,
			th.SMTPBruteForceSlowThreshold,
			time.Duration(th.SMTPBruteForceSlowWindowMin)*time.Minute,
			th.SMTPBruteForceMaxTracked,
		)
	}
	if d.fileSMTPAuthTracker != nil {
		d.fileSMTPAuthTracker.SetThresholds(
			th.SMTPBruteForceThreshold,
			th.SMTPBruteForceSubnetThresh,
			th.SMTPAccountSprayThreshold,
			time.Duration(th.SMTPBruteForceWindowMin)*time.Minute,
			time.Duration(th.SMTPBruteForceSuppressMin)*time.Minute,
			th.SMTPBruteForceSlowThreshold,
			time.Duration(th.SMTPBruteForceSlowWindowMin)*time.Minute,
			th.SMTPBruteForceMaxTracked,
		)
	}
	if d.smtpProbeTracker != nil {
		d.smtpProbeTracker.SetThresholds(
			th.SMTPProbeThreshold,
			time.Duration(th.SMTPProbeWindowMin)*time.Minute,
			time.Duration(th.SMTPProbeSuppressMin)*time.Minute,
			th.SMTPProbeMaxTracked,
		)
	}
	if d.mailAuthTracker != nil {
		d.mailAuthTracker.SetThresholds(
			th.MailBruteForceThreshold,
			th.MailBruteForceSubnetThresh,
			th.MailAccountSprayThreshold,
			time.Duration(th.MailBruteForceWindowMin)*time.Minute,
			time.Duration(th.MailBruteForceSuppressMin)*time.Minute,
			th.MailBruteForceSlowThreshold,
			time.Duration(th.MailBruteForceSlowWindowMin)*time.Minute,
			th.MailBruteForceMaxTracked,
		)
	}
	if d.fileMailAuthTracker != nil {
		d.fileMailAuthTracker.SetThresholds(
			th.MailBruteForceThreshold,
			th.MailBruteForceSubnetThresh,
			th.MailAccountSprayThreshold,
			time.Duration(th.MailBruteForceWindowMin)*time.Minute,
			time.Duration(th.MailBruteForceSuppressMin)*time.Minute,
			th.MailBruteForceSlowThreshold,
			time.Duration(th.MailBruteForceSlowWindowMin)*time.Minute,
			th.MailBruteForceMaxTracked,
		)
	}
	if d.mailSpray != nil {
		d.mailSpray.SetConfig(sprayConfigFromThresholds(cfg))
	}
	if d.fileMailSpray != nil {
		d.fileMailSpray.SetConfig(sprayConfigFromThresholds(cfg))
	}
}

// SetThresholds swaps the SMTP auth-brute detector thresholds under the
// tracker mutex so a SIGHUP reload of the safe `thresholds` block reaches this
// live tracker. Co-located with reconcileBruteThresholds, its only caller.
func (t *smtpAuthTracker) SetThresholds(perIP, subnet, accountSpray int, window, suppression time.Duration, slowThreshold int, slowWindow time.Duration, maxTracked int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.perIPThreshold = perIP
	t.subnetThreshold = subnet
	t.accountSprayThreshold = accountSpray
	t.window = window
	t.suppression = suppression
	t.slowThreshold = slowThreshold
	t.slowWindow = slowWindow
	t.maxTracked = maxTracked
}

// SetThresholds swaps the mail auth-brute detector thresholds under the tracker
// mutex for a live SIGHUP reload.
func (t *mailAuthTracker) SetThresholds(perIP, subnet, accountSpray int, window, suppression time.Duration, slowThreshold int, slowWindow time.Duration, maxTracked int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.perIPThreshold = perIP
	t.subnetThreshold = subnet
	t.accountSprayThreshold = accountSpray
	t.window = window
	t.suppression = suppression
	t.slowThreshold = slowThreshold
	t.slowWindow = slowWindow
	t.maxTracked = maxTracked
}

// SetThresholds swaps the SMTP connect-probe detector thresholds under the
// tracker mutex for a live SIGHUP reload.
func (t *smtpProbeTracker) SetThresholds(threshold int, window, suppression time.Duration, maxTracked int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.threshold = threshold
	t.window = window
	t.suppression = suppression
	t.maxTracked = maxTracked
}

// SetVersion sets the application version for display in the web UI.
func (d *Daemon) SetVersion(v string) {
	d.version = v
}

// MarkWatcher records the attachment state of a named watcher.
// Call from each watcher's startup path: true on success, false on failure.
// The first record and any subsequent state transition stamps
// watcherChangedAt so the components view can show "since".
func (d *Daemon) MarkWatcher(name string, attached bool) {
	d.watcherMu.Lock()
	defer d.watcherMu.Unlock()
	if d.watcherStatus == nil {
		d.watcherStatus = make(map[string]bool)
	}
	if d.watcherChangedAt == nil {
		d.watcherChangedAt = make(map[string]time.Time)
	}
	prev, existed := d.watcherStatus[name]
	if !existed || prev != attached {
		d.watcherChangedAt[name] = time.Now()
	}
	d.watcherStatus[name] = attached
}

// WatcherStatuses returns a snapshot of every recorded watcher.
func (d *Daemon) WatcherStatuses() map[string]bool {
	d.watcherMu.RLock()
	defer d.watcherMu.RUnlock()
	out := make(map[string]bool, len(d.watcherStatus))
	for k, v := range d.watcherStatus {
		out[k] = v
	}
	return out
}

// WatcherChangedAt returns the wall-clock time at which each watcher last
// transitioned state. Watchers without a recorded change return the zero
// value.
func (d *Daemon) WatcherChangedAt() map[string]time.Time {
	d.watcherMu.RLock()
	defer d.watcherMu.RUnlock()
	out := make(map[string]time.Time, len(d.watcherChangedAt))
	for k, v := range d.watcherChangedAt {
		out[k] = v
	}
	return out
}

// UpstreamProbe reports whether a watcher's upstream input source is
// still feeding it. Return Fresh=false when the watcher is attached but
// can no longer hear from its source (PAM module not installed, log file
// rotated and never reappeared, fanotify marks lost, etc.) so the
// dashboard can surface "deaf" instead of conflating it with "idle".
type UpstreamProbe func() health.UpstreamResult

// RegisterUpstreamProbe wires a probe for a named watcher. Safe to call
// from any watcher's startup path; repeated calls overwrite the previous
// probe. Probes run on the request thread of /api/v1/components, so they
// must be cheap (single stat / atomic load, not a syscall storm).
func (d *Daemon) RegisterUpstreamProbe(name string, probe UpstreamProbe) {
	d.watcherMu.Lock()
	defer d.watcherMu.Unlock()
	if d.watcherUpstream == nil {
		d.watcherUpstream = make(map[string]UpstreamProbe)
	}
	d.watcherUpstream[name] = probe
}

// WatcherUpstream returns a snapshot of every probed watcher's upstream
// state. Watchers without a registered probe are absent from the map; the
// components API treats absence as "no probe wired, do not surface a
// deaf verdict for this watcher".
func (d *Daemon) WatcherUpstream() map[string]health.UpstreamResult {
	d.watcherMu.RLock()
	probes := make(map[string]UpstreamProbe, len(d.watcherUpstream))
	for k, v := range d.watcherUpstream {
		probes[k] = v
	}
	d.watcherMu.RUnlock()
	out := make(map[string]health.UpstreamResult, len(probes))
	for name, probe := range probes {
		if probe == nil {
			continue
		}
		out[name] = probe()
	}
	return out
}

// buildInfoOnce guards process-wide registration of the build_info
// gauge so repeated daemon construction in tests does not panic.
var buildInfoOnce sync.Once

// storeSizeOnce guards the csm_store_size_bytes gauge hook so tests
// that create multiple daemons share a single registration.
var storeSizeOnce sync.Once

// registerBuildInfo exposes build metadata on /metrics in the
// conventional Prometheus shape: a gauge fixed at 1, with the
// interesting fields as labels so scrapers can join on them.
func (d *Daemon) registerBuildInfo() {
	buildInfoOnce.Do(func() {
		g := metrics.NewGaugeVec(
			"csm_build_info",
			"CSM build metadata. Value is always 1; read version from the label.",
			[]string{"version"},
		)
		version := d.version
		if version == "" {
			version = "unknown"
		}
		g.With(version).Set(1)
		metrics.MustRegister("csm_build_info", g)
	})
}

// registerStoreSizeMetric exposes the bbolt on-disk size as a gauge
// that stats the file at scrape time. No caching: the expected scrape
// interval is 15+ seconds and stat is cheap.
func (d *Daemon) registerStoreSizeMetric() {
	storeSizeOnce.Do(func() {
		metrics.RegisterGaugeFunc(
			"csm_store_size_bytes",
			"On-disk size of the bbolt state database in bytes.",
			func() float64 {
				db := store.Global()
				if db == nil {
					return 0
				}
				info, err := os.Stat(db.Path())
				if err != nil {
					return 0
				}
				return float64(info.Size())
			},
		)
	})
}

// firewallMetricsOnce guards /metrics registration of the firewall +
// blocked-IP gauges so repeated daemon starts in a test binary are
// idempotent.
var firewallMetricsOnce sync.Once
var firewallMetricsMu sync.RWMutex
var firewallMetricsEngine *firewall.Engine

func setFirewallMetricsEngine(engine *firewall.Engine) {
	firewallMetricsMu.Lock()
	defer firewallMetricsMu.Unlock()
	firewallMetricsEngine = engine
}

func firewallMetricsRuleCounts() firewall.RuleCounts {
	firewallMetricsMu.RLock()
	engine := firewallMetricsEngine
	firewallMetricsMu.RUnlock()
	if engine == nil {
		return firewall.RuleCounts{}
	}
	return engine.RuleCounts()
}

func (d *Daemon) setFirewallEngine(engine *firewall.Engine) {
	// A confirmation window a restart interrupted can still roll the
	// firewall back: hold admission's batches before the owner can see the
	// engine, until startup recovery settles the window (design C9).
	if engine != nil && d.cfg != nil {
		holdFirewallBatchesForWindow(d.cfg.StatePath, engine)
	}
	d.fwEngine = engine
	d.operatorFW = nil
	if engine != nil {
		d.operatorFW = engine
	}
	d.blockEngine.Store(engine)
	setFirewallMetricsEngine(engine)
}

// registerFirewallMetrics exposes the count of blocked IPs and the
// total number of firewall rules (IPs + allowed + subnets + port
// allow entries). Both gauges read the firewall engine at scrape time:
// the engine state file is authoritative, while the parallel bbolt
// fw:* buckets are written only at migration, so reading the store
// would freeze the gauge at the migration-time snapshot.
func (d *Daemon) registerFirewallMetrics() {
	setFirewallMetricsEngine(d.fwEngine)
	firewallMetricsOnce.Do(func() {
		metrics.RegisterGaugeFunc(
			"csm_blocked_ips_total",
			"Number of IPs currently on the firewall block list (excluding expired temp bans).",
			func() float64 {
				return float64(firewallMetricsRuleCounts().Blocked)
			},
		)
		metrics.RegisterGaugeFunc(
			"csm_firewall_rules_total",
			"Total firewall rules across all categories (blocked IPs, allowed IPs, blocked subnets, port-specific allows).",
			func() float64 {
				return float64(firewallMetricsRuleCounts().Total())
			},
		)
	})
}

// restartForRollback restarts the daemon to load a restored config. During
// shutdown it does nothing: the next start loads that config anyway, and a
// restart request would override the operator's stop.
func (d *Daemon) restartForRollback(ctx context.Context) error {
	select {
	case <-d.stopCh:
		return nil
	default:
		return rollback.SystemctlRestart(ctx)
	}
}

// Run starts the daemon and blocks until stopped.
func (d *Daemon) Run() error {
	d.alertQueue = queuehealth.New(cap(d.alertCh), time.Minute)
	defer alert.RegisterQueue(d.alertCh, d.alertQueue)()
	// Config saves go through a helper from here on: the sandbox cannot
	// write the config's directory.
	RouteConfigWrites()
	defer integrity.SetConfigWriter(nil)
	if err := d.checkObserveStartupRecovery(); err != nil {
		return err
	}
	d.startTime = time.Now()
	defer alert.ClosePhpanelQueues()
	if d.store != nil {
		d.store.EnsureBaseline(d.startTime)
	}

	// Initialize structured logging from environment (CSM_LOG_FORMAT,
	// CSM_LOG_LEVEL). The default text handler preserves the legacy
	// "[YYYY-MM-DD HH:MM:SS] msg" format so operators mixing csmlog
	// with legacy fmt.Fprintf call sites see a uniform log stream.
	// CSM_LOG_FORMAT=json switches to structured JSON for log shipping.
	csmlog.Init()

	csmlog.Info("CSM daemon starting")
	if err := alert.ConfigurePhpanelQueue(d.cfg); err != nil {
		return fmt.Errorf("initializing phpanel webhook queue: %w", err)
	}

	// Expose Go runtime memory/scheduler stats on /metrics (heap growth is
	// observable for leak triage), and start the loopback pprof listener when
	// the operator opts in via debug.pprof_listen.
	metrics.RegisterRuntimeMetrics()
	if d.cfg != nil && d.cfg.Debug.PprofListen != "" {
		d.startPprofListener(d.cfg.Debug.PprofListen)
	}

	// Periodic scans use this context so shutdown can abort an in-flight tier
	// instead of blocking the worker drain for the full check budget.
	scanCtx, scanCancel := context.WithCancel(context.Background())
	d.scanCtx = scanCtx
	d.scanCancel = scanCancel
	defer scanCancel()

	// Wire the active config to the incident-singleton's auto-close
	// loop BEFORE the singleton is constructed, so the loop reads the
	// operator-supplied thresholds on its first sweep. The closure
	// captures the Daemon to pick up reloaded configs without restart.
	SetIncidentConfigSource(func() *config.Config { return d.currentCfg() })

	// Initialize the findings broadcast bus so passive observers (SSE, etc.)
	// can subscribe before any findings are dispatched.
	d.installFindingBus()

	// Install config-supplied platform overrides BEFORE the first Detect()
	// call so every check sees the merged view. The daemon command installs
	// them even earlier (before the challenge-snippet refresh detects the
	// platform); this call re-asserts them and reports if detection ran
	// first without them.
	InstallPlatformOverrides(d.cfg)

	// Log detected platform as a structured record. In text mode this
	// comes out as "[ts] platform detected  os=X  panel=Y  ..."; in
	// JSON mode as {"msg":"platform detected","os":"X","panel":"Y",...}.
	pi := platform.Detect()
	csmlog.Info("platform detected",
		"os", orUnknown(string(pi.OS)),
		"os_version", orUnknown(pi.OSVersion),
		"panel", orNone(string(pi.Panel)),
		"webserver", orNone(string(pi.WebServer)),
	)

	// Build the ModSec rule-action registry before any log watcher starts
	// so the LiteSpeed classifier can tell pass-action vendor rules apart
	// from real denies on the very first parsed line.
	d.initModSecRegistry()

	// Startup rollback can restore config and restart before reaching the
	// watchers or integrity verification, so its sink must already be ready.
	d.installActionLog()

	// Wire the firewall tentative-apply manager. Recovery has to run
	// before integrity.Verify because a pending rollback whose deadline
	// passed while the daemon was down restores the previous csm.yaml
	// (and its integrity hash) to disk; verifying first would fail
	// against the still-on-disk new config the operator never confirmed.
	if sdb := store.Global(); sdb != nil {
		mgr := rollback.NewManager(sdb, d.cfg.ConfigFile, d.restartForRollback, time.Now)
		rollback.SetGlobal(mgr)
		recoveryCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		reverted, rerr := mgr.RecoverOnStartup(recoveryCtx)
		cancel()
		if rerr != nil {
			return fmt.Errorf("firewall rollback recovery failed: %w", rerr)
		}
		if reverted {
			csmlog.Warn("firewall rollback expired during downtime; previous config restored, restart issued")
			// systemctl restart csm.service from the manager will tear
			// us down momentarily; bail out cleanly so we do not race
			// the watchers we are about to start against the restart.
			return nil
		}
	}

	// Verify integrity on startup
	if err := verifyStartupIntegrity(d.binaryPath, d.cfg); err != nil {
		_ = alert.Dispatch(d.cfg, []alert.Finding{d.tamperFinding(err)})
		return fmt.Errorf("integrity check failed: %w", err)
	}

	// Publish the verified config as the process-wide live pointer.
	// Hot paths (check ticks, alert dispatch, etc.) call
	// config.Active() to pick up the current snapshot so a SIGHUP
	// reload is visible on the next call without restart.
	publishActiveConfig(d.cfg, "startup")

	// Install the mail-brute account-key extractor selected by config.
	// Validation in config.Load() already rejected invalid specs, so the
	// error path here is defense-in-depth only.
	if err := installAccountExtractorFromConfig(d.cfg); err != nil {
		return err
	}

	// The threat and attack databases record applied blocks; open them
	// before the owner delivers rows a previous run left pending.
	checks.InitThreatDB(d.cfg.StatePath, d.cfg.Reputation.Whitelist)

	if db := checks.GetThreatDB(); db != nil {
		fmt.Fprintf(os.Stderr, "[%s] Threat DB initialized (%d entries)\n", ts(), db.Count())
	}
	if adb := attackdb.Init(d.cfg.StatePath); adb != nil {
		d.prepareAttackDatabase(adb)
	}

	// Restore the customer logins of the last run before any block can be
	// checked against them.
	d.loadKnownCustomers()
	// Before log readers start: a later load cannot merge saved history.
	d.loadLoginStanding()

	// Recovered admission notices can dispatch as soon as the owner starts.
	// Publish the collector before any producer can read it or call its hook.
	d.blockDigest = d.buildBlockDigest(d.currentCfg())
	alert.SetSummaryHook(d.noteSummary)
	alert.SetEmailFailureHook(d.noteEmailFailure)

	// Own the admission ledger before anything can respond automatically.
	// The legacy consumers of its applied blocks run beside it.
	d.wg.Add(1)
	obs.Go("admission-applied-blocks", func() {
		defer d.wg.Done()
		d.appliedBlocks.serve(d, d.stopCh)
	})
	d.startAdmission()

	d.applyStartupIntegrations()

	// Initialize signature scanners and threat DB (fast, no I/O scan)
	d.registerBuildInfo()
	d.registerStoreSizeMetric()
	d.registerFirewallMetrics()
	checks.RegisterDirectSMTPEgressMetrics(metrics.Default())
	RegisterBPFEnforcementMetrics(metrics.Default())
	mailranges.RegisterMailrangesMetrics(metrics.Default())
	if err := d.initYaraBackend(); err != nil {
		fmt.Fprintf(os.Stderr, "[%s] YARA backend init: %v\n", ts(), err)
	}
	// A realtime engine with zero rules is a silent outage; say so now that
	// both engines have had their startup load.
	d.reportRealtimeRuleCoverageNow()
	if err := d.initPHPTaintAnalyzer(); err != nil {
		fmt.Fprintf(os.Stderr, "[%s] PHP taint worker init: %v\n", ts(), err)
	} else {
		defer d.stopPHPTaintAnalyzer()
	}
	if err := d.initParseWorkers(); err != nil {
		fmt.Fprintf(os.Stderr, "[%s] parse worker init: %v\n", ts(), err)
	} else {
		defer d.stopParseWorkers()
	}
	d.initCrashSamples()
	d.wg.Add(1)
	obs.Go("parse-crash-sweep", d.crashSampleSweep)

	// Install operator verified-bot ranges before the firewall engine is
	// exposed and before the initial auto-response pass. The firewall's
	// soft-allow gate consults this registry from its first block decision.
	startupBotEntries := verifiedBotEntries(d.cfg)
	threatintel.SetOperatorBots(startupBotEntries)
	d.loadStartupBotRanges()

	// Load the mail-provider IP range cache synchronously before startFirewall()
	// so engine.SetDOSExemptProviderNets receives a full provider set and the
	// first Apply() builds dos_exempt_nets with current data. The background
	// refresh goroutine is registered here as well.
	d.initMailRanges()

	// Set before the firewall installs its release hook, which reads it.
	d.stalwartUnban = newStalwartUnban(d)

	// Even with enforcement off, readers must see the result of opening
	// the saved rows, including a failure until the next successful retry.
	firewall.SetStateSource(d.fwJournal.readRows)
	defer firewall.SetStateSource(store.ReadFirewallRows)
	d.startFirewall()

	// Settle any apply-confirmed window the restart interrupted. Must run
	// after startFirewall (an expired-window restore has to land on top of
	// the candidate ruleset the startup Apply just re-applied) and before
	// startControlListener (so confirm/cancel cannot race the recovery).
	d.recoverFirewallApplyConfirmed()

	// Construct the incident correlator after the firewall starts so the
	// credential_spray block hand-off is installed before the singleton
	// captures its config. This still happens before any finding is
	// dispatched.
	_ = IncidentCorrelator()

	// Start challenge server if enabled (gray listing)
	d.startChallengeServer()

	// Start challenge escalation ticker
	if d.ipList != nil {
		d.wg.Add(1)
		obs.Go("challenge-escalator", d.challengeEscalator)
	}

	// Create password hijack detector
	d.hijackDetector = NewPasswordHijackDetector(d.cfg, d.alertCh, d.stopCh)
	d.staleSession401 = newStaleSession401s()

	// Removals from before a restart keep a returning file recognisable.
	// Loaded before anything can respond to or report a file.
	checks.LoadRemovedFiles(d.cfg.StatePath)

	// The dispatcher, the log watchers and the web UI all act through the
	// mail backend, so it is chosen before any of them starts.
	selectMailBackend(d.currentCfg)

	// Start the alert dispatcher before any producer, held until the baseline
	// scan below has published. Producers send non-blocking, so a dispatcher
	// that started only after the baseline silently lost every realtime
	// finding beyond the channel buffer during those minutes.
	d.holdAlertDispatch()
	d.wg.Add(1)
	obs.Go("alert-dispatcher", d.alertDispatcher)
	d.wg.Add(1)
	obs.Go("php-escalation", d.phpEscalationWorker)
	d.wg.Add(1)
	obs.Go("preload-response", d.preloadResponder)

	// A restart can arrive while the baseline scan runs, after log
	// watchers have counted hits. Cancel the scan and drain as usual.
	shutdown, stopSignals := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stopSignals()
	context.AfterFunc(shutdown, scanCancel)
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGHUP)
	defer signal.Stop(sigCh)

	d.startLogWatchers()

	// Start PAM listener for real-time brute-force detection
	d.startPAMListener()

	// Wire the full-scan job manager. Must run after the global bbolt store is
	// open so NewScanJobManager can resolve store.Global(). Failure here is
	// non-fatal for the rest of the daemon: periodic scans and the webui
	// continue; only explicit full-scan commands are unavailable.
	if db := store.Global(); db != nil {
		if sjm, err := d.startScanJobManager(); err != nil {
			csmlog.Warn("scan job manager unavailable", "err", err)
		} else {
			d.scanJobs = sjm
			checks.SetAccountScanRequester(d.requestAccountScan)
		}
	}

	// The Web UI and the control socket share one MFA manager.
	d.initWebMFA()

	// Start control socket listener for the thin-client CLI. The
	// daemon is the sole bbolt owner; CLI commands that previously
	// raced for the lock now route through this socket.
	d.startControlListener()

	// Start fanotify file monitor (real-time detection starts immediately)
	d.startFileMonitor()

	// Start email AV spool watcher (separate fanotify for Exim spool).
	// Spool and forwarder watchers are cPanel-only; they watch paths
	// (/var/spool/exim, /etc/valiases) that only exist on cPanel hosts.
	if platform.Detect().IsCPanel() {
		d.startSpoolWatcher()
		d.startForwarderWatcher()
	}

	// Wire the update checker before the Web UI starts so the
	// /api/v1/status handler always sees a non-nil checker (the
	// goroutine that polls upstream still warms up for 5 minutes
	// before the first poll, but UpdateInfo() returns zero values
	// without racing on the field assignment).
	d.startUpdateChecker()

	// Start Web UI server - available immediately, before initial scan
	d.startWebUI()

	// Wire email quarantine to web server (after both start)
	d.syncEmailAVWebState()

	// Initialize GeoIP databases (after webServer so SetGeoIPDB can attach)
	d.initGeoIP()

	// The baseline and startup replay mark findings seen. Install the
	// reporter before either can dispatch them.
	if reportLoop := d.startAbuseReporting(); reportLoop != nil {
		obs.Go("abuse-reporter", reportLoop)
	}

	// The backlog's handlers look addresses up, so it had to wait for GeoIP.
	d.allowLogReplay()

	// Signal systemd we're up as soon as the real-time watchers and the
	// control surfaces are attached. The initial baseline scan, the
	// kernel-state probes, and the BPF tracker wiring below all run
	// inline but no longer block `systemctl is-active` / `systemctl
	// restart`. The watchdog notifier has to start in the same step so
	// systemd's WatchdogSec doesn't trip while the baseline scan is
	// still running on a large host.
	d.wg.Add(1)
	obs.Go("watchdog-notifier", d.watchdogNotifier)
	d.wg.Add(1)
	obs.Go("queue-health", d.monitorQueueHealth)

	if sent, err := sdnotify.Ready(); err != nil {
		fmt.Fprintf(os.Stderr, "sd_notify READY failed: %v\n", err)
	} else if sent {
		fmt.Fprintf(os.Stderr, "sd_notify: daemon ready\n")
	}
	_, _ = sdnotify.Status(fmt.Sprintf("watchers attached: %d", countAttachedWatchers(d.WatcherStatuses())))

	// Reconcile the opt-in email forward-guard to the current config (installs
	// the exim rule when enabled+enforcing, removes it otherwise), then keep its
	// bad-IP lookup fresh. Both no-op off cPanel and fail open on error.
	d.reconcileForwardGuard()
	d.wg.Add(1)
	obs.Go("forward-guard-refresh", d.forwardGuardRefresher)

	// Reconcile the opt-in antispam integration and probe rspamd while it is
	// enabled. Started after the forward guard's own reconcile, so the two
	// startup transactions do not contend for the Exim lock. cPanel and
	// Postfix hosts only.
	d.startAntispam()

	// Snapshot the live config ONCE for the entire initial-scan tick
	// (detection + auto-response). Earlier code called d.currentCfg()
	// for RunTier and then again later for the auto-response batch;
	// a SIGHUP landing between the two reads split the same tick
	// across old detection policy and new response policy.
	initialCfg := d.currentCfg()

	// Start delivery once GeoIP is ready. Findings counted since the collector
	// was published are merged with its saved window before catch-up delivery.
	bdInterval := initialCfg.BlockDigestInterval()
	d.wg.Add(1)
	obs.Go("block-digest", func() {
		defer d.wg.Done()
		t := time.NewTicker(bdInterval)
		defer t.Stop()
		d.blockDigest.Run(d.stopCh, t.C)
	})
	d.wg.Add(1)
	obs.Go("known-customers", d.runKnownCustomers)

	// Run the initial scan synchronously while alert dispatch is held.
	fmt.Fprintf(os.Stderr, "[%s] Running initial baseline scan...\n", ts())
	initialCtx, initialGaps := checks.WithCoverageGaps(d.scanContext())
	initialFindings, initialPurge := checks.RunTierWithContext(initialCtx, initialCfg, d.store, checks.TierCritical)

	// Seed the attack database with initial scan findings
	recordAttackFindings(attackdb.Global(), initialFindings)

	newFindings, permFixedKeys := d.respondToInitialScan(initialCfg, initialFindings)

	// Remove auto-fixed findings before storing to UI
	if len(permFixedKeys) > 0 {
		initialFindings = withoutFixedFindings(initialFindings, permFixedKeys)
	}

	// Merge initial scan findings into the existing set. Previous deep scan
	// results (outdated_plugins, wp_core, etc.) persist across restarts until
	// the next deep scan replaces them. ClearLatestFindings is NOT called
	// here - it would wipe deep scan findings that haven't re-run yet.
	checks.StoreLatestScanFindingsWithCoverage(d.store, initialPurge, initialFindings, initialGaps.Snapshot())
	csmlog.Info("initial scan complete", "findings", len(initialFindings), "new", len(newFindings))

	// NOW let the dispatcher dispatch - no more race with the initial scan,
	// and nothing queued while it ran was lost.
	d.releaseAlertDispatch()
	d.refreshTrustedProxyFinding()

	// Rebuild the mail queue before replay can restore a script's hold.
	// Dispatch stays live while the spool walker runs.
	d.startPHPRelay()

	// Findings the previous shutdown drained but could not act on get their
	// auto-response and alerts now, through the same pipeline.
	d.replayPendingFindings()

	// Retrospective cloud-relay scan: replay the last 24h of exim_mainlog
	// through the compromise-detection rule so any in-progress credential
	// abuse is surfaced within seconds of daemon start, not after the
	// realtime watcher sees a new line. Gated on cPanel because
	// exim_mainlog is cPanel-specific; safe to run in a goroutine so
	// startup isn't delayed by parsing a large log.
	if platform.Detect().IsCPanel() {
		d.wg.Add(1)
		obs.Go("cloud-relay-retro-scan", func() {
			defer d.wg.Done()
			cfg := d.currentCfg()
			retro := ScanEximHistoryForCloudRelay(cfg, "", time.Now(), 24*time.Hour)
			for i, f := range retro {
				// Enqueue the finding FIRST; only after it is
				// accepted by the dispatcher do we trigger the
				// account-suspend side-effect. This prevents a
				// silent mailbox suspension if the daemon begins
				// shutting down between these two operations.
				if !alert.Enqueue(d.alertCh, f, d.stopCh) {
					alert.RecordQueueLoss(d.alertCh, uint64(len(retro[i+1:])))
					return
				}
				retroCloudRelayResponse(cfg, f)
			}
		})
	}

	// Start periodic scanners
	d.wg.Add(1)
	obs.Go("critical-scanner", d.criticalScanner)

	d.wg.Add(1)
	obs.Go("deep-scanner", d.deepScanner)

	d.wg.Add(1)
	obs.Go("companion-sweeper", d.companionSweeper)

	// Async bot-rDNS verifier: runs PTR+forward-A verification for
	// claimed search-engine bot IPs that are not in a static range.
	// Gated on reputation.bot_verify_enabled (default true) and on a
	// non-nil store so the result can be persisted.
	// Operator-configured verified bots extend the built-in allowlist.
	// They were installed before firewall startup so auto-block soft-allow
	// checks see them during the initial baseline pass; refresh from the
	// current config here in case a SIGHUP landed during startup.
	botEntries := verifiedBotEntries(d.currentCfg())
	threatintel.SetOperatorBots(botEntries)

	if d.cfg.BotVerifyEnabled() {
		if db := store.Global(); db != nil {
			ver := threatintel.OperatorBotsCacheVersion(threatintel.LogicVersion, botEntries)
			if dropped, err := db.EnsureBotVerifyLogicVersion(ver); err != nil {
				csmlog.Warn("bot-verify cache version check failed", "err", err)
			} else if dropped {
				csmlog.Info("bot-verify cache dropped after logic or verified_bots change")
			}
			d.startBotVerifier(db, botEntries)
		}
	}

	// Auto-clear stale content and web-exposure findings when their re-check
	// logic has changed since the last start.
	// Runs in a goroutine so it does not block startup; each allowlisted family
	// keeps its own fail-closed dismissal invariant.
	if db := store.Global(); db != nil && d.store != nil {
		token := checks.FindingReverifyVersion()
		d.startContentReverifySweepIfChanged(db, token, func() ([]checks.ContentReverifyDismissal, checks.ReverifySweepStats, bool) {
			return checks.ReverifyStaleFindingsStats(d.scanContext(), d.store)
		})
	}

	// Live AF_ALG listener (Copy Fail / CVE-2026-31431) — only started
	// when its kernel mitigation entry applies. Hosts with a KernelCare
	// livepatch covering CVE-2026-31431, OR built without the AF_ALG
	// aead interface entirely, skip the listener: there's nothing to
	// detect, and the inotify watch + 500ms tick would just burn cycles.
	// The hardening audit + periodic critical-tier check stay active
	// either way, so re-introduction of the vulnerability (e.g., a
	// kernel rollback) is still surfaced via the slower path.
	mitigationFacts := mitigationHostFacts()
	afAlg := kmitigation.Applicable(afalgblock.Entry, mitigationFacts)
	if mon := StartAFAlgLiveMonitor(d.alertCh, d.cfg, afAlg); mon != nil {
		csmlog.Info("af_alg live listener: started",
			"backend", mon.Mode(),
		)
		d.registerBackendQueues("bpf.af_alg", mon)
		d.wg.Add(1)
		obs.Go("af-alg-listener", func() {
			defer d.wg.Done()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() { <-d.stopCh; cancel() }()
			mon.Run(ctx)
		})
		d.MarkWatcher("afalg", true)
	} else if afAlg.Applicable && !d.cfg.AFAlgLiveMonitorDisabled() {
		csmlog.Warn("af_alg live listener: not started",
			"reason", "no backend available",
		)
		d.MarkWatcher("afalg", false)
	}

	d.startKernelMitigations(mitigationFacts)

	if mon := StartConnectionTracker(d.alertCh, d.cfg); mon != nil {
		d.registerBackendQueues("bpf.connection", mon)
		d.adoptBPFEnforcer(mon)
		csmlog.Info("connection_tracker: started", "backend", mon.Mode())
		d.wg.Add(1)
		obs.Go("connection-tracker", func() {
			defer d.wg.Done()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() { <-d.stopCh; cancel() }()
			mon.Run(ctx)
		})
	}

	if mon := StartExecMonitor(d.alertCh, d.cfg); mon != nil {
		d.registerBackendQueues("bpf.execution", mon)
		csmlog.Info("exec_monitor: started", "backend", mon.Mode())
		d.wg.Add(1)
		obs.Go("exec-monitor", func() {
			defer d.wg.Done()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() { <-d.stopCh; cancel() }()
			mon.Run(ctx)
		})
	}

	if mon := StartSensitiveFileMonitor(d.alertCh, d.cfg, d.store); mon != nil {
		d.registerBackendQueues("bpf.sensitive_files", mon)
		csmlog.Info("sensitive_files: started", "backend", mon.Mode())
		d.wg.Add(1)
		obs.Go("sensitive-files", func() {
			defer d.wg.Done()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() { <-d.stopCh; cancel() }()
			mon.Run(ctx)
		})
	}

	// Start automatic signature updates
	d.wg.Add(1)
	obs.Go("signature-updater", d.signatureUpdater)

	if d.cfg.AdvisoriesEnabled() {
		d.wg.Add(1)
		obs.Go("advisory-updater", d.advisoryUpdater)
	}

	// Start signature watcher: queues a rescan when any rule file's
	// content changes. Disabled wholesale via
	// detection.rescan_on_signature_update: false.
	d.wg.Add(1)
	obs.Go("signature-watcher", d.signatureWatcher)

	d.wg.Add(1)
	obs.Go("geoip-updater", d.geoipUpdater)

	d.wg.Add(1)
	obs.Go("bot-ranges-updater", d.botRangesUpdater)

	// Start heartbeat
	d.wg.Add(1)
	obs.Go("heartbeat", d.heartbeat)

	// One-shot: stagger CSM-managed WP-Cron crontab lines left behind by
	// older releases. The perf_wp_cron finding never re-fires once a site
	// is fixed, so this is the only path that reaches them.
	d.wg.Add(1)
	obs.Go("wpcron-migrate", func() {
		defer d.wg.Done()
		n, paused := checks.MigrateWPCronCrontabs(checks.ResponseConfig(d.cfg, d.store))
		if paused != nil {
			d.enqueueScanAlerts([]alert.Finding{*paused}, "WP-Cron")
		}
		if n > 0 {
			csmlog.Info("wp-cron: staggered legacy system cron entries", "upgraded", n)
		}
	})

	// Start the central scored-set consumer (opt-in). Maintains the verified
	// set and escalates findings whose IP is listed; nil when disabled.
	if centralLoop := d.startCentralConsume(); centralLoop != nil {
		d.wg.Add(1)
		obs.Go("central-intel", func() {
			defer d.wg.Done()
			centralLoop()
		})
	}

	// Start the retention sweep only when opted in. Compaction is not
	// run from this goroutine; see internal/daemon/retention.go for why.
	if d.cfg != nil && d.cfg.Retention.Enabled {
		d.wg.Add(1)
		obs.Go("retention-scanner", d.retentionScanner)
	}

	d.wg.Add(1)
	obs.Go("backup-scheduler", d.backupScheduler)

	d.wg.Add(1)
	obs.Go("php-shield-sync", d.phpShieldSyncer)

	// Refresh the sd_notify status line now that AF_ALG, BPF trackers,
	// and the periodic scanners have all reported in. The initial
	// READY=1 fired earlier so systemctl restart didn't have to wait
	// on the baseline scan; this is the operator-visible summary.
	_, _ = sdnotify.Status(fmt.Sprintf("watchers attached: %d", countAttachedWatchers(d.WatcherStatuses())))

	csmlog.Info("CSM daemon running")

	for shutdown.Err() == nil {
		select {
		case <-shutdown.Done():
		case <-sigCh:
			fmt.Fprintf(os.Stderr, "[%s] SIGHUP received - reloading config and rules\n", ts())
			d.reloadConfig()
			d.reloadSignatures()
			if d.policies != nil {
				if err := d.policies.Reload(d.currentCfg().EmailProtection.PHPRelay.PoliciesDir); err != nil {
					// Previous valid version stays in effect; surface the failure
					// via the existing alert pipeline so operators see partial reload.
					d.emitReloadFinding(alert.Warning, "email_php_relay_policies_reload",
						fmt.Sprintf("policies/email reload encountered errors: %v", err))
				}
			}
			d.publishGeoIP()
			if d.fwEngine != nil {
				if err := d.reloadFirewall(); err != nil {
					fmt.Fprintf(os.Stderr, "[%s] Firewall reload error: %v\n", ts(), err)
				} else {
					fmt.Fprintf(os.Stderr, "[%s] Firewall rules reloaded\n", ts())
				}
			}
		}
	}

	csmlog.Info("shutting down")
	shutdownStart := time.Now()
	close(d.stopCh)

	// Abort any in-flight periodic scan so d.wg.Wait below is not held for a
	// whole tier. Scanners observe d.stopCh between cycles; this cancels the
	// scan currently executing inside RunTier.
	d.stopScans()

	// Log watchers own their files and close them when their Run loop exits on
	// d.stopCh; d.wg.Wait below blocks until that happens. Calling Stop here
	// would race the still-running Run on w.file.
	if d.webServer != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = d.webServer.Shutdown(ctx)
		cancel()
	}
	d.stopChallengeServer()
	if fm := d.getFileMonitor(); fm != nil {
		fm.Stop()
	}
	if sw := d.getSpoolWatcher(); sw != nil {
		sw.Stop()
	}
	if d.pamListener != nil {
		d.pamListener.Stop()
	}
	if d.controlListener != nil {
		d.controlListener.Stop()
	}
	if d.scanJobs != nil {
		checks.SetAccountScanRequester(nil)
		d.scanJobs.Stop()
	}
	// The web server and control socket have stopped taking releases.
	if d.stalwartUnban != nil {
		d.stalwartUnban.stop()
	}
	d.stopYaraBackend()
	d.stopPHPTaintAnalyzer()
	csmlog.Info("watchers signalled", "elapsed_ms", time.Since(shutdownStart).Milliseconds())

	d.stopParseWorkers()
	flushSenderProfiles()
	stopProcessCtx()
	// Stop the incident auto-close and retention goroutines before the
	// admission owner's final drain and before closing the store, so neither
	// writes to an already-closed bbolt database.
	StopIncidentBackgroundLoops()
	// Every producer has stopped: close the ingress generation cleanly.
	d.stopAdmission()
	csmlog.Info("workers drained", "elapsed_ms", time.Since(shutdownStart).Milliseconds())
	d.logPositions.close()
	// The log watchers have stopped, so this save holds every frozen message
	// they reported and the next start does not report them again.
	d.persistEximFrozenDedup()
	if d.stalwart != nil {
		d.drainStalwartVerdicts(d.currentCfg())
	}
	d.persistMailStats()
	// Some producers can finish a tick after alertDispatcher observes stopCh.
	// Drain again once tracked workers are gone and before state is closed.
	d.flushPendingAlertsOnShutdown()
	alert.SetSummaryHook(nil)
	alert.SetEmailFailureHook(nil)
	alert.ClosePhpanelQueues()
	d.stopAbuseReporting()
	d.closeFindingBus()
	for i := len(d.phpRelayShutdown) - 1; i >= 0; i-- {
		d.phpRelayShutdown[i]()
	}
	d.phpRelayShutdown = nil
	if adb := attackdb.Global(); adb != nil {
		adb.Stop()
	}
	flushModSecHits()
	d.fwJournal.close()
	if err := d.store.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "[%s] error closing state store: %v\n", ts(), err)
	}
	d.lock.Release()
	csmlog.Info("daemon stopped", "elapsed_ms", time.Since(shutdownStart).Milliseconds())
	fmt.Fprintf(os.Stderr, "[%s] CSM daemon stopped\n", ts())
	return nil
}

type contentLogicVersionStore interface {
	ContentLogicVersionChanged(token string) (bool, error)
	SetContentLogicVersion(token string) error
}

func (d *Daemon) startContentReverifySweepIfChanged(db contentLogicVersionStore, token string, run func() ([]checks.ContentReverifyDismissal, checks.ReverifySweepStats, bool)) {
	changed, err := db.ContentLogicVersionChanged(token)
	if err != nil {
		csmlog.Warn("finding re-verification version check failed", "err", err)
		return
	}
	if changed {
		d.startContentReverifySweep(func() ([]checks.ContentReverifyDismissal, checks.ReverifySweepStats, bool) {
			dismissed, stats, complete := run()
			if !complete {
				return dismissed, stats, false
			}
			if err := db.SetContentLogicVersion(token); err != nil {
				csmlog.Warn("finding re-verification version update failed", "err", err)
				return dismissed, stats, false
			}
			return dismissed, stats, true
		})
	}
}

func (d *Daemon) startContentReverifySweep(run func() ([]checks.ContentReverifyDismissal, checks.ReverifySweepStats, bool)) {
	d.wg.Add(1)
	obs.Go("content-reverify-sweep", func() {
		defer d.wg.Done()
		outcomes, stats, complete := run()
		for _, dm := range outcomes {
			csmlog.Info(contentReverifyOutcomeMessage(dm),
				"check", dm.Check, "path", dm.Path, "detail", dm.Detail)
		}
		if !complete {
			csmlog.Info("finding re-verification sweep will retry on next start")
			return
		}
		// Always log the summary. A sweep that produced nothing used to log
		// nothing at all, which made "ran and found nothing" indistinguishable
		// from "never ran" and from "failed on every finding" -- and that
		// ambiguity cost more than one wrong conclusion about why findings
		// were not draining.
		csmlog.Info("finding re-verification sweep complete",
			"considered", stats.Considered, "cleared", stats.Cleared, "demoted", stats.Demoted,
			"promoted", stats.Promoted, "unchecked", stats.Unchecked,
			"unchecked_reason", stats.TopUncheckedReason)
	})
}

func contentReverifyOutcomeMessage(outcome checks.ContentReverifyDismissal) string {
	switch {
	case outcome.Promoted:
		return "finding severity restored after re-verification"
	case outcome.Demoted:
		return "remediated finding demoted"
	default:
		return "stale finding auto-cleared"
	}
}

// DroppedAlerts returns the total number of alerts dropped due to
// channel backpressure since the daemon started.
func (d *Daemon) DroppedAlerts() int64 {
	if d.alertQueue != nil {
		return int64(d.alertQueue.Snapshot(time.Now()).DroppedTotal) // #nosec G115 -- a daemon cannot produce MaxInt64 findings within its lifetime.
	}
	return atomic.LoadInt64(&d.droppedAlerts)
}

func (d *Daemon) scanContext() context.Context {
	if d.scanCtx != nil {
		return checks.WithModSecReload(d.scanCtx, &d.modsecReload)
	}
	return checks.WithModSecReload(context.Background(), &d.modsecReload)
}

func (d *Daemon) stopScans() {
	if d.scanCancel == nil {
		return
	}
	d.scanCancel()
	// Control connections are outside d.wg. Once the scan context is
	// cancelled no new worker can acquire this slot. Wait for any current
	// holder to finish stopping its transient unit before closing state.
	if err := privilegeBitsWorkers.Acquire(context.Background(), 1); err == nil {
		privilegeBitsWorkers.Release(1)
	}
}

// FindingBus returns the per-daemon broadcast.Bus used by passive
// observers like the SSE event stream. Returns nil before Run starts.
func (d *Daemon) FindingBus() *broadcast.Bus {
	return d.findingBus
}

// alertDispatcher batches and dispatches alerts.
// alertBatchInterval is how long the dispatcher collects findings before
// dispatching them as one batch. A variable so tests can shorten it.
var alertBatchInterval = 5 * time.Second

// alertHoldMaxBatch bounds the batch the dispatcher accumulates while held.
// Beyond it, further findings are dropped and counted rather than growing
// memory without limit on a host whose baseline runs for minutes.
const alertHoldMaxBatch = 5000

// holdAlertDispatch arms the startup hold. Must run before the dispatcher
// goroutine starts.
func (d *Daemon) holdAlertDispatch() {
	d.alertHold = make(chan struct{})
	if d.alertQueue != nil {
		d.alertQueue.Hold(time.Now())
	}
}

// releaseAlertDispatch lets the dispatcher start dispatching its batches.
// Idempotent; a no-op when no hold was armed.
func (d *Daemon) releaseAlertDispatch() {
	if d.alertHold == nil {
		return
	}
	d.alertReleaseOnce.Do(func() {
		if d.alertQueue != nil {
			d.alertQueue.Release(time.Now())
		}
		close(d.alertHold)
	})
}

func (d *Daemon) alertDispatcher() {
	defer d.wg.Done()

	ticker := time.NewTicker(alertBatchInterval)
	defer ticker.Stop()

	var batch []alert.Finding
	held := d.alertHold // nil: never selected, so the dispatcher runs freely
	heldDropped := 0

	for {
		select {
		case <-d.stopCh:
			batch = d.drainAlertChannel(batch)
			d.persistPendingFindingsOnShutdown(batch)
			// Save now: Close waits for the worker drains, and a stop
			// killed before it would lose the pending state window.
			if d.store != nil {
				if err := d.store.Flush(); err != nil {
					fmt.Fprintf(os.Stderr, "[%s] state: error saving: %v\n", ts(), err)
				}
			}
			return

		case f := <-d.alertCh:
			alert.StartQueued(f)
			if held != nil && len(batch) >= alertHoldMaxBatch {
				alert.RejectQueued(f)
				heldDropped++
				atomic.AddInt64(&d.droppedAlerts, 1)
				continue
			}
			batch = append(batch, f)

		case <-held:
			held = nil
			if heldDropped > 0 {
				fmt.Fprintf(os.Stderr, "[%s] Alert dispatcher: %d realtime findings dropped while dispatch was held for the baseline scan\n", ts(), heldDropped)
			}

		case <-ticker.C:
			if held != nil {
				continue
			}
			if len(batch) > 0 {
				d.dispatchBatch(batch)
				batch = nil
			}
			if err := d.store.FlushDue(time.Now()); err != nil {
				fmt.Fprintf(os.Stderr, "[%s] state: error saving: %v\n", ts(), err)
			}
		}
	}
}

func (d *Daemon) drainAlertChannel(batch []alert.Finding) []alert.Finding {
	for {
		select {
		case f, ok := <-d.alertCh:
			if !ok {
				return batch
			}
			alert.StartQueued(f)
			batch = append(batch, f)
		default:
			return batch
		}
	}
}

func (d *Daemon) flushPendingAlertsOnShutdown() {
	d.persistPendingFindingsOnShutdown(d.drainAlertChannel(nil))
	// Log readers and dispatch can finish after the periodic savers see
	// stopCh. Keep those final failures alongside the trusted logins so
	// a session replayed at startup sees the same evidence.
	d.persistMailSpray()
	d.persistKnownCustomers()
	d.persistLoginStanding()
	if d.blockDigest != nil {
		d.blockDigest.Flush()
	}
}

// persistPendingFindingsOnShutdown records findings still queued at shutdown to
// the history log for forensics and parks them for the next start. It
// deliberately does NOT run the auto-response pipeline (nftables blocks,
// permission fixes, kill/quarantine, DB cleanup) or network alert dispatch
// here: that work blocked the service stop for tens of seconds -- up to twice,
// once here and once in the dispatcher's stop branch -- while systemd waited.
// The baseline scan re-detects scheduled checks after a restart, but a
// realtime-only finding (a webshell written in the last seconds) is seen by
// nothing else, so the parked batch is replayed through dispatchBatch once
// the next start releases the dispatcher. Nothing here is marked sent via
// store.Update, so the replay's dispatch is not suppressed.
func (d *Daemon) persistPendingFindingsOnShutdown(batch []alert.Finding) {
	defer alert.FinishQueued(batch)
	if len(batch) == 0 {
		return
	}
	alert.FillTimestamps(batch, time.Now())
	d.recordShutdownHistory(batch)
	if err := d.store.AppendPendingFindings(batch); err != nil {
		fmt.Fprintf(os.Stderr, "[%s] Could not park %d pending finding(s) for the next start: %v\n", ts(), len(batch), err)
	}
}

func isOperatorAlertableCheck(check string) bool {
	switch config.CanonicalCheckName(check) {
	case "modsec_block_realtime", "modsec_warning_realtime", "modsec_block_escalation", "modsec_csm_block_escalation":
		return false // Fully automated and visible on the ModSecurity page.
	case "outdated_plugins":
		return false // Routine update posture remains on the findings page.
	case "plugin_advisories", "dependency_advisories":
		// The feed covers most outdated software on a host. What needs action
		// now is raised as vulnerable_plugins.
		return false
	case "os_security_updates_unknown":
		// A vendor repository without security data raises this at each of its
		// updates, and the operator cannot change what the vendor publishes.
		return false
	case "email_dkim_failure", "email_spf_rejection":
		return false // Operational email authentication issues are informational.
	case "email_auth_failure_realtime", "pam_bruteforce", "exim_frozen_realtime":
		return false // Failed logins and frozen bounces need no operator action.
	case "ftp_login", "cpanel_file_upload_realtime":
		// On shared hosting every customer connects from a non-infra address,
		// so a successful FTP login or a File Manager write is ordinary use of
		// a core feature. Their value is correlation with other evidence on
		// the same account, which the findings page, history, incidents and
		// the attack database all still get. The brute-force escalations
		// (ftp_auth_failure_realtime, ftp_bruteforce,
		// ftp_login_after_bruteforce) stay alertable.
		return false
	default:
		return true
	}
}

func operatorAlertableFindings(findings []alert.Finding) []alert.Finding {
	alertable := make([]alert.Finding, 0, len(findings))
	for _, f := range findings {
		if isOperatorAlertableCheck(f.Check) {
			alertable = append(alertable, f)
		}
	}
	return alertable
}

func recordAttackFindings(adb *attackdb.DB, findings []alert.Finding) {
	if adb == nil {
		return
	}
	for _, f := range findings {
		if kind, ok := attackdb.AttackTypeFor(f.Check); ok && kind != attackdb.AttackWAFBlock && !expiredLogFinding(f) {
			adb.RecordFinding(f)
		}
	}
}

func respondAndRecordAttacks(cfg *config.Config, findings, observations []alert.Finding) ([]alert.Finding, []alert.Finding) {
	adb := attackdb.Global()
	if adb == nil {
		return checks.ChallengeThenBlock(cfg, findings)
	}
	// Admission may deliver a block before ChallengeThenBlock returns.
	// Record ordinary findings now and retain marks for pending WAF checks.
	recordAttackFindings(adb, findings)

	// Only the realtime watcher raises WAF escalations. Different log
	// positions can share one alert key, so score the original observations
	// and let the database deduplicate by position across batches.
	type candidate struct {
		index   int
		address checks.WebAddress
	}
	var waf []candidate
	for i, f := range observations {
		if kind, _ := attackdb.AttackTypeFor(f.Check); kind == attackdb.AttackWAFBlock && !expiredLogFinding(f) {
			defer adb.TrackWAFBlock(f.SourceIP)()
			waf = append(waf, candidate{i, checks.WebAddressFor(f)})
		}
	}
	// Capture the original rewrite policy before a reload can relax it,
	// but only wait for the shared peer log read after handling blocks.
	challenges, blocks := checks.ChallengeThenBlock(cfg, findings)
	var reads checks.WebPeerReads
	for _, c := range waf {
		if _, err := c.address.Verify(&reads); err == nil {
			adb.RecordFinding(observations[c.index])
		}
	}
	return challenges, blocks
}

func (d *Daemon) dispatchBatch(findings []alert.Finding) {
	d.dispatchFindings(findings, false)
}

func (d *Daemon) dispatchFindings(findings []alert.Finding, replay bool) {
	defer alert.FinishQueued(findings)
	// Realtime producers may hand over findings without a Timestamp; stamp
	// them once here so history, incidents, the latest set and every alert
	// sink see the same time.
	alert.FillTimestamps(findings, time.Now())
	attributeFileChanges(findings)
	auditSources := append([]alert.Finding(nil), findings...)
	// Snapshot the live config once at the top of the batch. Every
	// cfg.X read below picks up the last-reloaded value (ROADMAP
	// item 7); taking one snapshot avoids the weirder case of a
	// SIGHUP landing mid-batch and splitting some auto-response
	// actions between old and new policy.
	cfg := d.currentCfg()

	// A file removed since the last batch may already be back in this one.
	d.forgetRemovedFileAlerts(nil)
	// A startup hold can span a file cooldown. Superseded evidence must
	// not undo a dismissal of the current file. Other checks still need
	// every observation before deduplication.
	findings = d.store.ReconcileQueuedContent(currentFileReports(findings))
	suppressions, rulesErr := d.store.SuppressionsForResponse()
	responseCfg := checks.ResponseConfig(cfg, d.store)
	checks.TrackResponsePreviews(responseCfg, findings)
	d.preserveEscalationResponseProvenance(findings, suppressions)
	// Keep decisions on the current reports through suppression and
	// deduplication. Audit also contains decisions for superseded files.
	escalationSources := make([]alert.Finding, 0, len(findings))
	for _, f := range findings {
		if f.AutoFileResponseEvaluated || !d.store.IsSuppressed(f, suppressions) {
			escalationSources = append(escalationSources, f)
		}
	}
	// A scan marks what it already cleaned, so this acts on what the realtime
	// watcher reported. It runs before alert dedup, which would drop a new
	// injection that shares its key with such a scan finding.
	mayChange := func(f alert.Finding) bool {
		return rulesErr == nil && !d.store.IsSuppressed(f, suppressions)
	}
	htaccessActions := autoCleanHtaccess(responseCfg, findings, mayChange)
	for i := range findings {
		if expiredLogFinding(findings[i]) {
			findings[i].AutoIPResponseEvaluated = true
		}
	}
	// A scanner visiting several sites has one alert key. Keep its first
	// report for enforcement and its first unmuted report for alerts.
	observations := findings
	findings = alert.Deduplicate(observations)
	d.noteFTPCustomers(findings)
	unsuppressed := findings
	if len(suppressions) > 0 {
		unsuppressed = alert.Deduplicate(filterUnsuppressedFindings(d.store, observations, suppressions))
	}
	remediable := unsuppressed
	if rulesErr != nil {
		remediable = nil
	} else {
		d.queuePreloadResponse(cfg, findings, suppressions)
	}
	// A muted crack still withdraws the mailbox's login standing. Customer
	// standing depends on the rules in effect just before admission.
	d.revokeLoginStanding(findings)
	d.revokeCompromisedStanding(findings)
	var pending []alert.Finding
	queueEscalations := func(responses []alert.Finding) {
		for _, f := range responses {
			if f.AutoFileResponseEvaluated {
				escalationSources = append(escalationSources, f)
			}
		}
		candidates := checks.FilterRealtimePHPEscalations(responseCfg, escalationSources, func(reports []alert.Finding) []alert.Finding {
			fresh := d.store.FilterNew(reports)
			// A repeated PHP report still needs a fresh verdict before
			// its pending quarantine can run.
			if len(pending) > 0 {
				due := make(map[string]bool, len(pending))
				for _, f := range pending {
					due[f.Key()] = true
				}
				for _, f := range reports {
					if due[f.Key()] {
						fresh = append(fresh, f)
					}
				}
			}
			return filterUnsuppressedFindings(d.store, fresh, suppressions)
		})
		if checks.ResponseDryRun(responseCfg) {
			for _, f := range candidates {
				f.AutoResponsePreviewed.Store(true)
			}
		}
		d.queuePHPEscalations(candidates)
	}

	// Auto-block and permission fix run on ALL findings (not just new ones).
	// These must execute BEFORE FilterNew because repeat offender IPs and
	// recurring permission issues need to be fixed even if the alert was
	// already sent in a previous cycle.

	// Challenge routing runs FIRST - claims eligible IPs before hard-blocking.
	// One ordered helper guarantees that ordering on every auto-response path.
	// Suppression rules do not gate IP responses: they mute a check, and a
	// check-wide rule would otherwise leave every attacker it reports
	// unblocked. An IP false positive belongs on the allowlist.
	// Count repeated attacks even when FilterNew or a suppression mutes
	// the alert. Records must exist before markAppliedBlocks below.
	challengeActions, blockActions := respondAndRecordAttacks(cfg, findings, auditSources)

	permActions, permFixedKeys := autoFixPermissions(responseCfg, remediable)
	permActions = append(permActions, htaccessActions...)
	if paused := checks.SuppressionsPause(responseCfg, rulesErr, findings); paused != nil {
		permActions = append(permActions, *paused)
	}
	shieldActions, shieldFixedKeys := autoNeutralizeShieldOverrides(responseCfg, remediable)
	permActions = append(permActions, shieldActions...)
	permFixedKeys = append(permFixedKeys, shieldFixedKeys...)

	// Mark auto-blocked IPs in attack database
	markAppliedBlocks(blockActions)

	// Dismiss auto-fixed findings from the Findings page
	for _, key := range permFixedKeys {
		d.store.DismissLatestFinding(key)
	}

	// Filter through state - only new findings get alerted and logged
	unfilteredNew := d.store.FilterNew(findings)
	pending = checks.TakePreviewedResponses(responseCfg, d.store, remediable, unfilteredNew)
	notifyNew := unfilteredNew
	if len(suppressions) > 0 {
		notifyNew = d.store.FilterNew(unsuppressed)
	}
	actions := slices.Concat(blockActions, challengeActions, permActions)

	// PHP-relay AutoFreeze: emit any new findings produced by post-emit
	// freeze decisions back into the dispatched batch so operators see
	// the action outcome alongside the original finding. Nil-guard for
	// non-cPanel / non-linux hosts where wiring is skipped.
	if freezer := d.autoFreezer.Load(); freezer != nil && slices.ContainsFunc(auditSources, func(f alert.Finding) bool { return f.Check == "email_php_relay_abuse" }) {
		// Two scripts at the same count raise the same text, and both must be
		// frozen, so this reads the batch before deduplication.
		relayFindings := currentResponseEvidence(filterUnsuppressedFindings(d.store, auditSources, suppressions))
		freezeErr := rulesErr
		if freezeErr != nil || replay {
			// A finding from before shutdown says nothing about the
			// current queue. The sweep checks both the limit and the rules.
			freezer.holdForLater(relayFindings)
		} else {
			// A command can outlast the rules we read for this batch.
			read := func() (func(alert.Finding) bool, error) {
				current, err := d.store.SuppressionsForResponse()
				freezeErr = err
				return func(f alert.Finding) bool { return d.store.IsSuppressed(f, current) }, err
			}
			actions = append(actions, freezer.Apply(read, relayFindings)...)
		}
		if freezeErr != nil {
			if paused := checks.SuppressionsPause(responseCfg, freezeErr, relayFindings); paused != nil {
				actions = append(actions, *paused)
			}
		}
	}
	// The mail server can take a minute per mailbox, so apply blocks first.
	mailResponses := d.respondToMailEvidence(responseCfg, remediable, stolenLoginResponses, mailFilterEvidence)
	actions = append(actions, mailResponses...)
	// An account whose mailbox suspensions hit the hourly limit is reported
	// once, whichever response held a mailbox back.
	actions = append(actions, drainMailboxCapNotices()...)

	if len(unfilteredNew) == 0 && len(notifyNew) == 0 && len(actions) == 0 && len(pending) == 0 {
		queueEscalations(nil)
		// A scan applies its own blocks and hands them over as findings,
		// which the repeat filter may have judged seen.
		d.observeBlocks(findings)
		if err := alert.DispatchWithNotificationFilter(cfg, nil, auditSources, nil, d.deliveryCandidates(unsuppressed, nil, suppressions), operatorAlertableFindings, d.store); err != nil {
			fmt.Fprintf(os.Stderr, "[%s] Alert dispatch error: %v\n", ts(), err)
		}
		d.store.Update(findings)
		d.forgetRemovedFileAlerts(findings)
		return
	}

	// Incidents and central enforcement receive all new evidence. Only
	// unmuted findings and actions may notify or trigger remediation.
	responseFindings := slices.Concat(unfilteredNew, actions)
	newFindings := slices.Concat(notifyNew, filterUnsuppressedFindings(d.store, actions, suppressions))
	d.store.AppendHistory(missingRewriteHistory(newFindings))
	recorded := len(newFindings)
	// Periodic scans run their own auto-response, so their blocks arrive in
	// findings; nothing else hands this dispatcher a Critical auto_block.
	d.observeBlocks(slices.Concat(findings, blockActions))

	// A repeated report can still need its first live response. Keep it
	// out of notification, history and companion sweep delivery.
	responses := newFindings
	if len(pending) != 0 {
		responses = slices.Concat(newFindings, pending)
	}
	var killActions, quarantineActions []alert.Finding
	if rulesErr == nil {
		killActions = checks.AutoKillProcesses(d.scanContext(), responseCfg, responses)
	}
	queueCompanionSweeps(newFindings)
	if rulesErr == nil {
		quarantineActions = checks.AutoQuarantineFiles(responseCfg, responses)
		copy(newFindings, responses)
	}
	// A YARA match deferred to the batch may just have cleaned the file.
	// Only an actual response evaluation covers a PHP candidate.
	queueEscalations(responses)
	// Database response also reports WordPress session addresses without
	// blocking them. Suppressions stop SQL writes and session revocation,
	// but not that report.
	dbActions := autoRespondDBMalware(responseCfg, slices.Concat(unfilteredNew, pending), mayChange)
	for _, actions := range [][]alert.Finding{killActions, quarantineActions, dbActions} {
		responseFindings = append(responseFindings, actions...)
		newFindings = append(newFindings, filterUnsuppressedFindings(d.store, actions, suppressions)...)
	}

	// Correlation derives notifications, so it reads only unsuppressed
	// findings; its derived findings still reach incidents and enforcement.
	active := currentResponseEvidence(newFindings)
	derived := expandWithCorrelation(active, time.Now())[len(active):]
	newFindings = append(newFindings, derived...)
	responseFindings = append(responseFindings, derived...)
	// The detections were recorded before the responses ran; add the outcome.
	d.store.AppendHistory(filterUnsuppressedFindings(d.store, newFindings[recorded:], suppressions))

	co := IncidentCorrelator()
	for _, f := range alert.Deduplicate(currentResponseEvidence(responseFindings)) {
		_, _, _ = co.OnFinding(f)
	}
	// Derived findings may themselves be suppressed. Keep them in the
	// response set while applying their rules before notification fanout.
	newFindings = filterUnsuppressedFindings(d.store, newFindings, suppressions)

	// Apply notification policy after the phpanel stream and passive
	// observers receive the findings, so muting email does not lose evidence.
	auditSources = append(auditSources, responseFindings...)
	candidates := d.deliveryCandidates(unsuppressed, newFindings, suppressions)
	filters := alert.DispatchFilters{Notifications: operatorAlertableFindings, Enforcement: currentResponseEvidence}
	if err := filters.Dispatch(cfg, newFindings, auditSources, responseFindings, candidates, d.store); err != nil {
		fmt.Fprintf(os.Stderr, "[%s] Alert dispatch error: %v\n", ts(), err)
	}

	d.store.Update(findings)
	d.store.MarkAlerted(newFindings)
	d.forgetRemovedFileAlerts(findings)
}

type mailResponder func(*config.Config, []alert.Finding) []alert.Finding

// Revoke as each incident returns. Waiting for the next suspension would
// leave standing active during that call and then revoke fresh logins too.
func (d *Daemon) respondToMailEvidence(cfg *config.Config, findings []alert.Finding, responders ...mailResponder) []alert.Finding {
	var out []alert.Finding
	for _, respond := range responders {
		for i, f := range findings {
			if (f.Check != "mail_account_compromised" && f.Check != "email_filter_exfil") || expiredLogFinding(f) {
				continue
			}
			// A previous mailbox can have kept us waiting on the mail server.
			// Even recording a sign now could cause a later suspension.
			rules, err := d.store.SuppressionsForResponse()
			if err != nil {
				if paused := checks.SuppressionsPause(cfg, err, findings); paused != nil {
					out = append(out, *paused)
				}
				return out
			}
			if d.store.IsSuppressed(f, rules) {
				continue
			}
			responses := respond(cfg, findings[i:i+1])
			if len(responses) == 0 {
				continue
			}
			d.revokeCompromisedStanding(responses)
			out = append(out, responses...)
		}
	}
	return out
}

// respondToInitialScan records the baseline scan, runs its auto-response and
// dispatches the resulting alerts. It returns the alerted findings and the keys
// of findings the permission auto-fix repaired.
func (d *Daemon) respondToInitialScan(cfg *config.Config, initialFindings []alert.Finding) ([]alert.Finding, []string) {
	// As in dispatchBatch: a record with no parseable time takes its receipt
	// time, or the customer set would drop its login as expired.
	alert.FillTimestamps(initialFindings, time.Now())
	// History and audit retain every observation, including content displaced
	// by a newer detection before notification and response.
	initialAuditSources := append([]alert.Finding(nil), initialFindings...)
	// Before FilterNew and delivery: a dismissed file with new content alerts in this scan.
	initialFindings = d.store.ReconcileDismissedContent(initialFindings)
	// The realtime watcher starts at the end of the log, so FTP logins made
	// while the daemon was down reach the set only through this scan.
	d.noteFTPCustomers(initialFindings)
	d.store.AppendHistory(initialAuditSources)
	d.forgetRemovedFileAlerts(nil)
	checks.TrackResponsePreviews(cfg, initialFindings)
	unfilteredNew := d.store.FilterNew(initialFindings)
	suppressions, rulesErr := d.store.SuppressionsForResponse()
	responseCfg := checks.ResponseConfig(cfg, d.store)
	// Copy: with no rules the filter returns its input, and newFindings grows.
	newFindings := append([]alert.Finding(nil), filterUnsuppressedFindings(d.store, unfilteredNew, suppressions)...)
	recorded := len(newFindings)

	// Permission auto-fix runs on ALL findings (not just new) because
	// it's safe/idempotent and should fix baseline findings too.
	var remediable []alert.Finding
	if rulesErr == nil {
		remediable = filterUnsuppressedFindings(d.store, initialFindings, suppressions)
	}
	permActions, permFixedKeys := autoFixPermissions(responseCfg, remediable)
	if paused := checks.SuppressionsPause(responseCfg, rulesErr, initialFindings); paused != nil {
		permActions = append(permActions, *paused)
	}
	shieldActions, shieldFixedKeys := autoNeutralizeShieldOverrides(responseCfg, remediable)
	permActions = append(permActions, shieldActions...)
	permFixedKeys = append(permFixedKeys, shieldFixedKeys...)

	// Challenge routing runs on ALL findings unconditionally when enabled, so an
	// eligible IP is on the challenge list before AutoBlockIPs (below, guarded by
	// new findings) checks membership. Not folded into ChallengeThenBlock here:
	// challenge must route even with no new findings (re-establishing challenges
	// on restart) while the block stage stays gated on new findings. As in
	// dispatchBatch, suppression rules do not gate IP responses.
	challengeActions := checks.ChallengeRouteIPs(cfg, initialFindings)

	// Other auto-response only on new findings, but a fix or challenge already
	// applied is reported even when no finding is new. As in dispatchBatch,
	// responseFindings keeps suppressed observations for incidents and
	// central enforcement while newFindings carries what may notify.
	var responseFindings, blockActions []alert.Finding
	if len(unfilteredNew) > 0 || len(permActions) > 0 || len(challengeActions) > 0 {
		var killActions, quarantineActions []alert.Finding
		if rulesErr == nil {
			killActions = checks.AutoKillProcesses(d.scanContext(), responseCfg, newFindings)
		}
		queueCompanionSweeps(newFindings)
		if rulesErr == nil {
			quarantineActions = checks.AutoQuarantineFiles(responseCfg, newFindings)
		}
		if len(unfilteredNew) > 0 {
			blockActions = checks.AutoBlockIPs(cfg, initialFindings)
		}
		responseFindings = append(responseFindings, unfilteredNew...)
		for _, actions := range [][]alert.Finding{killActions, quarantineActions, permActions, challengeActions, blockActions} {
			responseFindings = append(responseFindings, actions...)
			newFindings = append(newFindings, filterUnsuppressedFindings(d.store, actions, suppressions)...)
		}
		// Cross-account correlation runs on the initial batch too, not
		// just on subsequent ticks. Otherwise three account compromises
		// landing in the first scan slip past with no synthetic alert.
		uncorrelated := len(newFindings)
		newFindings = expandWithCorrelation(newFindings, time.Now())
		responseFindings = append(responseFindings, newFindings[uncorrelated:]...)
		co := IncidentCorrelator()
		for _, f := range alert.Deduplicate(responseFindings) {
			_, _, _ = co.OnFinding(f)
		}
	}
	// The scan's log findings may predate a clean login. Only current
	// redirects can confirm a new incident here, even on a repeat scan.
	evidence := d.respondToMailEvidence(responseCfg, remediable, mailFilterEvidence)
	responseFindings = append(responseFindings, evidence...)
	newFindings = append(newFindings, evidence...)
	for _, f := range evidence {
		_, _, _ = IncidentCorrelator().OnFinding(f)
	}
	// The baseline scan applied its own blocks; they are in initialFindings.
	d.observeBlocks(slices.Concat(initialFindings, blockActions))
	// The scan's own rows are recorded already. One of them can be a repeated
	// correlation, which is derived again here from its new sources.
	scanned := make(map[string]bool, len(initialFindings))
	for _, f := range initialFindings {
		scanned[f.Key()] = true
	}
	var outcome []alert.Finding
	for _, f := range newFindings[recorded:] {
		if !scanned[f.Key()] {
			outcome = append(outcome, f)
		}
	}
	d.store.AppendHistory(filterUnsuppressedFindings(d.store, outcome, suppressions))
	newFindings = filterUnsuppressedFindings(d.store, newFindings, suppressions)
	initialAuditSources = append(initialAuditSources, responseFindings...)
	candidates := d.deliveryCandidates(filterUnsuppressedFindings(d.store, initialFindings, suppressions), newFindings, suppressions)
	_ = alert.DispatchWithNotificationFilter(cfg, newFindings, initialAuditSources, responseFindings, candidates, operatorAlertableFindings, d.store)
	d.store.Update(withoutFixedFindings(initialFindings, permFixedKeys))
	d.store.MarkAlerted(newFindings)
	d.forgetRemovedFileAlerts(initialFindings)
	return newFindings, permFixedKeys
}

// Delivery follows current observations independently of the history reminder.
// Rebuild derived candidates too, so a missed delivery can retry and a live
// correlation does not expire while its source findings are still reported.
func (d *Daemon) deliveryCandidates(observed, newFindings []alert.Finding, suppressions []state.SuppressionRule) []alert.Finding {
	candidates := make([]alert.Finding, 0, len(observed)+len(newFindings))
	for _, batch := range [][]alert.Finding{observed, newFindings} {
		for _, f := range batch {
			// Scan summaries precede source policy; history summaries may
			// cover only a subset. Rebuild both from eligible observations.
			if !checkpolicy.IsDerivedCorrelationCheck(f.Check) {
				candidates = append(candidates, f)
			}
		}
	}
	candidates = alert.Deduplicate(candidates)
	var correlationSources []alert.Finding
	for _, f := range candidates {
		if !d.store.Acknowledged(f) {
			correlationSources = append(correlationSources, f)
		}
	}
	derived := checks.CorrelateBatchFindings(correlationSources).Derived
	candidates = append(candidates, derived...)
	candidates = filterUnsuppressedFindings(d.store, candidates, suppressions)
	if candidates == nil {
		// The dispatcher reads nil candidates as "reuse the findings", and
		// suppression rules can empty the set.
		candidates = []alert.Finding{}
	}
	return candidates
}

// withoutFixedFindings drops findings whose Key is in fixedKeys.
func withoutFixedFindings(findings []alert.Finding, fixedKeys []string) []alert.Finding {
	fixed := make(map[string]bool, len(fixedKeys))
	for _, k := range fixedKeys {
		fixed[k] = true
	}
	var kept []alert.Finding
	for _, f := range findings {
		if !fixed[f.Key()] {
			kept = append(kept, f)
		}
	}
	return kept
}

// autoFixWPCron lets daemon wiring tests avoid real wp-config.php and crontab
// edits; the checks package covers those side effects directly.
var autoFixWPCron = checks.AutoFixWPCron

// Seams for the dispatcher wiring tests.
var (
	autoNeutralizeShieldOverrides = checks.AutoNeutralizeShieldOverrides
	autoFixPermissions            = checks.AutoFixPermissions
	autoCleanHtaccess             = checks.AutoCleanHtaccessWithPolicy
)

// attributeFileChanges is a seam for the dispatcher wiring tests.
var attributeFileChanges = checks.AttributeFileChanges

// Database wiring tests exercise suppression policy without a live MySQL host.
var autoRespondDBMalware = checks.AutoRespondDBMalwareWithPolicy

// removedFilesSince and removedFileAt let wiring tests stand in for the file
// response ledger.
var (
	removedFilesSince = checks.RemovedFilesSince
	removedFileAt     = checks.RemovedFileAt
)

// forgetRemovedFileAlerts clears the alert state about files CSM removed or
// cleaned, so the file coming back is reported as new. A scan responds before
// alert delivery sees its findings, and another batch may have taken the
// removal by then: observed carries findings whose state Update has just
// written, and those seen no later than their file's removal are cleared too.
func (d *Daemon) forgetRemovedFileAlerts(observed []alert.Finding) {
	removed, next := removedFilesSince(d.removedFileSeq.Load())
	d.removedFileSeq.Store(next)
	for _, r := range removed {
		d.store.ForgetFileAlerts(r.Path)
	}
	var stale []alert.Finding
	for _, f := range observed {
		if f.FilePath == "" {
			continue
		}
		if r, ok := removedFileAt(f.FilePath); ok && !f.Timestamp.After(r.At) {
			stale = append(stale, f)
		}
	}
	d.store.ForgetCleared(stale)
}

// queueCompanionSweeps lets wiring tests see what the dispatcher hands to the
// companion sweep without touching the filesystem.
var queueCompanionSweeps = checks.QueueCompanionSweeps

// companionSweeper reports files planted alongside confirmed malware. Its
// findings take the same path to the dispatcher as a scan's.
func (d *Daemon) companionSweeper() {
	defer d.wg.Done()
	checks.RunCompanionSweeps(d.scanContext(), d.currentCfg, func(findings []alert.Finding) {
		d.enqueueScanAlerts(findings, "companion sweep")
	})
}

// processScanFindings handles the output of a deep or periodic scan: it persists
// the findings to the latest-findings surface, runs the auto-responses that act
// on warning-severity perf findings, then forwards the remaining findings to the
// alert dispatcher. Warning-severity perf findings stay off the alert channel so
// they never page an operator; that is exactly why the WP-Cron auto-fix runs
// here and not in dispatchBatch, which only ever sees what the channel carries.
func (d *Daemon) processScanFindings(cfg *config.Config, findings []alert.Finding, purgeChecks []string, label string) {
	d.processScanFindingsWithCoverage(cfg, findings, purgeChecks, nil, label)
}

func (d *Daemon) processScanFindingsWithCoverage(cfg *config.Config, findings []alert.Finding, purgeChecks []string, coverage *state.ScanCoverage, label string) {
	checks.StoreLatestScanFindingsWithCoverage(d.store, purgeChecks, findings, coverage)
	if actions := d.applyScanResponses(cfg, findings); len(actions) > 0 {
		findings = slices.Concat(findings, actions)
	}
	syncPHPShieldPreludes(cfg)
	d.enqueueScanAlerts(findings, label)
}

// scanAlertEnqueueTimeout bounds how long a scan enqueue can make no progress
// while waiting for room on the shared alert channel. The undelivered tail is
// dropped as an absolute last resort when that timeout expires. The
// dispatcher stops draining only while it runs a batch, and auto-response can
// hold that for tens of seconds; a scan burst that fills the buffer in that
// window must apply backpressure rather than silently drop security findings
// the way an earlier non-blocking send did -- a false-positive flood once
// dropped a real rogue-admin finding. Set well above the dispatcher's
// worst-case batch time so a drop here means the dispatcher is genuinely wedged.
const scanAlertEnqueueTimeout = 90 * time.Second

// enqueueScanAlerts forwards a scan's findings to the alert dispatcher.
// Warning-severity perf findings stay off the channel so they never page an
// operator; that is also why the WP-Cron auto-fix runs against the scan
// findings directly rather than in dispatchBatch, which only sees the channel.
//
// Unlike the real-time kernel monitors, which must never block a BPF or
// fanotify handler, the scan path is not latency-sensitive, so it applies
// backpressure when the buffer is full instead of dropping. A finding burst can
// otherwise fill the buffer while the dispatcher is mid-batch and evict
// findings from this or any other producer sharing the channel.
func (d *Daemon) enqueueScanAlerts(findings []alert.Finding, label string) {
	d.enqueueScanAlertsWithin(findings, label, scanAlertEnqueueTimeout)
}

func (d *Daemon) enqueueScanAlertsWithin(findings []alert.Finding, label string, timeout time.Duration) {
	for i, f := range findings {
		if !scanFindingIsAlertable(f) {
			continue
		}
		err := alert.EnqueueWithin(d.alertCh, f, d.stopCh, timeout)
		if err == nil {
			continue
		}
		// Shared changes have already advanced both detectors' references.
		// Nothing will rediscover them after a stopped or wedged queue.
		var pending []alert.Finding
		responseCfg := checks.ResponseConfig(d.currentCfg(), d.store)
		for _, unsent := range findings[i:] {
			checks.ReleaseSuppressionPause(responseCfg, unsent)
			if checks.IsSharedFileFinding(unsent) {
				pending = append(pending, unsent)
			}
		}
		d.persistPendingFindingsOnShutdown(pending)
		remaining := countAlertableScanFindings(findings[i+1:])
		// EnqueueWithin already counted the rejected send, including shutdown.
		alert.RecordQueueLoss(d.alertCh, uint64(remaining)) // #nosec G115 -- countAlertableScanFindings returns a nonnegative count bounded by the slice length.
		dropped := remaining + 1
		atomic.AddInt64(&d.droppedAlerts, int64(dropped))
		if errors.Is(err, alert.ErrQueueTimeout) {
			fmt.Fprintf(os.Stderr, "[%s] alert channel jammed for %s, dropping %d remaining %s findings (first: %s)\n", ts(), timeout, dropped, label, f.Check)
		}
		return
	}
}

func countAlertableScanFindings(findings []alert.Finding) int {
	count := 0
	for _, f := range findings {
		if scanFindingIsAlertable(f) {
			count++
		}
	}
	return count
}

func scanFindingIsAlertable(f alert.Finding) bool {
	return !strings.HasPrefix(f.Check, "perf_") || f.Severity != alert.Warning
}

// A scan with only performance warnings never reaches dispatch. Forward
// its pause notice through the same path as the other scan actions.
func (d *Daemon) applyScanResponses(cfg *config.Config, findings []alert.Finding) []alert.Finding {
	cfg = checks.ResponseConfig(cfg, d.store)
	paused := d.applyWPCronAutoFix(cfg, findings)
	actions := d.removePrivilegeBits(cfg, findings)
	if paused != nil {
		actions = append(actions, *paused)
	}
	return actions
}

// applyWPCronAutoFix disables WP-Cron and installs a per-user system cron for
// every perf_wp_cron finding, then clears the fixed findings from the
// latest-findings surface and records the actions in history. Findings the
// operator has suppressed are left untouched, so a suppression also stops the
// automated edit of that account's wp-config.php. Unreadable rules stop all.
func (d *Daemon) applyWPCronAutoFix(cfg *config.Config, findings []alert.Finding) *alert.Finding {
	if d.store != nil {
		suppressions, err := d.store.SuppressionsForResponse()
		if err != nil {
			if cfg.AutoResponse.FixWPCron && slices.ContainsFunc(findings, func(f alert.Finding) bool { return f.Check == "perf_wp_cron" }) {
				return checks.SuppressionsPause(cfg, err, findings)
			}
			return nil
		}
		findings = filterUnsuppressedFindings(d.store, findings, suppressions)
	}
	actions, fixedKeys := autoFixWPCron(cfg, findings)
	for _, key := range fixedKeys {
		d.store.DismissLatestFinding(key)
	}
	// A later site can lose its permission to change while waiting for
	// the account lock. The pause goes through dispatch and its history.
	var paused *alert.Finding
	if i := slices.IndexFunc(actions, func(f alert.Finding) bool { return f.Check == "auto_response_paused" }); i >= 0 {
		notice := actions[i]
		paused = &notice
		actions = slices.Delete(actions, i, i+1)
	}
	if len(actions) > 0 {
		d.store.AppendHistory(actions)
	}
	return paused
}

// autoRemovePrivilegeBits lets daemon wiring tests avoid the root worker.
var autoRemovePrivilegeBits = checks.AutoRemovePrivilegeBits

// Scheduled and control scans can finish together. Wait for the earlier
// worker before reading suppressions and checking the files again.
var privilegeBitsWorkers = semaphore.NewWeighted(1)

// removePrivilegeBits takes setuid and setgid bits added to packaged files
// away, clears the findings that no longer hold and returns the actions. It
// runs here and not in dispatchBatch, which must not wait for a root worker.
func (d *Daemon) removePrivilegeBits(cfg *config.Config, findings []alert.Finding) []alert.Finding {
	var candidates []alert.Finding
	for _, f := range findings {
		if f.Check == "rpm_integrity" || f.Check == "dpkg_integrity" {
			candidates = append(candidates, f)
		}
	}
	ctx := d.scanContext()
	if len(candidates) == 0 || d.store == nil || privilegeBitsWorkers.Acquire(ctx, 1) != nil {
		return nil
	}
	defer privilegeBitsWorkers.Release(1)
	rules, err := d.store.SuppressionsForResponse()
	if err != nil {
		if checks.PrivilegeBitsEnabled(cfg) {
			if paused := checks.SuppressionsPause(cfg, err, candidates); paused != nil {
				return []alert.Finding{*paused}
			}
		}
		return nil
	}
	candidates = filterUnsuppressedFindings(d.store, candidates, rules)
	actions, fixedKeys := autoRemovePrivilegeBits(ctx, cfg, candidates)
	d.store.DismissLatestSnapshots(candidates, fixedKeys)
	return actions
}

func filterUnsuppressedFindings(store *state.Store, findings []alert.Finding, suppressions []state.SuppressionRule) []alert.Finding {
	if len(suppressions) == 0 {
		return findings
	}
	var filtered []alert.Finding
	for _, f := range findings {
		if !store.IsSuppressed(f, suppressions) {
			filtered = append(filtered, f)
		}
	}
	return filtered
}

// criticalScanner runs critical checks every 10 minutes.
func (d *Daemon) criticalScanner() {
	defer d.wg.Done()

	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-d.stopCh:
			return
		case <-ticker.C:
			d.runPeriodicChecks(checks.TierCritical)
		}
	}
}

// deepScanner runs the deep tier at the configured interval (default 60 min).
func (d *Daemon) deepScanner() {
	defer d.wg.Done()

	// Re-read the interval on each iteration so a SIGHUP that changes
	// thresholds.deep_scan_interval_min takes effect on the next scan.
	// A ticker captured at startup can't be re-sized cleanly without
	// a reset path; time.After recomputes.
	for {
		interval := time.Duration(d.currentCfg().Thresholds.DeepScanIntervalMin) * time.Minute
		if interval <= 0 {
			// Defensive: an operator who zeroes the threshold would
			// otherwise get a tight spin loop. 60 minutes matches the
			// default from config.Load.
			interval = 60 * time.Minute
		}

		select {
		case <-d.stopCh:
			return
		case <-time.After(interval):
			// Re-verify findings whose condition someone else resolved. The
			// startup sweep is gated on the re-check logic version, which only
			// moves on deploy: an operator cleaning a file, or a virtual patch
			// closing an exposure, changes the world without changing CSM, and
			// a finding gated only on that would keep its severity until the
			// next upgrade happened to land.
			if d.store != nil {
				d.startContentReverifySweep(func() ([]checks.ContentReverifyDismissal, checks.ReverifySweepStats, bool) {
					return checks.ReverifyStaleFindingsStats(d.scanContext(), d.store)
				})
			}

			// Update threat intelligence feeds (once per day)
			if db := checks.GetThreatDB(); db != nil {
				_ = db.UpdateFeeds()
			}
			// Prune attack DB records past 90 days or kept only for faded spam evidence
			if adb := attackdb.Global(); adb != nil {
				adb.PruneExpired()
				// A flood that stopped left drops no later verdict will report.
				now := time.Now()
				d.warnSpamEvidenceEvicted(adb.PendingEviction(now), now)
				fmt.Fprintf(os.Stderr, "[%s] Attack DB after deep-scan prune (%s)\n", ts(), adb.FormatTopLine())
			}

			// The full deep tier runs whether or not the file monitor is
			// attached; the monitor misses renames, chmod and probe-only
			// findings. A rescan queued by a rules update needs nothing extra:
			// the rolling YARA walk in this tier tracks and clears it.
			cfg := d.currentCfg()
			scanCtx, gaps := checks.WithCoverageGaps(d.scanContext())
			findings, purgeChecks := checks.RunTierWithContext(scanCtx, cfg, d.store, checks.TierDeep)
			d.processScanFindingsWithCoverage(cfg, findings, purgeChecks, gaps.Snapshot(), "deep")
		}
	}
}

func (d *Daemon) runPeriodicChecks(tier checks.Tier) {
	// A web server can start or stop rewriting client addresses without
	// telling CSM; re-read it every critical tick.
	if tier == checks.TierCritical {
		d.refreshHTTPRewrite()
	}

	// Snapshot the live config ONCE for the whole tick. Calling
	// d.currentCfg() twice (once for integrity, once for RunTier)
	// lets a SIGHUP land between the two reads and split the tick
	// between old-policy integrity verification and new-policy
	// detection. Matches the snapshot pattern in dispatchBatch.
	cfg := d.currentCfg()

	// Verify integrity against the snapshot. A SIGHUP reload re-signs
	// integrity.config_hash on disk and updates config.Active; using
	// d.cfg (the startup snapshot) here would fire a Critical tamper
	// alert on every tick after a successful reload because the stored
	// hash in d.cfg is stale. If a reload completes while Verify is
	// hashing, retry once against the latest live config to avoid a
	// false tamper alert from a stale snapshot.
	var err error
	cfg, err = d.verifyPeriodicIntegritySnapshot(cfg)
	if err != nil {
		if !alert.TryEnqueue(d.alertCh, d.tamperFinding(err)) {
			atomic.AddInt64(&d.droppedAlerts, 1)
			fmt.Fprintf(os.Stderr, "[%s] alert channel full, dropping integrity finding\n", ts())
		}
		return
	}

	// Age out stale dry-run-block records so the status surface
	// reflects recent activity instead of months-old entries left
	// over from a previous dry-run window. Keeping a 7-day rolling
	// window matches the operator workflow of reviewing a week of
	// would-have-been-blocks before flipping to live.
	pruneLegacyDryRunBlocks()

	scanCtx, gaps := checks.WithCoverageGaps(d.scanContext())
	findings, purgeChecks := checks.RunTierWithContext(scanCtx, cfg, d.store, tier)
	d.processScanFindingsWithCoverage(cfg, findings, purgeChecks, gaps.Snapshot(), "periodic")
}

// Attribute only a verified hash mismatch. Startup bypasses the dispatcher,
// and after enqueueing we no longer have the typed verification error.
func (d *Daemon) tamperFinding(err error) alert.Finding {
	f := alert.Finding{
		Severity:  alert.Critical,
		Check:     "integrity",
		Message:   fmt.Sprintf("BINARY/CONFIG TAMPER DETECTED: %v", err),
		Timestamp: time.Now(),
	}
	var path string
	switch {
	case errors.Is(err, integrity.ErrBinaryHashMismatch):
		path = d.binaryPath
	case errors.Is(err, integrity.ErrConfigHashMismatch):
		path = d.cfg.ConfigFile
	default:
		return f
	}
	// FilePath affects suppression and remediation. Keep it local to lookup.
	lookup := []alert.Finding{{Check: f.Check, FilePath: path, Timestamp: f.Timestamp}}
	attributeFileChanges(lookup)
	f.Context = lookup[0].Context
	return f
}

// verifyStartupIntegrity verifies the binary, main config and conf.d, then
// records the per-fragment digests of the verified conf.d. Hosts signed by a
// release without that record get one here, so `csm rehash --fragment` works
// after an upgrade without a full rehash. A record that cannot be written
// only costs the scoped rehash, never the start.
func verifyStartupIntegrity(binaryPath string, cfg *config.Config) error {
	if err := integrity.Verify(binaryPath, cfg); err != nil {
		return err
	}
	if err := integrity.RecordVerifiedConfD(cfg); err != nil {
		csmlog.Warn("conf.d fragment record not written; csm rehash --fragment needs a full csm rehash first", "err", err)
	}
	return nil
}

func (d *Daemon) verifyPeriodicIntegritySnapshot(cfg *config.Config) (*config.Config, error) {
	if err := integrity.Verify(d.binaryPath, cfg); err != nil {
		latest := d.currentCfg()
		if latest != nil && latest != cfg {
			retryErr := integrity.Verify(d.binaryPath, latest)
			if retryErr == nil {
				return latest, nil
			}
			return latest, retryErr
		}
		return cfg, err
	}
	return cfg, nil
}

// heartbeat sends periodic pings to dead man's switch.
func (d *Daemon) heartbeat() {
	defer d.wg.Done()

	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-d.stopCh:
			return
		case <-ticker.C:
			alert.SendHeartbeat(d.currentCfg())
			d.hijackDetector.Cleanup()
			if d.syslogFromJournal {
				rememberPureFTPDConfig()
			}
			d.maintainFirewallJournal()
			// Clean expired temporary allows
			if d.fwEngine != nil {
				d.fwEngine.CleanExpiredAllows()
				d.fwEngine.CleanExpiredSubnets()
			}
			// Clean expired temporary whitelist and threat entries
			if tdb := checks.GetThreatDB(); tdb != nil {
				tdb.PruneExpiredWhitelist()
				tdb.PruneExpiredThreats()
			}
		}
	}
}

// startPHPRelay warns on non-cPanel hosts. On cPanel it starts the relay
// only when enabled, locating Exim for automatic actions and wiring the
// spool watcher, pipeline and maintenance tickers on Linux.
func (d *Daemon) startPHPRelay() {
	info := platform.Detect()
	if !info.IsCPanel() {
		alert.TryEnqueue(d.alertCh, alert.Finding{
			Severity:  alert.Warning,
			Check:     "email_php_relay_disabled",
			Message:   "php_relay disabled: not a cPanel host",
			Timestamp: time.Now(),
		})
		return
	}
	if !d.cfg.EmailProtection.PHPRelay.Enabled {
		return
	}
	if path, err := exec.LookPath("exim"); err == nil {
		eximBinary = path
	} else {
		alert.TryEnqueue(d.alertCh, alert.Finding{
			Severity:  alert.Warning,
			Check:     "email_php_relay_no_exim",
			Message:   "php_relay auto-action disabled: exim binary not in PATH",
			Timestamp: time.Now(),
		})
	}
	// Bridge to the linux-only wiring (Phase O2). On non-linux GOOS
	// the stub in php_relay_wiring_other.go is a no-op.
	startPHPRelayLinux(d)
}

func (d *Daemon) startLogWatchers() {
	d.logPositions = openLogPositions(d.cfg.StatePath)
	d.logReplay = newLogReplay()
	// Every return leaves the live readers waiting for the backlog.
	defer d.runLogReplay()
	defer d.logPositions.dropUnused()
	d.loadMailGoodSource()
	d.loadMailSpray()
	d.restoreEximFrozenDedup()
	d.restoreMailStats()
	d.startMailStatsPersistence()

	hostInfo := platform.Detect()

	watchExim := shouldWatchEximMainlog(hostInfo, os.Stat)
	d.smtpAuthFromExim = watchExim
	d.mailboxes = newMailboxResolver(hostInfo)
	d.syslogFromJournal = journalUsable()
	checks.SetSSHLoginsFromJournal(d.syslogFromJournal)
	checks.SetFTPLoginsFromJournal(d.syslogFromJournal)
	checks.SetTrustedMailLoginLookup(d.trustedMailLoginSince)
	d.logPositions.source(rspamdLogPosition)
	logFiles := d.fixedLogSpecs(hostInfo, d.handleEximLine, watchExim)
	if d.syslogFromJournal {
		d.startJournalSource(sshJournal)
		rememberPureFTPDConfig()
		d.startJournalSource(d.ftpJournalSource())
		d.startJournalSource(haproxyJournalSource())
	}
	if hostInfo.IsCPanel() {
		d.wg.Add(1)
		obs.Go("stale-session-401-flush", d.flushStaleSession401)
	}
	if watchExim {
		d.startEximFrozenDedupPersistence()
	}

	if useStalwartReader(platform.DetectMTA()) {
		d.startStalwartLogReader(d.cfg)
		d.startStalwartAddressList()
	} else {
		d.startMailLogReader(hostInfo.MailLogPath(), d.handleMailLine)
	}

	if phpShieldInstalled() {
		syncPHPShieldExemptList(d.cfg.PHPShield.ExemptAccounts)
		syncPHPShieldPreludes(d.cfg)
	}
	restorePHPShieldOverridesWhenOff(d.cfg)

	// Only receive PHP Shield events if enabled AND actually installed. A stale
	// php_shield.enabled flag (e.g. after an upgrade wiped /opt/csm) would
	// otherwise spin the missing-socket retry forever; warn once with
	// a remediation hint instead.
	if watch, warnNotInstalled := phpShieldWatchDecision(d.cfg.PHPShield.Enabled, phpShieldInstalled()); watch {
		d.wg.Add(1)
		obs.Go("php-shield-events", d.watchPHPShieldEvents)
	} else if warnNotInstalled {
		csmlog.Warn(phpShieldMissingScriptWarning, "shield", phpShieldScriptPath)
		d.MarkWatcher("php_shield", false)
	}

	// ModSecurity error log - auto-discover path based on detected web server.
	if modsecPath := discoverModSecLogPath(d.cfg); modsecPath != "" {
		logFiles = append(logFiles, logWatchSpec{name: "modsec", path: modsecPath, handler: parseModSecLogLineDeduped, producer: checkpolicy.ProducerModSecLog})
	} else if hostInfo.WebServer != platform.WSNone {
		// Only bother with the retry loop if a web server is actually
		// present. Headless hosts don't need this.
		fmt.Fprintf(os.Stderr, "[%s] ModSecurity error log not found (checked %v), will retry every 60s\n", ts(), hostInfo.ErrorLogPaths)
		d.MarkWatcher("modsec", false)
		d.wg.Add(1)
		obs.Go("logwatch-modsec-retry", func() {
			defer d.wg.Done()
			ticker := time.NewTicker(logWatcherRetryInterval)
			defer ticker.Stop()
			for {
				select {
				case <-d.stopCh:
					return
				case <-ticker.C:
					path := discoverModSecLogPath(d.cfg)
					if path == "" {
						continue
					}
					w, err := newObservedLogWatcher(logWatchSpec{path: path, handler: parseModSecLogLineDeduped, producer: checkpolicy.ProducerModSecLog}, d.cfg, d.alertCh)
					if err != nil {
						continue
					}
					w.pos = d.logPositions.source(path)
					w.savePosition()
					d.logWatchersMu.Lock()
					d.logWatchers = append(d.logWatchers, w)
					d.logWatchersMu.Unlock()
					d.wg.Add(1)
					obs.Go("logwatch-modsec", func() {
						defer d.wg.Done()
						d.waitLogsLive()
						w.Run(d.stopCh)
					})
					csmlog.Info("watching log (appeared after retry)", "path", path)
					d.MarkWatcher("modsec", true)
					return
				}
			}
		})
	}

	// Real-time access log watcher for wp-login/xmlrpc brute force detection.
	// Auto-discover path from platform info (Apache/Nginx/cPanel aware).
	if accessLogPath := discoverAccessLogPath(); accessLogPath != "" {
		logFiles = append(logFiles, logWatchSpec{path: accessLogPath, handler: parseAccessLogBruteForce, handlerForPath: accessLogHandlerForPath, producer: checkpolicy.ProducerAccessLog})
	} else if hostInfo.WebServer != platform.WSNone && len(hostInfo.AccessLogPaths) > 0 {
		csmlog.Warn("access log not found, will retry every 60s", "candidates", fmt.Sprintf("%v", hostInfo.AccessLogPaths))
		d.wg.Add(1)
		obs.Go("logwatch-access-retry", func() {
			d.retryLogWatcherCandidates(hostInfo.AccessLogPaths, logWatchSpec{handler: parseAccessLogBruteForce, handlerForPath: accessLogHandlerForPath, producer: checkpolicy.ProducerAccessLog})
		})
	}

	// Start background eviction for modsec dedup/escalation state
	StartModSecEviction(d.stopCh, func() *config.Config { return d.currentCfg() })

	// Start background eviction for access log brute force state
	StartAccessLogEviction(d.stopCh)

	// Start background eviction for email rate limiting state
	StartEmailRateEviction(d.stopCh)

	// Start background eviction for cloud-relay per-user windows so the
	// sync.Map does not grow linearly with every distinct authenticated
	// sender ever seen.
	StartCloudRelayEviction(d.stopCh)

	// Save sender histories off the log-reader path and evict idle windows.
	d.wg.Add(1)
	obs.Go("sender-profile-maintenance", func() {
		defer d.wg.Done()
		runSenderProfileMaintenance(d.stopCh)
	})

	// Judge the mailbox logins that came during a GeoIP outage.
	d.wg.Add(1)
	obs.Go("unplaced-logins", d.runUnplacedLogins)

	// Start background purge for SMTP brute-force tracker
	d.wg.Add(1)
	obs.Go("smtp-tracker-purge", func() {
		defer d.wg.Done()
		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()
		tick := 0
		for {
			select {
			case <-d.stopCh:
				return
			case <-ticker.C:
				if d.fileSMTPAuthTracker != nil {
					d.fileSMTPAuthTracker.Purge()
				}
				if d.smtpAuthTracker != nil {
					d.smtpAuthTracker.Purge()
				}
				if d.smtpProbeTracker != nil {
					d.smtpProbeTracker.Purge()
				}
				// Diagnostic: surface whether the SMTP/mail brute-force
				// trackers are actually seeing auth failures and emitting
				// blockable findings. A nonzero record_calls with zero
				// findings_emitted over a sustained attack means the
				// threshold path, not the wiring, is the gap to chase.
				tick++
				if tick%10 == 0 {
					if d.smtpAuthTracker != nil {
						sc, se := d.smtpAuthTracker.Stats()
						csmlog.Info("smtp brute tracker stats",
							"record_calls", sc, "findings_emitted", se, "tracked", d.smtpAuthTracker.Size())
					}
					if d.mailAuthTracker != nil {
						mc, me := d.mailAuthTracker.Stats()
						csmlog.Info("mail brute tracker stats",
							"record_calls", mc, "findings_emitted", me, "tracked", d.mailAuthTracker.Size())
					}
				}
			}
		}
	})

	// Start background purge for mail (IMAP/POP3) brute-force tracker. It also
	// persists established good-source standing every minute and on shutdown, so
	// a daemon restart does not re-open the brute-force false-positive
	// cold-start window. The login spray memory is purged on the same tick and
	// saved every few ticks and on shutdown.
	d.wg.Add(1)
	obs.Go("mail-tracker-purge", func() {
		defer d.wg.Done()
		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()
		tick := 0
		for {
			select {
			case <-d.stopCh:
				d.persistMailGoodSource()
				d.persistMailSpray()
				return
			case <-ticker.C:
				if d.fileMailAuthTracker != nil {
					d.fileMailAuthTracker.Purge()
				}
				if d.mailAuthTracker != nil {
					d.mailAuthTracker.Purge()
					d.persistMailGoodSource()
				}
				if d.mailSpray != nil {
					d.mailSpray.Purge()
				}
				if d.fileMailSpray != nil {
					d.fileMailSpray.Purge()
				}
				tick++
				if tick%mailSprayPersistTicks == 0 {
					d.persistMailSpray()
				}
			}
		}
	})

	// Mail auth backend probe: actively detect a cpdoveauthd outage that
	// chkservd's port checks miss (dovecot stays up while auth is broken),
	// suppress brute-force auto-block while it lasts, and optionally self-heal.
	// cPanel only -- elsewhere there is no such socket to probe.
	if hostInfo.IsCPanel() && d.authBackend != nil {
		if !d.emitAuthBackendFindings() {
			return
		}
		d.wg.Add(1)
		obs.Go("mail-auth-backend-probe", func() {
			defer d.wg.Done()
			ticker := time.NewTicker(mailAuthProbeInterval)
			defer ticker.Stop()
			for {
				select {
				case <-d.stopCh:
					return
				case <-ticker.C:
					if !d.emitAuthBackendFindings() {
						return
					}
				}
			}
		})
	}

	for _, lf := range logFiles {
		d.startLogWatch(lf)
	}
}

// startLogWatch watches one log, or retries until it appears. An optional
// log a host may never have is not a detached watcher while it is absent.
func (d *Daemon) startLogWatch(lf logWatchSpec) {
	w, err := newObservedLogWatcher(lf, d.cfg, d.alertCh)
	if err != nil {
		if os.IsNotExist(err) {
			// File doesn't exist yet - retry periodically until it appears
			if lf.name != "" && !lf.optional {
				d.MarkWatcher(lf.name, false)
			}
			d.wg.Add(1)
			obs.Go("logwatch-retry", func() { d.retryLogWatcherNamed(lf) })
		} else {
			fmt.Fprintf(os.Stderr, "[%s] Warning: could not watch %s: %v\n", ts(), lf.path, err)
			if lf.name != "" {
				d.MarkWatcher(lf.name, false)
			}
		}
		return
	}
	if !lf.liveOnly {
		d.resumeWatcher(w, lf.path, filepath.Base(lf.path))
		if w.backlog != nil {
			d.addBacklog(lf.path, w.replayBacklog)
		}
	}
	d.logWatchersMu.Lock()
	d.logWatchers = append(d.logWatchers, w)
	d.logWatchersMu.Unlock()
	d.wg.Add(1)
	obs.Go("logwatch", func() {
		defer d.wg.Done()
		if !lf.liveOnly {
			d.waitLogsLive()
		}
		w.Run(d.stopCh)
	})
	csmlog.Info("watching log", "path", lf.path)
	if lf.name != "" {
		d.MarkWatcher(lf.name, true)
	}
}

// recordEximSMTPAuthSuccess feeds authenticated Exim acceptance lines to the
// SMTP tracker as successful logins. extractAuthUser verifies a real
// top-level A= field and names the mailbox; the IP is deliberately read only
// from H=, whose bracketed address is the connecting client rather than a
// HELO/subject/forwarded-header address.
func recordEximSMTPAuthSuccess(line string, cfg *config.Config, tracker *smtpAuthTracker) []alert.Finding {
	user := extractAuthUser(line)
	if tracker == nil || user == "" {
		return nil
	}
	hStart, hasHField := eximlog.HFieldStart(line)
	if !hasHField {
		return nil
	}
	ip := eximlog.HFieldClientIP(line[hStart:])
	if ip == "" {
		return nil
	}
	if parsed := net.ParseIP(ip); parsed != nil {
		if v4 := parsed.To4(); v4 != nil {
			ip = v4.String()
		}
	}
	if isInfraIPDaemon(ip, cfg.InfraIPs) || skipSourceAddress(ip) {
		return nil
	}
	// The Exim mainlog is written by Exim alone.
	return tracker.recordSuccessAt(ip, user, customerLoginTime(line, tracker.now()), serviceLog, true)
}

func (d *Daemon) emitAuthBackendFindings() bool {
	if d.authBackend == nil {
		return true
	}
	findings := d.authBackend.Observe()
	// An entire outage can fall between two SMTP log lines.
	if d.mailSpray != nil && d.authBackend.Degraded() {
		d.mailSpray.resetSMTPCracks()
	}
	for i, f := range findings {
		if !alert.Enqueue(d.alertCh, f, d.stopCh) {
			alert.RecordQueueLoss(d.alertCh, uint64(len(findings[i+1:])))
			return false
		}
	}
	return true
}

func (d *Daemon) handleMailLogSourceGone(err error) {
	d.MarkWatcher("maillog", false)
	finding := alert.Finding{
		Severity:  alert.Warning,
		Check:     "mail_log_source_unavailable",
		Message:   fmt.Sprintf("Mail log source unavailable: %v; brute-force and rate detection degraded while attachment is retried", err),
		Timestamp: time.Now(),
	}
	select {
	case <-d.stopCh:
		return
	default:
	}
	if !alert.TryEnqueue(d.alertCh, finding) {
		atomic.AddInt64(&d.droppedAlerts, 1)
		fmt.Fprintf(os.Stderr, "[%s] alert channel full, dropping maillog source finding\n", ts())
	}
}

func (d *Daemon) handleMailLogSourceRestored() {
	d.MarkWatcher("maillog", true)
}

// handleEximLine wraps parseEximLogLine (unchanged) and augments the result
// with smtpAuthTracker findings for dovecot authenticator failures and
// smtpProbeTracker findings for raw connect-rate abuse (scanners that
// probe-and-disconnect without ever reaching AUTH). obs names the line, so a
// subnet spray can name the line that last counted each address.
func (d *Daemon) handleEximLine(line string, obs alert.Observation, cfg *config.Config) []alert.Finding {
	eximlog.NoteConnection(line)
	findings := parseEximLogLine(line, cfg)
	at := lineReadAt(obs)
	d.recordMailStatsExim(line, at)
	if logReplaying() && obs.ObservedAt.IsZero() {
		return findings
	}
	trackers := d.mailTrackersAt(at)

	// Connect-rate signal fires before any AUTH attempt.
	if probeIP := parseEximSMTPConnectIP(line); probeIP != "" {
		if parsed := net.ParseIP(probeIP); parsed != nil {
			if v4 := parsed.To4(); v4 != nil {
				probeIP = v4.String()
			}
		}
		if !isInfraIPDaemon(probeIP, cfg.InfraIPs) && !skipSourceAddress(probeIP) {
			if trackers.smtpProbeTracker != nil {
				findings = append(findings, trackers.smtpProbeTracker.Record(probeIP)...)
			}
		}
	}

	if failure := eximlog.AuthFailure(line); strings.HasPrefix(failure.Authenticator, "dovecot_") {
		ip, account := failure.ClientIP, failure.Account
		if failure.HiddenPeers != "" && trackers.smtpAuthTracker != nil {
			findings = append(findings, trackers.smtpAuthTracker.RecordHiddenFailure(failure.HiddenPeers)...)
		}

		// Canonicalize IPv4-mapped IPv6 (::ffff:a.b.c.d) to plain IPv4 so the
		// tracker doesn't double-count the same attacker as two IPs.
		if ip != "" {
			if parsed := net.ParseIP(ip); parsed != nil {
				if v4 := parsed.To4(); v4 != nil {
					ip = v4.String()
				}
			}
		}

		if ip != "" && !isInfraIPDaemon(ip, cfg.InfraIPs) && !skipSourceAddress(ip) && trackers.smtpAuthTracker != nil {
			// Exim answers 435 when the Dovecot auth socket cannot answer.
			// Only a permanent (5xx) reply says the credentials were checked;
			// any other reply still counts per IP but is not spray evidence.
			if strings.HasPrefix(failure.Code, "5") {
				mb := d.sprayMailboxFor(account, mailboxExistenceUnknown)
				logged, _ := eximlog.LineTime(line, at.Location())
				findings = append(findings, trackers.smtpAuthTracker.RecordResolvedFailure(ip, account, mb, obs, logged)...)
			} else {
				findings = append(findings, trackers.smtpAuthTracker.RecordTemporaryFailure(ip, account, obs)...)
			}
		}
	}

	// An authenticated delivery is a successful login on its mailbox: it
	// earns trust for that mailbox only, or is reported as a possible
	// compromise when it follows failures on other mailboxes.
	findings = append(findings, recordEximSMTPAuthSuccess(line, cfg, trackers.smtpAuthTracker)...)

	// CSM's scan hook logs one marker per scan; a failed scan raises
	// antispam_scan_error while antispam is enabled.
	if s, ok := antispam.ParseScan(line); ok && !replayTooOldToAct(at) {
		// Exim logs the marker with the SMTP client's own address, so it is
		// evidence about that sender.
		d.recordSpamEvidence(s, at, cfg)
		d.recordSpamSource(s, at, cfg)
		findings = append(findings, d.recordScan(s, line, at)...)
	}
	return findings
}

// lineReadAt is when a line was read; some sources carry no observation
// time.
func lineReadAt(obs alert.Observation) time.Time {
	if obs.ObservedAt.IsZero() {
		return logNow()
	}
	return obs.ObservedAt
}

// handleMailLine composes parseDovecotLogLine (preserving email_suspicious_geo)
// with mailAuthTracker augmentation for IMAP/POP3/ManageSieve brute-force,
// subnet spray, account spray, and compromise detection. obs names the line.
// Neither a Postfix SASL warning (it omits the auth status and can reuse a
// stale reason) nor a Dovecot passdb verdict (one database's answer) is SMTP
// credential evidence alone; handleSMTPAuthPairing counts them together. A
// verdict for a login session only tells that session's login summary whether
// its mailbox exists.
func (d *Daemon) handleMailLine(line string, obs alert.Observation, cfg *config.Config) []alert.Finding {
	if logReplaying() && obs.ObservedAt.IsZero() {
		return nil
	}
	d.recordMailStatsMail(line, obs.ObservedAt)
	trackers := d.mailTrackersAt(obs.ObservedAt)
	tracker, smtp, sessions := trackers.mailAuthTracker, trackers.smtpAuthTracker, trackers.dovecotSessions
	if !trustedMailLogin(obs) {
		tracker, smtp, sessions = trackers.fileMailAuthTracker, trackers.fileSMTPAuthTracker, trackers.fileDovecotSessions
	}
	var findings []alert.Finding
	if trackers == d {
		findings = parseDovecotLogLine(line, cfg, trustedMailLogin(obs), obs)
	}
	// Mail postfix could not pass to rspamd has no scan record; the
	// failure counts as a failed scan.
	if src := d.antispamScanSource.Load(); trackers == d && src != nil && postfixMilterFailure(line, src.Milters) {
		return append(findings, d.recordAntispamScan(antispam.Scan{}, lineReadAt(obs))...)
	}
	if paired, handled := d.handleSMTPAuthPairing(smtp, line, obs, cfg); handled {
		return append(findings, paired...)
	}
	if d.noteDovecotSessionVerdict(tracker, sessions, line, cfg) {
		return findings
	}
	d.spoilDovecotSessions(tracker, sessions, line)
	// Intermediate auth results are not login failures, and their client
	// text must not reach the outage detector even without a full verdict.
	if isDovecotAuthRequestInfo(line) {
		return findings
	}
	authLine := isMailAuthLine(line)
	// Auth-backend failures (dovecot cannot reach the credential backend)
	// arrive on their own lines, not login lines. Feed them to the degraded
	// gate so a backend outage pauses brute-force auto-block instead of
	// mass-blocking every legitimate user whose login now fails.
	if tracker != nil && !authLine && isMailAuthBackendError(line) {
		return append(findings, tracker.RecordBackendFailure()...)
	}
	if !authLine {
		return findings
	}
	extractor := currentAccountExtractor()
	ip, account, success := extractor.extractMailLoginEvent(line)
	if ip == "" {
		return findings
	}
	if parsed := net.ParseIP(ip); parsed != nil {
		if v4 := parsed.To4(); v4 != nil {
			ip = v4.String()
		}
	}
	if isInfraIPDaemon(ip, cfg.InfraIPs) || skipSourceAddress(ip) {
		return findings
	}
	if tracker == nil {
		return findings
	}
	verdict, withheld := sessions.Take(dovecotLoginSession(line), ip, account, customerLoginTime(line, tracker.now()))
	if success {
		kind := knownCustomerIMAP
		if strings.HasPrefix(dovecotServiceMessage(line), "pop3-login:") {
			kind = knownCustomerPOP
		}
		findings = append(findings, tracker.recordSuccessAt(ip, account, customerLoginTime(line, tracker.now()), kind, trustedMailLogin(obs))...)
	} else {
		mb := sprayMailbox{name: normalizeSprayMailbox(account), exist: mailboxExistenceUnknown}
		if !withheld && extractor.readsWholeLogin() {
			mb = d.sprayMailboxFor(account, verdict)
		}
		findings = append(findings, recordDovecotFailure(tracker, ip, account, line, mb, obs)...)
	}
	return findings
}

// noteDovecotSessionVerdict keeps a login session's Dovecot verdict for that
// session's login summary. It reports whether the line was such a verdict,
// which needs no further handling. Log time, as for a login, keeps reading a
// backlog from making an old verdict fresh.
func (d *Daemon) noteDovecotSessionVerdict(tracker *mailAuthTracker, sessions *dovecotSessionVerdicts, line string, cfg *config.Config) bool {
	session, ip, account, exist, ok := dovecotSessionRejection(line)
	if !ok {
		return false
	}
	if tracker != nil && d.sprayRulesOn() && !isInfraIPDaemon(ip, cfg.InfraIPs) && !skipSourceAddress(ip) {
		sessions.Note(session, ip, account, exist, customerLoginTime(line, tracker.now()))
	}
	return true
}

// Unparsed request messages cannot confirm a missing mailbox. They may report
// a different passdb answer, a backend error or a cut verdict. Diagnostics
// still carry on to the outage detector.
func (d *Daemon) spoilDovecotSessions(tracker *mailAuthTracker, verdicts *dovecotSessionVerdicts, line string) {
	if tracker == nil || !d.sprayRulesOn() {
		return
	}
	sessions := dovecotAuthTroubleSessions(line)
	seg := dovecotAuthSegment(dovecotServiceMessage(line))
	if isDovecotAuthRequestInfo(line) && !strings.HasPrefix(seg, "Debug: ") {
		sessions = dovecotSessionsInFields(seg)
	}
	for _, session := range sessions {
		verdicts.Spoil(session, customerLoginTime(line, tracker.now()))
	}
}

// handleSMTPAuthPairing feeds Postfix SMTP AUTH evidence on hosts whose
// SMTP AUTH results do not come from the Exim mainlog. It reports whether the
// line was a Dovecot verdict or a Postfix result, which need no further
// handling; Dovecot error lines are noted and still reach the outage detector.
func (d *Daemon) handleSMTPAuthPairing(t *smtpAuthTracker, line string, obs alert.Observation, cfg *config.Config) ([]alert.Finding, bool) {
	if t == nil || d.smtpAuthFromExim {
		return nil, false
	}
	if ip, account, exist, ok := dovecotSessionlessRejection(line); ok {
		if !isInfraIPDaemon(ip, cfg.InfraIPs) && !skipSourceAddress(ip) {
			t.NoteDovecotRejection(ip, account, exist, smtpAuthLogTime(line, t.now()))
		}
		return nil, true
	}
	if ips := dovecotAuthTroubleIPs(line); len(ips) > 0 {
		t.NoteAuthTrouble(ips...)
		return nil, false
	}
	process, msg := postfixSMTPDMessage(line)
	// A successful login, handled like an authenticated Exim delivery.
	if ip, user := postfixSASLSuccess(msg); ip != "" {
		if isInfraIPDaemon(ip, cfg.InfraIPs) || skipSourceAddress(ip) {
			return nil, true
		}
		return t.recordSuccessAt(ip, user, customerLoginTime(line, t.now()), syslogFed, trustedMailLogin(obs)), true
	}
	if strings.HasPrefix(msg, "warning: SASL: ") {
		// A failed backend reconnect can leave smtpd's previous reply
		// intact. This trusted prefix has no client-supplied text.
		t.NoteAuthTrouble(process)
		return nil, true
	}
	ip, reply := postfixSASLFailure(msg)
	if ip == "" {
		return nil, false
	}
	// A client can send these on a second connection while its real attempt
	// waits out Dovecot's failure delay; claiming a verdict here would hide
	// that attempt.
	if isPostfixSASLProtocolReply(reply) {
		return nil, true
	}
	// Claim the verdict even for a server-blamed reply so it cannot pair
	// with a later failure. Recheck infra protection in case configuration
	// changed between the two log lines.
	credential := !isPostfixSASLNonCredentialReply(reply) && !isInfraIPDaemon(ip, cfg.InfraIPs) && !skipSourceAddress(ip)
	account, exist, names, ok := t.PairMTAFailure(ip, process, smtpAuthLogTime(line, t.now()), credential)
	if !ok {
		return nil, true
	}
	if names != nil {
		return t.RecordAmbiguousFailure(ip, names, obs), true
	}
	return t.RecordFailure(ip, account, exist, obs), true
}

// trustedMailLogin reports whether a mail line was not read from a syslog
// file, which any local user can write: a journal entry a mail service
// wrote (dispatch dropped every other one) or a service's own log.
func trustedMailLogin(obs alert.Observation) bool {
	return !checkpolicy.ProducerWritableLog(admission.ProducerID(obs.Producer))
}

func (d *Daemon) dispatchMailLogLine(line maillog.Line, handler ObservedLineHandler) bool {
	producer := checkpolicy.ProducerMailLog
	if line.Source == "journal" {
		// journald recorded the sender's unit and uid itself. A line a mail
		// service did not write, such as a user's command a service ran,
		// never reaches the parsers; dropping it is not a delivery failure.
		if !maillog.TrustedLine(line, d.mailSenderRules()) {
			return true
		}
		producer = checkpolicy.ProducerMailJournal
	}
	return d.dispatchLogLine(producer, line, handler)
}

// mailSenderSet is the sender rules built for one list of mail units.
type mailSenderSet struct {
	units []string
	rules []maillog.SenderRule
}

// mailSenderRules returns the journal sender rules for the configured mail
// units, rebuilt only when the units change.
func (d *Daemon) mailSenderRules() []maillog.SenderRule {
	units := d.currentCfg().MailLogs.Units
	if set := d.mailSenders.Load(); set != nil && slices.Equal(set.units, units) {
		return set.rules
	}
	set := &mailSenderSet{units: slices.Clone(units), rules: maillog.MailSenderRules(units)}
	d.mailSenders.Store(set)
	return set.rules
}

// dispatchLogLine runs handler on one positioned line and enqueues its
// findings, each stamped with producer and the line's position.
func (d *Daemon) dispatchLogLine(producer admission.ProducerID, line maillog.Line, handler ObservedLineHandler) bool {
	obs := checkpolicy.UnpositionedObservation(producer)
	if line.Position.Stream != "" {
		obs = alert.Observation{Producer: string(producer), Stream: line.Position.Stream, Cursor: line.Position.Cursor, ObservedAt: line.Position.ObservedAt}
	}
	findings := handler(line.Message, obs, d.currentCfg())
	at := lineReadAt(obs)
	for i, f := range findings {
		if !f.DeferredLog || checkpolicy.ProducerWritableLog(producer) {
			f.Observation = obs
			if logReplaying() {
				f.Timestamp = at
			}
			if producer == checkpolicy.ProducerMailLog {
				// File mail alerts must not consume a trusted finding's identity in
				// batch deduplication or the persisted notification history.
				f.DedupKey = "writable-log:" + f.Key()
			}
			setReplayIdentity(&f, producer, at)
		}
		if !alert.Enqueue(d.alertCh, f, d.stopCh) {
			alert.RecordQueueLoss(d.alertCh, uint64(len(findings[i+1:])))
			return false
		}
	}
	return true
}

// retryLogWatcher polls for a missing log file every 60 seconds.
// When the file appears, it starts a watcher and returns.
func (d *Daemon) retryLogWatcher(path string, handler LogLineHandler) {
	d.retryLogWatcherNamed(logWatchSpec{path: path, handler: handler})
}

// fixedLogSpecs lists the logs at fixed paths and the evidence producer each
// feeds.
func (d *Daemon) fixedLogSpecs(hostInfo platform.Info, exim ObservedLineHandler, watchExim bool) []logWatchSpec {
	// Generic Linux auth log. RHEL-family uses /var/log/secure, Debian
	// family uses /var/log/auth.log. Only register the log appropriate
	// for the detected OS so we don't spam "not found, retrying" forever.
	// Where syslog goes through journald, sshd's own entries are read from
	// the journal instead (startJournalSource).
	var specs []logWatchSpec
	if !d.syslogFromJournal {
		// The scheduled scan follows this log from a position of its own and
		// reports the same logins.
		auth := logWatchSpec{path: "/var/log/secure", handler: parseSecureLogLine, producer: checkpolicy.ProducerSSHLog, liveOnly: true}
		if hostInfo.IsDebianFamily() {
			auth.path = "/var/log/auth.log"
		}
		specs = append(specs, auth)
	}
	// cPanel-specific logs only watch these on cPanel hosts. On plain
	// Ubuntu/AlmaLinux they do not exist and the old code spammed
	// "not found, will retry every 60s" forever.
	if hostInfo.IsCPanel() {
		specs = append(specs,
			logWatchSpec{path: cpanelSessionLogPath, handler: d.cpanelSessionLogHandler},
			logWatchSpec{path: "/usr/local/cpanel/logs/access_log", handler: d.cpanelAccessLogHandler,
				observed: d.cpanelAccessLogObservedHandler, producer: checkpolicy.ProducerCpanelAccessLog},
		)
		// Where syslog goes through journald, pure-ftpd's own entries are
		// read from the journal instead.
		if !d.syslogFromJournal {
			specs = append(specs, logWatchSpec{path: "/var/log/messages", handler: parseFTPLogLine, producer: checkpolicy.ProducerFTPLog})
		}
	}
	if watchExim {
		// Observed: the SMTP tracker records which line named each address.
		specs = append(specs, logWatchSpec{path: eximMainlogPath, producer: checkpolicy.ProducerEximLog, observed: exim,
			handler: func(line string, cfg *config.Config) []alert.Finding { return exim(line, alert.Observation{}, cfg) }})
	}
	// Apache and cPanel LiteSpeed write the peer log through the CSM snippet;
	// a cPanel host behind nginx may keep one installed earlier.
	if webserver.PeerLogPathFor(hostInfo) != "" || hostInfo.FrontProxied {
		spec := d.webPeer.hostSpec(webPeerLogPath, hostInfo)
		specs = append(specs, spec)
	}
	return specs
}

func shouldWatchEximMainlog(hostInfo platform.Info, stat func(string) (os.FileInfo, error)) bool {
	if hostInfo.IsCPanel() {
		return true
	}
	if stat == nil {
		stat = os.Stat
	}
	if _, err := stat(eximMainlogPath); err != nil {
		return !os.IsNotExist(err)
	}
	return true
}

func (d *Daemon) retryLogWatcherNamed(spec logWatchSpec) {
	if spec.optional {
		csmlog.Info("optional log not found, will retry every 60s", "path", spec.path)
	} else {
		csmlog.Warn("log not found, will retry every 60s", "path", spec.path)
	}
	d.retryLogWatcherCandidates([]string{spec.path}, spec)
}

// enqueueWebUIFinding queues a Web UI finding without blocking the request
// that raised it.
func (d *Daemon) enqueueWebUIFinding(f alert.Finding) {
	if !alert.TryEnqueue(d.alertCh, f) {
		atomic.AddInt64(&d.droppedAlerts, 1)
	}
}

func (d *Daemon) startWebUI() {
	if !d.cfg.WebUI.Enabled {
		if d.cfg.MCP.Enabled {
			csmlog.Error("mcp endpoint not served: it needs webui.enabled: true")
		}
		return
	}
	srv, err := webui.New(d.cfg, d.store)
	if err != nil {
		csmlog.Error("webui init error", "err", err)
		return
	}

	// Set version and signature count for status API
	srv.SetVersion(d.version)
	if scanner := signatures.Global(); scanner != nil {
		srv.SetSigCount(scanner.RuleCount())
	}

	// A control socket reload may already have published the databases.
	d.geoipMu.Lock()
	d.webServer = srv
	srv.SetGeoIPDB(d.geoipDB)
	d.geoipMu.Unlock()
	srv.SetMFA(d.webMFA)
	srv.SetFindingSink(d.enqueueWebUIFinding)
	srv.SetHealthProvider(d)
	srv.SetMailStats(d.mailStats)
	srv.SetRspamdSource(d.rspamdStatsStatus)
	srv.SetFindingBus(d.findingBus)
	if d.scanJobs != nil {
		srv.SetScanJobs(d.scanJobs)
	}
	srv.SetIncidentCorrelator(IncidentCorrelator())
	// Push web-UI verified_bots edits into the live registry + verifier so they
	// take effect without a restart, the same path SIGHUP uses.
	srv.SetVerifiedBotsReloader(func() error { d.reconcileVerifiedBots(); return nil })
	srv.SetSettingsSaveHook(d.refreshHTTPRewrite)
	// A settings save publishes the edited config itself; apply it the way a
	// SIGHUP reload does so thresholds, whitelists and the forward guard
	// change without a restart.
	srv.SetConfigAppliedHook(d.applySavedConfig)
	srv.SetHealthInfo(d.FanotifyActive, d.LogWatcherCount)
	srv.SetMailboxSuspensions(mailboxSuspensionsAPI{})
	if d.fwEngine != nil {
		srv.SetIPBlocker(d.fwEngine)
	}
	if d.cfg.MCP.Enabled {
		d.attachMCP(srv)
	}
	d.mfaWebServer.Store(srv)
	d.wg.Add(1)
	obs.Go("webui", func() {
		defer d.wg.Done()
		if err := srv.Start(); err != nil {
			csmlog.Error("webui server error", "err", err)
		}
	})
}

// attachMCP serves the read-only MCP endpoint at /mcp on the Web UI
// listener, reading through that server's read-only dispatcher.
func (d *Daemon) attachMCP(web *webui.Server) {
	info := platform.Detect()
	startCfg := d.cfg
	srv := mcp.New(mcp.Options{
		Dispatcher: web.ReadOnly(),
		Version:    d.version,
		Hostname:   d.cfg.Hostname,
		Platform:   mcp.PlatformFacts(info),
		ConfigSummary: func() map[string]any {
			cfg := config.Active()
			if cfg == nil {
				cfg = startCfg
			}
			return mcp.ConfigSummary(cfg, info)
		},
	})
	web.SetMCP(srv)
	csmlog.Info("mcp endpoint enabled", "path", "/mcp", "tools", len(srv.Tools()))
}

func (d *Daemon) startPAMListener() {
	pl, err := NewPAMListener(d.cfg, d.alertCh)
	if err != nil {
		csmlog.Warn("PAM listener not available", "err", err)
		d.MarkWatcher("pamlistener", false)
		return
	}
	d.pamListener = pl
	d.MarkWatcher("pamlistener", true)
	d.RegisterUpstreamProbe("pamlistener", pl.UpstreamResult)
	d.wg.Add(1)
	obs.Go("pam-listener", func() {
		defer d.wg.Done()
		pl.Run(d.stopCh)
	})
	csmlog.Info("PAM listener active", "socket", pamSocketPath)
}

func (d *Daemon) startControlListener() {
	cl, err := NewControlListener(d)
	if err != nil {
		// The daemon can still function without the socket — periodic
		// scans and webui keep running — but the CLI will hard-error
		// because the socket is the expected path. Log loudly.
		csmlog.Error("control listener not available", "err", err)
		return
	}
	cl.scanJobs = d.scanJobs
	d.controlListener = cl
	d.wg.Add(1)
	obs.Go("control-listener", func() {
		defer d.wg.Done()
		cl.Run(d.stopCh)
	})
	csmlog.Info("control listener active", "socket", controlSocketPath)
}

func (d *Daemon) startFileMonitor() {
	fm, err := NewFileMonitor(d.cfg, d.alertCh) //nolint:staticcheck // The Linux constructor is fallible; the non-Linux stub always returns an error.
	if err != nil {                             //nolint:staticcheck // The Linux constructor can also succeed.
		csmlog.Warn("fanotify not available, falling back to periodic deep scan", "err", err)
		d.MarkWatcher("fanotify", false)
		return
	}
	fm.registerMetrics()
	d.setFileMonitor(fm)
	// The placement backend feeds the analyzer queue. Joining it before Run
	// means a stop during the backend's load cannot close that queue first.
	d.startPlacementMonitor(fm)
	d.wg.Add(1)
	obs.Go("fanotify", func() {
		defer d.wg.Done()
		fm.Run(d.stopCh)
	})
	csmlog.Info("fanotify file monitor active", "roots", fm.WatchScopeSummary())
	d.MarkWatcher("fanotify", true)
}

func (d *Daemon) startSpoolWatcher() {
	if !d.cfg.EmailAV.Enabled {
		return
	}

	// Create ClamAV scanner. The socket path belongs to whoever packaged
	// clamd, so a setting naming the wrong one falls back to a location that
	// is actually answering: mail that is silently never scanned looks exactly
	// like mail that came back clean.
	clamScanner := emailav.NewDiscoveringClamdScanner(d.cfg.EmailAV.ClamdSocket, func() string {
		socket := config.FindClamdSocket(d.cfg.EmailAV.ClamdSocket)
		if socket != "" && socket != d.cfg.EmailAV.ClamdSocket {
			csmlog.Warn("email av: configured clamd socket is not answering; using a discovered one",
				"configured", d.cfg.EmailAV.ClamdSocket, "using", socket)
		}
		return socket
	})

	// YARA-X scanner over whichever backend initYaraBackend installs.
	// The worker backend can come online after startup through the boot-retry
	// path, so resolve yara.Active() lazily instead of capturing a nil backend
	// forever while email AV is being wired.
	yaraScanner := emailav.NewActiveYaraXScanner()

	// Create orchestrator with both engines
	scanners := []emailav.Scanner{clamScanner, yaraScanner}
	orch := emailav.NewOrchestrator(scanners, d.cfg.EmailAV.ScanTimeoutDuration())
	d.registerQueueSource("email_av", orch)

	// Create quarantine
	quar := emailav.NewQuarantine("/opt/csm/quarantine/email")
	d.emailQuarantine = quar
	d.emailClamd = clamScanner

	// Create and start spool watcher
	sw, err := NewSpoolWatcher(d.cfg, d.alertCh, orch, quar, d.mailStats.RecordQuarantine, d.spoolExtractor(), &d.parseFindings) //nolint:staticcheck // The Linux constructor is fallible; the non-Linux stub always returns an error.
	if err != nil {                                                                                                              //nolint:staticcheck // The Linux constructor can also succeed.
		fmt.Fprintf(os.Stderr, "[%s] Email AV spool watcher not available: %v\n", ts(), err)
		d.MarkWatcher("email_av_spool", false)
		return
	}
	d.setSpoolWatcher(sw)
	d.MarkWatcher("email_av_spool", true)

	d.wg.Add(1)
	obs.Go("spool-watcher", func() {
		defer d.wg.Done()
		d.runSpoolWatcherLoop(sw, orch, quar)
	})

	// Start quarantine cleanup goroutine
	d.wg.Add(1)
	obs.Go("email-quarantine-cleanup", d.emailQuarantineCleanup)

	fmt.Fprintf(os.Stderr, "[%s] Email AV spool watcher active\n", ts())
}

// superviseWatcherRun runs run() to completion. If daemonStop closes while
// run() is still blocked, stop() is invoked so run() can return. The helper
// goroutine is reaped when run() returns on its own. This guarantees the live
// watcher instance is stopped on shutdown even after a crash-restart swapped a
// fresh instance in, which the external shutdown path (it only stops the
// instance registered via setSpoolWatcher) can miss, hanging wg.Wait forever.
func superviseWatcherRun(daemonStop <-chan struct{}, run, stop func()) {
	done := make(chan struct{})
	helperDone := make(chan struct{})
	go func() {
		defer close(helperDone)
		select {
		case <-daemonStop:
			stop()
		case <-done:
		}
	}()
	run()
	close(done)
	<-helperDone
}

type spoolWatcherRuntime interface {
	Run()
	Stop()
}

func (d *Daemon) runSpoolWatcherLoop(sw *SpoolWatcher, orch *emailav.Orchestrator, quar *emailav.Quarantine) {
	d.runSpoolWatcherLoopWithFactory(sw, 2*time.Second, func() (spoolWatcherRuntime, error) {
		next, err := NewSpoolWatcher(d.cfg, d.alertCh, orch, quar, d.mailStats.RecordQuarantine, d.spoolExtractor(), &d.parseFindings) //nolint:staticcheck // The Linux constructor is fallible; the non-Linux stub always returns an error.
		if err != nil {                                                                                                                //nolint:staticcheck // The Linux constructor can also succeed.
			return nil, err
		}
		d.setSpoolWatcher(next)
		return next, nil
	})
}

func (d *Daemon) runSpoolWatcherLoopWithFactory(current spoolWatcherRuntime, restartDelay time.Duration, newWatcher func() (spoolWatcherRuntime, error)) {
	for {
		superviseWatcherRun(d.stopCh, current.Run, current.Stop)

		select {
		case <-d.stopCh:
			return
		default:
		}

		fmt.Fprintf(os.Stderr, "[%s] Email AV spool watcher stopped unexpectedly; restarting in %s\n", ts(), restartDelay)
		for {
			select {
			case <-d.stopCh:
				return
			case <-time.After(restartDelay):
			}

			next, err := newWatcher()
			if err != nil {
				fmt.Fprintf(os.Stderr, "[%s] Email AV spool watcher restart failed: %v\n", ts(), err)
				continue
			}
			current = next
			break
		}
	}
}

func (d *Daemon) setSpoolWatcher(sw *SpoolWatcher) {
	sw.daemonStop = d.stopCh
	sw.setCrashSamples(d.keptCrashSamples())
	d.spoolWatcherMu.Lock()
	if d.spoolWatcher != nil {
		sw.inheritQueueHealth(d.spoolWatcher)
		sw.inheritStrikes(d.spoolWatcher)
	}
	d.spoolWatcher = sw
	d.spoolWatcherMu.Unlock()
	d.syncEmailAVWebState()
}

func (d *Daemon) getSpoolWatcher() *SpoolWatcher {
	d.spoolWatcherMu.Lock()
	defer d.spoolWatcherMu.Unlock()
	return d.spoolWatcher
}

// startForwarderWatcher starts the inotify watcher for /etc/valiases/.
func (d *Daemon) startForwarderWatcher() {
	live := liveConfigFn(d.cfg)
	known := func() []string { return live().EmailProtection.KnownForwarders }
	fw, err := NewForwarderWatcher(d.alertCh, known) //nolint:staticcheck // The Linux constructor is fallible; the non-Linux stub always returns an error.
	if err != nil {                                  //nolint:staticcheck // The Linux constructor can also succeed.
		fmt.Fprintf(os.Stderr, "[%s] Warning: forwarder watcher not started: %v\n", ts(), err)
		d.MarkWatcher("forwarder", false)
		return
	}
	d.forwarderWatcher = fw
	d.registerQueueSource("forwarder", fw)
	d.wg.Add(1)
	obs.Go("forwarder-watcher", func() {
		defer d.wg.Done()
		fw.Run(d.stopCh)
	})
	csmlog.Info("watching log (inotify forwarder watcher)", "path", "/etc/valiases/")
	d.MarkWatcher("forwarder", true)
}

func (d *Daemon) syncEmailAVWebState() {
	if d.webServer == nil || d.emailQuarantine == nil {
		return
	}
	d.webServer.SetEmailQuarantine(d.emailQuarantine)
	d.webServer.SetEmailClamd(d.emailClamd)
	if sw := d.getSpoolWatcher(); sw != nil {
		if sw.PermissionMode() {
			d.webServer.SetEmailAVWatcherMode("permission")
		} else {
			d.webServer.SetEmailAVWatcherMode("notification")
		}
	}
}

// emailQuarantineCleanup periodically removes expired quarantined email messages.
func (d *Daemon) emailQuarantineCleanup() {
	defer d.wg.Done()

	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()

	for {
		select {
		case <-d.stopCh:
			return
		case <-ticker.C:
			if d.emailQuarantine != nil {
				cleaned, err := d.emailQuarantine.CleanExpired(30 * 24 * time.Hour)
				if err != nil {
					fmt.Fprintf(os.Stderr, "[%s] Email quarantine cleanup error: %v\n", ts(), err)
				} else if cleaned > 0 {
					fmt.Fprintf(os.Stderr, "[%s] Email quarantine cleanup: removed %d expired messages\n", ts(), cleaned)
				}
			}
		}
	}
}

func (d *Daemon) stopChallengeServer() {
	if d.challengeServer != nil {
		d.challengeServer.Shutdown()
	}
	// The firewall outlives the daemon. Leave the gate in place until
	// the next successful startup replaces the rules that open this port.
}

func (d *Daemon) startChallengeServer() {
	if d.challengeServer != nil {
		return
	}

	// Challenge suppression must fail open until the listener is known to be
	// available. This also clears stale package wiring in repeated daemon
	// construction paths used by tests and embedding callers.
	checks.SetChallengeIPList(nil)
	alert.ChallengedIPFunc = nil

	if !d.cfg.Challenge.Enabled {
		return
	}

	if d.fwEngine == nil {
		fmt.Fprintf(os.Stderr, "[%s] Challenge server requires firewall to be enabled (for escalation). Skipping.\n", ts())
		return
	}

	d.ipList = challenge.NewIPList(challenge.DefaultMapPath)
	if db := store.Global(); db != nil {
		if err := d.ipList.SetPassStore(db); err != nil {
			csmlog.Warn("challenge passes from before this start are unknown", "err", err)
		}
	}
	if platform.Detect().WebServer == platform.WSNginx {
		d.ipList.SetNginxMap(challenge.DefaultNginxMapPath, d.reloadChallengeNginxMap)
	}
	if err := d.attachChallengePortGate(); err != nil {
		d.ipList = nil
		csmlog.Error("challenge port-gate install failed; challenge server not started and challenge routing disabled", "err", err)
		return
	}
	d.ipList.SetPortGate(d.challengeGate)
	srv := challenge.New(d.cfg, d.ipList)
	listener, err := srv.Listen()
	if err != nil {
		// The gate stays: the firewall accepts the port, and another program
		// may be the one holding it.
		d.ipList = nil
		csmlog.Error("challenge server unavailable; challenge routing disabled", "err", err)
		return
	}
	checks.SetChallengeIPList(d.ipList)
	alert.ChallengedIPFunc = d.ipList.ContainsLocal
	d.challengeServer = srv
	d.wg.Add(1)
	obs.Go("challenge-server", func() {
		defer d.wg.Done()
		csmlog.Info("challenge server active", "addr", srv.Addr())
		if err := srv.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			csmlog.Error("challenge server error", "err", err)
		}
	})
}

// newChallengePortGate is replaced by tests.
var newChallengePortGate = challenge.NewPortGate

// attachChallengePortGate installs the nftables port-gate for the
// challenge listener when the operator opts in. The gate is silently
// absent when the listener is loopback-only (no off-host traffic can
// reach it anyway) or on non-Linux builds. It runs once, before the main
// firewall is built, which opens the port only behind the gate. A public
// listener must not start after an error.
func (d *Daemon) attachChallengePortGate() error {
	d.challengeGateOnce.Do(func() { d.challengeGateErr = d.installChallengePortGate() })
	return d.challengeGateErr
}

func (d *Daemon) installChallengePortGate() error {
	if !d.cfg.Challenge.Enabled || !d.cfg.Challenge.PortGate.Enabled {
		return nil
	}
	gate, err := newChallengePortGate(challenge.PortGateConfig{
		ListenAddr: d.cfg.Challenge.ListenAddr,
		ListenPort: d.cfg.Challenge.ListenPort,
		InfraCIDRs: d.cfg.InfraIPs,
	})
	if err != nil {
		return err
	}
	if gate == nil {
		csmlog.Info("challenge port-gate skipped (local listener or non-Linux build)",
			"listen_addr", d.cfg.Challenge.ListenAddr)
		return nil
	}
	d.challengeGate = gate
	d.challengeGatePort = d.cfg.Challenge.ListenPort
	csmlog.Info("challenge port-gate active", "port", d.cfg.Challenge.ListenPort)
	return nil
}

func (d *Daemon) reloadChallengeNginxMap() error {
	// #nosec G204 -- static binary and arguments; no operator input is passed.
	out, err := exec.Command("nginx", "-s", "reload").CombinedOutput()
	if err != nil {
		return fmt.Errorf("nginx -s reload: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (d *Daemon) challengeEscalator() {
	defer d.wg.Done()

	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-d.stopCh:
			return
		case <-ticker.C:
			// Re-read the block expiry each tick so a SIGHUP that
			// changes auto_response.block_expiry takes effect on the
			// next escalation without requiring a restart.
			expiry := parseBlockExpiry(d.currentCfg().AutoResponse.BlockExpiry)

			if d.challengeServer != nil {
				d.challengeServer.CleanExpired()
			}

			d.escalateExpiredChallenges(expiry)
		}
	}
}

// escalateExpiredChallenges hard-blocks every challenge-list entry whose
// window lapsed. Blocks route through the checks.ApplyBlock chokepoint so
// escalations leave the same evidence trail as scan auto-blocks (threat-DB
// row, tracker entry, digest visibility, permblock counting) instead of
// only a stderr line.
func (d *Daemon) escalateExpiredChallenges(expiry time.Duration) {
	if d.ipList == nil {
		return
	}
	expired := d.ipList.ExpiredEntries()
	if len(expired) == 0 {
		return
	}
	var recorded []alert.Finding
	for _, e := range expired {
		req := checks.ApplyBlockRequest{
			IP:           e.IP,
			EngineReason: fmt.Sprintf("CSM challenge-timeout: %s", truncateStr(e.Reason, 100)),
			Reason:       challengeTimeoutReasonPrefix + truncateStr(e.Reason, 100),
			TTL:          expiry,
			Source:       checks.BlockSourceChallenge,
			FindingID:    e.FindingID,
			Root:         e.Root,
			Entry:        admission.EntryChallengeTimeout,
			Check:        e.Check,
		}
		// The timeout answers the refusal that left its challenge rootless.
		if e.RootErr != nil {
			req.RootFinding, req.RootErr = alert.Finding{Check: e.Check}, e.RootErr
		}
		res, err := checks.ApplyBlock(d.currentCfg(), req)
		recorded = append(recorded, res.Findings...)
		var pending firewall.PendingAudit
		if err = pending.Settle(err); err != nil {
			// Own-interface / infra IPs are never blockable, a host
			// without a firewall engine cannot escalate, and an operator
			// may have turned automatic blocking off; all are expected
			// no-ops, not failures worth logging.
			if !isExpectedEscalationRefusal(err) {
				fmt.Fprintf(os.Stderr, "[%s] challenge-escalate: error blocking %s: %v\n", ts(), e.IP, err)
			}
			continue
		}
		checks.ObserveChallengeEscalated(res.Outcome)
		fmt.Fprintf(os.Stderr, "[%s] %s%s\n", ts(), challengeEscalateLogLine(e.IP, res.Outcome), auditSuffix(pending, firewall.ErrActionAuditPending.Error()))
	}
	d.recordAppliedBlocks(recorded)
}

// isExpectedEscalationRefusal reports a challenge escalation that could not
// block for an expected reason, including one left to admission.
func isExpectedEscalationRefusal(err error) bool {
	return isProtectedIPRefusal(err) || errors.Is(err, checks.ErrNoIPBlocker) || errors.Is(err, checks.ErrAutoBlockDisabled) ||
		errors.Is(err, checks.ErrBlockTakenByAdmission)
}

// markAppliedBlocks sets the attack database's blocked marker for each
// address a Critical auto_block finding names: a block that applied. A
// dry-run "would be blocked" Warning never marks an address blocked
// (only verified full-address blocks call MarkBlocked).
func markAppliedBlocks(findings []alert.Finding) {
	adb := attackdb.Global()
	if adb == nil {
		return
	}
	for _, f := range findings {
		if f.Check != "auto_block" || f.Severity != alert.Critical {
			continue
		}
		if ip := checks.ExtractIPFromFinding(f); ip != "" {
			adb.MarkBlocked(ip)
		}
	}
}

// recordAppliedBlocks routes chokepoint findings from async block sources
// (challenge escalation, central intel, incident spray) through the same
// bookkeeping dispatchBatch gives scan blocks: block digest, attack-DB
// blocked marker, finding history, and alert dispatch, which applies the
// standard suppression rules. Deduplication happens before the fanout so every
// sink sees the same single copy, and a failure in one sink does not skip the
// sinks that follow it.
func (d *Daemon) recordAppliedBlocks(findings []alert.Finding) {
	alert.FillTimestamps(findings, time.Now())
	findings = alert.Deduplicate(findings)
	if len(findings) == 0 {
		return
	}
	d.observeBlocks(findings)
	markAppliedBlocks(findings)
	if d.store != nil {
		d.store.AppendHistory(findings)
	}
	alertable := findings
	if d.store != nil {
		alertable = filterUnsuppressedFindings(d.store, findings, d.store.LoadSuppressions())
	}
	if err := alert.DispatchWithEnforcement(d.currentCfg(), alertable, findings, findings); err != nil {
		fmt.Fprintf(os.Stderr, "[%s] Applied-block alert dispatch error: %v\n", ts(), err)
	}
}

// applyIncidentBlock is the incident correlator's firewall hand-off for
// incident and spray blocks, routed through the chokepoint so they leave
// evidence and reach the digest. root and entry are the attesting
// observation's admission evidence and the path that decided the block.
func (d *Daemon) applyIncidentBlock(ip, reason string, timeout time.Duration, findingID string, root incident.PreparedRoot, entry admission.Entry) (bool, error) {
	res, err := checks.ApplyBlock(d.currentCfg(), checks.ApplyBlockRequest{
		IP:               ip,
		EngineReason:     reason,
		Reason:           reason,
		TTL:              timeout,
		Source:           checks.BlockSourceIncident,
		FindingID:        findingID,
		Root:             root.Evidence,
		Entry:            entry,
		RootFinding:      root.Finding,
		RootErr:          root.Err,
		OnCustomerExpiry: root.OnCustomerExpiry,
	})
	d.recordAppliedBlocks(res.Findings)
	if errors.Is(err, checks.ErrBlockNetworkUnavailable) {
		return false, nil
	}
	// Evidence that rules the address out settles the request: the correlator
	// latches it once instead of having it refused on every merge.
	if errors.Is(err, checks.ErrBlockRefusedOnEvidence) {
		return true, nil
	}
	live := res.Outcome == firewall.BlockOutcomeLive && (err == nil || errors.Is(err, firewall.ErrActionAuditPending))
	return live, err
}

// challengeEscalateLogLine renders the stderr line for one challenge-timeout
// escalation. Only a live block claims "hard-blocked"; a no-op (the IP was
// already hard-blocked, e.g. a confirmed-threat finding blocked it while it sat
// on the challenge list) or a verdict downgrade must not, so incident review is
// not misled by a block that never landed.
func challengeEscalateLogLine(ip string, outcome firewall.BlockOutcome) string {
	switch outcome {
	case firewall.BlockOutcomeLive:
		return fmt.Sprintf("CHALLENGE-ESCALATE: %s timed out, hard-blocked", ip)
	case firewall.BlockOutcomeDryRun:
		return fmt.Sprintf("CHALLENGE-ESCALATE [dry-run]: %s timed out, would be hard-blocked", ip)
	default:
		return fmt.Sprintf("challenge-escalate: %s timed out, no new block (outcome: %s)", ip, outcome)
	}
}

func parseBlockExpiry(s string) time.Duration {
	if s == "" {
		return 24 * time.Hour
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 24 * time.Hour
	}
	return d
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

// initGeoIP publishes the first handle and reports whether this call
// installed it. Never wait for a worker with the publication lock held.
func (d *Daemon) initGeoIP() (*geoip.DB, bool) {
	select {
	case <-d.stopCh:
		return nil, false
	default:
	}
	d.geoipMu.Lock()
	db := d.geoipDB
	d.geoipMu.Unlock()
	if db != nil {
		return db, false
	}
	dbDir := filepath.Join(d.cfg.StatePath, "geoip")
	db = geoip.OpenFresh(d.geoipReader, dbDir, d.cfg.GeoIP.Editions...)
	if db == nil {
		return nil, false
	}
	d.geoipMu.Lock()
	defer d.geoipMu.Unlock()
	select {
	case <-d.stopCh:
		db.Close()
		return nil, false
	default:
	}
	if d.geoipDB != nil {
		db.Close()
		return d.geoipDB, false
	}
	d.geoipDB = db
	setGeoIPDB(db)
	if d.webServer != nil {
		d.webServer.SetGeoIPDB(db)
	}
	return db, true
}

// A concurrent first open may have started before this update. Reload
// the winning handle so it includes the files just installed.
func (d *Daemon) publishGeoIP() {
	db, fresh := d.initGeoIP()
	if db == nil {
		return
	}
	if fresh {
		fmt.Fprintf(os.Stderr, "[%s] GeoIP databases loaded for the first time\n", ts())
	} else if err := db.Reload(); err != nil {
		fmt.Fprintf(os.Stderr, "[%s] GeoIP reload error: %v\n", ts(), err)
	} else {
		fmt.Fprintf(os.Stderr, "[%s] GeoIP databases reloaded\n", ts())
	}
}

// geoipUpdater periodically downloads updated GeoLite2 databases.
func (d *Daemon) geoipUpdater() {
	defer d.wg.Done()

	// Skip if no credentials configured
	if d.cfg.GeoIP.AccountID == "" || d.cfg.GeoIP.LicenseKey == "" {
		return
	}

	// Skip if auto_update is explicitly false
	if d.cfg.GeoIP.AutoUpdate != nil && !*d.cfg.GeoIP.AutoUpdate {
		return
	}

	interval := 24 * time.Hour
	if d.cfg.GeoIP.UpdateInterval != "" {
		if parsed, err := time.ParseDuration(d.cfg.GeoIP.UpdateInterval); err == nil && parsed >= time.Hour {
			interval = parsed
		}
	}

	// Wait 5 minutes before first update attempt (let the daemon stabilize)
	select {
	case <-d.stopCh:
		return
	case <-time.After(5 * time.Minute):
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		d.doGeoIPUpdate()

		select {
		case <-d.stopCh:
			return
		case <-ticker.C:
		}
	}
}

func (d *Daemon) doGeoIPUpdate() {
	cfg := d.countryListConfig()
	lists := managesCountryLists(cfg)
	editions := d.cfg.GeoIP.Editions
	if lists {
		editions = geoip.WithCountryEdition(editions)
	}
	ctx, cancel := d.stopContext()
	defer cancel()
	results := geoip.Update(
		ctx,
		d.geoipReader,
		filepath.Join(d.cfg.StatePath, "geoip"),
		d.cfg.GeoIP.AccountID,
		d.cfg.GeoIP.LicenseKey,
		editions,
	)
	if results == nil || ctx.Err() != nil {
		return
	}

	anyUpdated := false
	for _, r := range results {
		switch r.Status {
		case "updated":
			fmt.Fprintf(os.Stderr, "[%s] GeoIP auto-update: %s updated\n", ts(), r.Edition)
			anyUpdated = true
		case "up_to_date":
			// silent
		case "error":
			fmt.Fprintf(os.Stderr, "[%s] GeoIP auto-update: %s error: %v\n", ts(), r.Edition, r.Err)
		}
	}

	if anyUpdated {
		d.publishGeoIP()
	}
	if lists {
		d.updateCountryLists(d.countryListConfig(), editions)
	}
}

func (d *Daemon) autoResponseDryRunEnabled() bool {
	return d.activeOrStartupCfg().AutoResponseDryRunEnabled()
}

func (d *Daemon) askVerdictCallback(ctx context.Context, ip, reason string) (string, string, string, error) {
	cfg := d.activeOrStartupCfg()
	if cfg == nil || !cfg.AutoResponse.VerdictCallback.Enabled {
		return "", "", "", nil
	}
	resp, err := newVerdictClient(cfg).Ask(ctx, verdict.Request{
		IP:       ip,
		Reason:   reason,
		Severity: "auto",
		Source:   "auto_response",
	})
	if err != nil {
		return "", "", "", err
	}
	return resp.Verdict, resp.TenantID, resp.Note, nil
}

func dynDNSUnresolvableFinding(host string) alert.Finding {
	return alert.Finding{
		Check:     "infra_ips_unresolvable",
		Severity:  alert.Warning,
		Message:   fmt.Sprintf("dynamic firewall host %s has not resolved within grace period", host),
		Details:   "Verify DNS for the host or remove it from infra_ips or firewall.dyndns_hosts. While unresolvable, the previous resolved IP remains protected and a rotated IP will not be protected.",
		Timestamp: time.Now(),
	}
}

// cloudflareRefreshLoop fetches Cloudflare IPs and updates the firewall sets periodically.
func (d *Daemon) cloudflareRefreshLoop() {
	defer d.wg.Done()

	interval := time.Duration(min(d.cfg.Cloudflare.RefreshHours, config.MaxCloudflareRefreshHours)) * time.Hour

	// Every fetch is cancelled by shutdown. Without this the startup fetch runs
	// before the select below is ever reached, so a host that cannot reach
	// cloudflare.com holds shutdown for the HTTP timeout.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-d.stopCh:
			cancel()
		case <-ctx.Done():
		}
	}()

	// Fetch immediately on startup
	d.refreshCloudflareIPs(ctx)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-d.stopCh:
			return
		case <-ticker.C:
			d.refreshCloudflareIPs(ctx)
		}
	}
}

// fetchCloudflareIPs downloads the current Cloudflare ranges. Var so tests
// can feed the refresh an unusable result.
var fetchCloudflareIPs = firewall.FetchCloudflareIPs

func (d *Daemon) refreshCloudflareIPs(ctx context.Context) {
	ipv4, ipv6, err := fetchCloudflareIPs(ctx)
	if err != nil {
		csmlog.Error("cloudflare IP fetch error", "err", err)
	}
	fresh := len(ipv4) > 0 || len(ipv6) > 0
	cached4, cached6 := firewall.LoadCFState(d.cfg.StatePath)
	if len(ipv4) == 0 {
		ipv4 = cached4
	}
	if len(ipv6) == 0 {
		ipv6 = cached6
	}
	if len(ipv4) == 0 && len(ipv6) == 0 {
		csmlog.Error("cloudflare IP refresh has no fetched or cached ranges")
		return
	}

	// Restore the local auto-block guard even when nftables is unavailable.
	// Otherwise the daemon's first refresh failure leaves cached edges
	// blockable until the network recovers.
	allCF := make([]string, 0, len(ipv4)+len(ipv6))
	allCF = append(allCF, ipv4...)
	allCF = append(allCF, ipv6...)
	checks.SetCloudflareNets(allCF)

	if d.fwEngine != nil {
		if err := d.fwEngine.UpdateCloudflareSet(ipv4, ipv6); err != nil {
			fmt.Fprintf(os.Stderr, "[%s] Cloudflare set update error: %v\n", ts(), err)
			return
		}
	}

	if fresh {
		if err := firewall.SaveCFState(d.cfg.StatePath, ipv4, ipv6, time.Now()); err != nil {
			csmlog.Error("cloudflare state save error", "err", err)
		}
	}
}

// signatureUpdater periodically downloads new rules and reloads scanners.
func (d *Daemon) signatureUpdater() {
	defer d.wg.Done()

	yamlEnabled := d.cfg.Signatures.UpdateURL != ""
	forgeEnabled := d.cfg.Signatures.YaraForge.Enabled && yara.Available()

	if !yamlEnabled && !forgeEnabled {
		return
	}

	select {
	case <-d.stopCh:
		return
	case <-time.After(5 * time.Minute):
	}

	yamlInterval := 24 * time.Hour
	if d.cfg.Signatures.UpdateInterval != "" {
		if parsed, err := time.ParseDuration(d.cfg.Signatures.UpdateInterval); err == nil && parsed >= time.Hour {
			yamlInterval = parsed
		}
	}
	forgeInterval := 168 * time.Hour
	if d.cfg.Signatures.YaraForge.UpdateInterval != "" {
		if parsed, err := time.ParseDuration(d.cfg.Signatures.YaraForge.UpdateInterval); err == nil && parsed >= time.Hour {
			forgeInterval = parsed
		}
	}

	var jobs []periodicJob
	if yamlEnabled {
		jobs = append(jobs, periodicJob{yamlInterval, d.doSignatureUpdate})
	}
	if forgeEnabled {
		jobs = append(jobs, periodicJob{forgeInterval, d.doForgeUpdate})
	}
	runPeriodic(d.stopCh, jobs)
}

type periodicJob struct {
	every time.Duration
	run   func()
}

// runPeriodic runs every job at once and then each on its own interval,
// measured from its last start, until stop closes.
func runPeriodic(stop <-chan struct{}, jobs []periodicJob) {
	due := make([]time.Time, len(jobs))
	for {
		var next time.Time
		for i, job := range jobs {
			if now := time.Now(); !now.Before(due[i]) {
				due[i] = now.Add(job.every)
				job.run()
			}
			if next.IsZero() || due[i].Before(next) {
				next = due[i]
			}
		}
		select {
		case <-stop:
			return
		case <-time.After(time.Until(next)):
		}
	}
}

func (d *Daemon) doSignatureUpdate() {
	count, err := signatures.Update(d.cfg.Signatures.RulesDir, d.cfg.Signatures.UpdateURL, d.cfg.Signatures.SigningKey, signatures.UpdateOptions{
		AllowRuleCountDecrease: d.cfg.Signatures.AllowRuleCountDecrease,
	})
	if err != nil {
		d.reportSignatureUpdateError(err)
		return
	}
	fmt.Fprintf(os.Stderr, "[%s] Signature auto-update: %d rules downloaded\n", ts(), count)
	d.reloadSignatures()
}

func (d *Daemon) reportSignatureUpdateError(err error) {
	fmt.Fprintf(os.Stderr, "[%s] Signature auto-update failed: %v\n", ts(), err)
	if errors.Is(err, signatures.ErrUpdateRollback) {
		d.emitReloadFinding(alert.Critical, "signature_update_rollback",
			fmt.Sprintf("Signed rule update refused by rollback protection: %v", err))
	}
}

// forgeRollbackNeeded reports whether a freshly installed Forge ruleset has to
// be undone, given the scanner's rule total after reload and the number of
// rules the new archive carries. A total that cannot even account for the new
// archive means it did not compile in.
//
// The pre-reload total is deliberately not consulted. It includes the Forge
// rules being replaced, so an upstream release carrying fewer rules than the
// installed one reads as a conflict, and the recovery action then deletes the
// entire Forge file -- discarding thousands of working rules over a decrease of
// a few dozen.
func forgeRollbackNeeded(newCount, forgeRuleCount int) bool {
	return newCount < forgeRuleCount
}

func (d *Daemon) doForgeUpdate() {
	// yara.Active() resolves to the in-process scanner or the worker
	// supervisor depending on signatures.yara_worker_enabled; both
	// satisfy the Reload/RuleCount calls this routine makes, so the
	// forge update path is backend-agnostic.
	yaraScanner := yara.Active()
	if yaraScanner == nil {
		// No YARA backend active (build without yara tag or no rules
		// dir). Skip Forge update - rules can't be loaded anyway.
		return
	}

	db := store.Global()
	currentVersion := ""
	if db != nil {
		currentVersion = db.GetMetaString("forge_version_" + d.cfg.Signatures.YaraForge.Tier)
	}

	// In worker mode the downloaded tier compiles in the compile unit, never
	// in this root process.
	compileCheck := yara.TestCompile
	if d.yaraSup != nil {
		compileCheck = d.yaraSup.TestCompile
	}
	previous, err := readForgeTiers(d.cfg.Signatures.RulesDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[%s] YARA Forge update skipped: %v\n", ts(), err)
		return
	}
	newVersion, count, err := signatures.ForgeUpdateFromURL(
		d.cfg.Signatures.RulesDir,
		d.cfg.Signatures.YaraForge.Tier,
		currentVersion,
		d.cfg.Signatures.SigningKey,
		d.cfg.Signatures.YaraForge.DownloadURL,
		d.cfg.Signatures.DisabledRules,
		compileCheck,
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[%s] YARA Forge update failed: %v\n", ts(), err)
		if errors.Is(err, signatures.ErrUpdateRollback) {
			d.emitReloadFinding(alert.Critical, "signature_update_rollback",
				fmt.Sprintf("YARA Forge release refused by rollback protection: %v", err))
		}
		return
	}
	if count == 0 {
		return
	}

	fmt.Fprintf(os.Stderr, "[%s] YARA Forge update: %d rules (version %s)\n", ts(), count, newVersion)

	forgeFile := filepath.Join(d.cfg.Signatures.RulesDir, fmt.Sprintf("yara-forge-%s.yar", d.cfg.Signatures.YaraForge.Tier))
	if !d.settleForgeInstall(yaraScanner, forgeFile, count, previous) {
		return // don't store version
	}

	if db != nil {
		_ = db.SetMetaString("forge_version_"+d.cfg.Signatures.YaraForge.Tier, newVersion)
	}
}

// forgeReloader is the slice of the YARA backend the Forge settle step uses.
type forgeReloader interface {
	Reload() error
	RuleCount() int
}

// readForgeTiers returns the content of every installed Forge tier by path, so
// a release that cannot load can be undone. A tier change removes the old
// tier's file, so all of them count.
func readForgeTiers(rulesDir string) (map[string][]byte, error) {
	paths, err := filepath.Glob(filepath.Join(rulesDir, "yara-forge-*.yar"))
	if err != nil {
		return nil, err
	}
	tiers := make(map[string][]byte, len(paths))
	for _, path := range paths {
		// #nosec G304 -- fixed name pattern in the operator's rules directory.
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("reading the installed Forge rules: %w", err)
		}
		tiers[path] = data
	}
	return tiers, nil
}

// settleForgeInstall reloads the merged rules directory after a Forge tier
// was written and decides whether the tier stays. It goes when the merged
// reload fails (the tier compiled alone but conflicts with the shipped
// rules) or when the loaded count collapses; either way the previous tiers
// are put back, the backend reloads, and a Critical finding says so. Without
// previous rules, or when those no longer load either, the tier is removed.
// Leaving a non-compiling tier on disk kept the live rules for now but made
// the next worker restart compile the same directory, fail, and run with
// zero rules until an operator deleted the file by hand. Returns true when
// the tier stays and its version may be recorded.
func (d *Daemon) settleForgeInstall(backend forgeReloader, forgeFile string, count int, previous map[string][]byte) bool {
	reason := ""
	if err := backend.Reload(); err != nil && retryableYaraCompile(err) {
		// The compile worker did not run, which says nothing about the
		// rules. Keep the tier for the next successful reload and leave the
		// version unrecorded so the next cycle installs it again.
		d.emitReloadFinding(alert.Critical, "yara_backend_unavailable", fmt.Sprintf(
			"YARA rules could not be reloaded after a Forge update: the compile worker failed (%v). %s stays installed and loads on the next successful reload; scanning continues on the current rules.",
			err, forgeFile))
		return false
	} else if err != nil {
		reason = fmt.Sprintf("the merged rules failed to compile (%v)", err)
	} else if newCount := backend.RuleCount(); forgeRollbackNeeded(newCount, count) {
		reason = fmt.Sprintf("%d rules downloaded but only %d loaded", count, newCount)
	} else {
		fmt.Fprintf(os.Stderr, "[%s] Reloaded %d YARA rules after Forge update\n", ts(), newCount)
		return true
	}
	outcome := d.rollBackForge(backend, forgeFile, previous)
	// Losing a ruleset this size is a coverage collapse, so it has to be
	// alertable rather than a line on stderr that the journal rotates away.
	d.emitReloadFinding(alert.Critical, "yara_forge_rollback", fmt.Sprintf(
		"YARA Forge update rolled back: %s, so %s.", reason, outcome))
	return false
}

// rollBackForge undoes a Forge install and says what is left. A restored tier
// stays only when it loads: one that does not would leave the next worker
// start without any rules.
func (d *Daemon) rollBackForge(backend forgeReloader, forgeFile string, previous map[string][]byte) string {
	_ = os.Remove(forgeFile)
	if len(previous) > 0 {
		var err error
		for path, data := range previous {
			if err = atomicio.AtomicWrite(path, 0o600, data); err != nil {
				break
			}
		}
		if err == nil {
			if err = backend.Reload(); err == nil || retryableYaraCompile(err) {
				return "the previous Forge rules were put back"
			}
		}
		fmt.Fprintf(os.Stderr, "[%s] YARA Forge rollback could not restore the previous rules: %v\n", ts(), err)
		for path := range previous {
			_ = os.Remove(path)
		}
	}
	if err := backend.Reload(); err != nil {
		fmt.Fprintf(os.Stderr, "[%s] YARA reload after Forge rollback error: %v\n", ts(), err)
	}
	return forgeFile + " was removed. Scanning continues on the remaining rules"
}

func (d *Daemon) reloadSignatures() {
	if scanner := signatures.Global(); scanner != nil {
		if err := scanner.Reload(); err != nil {
			fmt.Fprintf(os.Stderr, "[%s] YAML rule reload error: %v\n", ts(), err)
		} else {
			fmt.Fprintf(os.Stderr, "[%s] Reloaded %d YAML rules (version %d)\n", ts(), scanner.RuleCount(), scanner.Version())
			if d.webServer != nil {
				d.webServer.SetSigCount(scanner.RuleCount())
			}
		}
	}
	yaraRules, yaraActive := 0, false
	if yaraScanner := yara.Active(); yaraScanner != nil {
		if err := yaraScanner.Reload(); err != nil {
			fmt.Fprintf(os.Stderr, "[%s] YARA rule reload error: %v\n", ts(), err)
		} else {
			fmt.Fprintf(os.Stderr, "[%s] Reloaded %d YARA rule file(s)\n", ts(), yaraScanner.RuleCount())
			yaraActive = true
			yaraRules = yaraScanner.RuleCount()
		}
	}
	d.reportRealtimeRuleCoverage(yamlRuleCount(), yaraRules, yaraActive)
}

// The startup integrations are indirected so the observe-mode gate around them
// can be tested without a host to write to or a web server to reload.
var (
	ensureAuditdRules     = func() (bool, error) { return auditd.EnsureDeployed(deployAuditRules) }
	deployHostConfigs     = deployConfigs
	reconcileModSecReload = (*checks.ModSecReloadReconciler).Reconcile
	installManagedModSec  = (*checks.ModSecReloadReconciler).ReconcileManaged
)

// applyStartupIntegrations refreshes the host-side files CSM owns: the auditd
// rules, the WHM plugin, the ModSecurity section and the deploy script. None
// of them has a switch of its own, so observe mode is what turns them off.
//
// Self-healing the auditd rules matters because package upgrades sometimes
// ship a new csm binary without re-running auditd.Deploy() (postinstall hooks
// differ across apt/dnf and across operator deploy automation), which leaves
// new rules -- including detection layers like csm_af_alg_socket -- silently
// inactive on the upgraded host. Errors are non-fatal: if auditd is absent or
// augenrules fails, the rest of CSM still runs.
func (d *Daemon) applyStartupIntegrations() {
	if d.cfg.ObserveMode() {
		csmlog.Info("observe mode: skipping host integration deploy (auditd rules, WHM plugin, ModSecurity section, deploy script)")
		return
	}
	if redeployed, err := ensureAuditdRules(); err != nil {
		csmlog.Warn("auditd rules ensure failed", "err", err)
	} else if redeployed {
		csmlog.Info("auditd rules redeployed (drift from embedded constant)")
	}
	deployHostConfigs()
	if err := reconcileModSecReload(&d.modsecReload, d.cfg.ModSec.ReloadCommand); err != nil {
		csmlog.Warn("CSM ModSecurity rule activation could not be confirmed", "err", err)
	}
	// The web server's configuration test can take a minute, and systemd still
	// waits for the daemon here.
	d.wg.Add(1)
	obs.Go("modsec-rules", func() {
		defer d.wg.Done()
		if err := installManagedModSec(&d.modsecReload, platform.Detect(), d.cfg.ModSec.RulesFile); err != nil {
			csmlog.Warn("CSM ModSecurity rules could not be installed", "err", err)
		}
	})
}

// deployConfigs writes embedded config files to their system locations on startup.
// Ensures WHM plugin CGI and ModSec rules stay current after binary upgrades.
//
// Every file written here is a system integration point consumed by a
// different process (WHM, Apache, nginx); the permissions intentionally
// allow the right external reader. Gosec G301/G306 warnings on this
// function are suppressed inline with the specific integration target.
func deployConfigs() {
	// WHM plugin CGI - embedded in binary
	if _, err := os.Stat("/usr/local/cpanel"); err == nil {
		dst := "/usr/local/cpanel/whostmgr/docroot/cgi/addon_csm.cgi"
		// #nosec G306 -- WHM CGI endpoint; 0755 is required so cPanel's
		// webserver can execute it.
		if err := os.WriteFile(dst, embeddedWHMCGI, 0755); err == nil {
			csmlog.Info("WHM plugin CGI deployed", "path", dst)
		}
		// Write the AppConfig file, then register it with WHM.
		// Writing the file alone does NOT make the plugin appear in the
		// sidebar — WHM's AppConfig system maintains a registration
		// database that is updated via `register_appconfig`. Skipping
		// that step was a long-standing bug; the plugin file existed on
		// disk but never showed up in the menu.
		// #nosec G301 -- cPanel standard /var/cpanel/apps directory.
		_ = os.MkdirAll("/var/cpanel/apps", 0755)
		confPath := "/var/cpanel/apps/csm.conf"
		// #nosec G306 -- WHM AppConfig; read by cPanel tooling, 0644 is convention.
		if err := os.WriteFile(confPath, embeddedWHMConf, 0644); err != nil {
			csmlog.Error("WHM AppConfig write failed", "path", confPath, "err", err)
		} else if err := registerWHMPlugin(confPath); err != nil {
			// Non-fatal: the conf is on disk, register_appconfig failure is
			// logged so operators can fix it manually. Most common failure
			// is register_appconfig not being in PATH (old cPanel versions).
			csmlog.Warn("WHM plugin registration failed", "err", err)
		} else {
			csmlog.Info("WHM plugin registered with AppConfig")
		}
	}

	// The embedded rules, so a replaced binary brings its own.
	checks.DeployModSecUserConf([]string{
		"/etc/apache2/conf.d/modsec/modsec2.user.conf",
		"/usr/local/apache/conf/modsec2.user.conf",
	}, embeddedModSec)
}

// registerWHMPlugin runs cPanel's register_appconfig helper to add the CSM
// plugin to the WHM sidebar. WHM maintains a cached registration database
// separate from the /var/cpanel/apps/ conf files; without running this
// helper, the plugin file exists on disk but the menu never shows it.
//
// Idempotent: re-running against an already-registered plugin just updates
// the entry. Non-fatal on failure — deployment continues and the operator
// can rerun manually.
func registerWHMPlugin(confPath string) error {
	bin := "/usr/local/cpanel/bin/register_appconfig"
	if _, err := os.Stat(bin); err != nil {
		return fmt.Errorf("register_appconfig not found at %s: %w", bin, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// #nosec G204 -- bin is the fixed cPanel path validated by os.Stat above;
	// confPath was just written by deployConfigs from an embedded constant.
	cmd := exec.CommandContext(ctx, bin, confPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", bin, confPath, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// watchdogInterval keeps a safety margin under the interval systemd expects,
// and never pings faster than every ten seconds: a unit configured with a very
// short WatchdogSec would otherwise spend the daemon's time on keepalives.
func watchdogInterval(timeout time.Duration) time.Duration {
	interval := timeout / 2
	if interval < 10*time.Second {
		interval = 10 * time.Second
	}
	return interval
}

// watchdogNotifier sends systemd watchdog keepalives on its own ticker.
// Runs at half the WatchdogSec interval so there's always margin.
// Completely independent of scan goroutines — never blocks.
func (d *Daemon) watchdogNotifier() {
	defer d.wg.Done()

	timeout, configured := sdnotify.WatchdogTimeout()
	if !configured || !sdnotify.Enabled() {
		return // watchdog not configured, or nothing to notify
	}

	interval := watchdogInterval(timeout)
	csmlog.Info("systemd watchdog active", "interval", interval.String())

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-d.stopCh:
			return
		case <-ticker.C:
			if _, err := sdnotify.Watchdog(); err != nil {
				csmlog.Warn("systemd watchdog notify failed", "err", err)
			}
		}
	}
}

func ts() string {
	return time.Now().Format("2006-01-02 15:04:05")
}

func orUnknown(v string) string {
	if v == "" {
		return "unknown"
	}
	return v
}

func orNone(v string) string {
	if v == "" {
		return "none"
	}
	return v
}

// countAttachedWatchers returns how many watchers are currently attached
// (value == true). Used for the systemd one-line status string.
func countAttachedWatchers(statuses map[string]bool) int {
	n := 0
	for _, attached := range statuses {
		if attached {
			n++
		}
	}
	return n
}
