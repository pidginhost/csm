package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/control"
	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/health"
	"github.com/pidginhost/csm/internal/integrity"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/store"
)

// dispatch parses a raw request line, routes to the right handler, and
// wraps the handler's (result, error) pair in the response envelope.
// Unknown commands fail cleanly rather than crash the listener.
func (c *ControlListener) dispatch(line []byte) control.Response {
	var req control.Request
	if err := json.Unmarshal(line, &req); err != nil {
		return control.Response{OK: false, Error: fmt.Sprintf("bad request: %v", err)}
	}

	var (
		result any
		err    error
	)
	switch req.Cmd {
	case control.CmdTierRun:
		result, err = c.handleTierRun(req.Args)
	case control.CmdStatus:
		result, err = c.handleStatus(req.Args)
	case control.CmdHistoryRead:
		result, err = c.handleHistoryRead(req.Args)
	case control.CmdRulesReload:
		result, err = c.handleRulesReload(req.Args)
	case control.CmdGeoIPReload:
		result, err = c.handleGeoIPReload(req.Args)
	case control.CmdBotRangesReload:
		result, err = c.handleBotRangesReload(req.Args)
	case control.CmdBaseline:
		result, err = c.handleBaseline(req.Args)
	case control.CmdThreatForget:
		result, err = c.handleThreatForget(req.Args)
	case control.CmdAntispamLearn:
		result, err = c.handleAntispamLearn(req.Args)
	case control.CmdAntispamLearnStatus:
		result, err = c.handleAntispamLearnStatus(req.Args)
	case control.CmdAntispamLearnFresh:
		result, err = c.handleAntispamLearnFresh(req.Args)
	case control.CmdFirewallStatus:
		result, err = c.handleFirewallStatus(req.Args)
	case control.CmdFirewallState:
		result, err = c.handleFirewallState(req.Args)
	case control.CmdFirewallPorts:
		result, err = c.handleFirewallPorts(req.Args)
	case control.CmdFirewallGrep:
		result, err = c.handleFirewallGrep(req.Args)
	case control.CmdFirewallActions:
		result, err = c.handleFirewallActions(req.Args)
	case control.CmdFirewallAudit:
		result, err = c.handleFirewallAudit(req.Args)
	case control.CmdFirewallBlock:
		result, err = c.handleFirewallBlock(req.Args)
	case control.CmdFirewallUnblock:
		result, err = c.handleFirewallUnblock(req.Args)
	case control.CmdFirewallAllow:
		result, err = c.handleFirewallAllow(req.Args)
	case control.CmdFirewallRemoveAllow:
		result, err = c.handleFirewallRemoveAllow(req.Args)
	case control.CmdFirewallAllowPort:
		result, err = c.handleFirewallAllowPort(req.Args)
	case control.CmdFirewallRemovePort:
		result, err = c.handleFirewallRemovePort(req.Args)
	case control.CmdFirewallTempBan:
		result, err = c.handleFirewallTempBan(req.Args)
	case control.CmdFirewallTempAllow:
		result, err = c.handleFirewallTempAllow(req.Args)
	case control.CmdFirewallDenySubnet:
		result, err = c.handleFirewallDenySubnet(req.Args)
	case control.CmdFirewallRemoveSubnet:
		result, err = c.handleFirewallRemoveSubnet(req.Args)
	case control.CmdFirewallDenyFile:
		result, err = c.handleFirewallDenyFile(req.Args)
	case control.CmdFirewallAllowFile:
		result, err = c.handleFirewallAllowFile(req.Args)
	case control.CmdFirewallFlush:
		result, err = c.handleFirewallFlush(req.Args)
	case control.CmdFirewallRestart:
		result, err = c.handleFirewallRestart(req.Args)
	case control.CmdFirewallApplyConfirmed:
		result, err = c.handleFirewallApplyConfirmed(req.Args)
	case control.CmdFirewallConfirm:
		result, err = c.handleFirewallConfirm(req.Args)
	case control.CmdFirewallRollbackStatus:
		result, err = c.handleFirewallRollbackStatus(req.Args)
	case control.CmdFirewallRollbackOK:
		result, err = c.handleFirewallRollbackConfirm(req.Args)
	case control.CmdFirewallRollbackRevert:
		result, err = c.handleFirewallRollbackRevert(req.Args)
	case control.CmdStoreExport:
		result, err = c.handleStoreExport(req.Args)
	case control.CmdHistorySince:
		result, err = c.handleHistorySince(req.Args)
	case control.CmdPHPRelayStatus:
		result, err = c.handlePHPRelayStatus(req.Args)
	case control.CmdPHPRelayIgnoreScript:
		result, err = c.handlePHPRelayIgnoreScript(req.Args)
	case control.CmdPHPRelayUnignore:
		result, err = c.handlePHPRelayUnignore(req.Args)
	case control.CmdPHPRelayIgnoreList:
		result, err = c.handlePHPRelayIgnoreList(req.Args)
	case control.CmdPHPRelayDryRun:
		result, err = c.handlePHPRelayDryRun(req.Args)
	case control.CmdPHPRelayThaw:
		result, err = c.handlePHPRelayThaw(req.Args)
	case control.CmdIncidentsList:
		result, err = c.handleIncidentsList(req.Args)
	case control.CmdIncidentsShow:
		result, err = c.handleIncidentsShow(req.Args)
	case control.CmdActionShow:
		result, err = c.handleActionShow(req.Args)
	case control.CmdActionUndo:
		result, err = c.handleActionUndo(req.Args)
	case control.CmdIncidentsStatus:
		result, err = c.handleIncidentsStatus(req.Args)
	case control.CmdIncidentsBulkStatus:
		result, err = c.handleIncidentsBulkStatus(req.Args)
	case control.CmdScanEnqueue:
		result, err = c.handleScanEnqueue(req.Args)
	case control.CmdScanStatus:
		result, err = c.handleScanStatus(req.Args)
	case control.CmdScanReport:
		result, err = c.handleScanReport(req.Args)
	case control.CmdScanCancel:
		result, err = c.handleScanCancel(req.Args)
	case control.CmdWebUIMFABegin:
		result, err = c.handleWebUIMFABegin(req.Args)
	case control.CmdWebUIMFAConfirm:
		result, err = c.handleWebUIMFAConfirm(req.Args)
	case control.CmdWebUIMFARemove:
		result, err = c.handleWebUIMFARemove(req.Args)
	case control.CmdWebUIMFAList:
		result, err = c.handleWebUIMFAList(req.Args)
	default:
		return control.Response{OK: false, Error: fmt.Sprintf("unknown command: %q", req.Cmd)}
	}

	if err != nil {
		return control.Response{OK: false, Error: err.Error()}
	}
	payload, mErr := json.Marshal(result)
	if mErr != nil {
		return control.Response{OK: false, Error: "result marshal: " + mErr.Error()}
	}
	return control.Response{OK: true, Result: payload}
}

// parseTier maps the wire string onto the checks.Tier constants. Kept
// local to the listener so the protocol package does not depend on the
// checks package.
func parseTier(s string) (checks.Tier, error) {
	switch s {
	case "critical":
		return checks.TierCritical, nil
	case "deep":
		return checks.TierDeep, nil
	case "all", "":
		return checks.TierAll, nil
	}
	return "", fmt.Errorf("unknown tier: %q", s)
}

// handleTierRun runs a tier synchronously and reports the result. The
// flow mirrors Daemon.runPeriodicChecks: integrity verify, RunTier,
// purge-and-merge, then hand findings to the alert pipeline. When
// Alerts=false the handler absorbs the old `csm check*` behaviour:
// skip auto-response for this run, append the raw findings to history,
// and return them in the response body so the CLI can render them
// verbatim.
func (c *ControlListener) handleTierRun(argsRaw json.RawMessage) (any, error) {
	var args control.TierRunArgs
	if len(argsRaw) > 0 {
		if err := json.Unmarshal(argsRaw, &args); err != nil {
			return nil, fmt.Errorf("parsing args: %w", err)
		}
	}
	tier, err := parseTier(args.Tier)
	if err != nil {
		return nil, err
	}

	// dryRun ties together the three Alerts=false side effects:
	// auto-response suppression, the post-run history append, and the
	// FindingList in the response. Hoisting it makes the invariant
	// "these three happen together" visually obvious.
	dryRun := !args.Alerts

	if vErr := c.verifyTierRunIntegrity(); vErr != nil {
		// Integrity failures are escalated through the normal alert
		// pipeline so the on-call path sees them regardless of who
		// kicked the tier run. The client also gets an error so the
		// systemd timer unit fails loudly.
		if args.Alerts {
			if !alert.TryEnqueue(c.d.alertCh, c.d.tamperFinding(vErr)) {
				atomic.AddInt64(&c.d.droppedAlerts, 1)
			}
		}
		return nil, fmt.Errorf("integrity verify failed: %w", vErr)
	}

	// Dry-run threads through RunTierDryRunWithContext, so a concurrent periodic
	// scanner running in live mode never sees this caller's dry-run state.
	start := time.Now()
	var (
		findings    []alert.Finding
		purgeChecks []string
	)
	cfg := c.d.currentCfg()
	scanCtx, gaps := checks.WithCoverageGaps(c.d.scanContext())
	if dryRun {
		findings, purgeChecks = checks.RunTierDryRunWithContext(scanCtx, cfg, c.d.store, tier)
	} else {
		findings, purgeChecks = checks.RunTierWithContext(scanCtx, cfg, c.d.store, tier)
	}

	c.recordTierRunFindings(cfg, findings, purgeChecks, gaps.Snapshot(), !dryRun, args.Alerts)

	// Dry-run history + FindingList: the live path writes history via
	// Daemon.runPeriodicChecks when the internal scanners fire; the
	// pre-phase-2 `csm check*` wrote it via store.AppendHistory in
	// cmd/csm/main.go. Preserve that quirk on the socket path.
	if dryRun {
		c.d.store.AppendHistory(findings)
	}

	newCount := len(c.d.store.FilterNew(findings))
	result := control.TierRunResult{
		Findings:    len(findings),
		NewFindings: newCount,
		ElapsedMs:   time.Since(start).Milliseconds(),
	}
	if _, rowsErr := firewall.LoadRows(cfg.StatePath); rowsErr != nil && !errors.Is(rowsErr, firewall.ErrStateUninitialized) {
		result.BlockListError = rowsErr.Error()
	}
	if dryRun {
		if findings == nil {
			result.FindingList = []alert.Finding{}
		} else {
			result.FindingList = findings
		}
	}
	return result, nil
}

// recordTierRunFindings persists a control-socket tier run's findings. Auto-fix
// is gated on a live run so a dry run never edits a customer's wp-config.php,
// and the alert push is gated separately on whether the caller asked for alerts.
func (c *ControlListener) recordTierRunFindings(cfg *config.Config, findings []alert.Finding, purgeChecks []string, coverage *state.ScanCoverage, live, alerts bool) {
	checks.StoreLatestScanFindingsWithCoverage(c.d.store, purgeChecks, findings, coverage)
	if live {
		actions := c.d.applyScanResponses(cfg, findings)
		if alerts {
			findings = slices.Concat(findings, actions)
		} else if len(actions) > 0 {
			c.d.store.AppendHistory(actions)
		}
	}
	if alerts {
		c.d.enqueueScanAlerts(findings, "control")
	}
}

func (c *ControlListener) verifyTierRunIntegrity() error {
	return integrity.Verify(c.d.binaryPath, c.d.currentCfg())
}

// handleStatus reports what `csm status` historically printed from
// disk, sourced from the live daemon instead of re-opening the store.
func (c *ControlListener) handleStatus(_ json.RawMessage) (any, error) {
	latest := c.d.store.LatestFindings()
	latestTime := c.d.store.LatestScanTime()
	var latestStr string
	if !latestTime.IsZero() {
		latestStr = latestTime.UTC().Format(time.RFC3339)
	}

	var historyCount int
	if sdb := store.Global(); sdb != nil {
		historyCount = sdb.HistoryCount()
	}

	uptime := int64(0)
	if !c.d.startTime.IsZero() {
		uptime = int64(time.Since(c.d.startTime).Seconds())
	}

	result := control.StatusResult{
		Version:        c.d.version,
		UptimeSec:      uptime,
		LatestScanTime: latestStr,
		LatestFindings: len(latest),
		HistoryCount:   historyCount,
		DroppedAlerts:  c.d.DroppedAlerts(),
	}
	snap := health.Build(c.d, c.d.version, health.Capabilities())
	result.Snapshot = &snap
	return result, nil
}

// handleHistoryRead paginates bbolt history. Clamps Limit so a buggy
// client cannot ask for everything at once; 1000 is well above the
// dashboard page size.
func (c *ControlListener) handleHistoryRead(argsRaw json.RawMessage) (any, error) {
	var args control.HistoryReadArgs
	if len(argsRaw) > 0 {
		if err := json.Unmarshal(argsRaw, &args); err != nil {
			return nil, fmt.Errorf("parsing args: %w", err)
		}
	}
	if args.Limit <= 0 || args.Limit > 1000 {
		args.Limit = 100
	}
	if args.Offset < 0 {
		args.Offset = 0
	}
	findings, total := c.d.store.ReadHistory(args.Limit, args.Offset)
	return control.HistoryReadResult{Findings: findings, Total: total}, nil
}

// handleRulesReload replaces `kill -HUP $(pidof csm)`. Returns after
// the reload completes so the client can confirm it happened.
func (c *ControlListener) handleRulesReload(_ json.RawMessage) (any, error) {
	c.d.reloadSignatures()
	return map[string]string{"status": "reloaded"}, nil
}

// handleGeoIPReload is the GeoIP equivalent of rules.reload.
func (c *ControlListener) handleGeoIPReload(_ json.RawMessage) (any, error) {
	c.d.publishGeoIP()
	// csm firewall update-geoip has written new country lists.
	if err := c.d.refreshCountrySets(); err != nil {
		return nil, err
	}
	return map[string]string{"status": "reloaded"}, nil
}

// handleBotRangesReload republishes the on-disk AI-crawler range overlay that
// `csm update-bot-ranges` just refreshed, so the new ranges apply without a
// daemon restart.
func (c *ControlListener) handleBotRangesReload(_ json.RawMessage) (any, error) {
	if err := c.d.reloadBotRanges(); err != nil {
		return nil, err
	}
	return map[string]string{"status": "reloaded"}, nil
}

// handleHistorySince streams every history-bucket finding newer than
// the supplied cutoff. Used by `csm export --since` for SIEM backfill;
// the daemon-side bbolt cursor seek is materially faster than
// pagination + client-side filtering for hosts with large histories.
func (c *ControlListener) handleHistorySince(argsRaw json.RawMessage) (any, error) {
	var args control.HistorySinceArgs
	if len(argsRaw) > 0 {
		if err := json.Unmarshal(argsRaw, &args); err != nil {
			return nil, fmt.Errorf("parsing args: %w", err)
		}
	}
	if args.Since == "" {
		return nil, fmt.Errorf("since is required (RFC 3339)")
	}
	since, err := time.Parse(time.RFC3339, args.Since)
	if err != nil {
		return nil, fmt.Errorf("parsing since: %w", err)
	}
	sdb := store.Global()
	if sdb == nil {
		return nil, fmt.Errorf("bbolt store not available")
	}
	findings := sdb.ReadHistorySince(since)
	// ReadHistorySince returns newest-first; reverse for chronological
	// output so JSONL consumers see the same order they would from a
	// live tail.
	for i, j := 0, len(findings)-1; i < j; i, j = i+1, j-1 {
		findings[i], findings[j] = findings[j], findings[i]
	}
	return control.HistorySinceResult{Findings: findings}, nil
}

// handleStoreExport writes a tar+zstd backup containing the live bbolt
// snapshot, the state directory, and the signature-rules cache. The
// daemon is the single source of truth for paths; the CLI only supplies
// where to write the archive. Import deliberately does NOT route through
// the socket -- it requires a stopped daemon.
const exportStagingMaxAge = 24 * time.Hour

// prepareExportStagingPath creates a private per-request directory so
// concurrent exports of the same basename cannot overwrite each other. Old
// request directories are removed here so a client that dies after the daemon
// replies cannot leave state storage growing forever.
func prepareExportStagingPath(statePath, dstPath string, now time.Time) (string, error) {
	base := filepath.Base(dstPath)
	if base == "." || base == ".." || base == string(filepath.Separator) || base == "" {
		return "", fmt.Errorf("destination must name an archive file")
	}
	// Export checks the staging path. The CLI will move it to dstPath.
	if _, err := store.ArchiveJournalSource(statePath, dstPath); err != nil {
		return "", err
	}
	exportDir := filepath.Join(statePath, "exports")
	if err := os.MkdirAll(exportDir, 0o700); err != nil {
		return "", err
	}
	// #nosec G302 -- exportDir is a directory; 0700 is already the tightest
	// mode that still lets the daemon traverse into it.
	if err := os.Chmod(exportDir, 0o700); err != nil {
		return "", err
	}
	entries, err := os.ReadDir(exportDir)
	if err != nil {
		return "", err
	}
	cutoff := now.Add(-exportStagingMaxAge)
	for _, entry := range entries {
		info, infoErr := entry.Info()
		if infoErr == nil && info.ModTime().Before(cutoff) {
			_ = os.RemoveAll(filepath.Join(exportDir, entry.Name()))
		}
	}
	requestDir, err := os.MkdirTemp(exportDir, "export-")
	if err != nil {
		return "", err
	}
	return filepath.Join(requestDir, base), nil
}

// exportStore writes the backup archive to dstPath. Both the control command
// and the backup scheduler export through here; include narrows the state and
// rule files for a support bundle and is nil for a full backup.
func (d *Daemon) exportStore(cfg *config.Config, dstPath string, include func(string, os.FileInfo) bool) (*store.ExportResult, error) {
	sdb := store.Global()
	if sdb == nil {
		return nil, fmt.Errorf("bbolt store not available")
	}
	// The alert path saves state.json at most once a minute; write what it
	// holds so the archive carries the current dedup state.
	if err := d.store.Flush(); err != nil {
		return nil, fmt.Errorf("saving state: %w", err)
	}
	hostname, _ := os.Hostname()
	pi := platform.Detect()
	return sdb.Export(store.ExportOptions{
		StatePath:   cfg.StatePath,
		RulesPath:   cfg.Signatures.RulesDir,
		DstPath:     dstPath,
		IncludeFile: include,
		CopyJournal: func(path string, pin func() error) (bool, error) {
			return d.fwJournal.copyTo(cfg.StatePath, path, pin)
		},
		Manifest: store.Manifest{
			CSMVersion:     d.version,
			SourceHostname: hostname,
			SourcePlatform: map[string]string{
				"os":         string(pi.OS),
				"os_version": pi.OSVersion,
				"panel":      string(pi.Panel),
				"webserver":  string(pi.WebServer),
			},
		},
	})
}

func (c *ControlListener) handleStoreExport(argsRaw json.RawMessage) (any, error) {
	var args control.StoreExportArgs
	if len(argsRaw) > 0 {
		if err := json.Unmarshal(argsRaw, &args); err != nil {
			return nil, fmt.Errorf("parsing args: %w", err)
		}
	}
	if args.SupportRedactionSHA256 != "" {
		args.Stage = true
		args.DstPath = control.SupportBundleExportName
	}
	if args.DstPath == "" {
		return nil, fmt.Errorf("dst_path is required")
	}

	cfg := c.d.currentCfg()
	var include func(string, os.FileInfo) bool
	stageRoot := cfg.StatePath
	if args.SupportRedactionSHA256 != "" {
		values, err := config.SecretValues(cfg)
		if err != nil || args.SupportRedactionSHA256 != config.SecretValuesDigest(values) {
			return nil, fmt.Errorf("the running daemon and collector have different redaction settings")
		}
		// The collector can run in a different working directory.
		if stageRoot, err = filepath.Abs(stageRoot); err != nil {
			return nil, err
		}
		if include, err = supportExportFileFilter(cfg); err != nil {
			return nil, err
		}
	}
	dstPath := args.DstPath
	staged := false
	var err error
	if args.Stage {
		dstPath, err = prepareExportStagingPath(stageRoot, args.DstPath, time.Now())
		if err != nil {
			return nil, fmt.Errorf("creating export staging dir: %w", err)
		}
		staged = true
	} else {
		// A direct export can share the scheduler's destination. Keep its
		// live snapshot out of abandoned-file cleanup.
		lock, lockErr := lockDirectExport(filepath.Dir(dstPath))
		if lockErr != nil {
			return nil, lockErr
		}
		if lock != nil {
			defer lock.Close()
		}
	}

	res, err := c.d.exportStore(cfg, dstPath, include)
	if err != nil {
		if staged {
			_ = os.RemoveAll(filepath.Dir(dstPath))
		}
		return nil, err
	}
	return control.StoreExportResult{
		Path:          res.Path,
		Bytes:         res.Bytes,
		ArchiveSHA256: res.ArchiveSHA256,
		BboltSHA256:   res.BboltSHA256,
	}, nil
}
