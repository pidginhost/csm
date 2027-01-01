package checks

import (
	"bytes"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/admission"
	"github.com/pidginhost/csm/internal/sourcewalk"
)

// What records a firewall change, so an operator can later ask why it
// happened and whether it finished.
const (
	recordLedger  = "ledger"  // the admission ledger, before the engine is called
	recordJournal = "journal" // the engine's action journal
	recordExpiry  = "expiry"  // none: the end time is part of the original action
	recordStartup = "startup" // none: saved rows are checked against the ledger and the clock
	recordRefresh = "refresh" // none: a downloaded list replaces its own set
)

// firewallMutations maps every exported operation that changes the
// firewall or its saved rows to what records it. A reference to one of
// these names, including a method value, is a firewall call site.
// TestFirewallMutationsHaveRecorders finds the methods in the engine.
var firewallMutations = map[string]string{
	"ApplyBlockBatch":            recordLedger,
	"LiftBlockActions":           recordLedger,
	"MarkBlockActionsUnverified": recordLedger,
	"RetireBlockActions":         recordLedger,

	"AllowIP":                              recordJournal,
	"AllowIPPort":                          recordJournal,
	"Apply":                                recordJournal,
	"BlockIP":                              recordJournal,
	"BlockIPForUndo":                       recordJournal,
	"BlockIPForce":                         recordJournal,
	"BlockIPForcePreserveLifetime":         recordJournal,
	"BlockIPOutcome":                       recordJournal,
	"BlockIPOutcomeWithFindingID":          recordJournal,
	"BlockIPRequest":                       recordJournal,
	"BlockSubnet":                          recordJournal,
	"BlockSubnetRequest":                   recordJournal,
	"BlockSubnetWithFindingID":             recordJournal,
	"FlushBlocked":                         recordJournal,
	"LengthenBlockIfUnchanged":             recordJournal,
	"LengthenBlockWithFindingID":           recordJournal,
	"LiftBlockIfUnchanged":                 recordJournal,
	"PromoteToPermanentBlock":              recordJournal,
	"PromoteToPermanentBlockWithFindingID": recordJournal,
	"RemoveAllowIP":                        recordJournal,
	"RemoveAllowIPBySource":                recordJournal,
	"RemoveAllowIPPort":                    recordJournal,
	"RestoreAllowIfUnchanged":              recordJournal,
	"RestoreBlockIfUnchanged":              recordJournal,
	"RestoreRuleset":                       recordJournal,
	"TempAllowIP":                          recordJournal,
	"UnbanIP":                              recordJournal,
	"UnblockIP":                            recordJournal,
	"UnblockIPForUndo":                     recordJournal,
	"UnblockSubnet":                        recordJournal,
	"UnblockSubnetIfUnchanged":             recordJournal,
	"UndoJournaled":                        recordJournal,

	"CleanExpiredAllows":  recordExpiry,
	"CleanExpiredSubnets": recordExpiry,

	"FinishClockReset":           recordStartup,
	"FinishClockResetFromCopies": recordStartup,
	"ReleaseClock":               recordStartup,
	"RemoveBlockActionRows":      recordStartup,
	"RetimeBlocks":               recordStartup,
	"SettleHeldRows":             recordStartup,

	"RefreshChangedCountrySets": recordRefresh,
	"RefreshCountrySets":        recordRefresh,
	"RefreshDOSExemptSets":      recordRefresh,
	"UpdateCloudflareSet":       recordRefresh,
}

// Site classes that are not admission entries.
const (
	siteManual   = "manual"   // an operator's command, API or web UI action
	siteCleanup  = "cleanup"  // expiry, pruning or recovery of existing rows
	siteExecutor = "executor" // admission's own executor applying an admitted effect
	siteFunnel   = "funnel"   // a shared helper: its callers are sites too
)

type firewallRoute struct {
	class   string
	callees []string
}

func via(class string, callees ...string) firewallRoute {
	return firewallRoute{class, callees}
}

// Each caller names its admission entries or the reason it needs none.
// Pin the callees too. Adding a direct block to an existing scan must
// not inherit the classification of the scan's admission helper.
// A funnel's callers are classified in turn. The confirmation window
// restores kernel and saved rows together. Offline import belongs to
// operate.restore_backup.
var firewallSites = map[string]firewallRoute{
	"cmd/csm/restore.go:commitBackupRestore":                                                 via(siteManual, "SaveReplaceList"),
	"cmd/csm/restore.go:undoRestore":                                                         via(siteManual, "SaveReplaceList"),
	"internal/store/archive.go:replaceArchive":                                               via(siteManual, "SaveReplaceList"),
	"internal/store/firewall_rows.go:FirewallDB.ReplaceFirewallState":                        via(siteFunnel, "replaceLocked"),
	"internal/store/firewall_rows.go:FirewallDB.replaceLocked":                               via(siteFunnel, "commitRowsLocked"),
	"internal/store/firewall_settle.go:FirewallDB.importFirewall":                            via(siteCleanup, "replaceLocked", "commitRowsLocked"),
	"internal/store/firewall_settle.go:FirewallDB.finishImport":                              via(siteCleanup, "commitRowsLocked"),
	"internal/store/firewall_settle.go:FirewallDB.ResetFirewallClock":                        via(siteCleanup, "replaceLocked"),
	"internal/store/firewall_settle.go:PrepareFirewallRestore":                               via(siteManual, "SaveLeaseCheckpoint"),
	"internal/store/firewall_settle.go:finishFirewallClockReset":                             via(siteCleanup, "FinishClockReset", "FinishClockResetFromCopies"),
	"cmd/csm/store_reset_clock.go:runStoreResetClock":                                        via(siteManual, "FinishClockReset"),
	"internal/admissionowner/execute.go:Owner.execute":                                       via(siteExecutor, "ApplyBlockBatch"),
	"internal/admissionowner/execute.go:Owner.ready":                                         via(siteExecutor, "MarkBlockActionsUnverified"),
	"internal/admissionowner/execute.go:Owner.retireEvicted":                                 via(siteExecutor, "MarkBlockActionsUnverified", "RetireBlockActions"),
	"internal/admissionowner/lift.go:Owner.liftRows":                                         via(siteExecutor, "LiftBlockActions", "MarkBlockActionsUnverified"),
	"internal/admissionowner/retire.go:Owner.checkRetirements":                               via(siteExecutor, "RetireBlockActions"),
	"internal/blockop/blockop.go:Action.BlockAddress":                                        via(siteFunnel, "ForceBlock"),
	"internal/blockop/blockop.go:Action.UnblockAddress":                                      via(siteFunnel, "UnbanIP", "UnblockIP"),
	"internal/blockop/blockop.go:Action.UndoChange":                                          via(siteFunnel, "UndoJournaled"),
	"internal/blockop/blockop.go:ForceBlock":                                                 via(siteFunnel, "BlockIP", "BlockIPForce", "BlockIPForcePreserveLifetime"),
	"internal/checks/applyblock.go:ApplyBlock":                                               via(siteFunnel, "applyBlockLocked"),
	"internal/checks/applyblock.go:applyBlockLocked":                                         via(siteFunnel, "BlockIPRequest", "callBlockIP"),
	"internal/checks/autoblock.go:AutoBlockIPs":                                              via("scan,mail_subnet,asn_crawl,netblock", "applyBlockLocked", "callBlockSubnet"),
	"internal/checks/autoblock.go:callBlockIP":                                               via(siteFunnel, "BlockIP", "BlockIPOutcome", "BlockIPOutcomeWithFindingID"),
	"internal/checks/autoblock.go:callBlockSubnet":                                           via(siteFunnel, "BlockSubnet", "BlockSubnetRequest"),
	"internal/checks/autoblock.go:lengthenRepeatBlock":                                       via("permblock", "LengthenBlockIfUnchanged", "LengthenBlockWithFindingID", "callBlockIP"),
	"internal/checks/autoblock.go:pruneExemptAutoSubnets":                                    via(siteCleanup, "UnblockSubnetIfUnchanged"),
	"internal/checks/central_lift.go:liftLegacyRow":                                          via(siteCleanup, "LiftBlockIfUnchanged"),
	"internal/daemon/admission.go:Daemon.admissionOptions":                                   via(siteCleanup, "ReleaseClock"),
	"internal/daemon/central_consume.go:Daemon.performCentralActionWithPeers":                via("central", "ApplyBlock"),
	"internal/daemon/control_firewall_batch.go:ControlListener.handleFirewallAllowFile":      via(siteManual, "AllowIP"),
	"internal/daemon/control_firewall_batch.go:ControlListener.handleFirewallApplyConfirmed": via(siteManual, "applyFirewallDeadmanPrepared", "applyFirewallEngine"),
	"internal/daemon/control_firewall_batch.go:ControlListener.handleFirewallDenyFile":       via(siteManual, "ForceBlock"),
	"internal/daemon/control_firewall_batch.go:ControlListener.handleFirewallDenySubnet":     via(siteManual, "BlockSubnetRequest"),
	"internal/daemon/control_firewall_batch.go:ControlListener.handleFirewallFlush":          via(siteManual, "FlushBlocked"),
	"internal/daemon/control_firewall_batch.go:ControlListener.handleFirewallRemoveSubnet":   via(siteManual, "UnblockSubnet"),
	"internal/daemon/control_firewall_batch.go:ControlListener.handleFirewallRestart":        via(siteManual, "applyFirewallEngine"),
	"internal/daemon/control_firewall_batch.go:Daemon.settleRestoredFirewallWindowLocked":    via(siteCleanup, "applyFirewallEngine"),
	"internal/daemon/control_firewall_batch.go:applyFirewallDeadman":                         via(siteFunnel, "applyFirewallDeadmanPrepared"),
	"internal/daemon/control_firewall_batch.go:applyFirewallDeadmanPrepared":                 via(siteFunnel, "applyFirewallRollbackFile"),
	"internal/daemon/control_firewall_batch.go:applyFirewallEngine":                          via(siteFunnel, "Apply"),
	"internal/daemon/control_firewall_batch.go:applyFirewallRollbackFile":                    via(siteFunnel, "firewallRollbackCommand", "restoreFirewallKernel", "restoreFirewallStateSnapshot"),
	"internal/daemon/control_firewall_batch.go:attemptFirewallRollbackLocked":                via(siteFunnel, "restoreFirewallRollback"),
	"internal/daemon/control_firewall_batch.go:fireFirewallDeadman":                          via(siteCleanup, "attemptFirewallRollbackLocked"),
	"internal/daemon/control_firewall_batch.go:firewallRollbackCommand":                      via(siteFunnel, nftCommandRef),
	"internal/daemon/control_firewall_batch.go:restoreFirewallKernel":                        via(siteFunnel, "RestoreRuleset"),
	"internal/daemon/control_firewall_batch.go:restoreFirewallRollback":                      via(siteFunnel, "applyFirewallRollbackFile"),
	"internal/daemon/control_firewall_batch.go:rollBackInterruptedWindowLocked":              via(siteCleanup, "attemptFirewallRollbackLocked"),
	"internal/daemon/control_firewall_mutate.go:ControlListener.handleFirewallAllow":         via(siteManual, "AllowIP"),
	"internal/daemon/control_firewall_mutate.go:ControlListener.handleFirewallAllowPort":     via(siteManual, "AllowIPPort"),
	"internal/daemon/control_firewall_mutate.go:ControlListener.handleFirewallBlock":         via(siteManual, "BlockAddress"),
	"internal/daemon/control_firewall_mutate.go:ControlListener.handleFirewallRemoveAllow":   via(siteManual, "RemoveAllowIP"),
	"internal/daemon/control_firewall_mutate.go:ControlListener.handleFirewallRemovePort":    via(siteManual, "RemoveAllowIPPort"),
	"internal/daemon/control_firewall_mutate.go:ControlListener.handleFirewallTempAllow":     via(siteManual, "TempAllowIP"),
	"internal/daemon/control_firewall_mutate.go:ControlListener.handleFirewallTempBan":       via(siteManual, "BlockAddress"),
	"internal/daemon/control_firewall_mutate.go:ControlListener.handleFirewallUnblock":       via(siteManual, "UnblockAddress"),
	"internal/daemon/control_handlers_action.go:ControlListener.handleActionUndo":            via(siteManual, "UndoChange"),
	"internal/daemon/country_lists.go:Daemon.refreshCountrySets":                             via(siteCleanup, "RefreshCountrySets"),
	"internal/daemon/country_lists.go:Daemon.updateCountryLists":                             via(siteCleanup, "RefreshChangedCountrySets"),
	"internal/daemon/daemon.go:Daemon.applyIncidentBlock":                                    via("incident,incident_spray", "ApplyBlock"),
	"internal/daemon/daemon.go:Daemon.escalateExpiredChallenges":                             via("challenge_timeout", "ApplyBlock"),
	"internal/daemon/daemon.go:Daemon.heartbeat":                                             via(siteCleanup, "CleanExpiredAllows", "CleanExpiredSubnets"),
	"internal/daemon/daemon.go:Daemon.refreshCloudflareIPs":                                  via(siteCleanup, "UpdateCloudflareSet"),
	"internal/daemon/firewall_reapply.go:Daemon.reloadFirewall":                              via(siteManual, "applyFirewallEngine"),
	"internal/daemon/firewall_rollback_state.go:firewallStateFileFor":                        via(siteFunnel, firewallStateRef),
	"internal/daemon/firewall_rollback_state.go:restoreFirewallStateSnapshot":                via(siteFunnel, "firewallStateFileFor", "ReplaceFirewallState"),
	"internal/daemon/firewall_startup.go:Daemon.prepareFirewall":                             via(siteCleanup, "gateFirewallRows"),
	"internal/daemon/firewall_startup.go:Daemon.startFirewall":                               via(siteCleanup, "Apply"),
	"internal/daemon/firewall_startup.go:Daemon.startFirewallUsing":                          via(siteCleanup, "ReleaseClock", "RetimeBlocks", "gateFirewallRows"),
	"internal/daemon/firewall_startup.go:gateFirewallRows":                                   via(siteFunnel, "settleHeldFirewallRows", "MarkBlockActionsUnverified", "RemoveBlockActionRows"),
	"internal/daemon/firewall_startup.go:settleHeldFirewallRows":                             via(siteFunnel, "SettleHeldRows"),
	"internal/daemon/mailranges.go:Daemon.doMailRangesRefresh":                               via(siteCleanup, "mailRangesReapplyFn"),
	"internal/daemon/mailranges.go:mailRangesReapplyFn":                                      via(siteFunnel, "RefreshDOSExemptSets"),
	"internal/firewall/dyndns.go:DynDNSResolver.applyAnswer":                                 via(siteCleanup, "AllowIP"),
	"internal/firewall/dyndns.go:DynDNSResolver.dropStale":                                   via(siteCleanup, "RemoveAllowIPBySource"),
	"internal/firewall/engine.go:Engine.BlockIP":                                             via(siteFunnel, "BlockIPOutcome"),
	"internal/firewall/engine.go:Engine.BlockIPOutcome":                                      via(siteFunnel, "BlockIPOutcomeWithFindingID"),
	"internal/firewall/engine.go:Engine.BlockIPOutcomeWithFindingID":                         via(siteFunnel, "BlockIPRequest"),
	"internal/firewall/engine.go:Engine.BlockSubnet":                                         via(siteFunnel, "BlockSubnetWithFindingID"),
	"internal/firewall/engine.go:Engine.BlockSubnetWithFindingID":                            via(siteFunnel, "BlockSubnetRequest"),
	"internal/firewall/engine.go:Engine.PromoteToPermanentBlock":                             via(siteFunnel, "PromoteToPermanentBlockWithFindingID"),
	"internal/firewall/engine.go:Engine.PromoteToPermanentBlockWithFindingID":                via(siteFunnel, "LengthenBlockWithFindingID"),
	"internal/webui/api.go:Server.apiBlockIP":                                                via(siteManual, "BlockAddress"),
	"internal/webui/api.go:Server.apiUnblockBulk":                                            via(siteManual, "unblockIPForUndo"),
	"internal/webui/api.go:Server.apiUnblockIP":                                              via(siteManual, "UnblockAddress"),
	"internal/webui/block_lifetime.go:Server.blockIPForUndo":                                 via(siteFunnel, "BlockIPForUndo", "blockIPPreservingLifetime"),
	"internal/webui/block_lifetime.go:Server.blockIPPreservingLifetime":                      via(siteFunnel, "ForceBlock"),
	"internal/webui/block_lifetime.go:Server.restoreBlock":                                   via(siteFunnel, "ForceBlock", "RestoreBlockIfUnchanged", "UnblockIP"),
	"internal/webui/block_lifetime.go:Server.unblockIPForUndo":                               via(siteFunnel, "UnblockIP", "UnblockIPForUndo"),
	"internal/webui/block_lifetime.go:Server.undoSnapshotBlocks":                             via(siteFunnel, "restoreBlock"),
	"internal/webui/block_lifetime.go:savedLifetimeBlocker.BlockIPForce":                     via(siteFunnel, "BlockIP", "BlockIPForce"),
	"internal/webui/block_lifetime.go:savedLifetimeBlocker.BlockIPForcePreserveLifetime":     via(siteFunnel, "BlockIPForce"),
	"internal/webui/firewall_api.go:Server.apiFirewallAllowIP":                               via(siteManual, "AllowIP", "TempAllowIP"),
	"internal/webui/firewall_api.go:Server.apiFirewallDenySubnet":                            via(siteManual, "BlockSubnetRequest"),
	"internal/webui/firewall_api.go:Server.apiFirewallFlush":                                 via(siteManual, "FlushBlocked"),
	"internal/webui/firewall_api.go:Server.apiFirewallRemoveAllow":                           via(siteManual, "RemoveAllowIP"),
	"internal/webui/firewall_api.go:Server.apiFirewallRemoveSubnet":                          via(siteManual, "UnblockSubnet"),
	"internal/webui/firewall_api.go:Server.apiFirewallUnban":                                 via(siteManual, "UnblockAddress", "UnblockSubnetIfUnchanged"),
	"internal/webui/threat_api.go:Server.apiThreatBlockIP":                                   via(siteManual, "operatorBlockIP"),
	"internal/webui/threat_api.go:Server.apiThreatBlockIPPermanent":                          via(siteManual, "operatorBlockIP"),
	"internal/webui/threat_api.go:Server.apiThreatBulkAction":                                via(siteManual, "blockIPForUndo", "releaseIPLocked"),
	"internal/webui/threat_api.go:Server.apiThreatClearIP":                                   via(siteManual, "releaseIP"),
	"internal/webui/threat_api.go:Server.apiThreatTempWhitelistIP":                           via(siteManual, "releaseIP"),
	"internal/webui/threat_api.go:Server.apiThreatUnwhitelistIP":                             via(siteManual, "RemoveAllowIP"),
	"internal/webui/threat_api.go:Server.apiThreatWhitelistIP":                               via(siteManual, "releaseIP"),
	"internal/webui/threat_api.go:Server.applyBulkAllow":                                     via(siteFunnel, "AllowIP", "RestoreAllowIfUnchanged", "restoreBlock"),
	"internal/webui/threat_api.go:Server.bulkWhitelistIP":                                    via(siteFunnel, "applyBulkAllow", "restoreBlock", "restoreWhitelistAllow"),
	"internal/webui/threat_api.go:Server.operatorBlockIP":                                    via(siteFunnel, "BlockAddress"),
	"internal/webui/threat_api.go:Server.releaseIP":                                          via(siteFunnel, "releaseIPLocked"),
	"internal/webui/threat_api.go:Server.releaseIPLocked":                                    via(siteFunnel, "AllowIP", "TempAllowIP", "UnblockIP", "bulkWhitelistIP"),
	"internal/webui/undo_api.go:Server.apiUndoRun":                                           via(siteManual, "runUndoEntry"),
	"internal/webui/undo_api.go:Server.restoreWhitelistAllow":                                via(siteFunnel, "AllowIP", "RemoveAllowIPBySource", "RestoreAllowIfUnchanged", "TempAllowIP"),
	"internal/webui/undo_api.go:Server.runUndoEntry":                                         via(siteFunnel, "undoBulkBlock", "undoBulkReblock", "undoBulkWhitelist", "undoSnapshotBlocks"),
	"internal/webui/undo_api.go:Server.undoBulkBlock":                                        via(siteFunnel, "UnblockIP", "undoSnapshotBlocks"),
	"internal/webui/undo_api.go:Server.undoBulkReblock":                                      via(siteFunnel, "ForceBlock"),
	"internal/webui/undo_api.go:Server.undoBulkWhitelist":                                    via(siteFunnel, "restoreBlock", "restoreWhitelistAllow"),
}

// The syntax walk deliberately over-approximates method references across
// interfaces and build tags. Record unrelated names separately, so they do
// not acquire a misleading firewall class or hide other mutations at a site.
type firewallExclusions map[string]map[string]struct {
	count  int
	reason string
}

var nonFirewallReferences = firewallExclusions{
	"cmd/csm/stalwart.go:runStalwartSetup":                                                    {"plan.Apply": {1, "Stalwart settings plan"}},
	"internal/antispam/worker/handle.go:handle":                                               {"t.Apply": {1, "anti-spam settings transaction"}},
	"internal/central/pull.go:Client.pullOnce":                                                {"held.Apply": {1, "central list diff"}},
	"internal/daemon/control_handlers_incidents.go:ControlListener.handleIncidentsBulkStatus": {"args.Apply": {2, "boolean request field"}},
	"internal/daemon/daemon.go:Daemon.dispatchFindings":                                       {"freezer.Apply": {1, "mail queue freezer"}},
	"internal/mailfwd/adapter/service.go:eximMutation.applyTo":                                {"target.Apply": {1, "Exim configuration adapter"}},
	"internal/mailfwd/guard/reconciler.go:Reconciler.Reconcile":                               {"r.Guard.Apply": {1, "mail forwarding policy"}},
	"internal/webui/firewall_rollback_api.go:Server.apiFirewallTentativeApply":                {"mgr.Apply": {1, "configuration rollback manager"}},
	"internal/firewall/actionlog.go:recordBlockOutcome":                                       {"actionlog.Write": {1, "action log"}},
	"internal/firewall/actionlog.go:recordFirewallFindingResult":                              {"actionlog.Write": {1, "action log"}},
	"internal/firewall/audit.go:writeAudit": {
		"os.Rename": {1, "audit log rotation"}, "os.OpenFile": {1, "audit log"}, "f.Write": {1, "audit log"},
	},
	"internal/firewall/block_rules_dump_linux.go:Engine.dumpChainRulesLocked": {"socket.Execute": {1, "NFT_MSG_GETRULE dump"}},
	"internal/firewall/block_rules_dump_linux.go:decodeBlockRule":             {"unix.NFT_MSG_NEWRULE": {1, "check the dump reply type"}},
	"internal/firewall/block_timeout.go:blockTimeout":                         {"left.Truncate": {1, "round a duration"}},
	"internal/firewall/clock_reset.go:clockReset.save":                        {"atomicio.AtomicWriteJSON": {1, "pending reset marker"}},
	"internal/firewall/clock_reset.go:readClockResetFile":                     {"root.OpenFile": {1, "read-only clock reset input"}},
	"internal/firewall/cloudflare_fetch.go:SaveCFState":                       {"atomicio.AtomicWrite": {1, "download cache"}},
	"internal/firewall/country_db.go:openCountryList":                         {"os.OpenFile": {1, "read-only country list"}},
	"internal/firewall/country_sets_linux.go:countryDigest":                   {"h.Write": {1, "list digest"}},
	"internal/firewall/state.go:LoadRows":                                     {firewallStateRef: {1, "read saved rows without a daemon"}},
	"internal/firewall/geoip.go:writeCountryList":                             {"atomicio.AtomicWrite": {1, "country list cache"}},
	"internal/firewall/journal.go:summarizeBlocks":                            {"sum.Write": {1, "block digest"}},
	"internal/firewall/journal.go:JournalRecord.audit":                        {"ttl.Truncate": {1, "round a duration"}},
	"internal/firewall/own_modules.go:saveModuleEvidence":                     {"atomicio.AtomicWriteJSON": {1, "module evidence"}},
	"internal/firewall/ruleset_snapshot_linux.go:Engine.readRulesetLocked": {
		"exec.CommandContext": {1, "nft list table"},
		nftCommandRef + ` exec.CommandContext(ctx, "nft", "-s", "-t", "list", "table", "inet", "csm")`: {1, "list live table"},
		`exec.CommandContext(ctx, "nft", "-s", "-t", "list", "table", "inet", "csm").Output`:           {1, "read the live rules"},
	},

	"internal/checks/preload_transaction.go:checkPreloadBaseline":         {firewallStateRef: {1, "preload baseline"}},
	"internal/checks/sensitive_files_provenance.go:snapTransactionFiles":  {firewallStateRef: {1, "snap transaction state"}},
	"internal/daemon/control_firewall_batch.go:recordFirewallRestore":     {"firewallStateFileFor": {1, "sync restored rows"}},
	"internal/daemon/control_firewall_batch.go:applyFirewallRollbackFile": {nftCommandRef: {1, "rollback audit entry"}},
	"internal/daemon/firewall_rollback_state.go:currentFirewallRows":      {"firewallStateFileFor": {1, "read saved rows"}},
	"internal/state/state.go:Open":                                        {firewallStateRef: {1, "finding state"}},
	"internal/state/state.go:Store.save":                                  {firewallStateWriteRef: {1, "finding state"}},
	"internal/state/worker_suppression.go:ReadRawAt":                      {firewallStateWriteRef: {1, "open finding state read-only"}},
	"internal/store/archive.go:installArchiveFile":                        {firewallStateWriteRef: {1, "reject a second copy"}},
	"internal/store/archive.go:unfinishedStateFile":                       {firewallStateRef: {1, "identify temporary finding state in an archive"}},
	"internal/store/firewall_copy.go:firewallStateCopy":                   {firewallStateRef: {1, "copy for older versions, written after the saved rows"}},
	"internal/store/firewall_journal.go:ArchiveJournalSource":             {firewallStateRef: {1, "reject an archive over the saved rows"}},
	"internal/checks/firewall.go:CheckFirewall": {
		nftCommandRef + ` cmdExec.RunContextStdout(ctx, "nft", "-s", "-t", "list", "table", "inet", "csm")`: {1, "list table"},
	},
	"internal/checks/hardening_audit.go:auditFirewall": {
		nftCommandRef + ` auditRunCmd("nft", "list", "ruleset")`: {1, "list ruleset"},
	},
	"internal/checks/hardening_audit.go:checkIPv6Firewall": {
		nftCommandRef + ` auditRunCmd("nft", "list", "chains")`: {1, "list chains"},
	},
	"internal/daemon/control_firewall_batch.go:captureFirewallTable": {
		nftCommandRef + ` exec.Command("nft", "list", "tables")`:               {1, "list tables"},
		nftCommandRef + ` exec.Command("nft", "list", "table", "inet", "csm")`: {1, "snapshot the CSM table"},
	},
	"internal/webui/firewall_api.go:cphulkTempBanContainsIP": {
		nftCommandRef + ` runFirewallCheckCommand(parent, "nft", "get", "element", "inet", "filter", "cphulk-TempBan", "{", lookupIP, "}")`: {1, "get element"},
	},

	"internal/firewall/statetest/contract.go:store.put": {"s.ReplaceFirewallState": {1, "test suite, imported by tests only"}},
	"internal/firewall/statetest/contract.go:clock":     {"s.SaveLeaseCheckpoint": {2, "test suite, imported by tests only"}},
	// The separate challenge table is integrate.challenge_port_gate in privops.
	"internal/challenge/portgate_linux.go:linuxPortGate.install": {
		"g.conn.DelTable": {1, "previous port"}, "g.conn.AddTable": {1, "gate table"},
		"g.conn.AddSet": {4, "gate sets"}, "g.conn.AddChain": {1, "gate chain"},
		"g.conn.Flush": {1, "install gate"},
	},
	"internal/challenge/portgate_linux.go:RetirePortGates":       {"conn.DelTable": {1, "retired gate"}, "conn.Flush": {1, "retire gates"}},
	"internal/challenge/portgate_linux.go:linuxPortGate.addRule": {"g.conn.AddRule": {1, "gate verdict"}},
	"internal/challenge/portgate_linux.go:linuxPortGate.replaceElementLocked": {
		"g.conn.SetAddElements": {2, "gate grant"}, "g.conn.SetDeleteElements": {1, "replace gate grant"},
		"g.conn.Flush": {1, "commit gate grant"},
	},
	"internal/challenge/portgate_linux.go:linuxPortGate.Revoke": {"g.conn.SetDeleteElements": {2, "revoke gate grant"}, "g.conn.Flush": {2, "commit revocation"}},
	"internal/challenge/portgate_linux.go:linuxPortGate.Close":  {"g.conn.DelTable": {1, "gate shutdown"}, "g.conn.Flush": {1, "commit shutdown"}},
}

// A second use can have a different receiver even with identical spelling.
func (x firewallExclusions) excludes(site string, refs []string, i int) bool {
	ex := x[site][refs[i]]
	return ex.reason != "" && firewallReferenceCount(refs[:i+1], refs[i]) <= ex.count
}

func firewallReferenceCount(refs []string, name string) int {
	n := 0
	for _, ref := range refs {
		if ref == name {
			n++
		}
	}
	return n
}

// TestFirewallCallSitesNameTheirEntry walks every production call of, or
// reference to, a firewall mutation. Each calling function
// must name the automatic entry it acts for, or why it needs none, so a new
// path that changes the firewall cannot bypass admission unnoticed.
func TestFirewallCallSitesNameTheirEntry(t *testing.T) {
	parallelWithoutCoverage(t)
	classes := map[string]bool{siteManual: true, siteCleanup: true, siteExecutor: true, siteFunnel: true}
	entries := map[string]bool{}
	for e := admission.EntryScan; e.Valid(); e++ {
		entries[e.String()] = true
	}
	root := repoRootFromSource(t)
	calls := firewallCallers(t, root)
	sites := firewallMutationSites(calls, firewallSites, nonFirewallReferences)
	for site, refs := range nonFirewallReferences {
		for name, ex := range refs {
			if ex.reason == "" || ex.count < 1 || firewallReferenceCount(calls[site], name) != ex.count {
				t.Errorf("stale or unexplained non-firewall reference: %s %s", site, name)
			}
		}
	}
	var missing []string
	for site, callees := range sites {
		if _, ok := firewallSites[site]; !ok {
			sort.Strings(callees)
			missing = append(missing, site+" "+strings.Join(callees, ","))
			continue
		}
		for _, callee := range callees {
			class := firewallSites[site].class
			if !firewallRecorderSite(site, class, callee) {
				t.Errorf("%s (%s) cannot use %s outside its recorded path", site, class, callee)
			}
		}
	}
	sort.Strings(missing)
	for _, m := range missing {
		t.Errorf("unreviewed firewall call site: %s", m)
	}
	served := map[string]bool{}
	for site, route := range firewallSites {
		class := route.class
		if !classes[class] {
			for _, entry := range strings.Split(class, ",") {
				if !entries[entry] {
					t.Errorf("%s names %q, which is neither entries nor a site class", site, class)
				}
				served[entry] = true
			}
		}
		if len(route.callees) == 0 {
			t.Errorf("%s lists no firewall calls", site)
		}
		for _, name := range route.callees {
			if !slices.Contains(sites[site], name) {
				t.Errorf("firewallSites lists %s, which no longer references %s", site, name)
			}
		}
	}
	for entry := range entries {
		if !served[entry] {
			t.Errorf("entry %s has no firewall call site", entry)
		}
	}
}

// A site class alone does not grant access to the ledger or to raw I/O.
func firewallRecorderSite(site, class, callee string) bool {
	if !slices.Contains(firewallSites[site].callees, callee) {
		return false
	}
	if directFirewallAccess(callee) {
		switch callee {
		case firewallStateRef:
			return class == siteFunnel && site == "internal/daemon/firewall_rollback_state.go:firewallStateFileFor"
		case "ReplaceFirewallState":
			return class == siteFunnel && site == "internal/daemon/firewall_rollback_state.go:restoreFirewallStateSnapshot"
		case "SaveLeaseCheckpoint":
			return class == siteManual && site == "internal/store/firewall_settle.go:PrepareFirewallRestore"
		case "SaveReplaceList": // an operator puts an archive back while CSM is stopped
			return class == siteManual && (path.Dir(site) == "cmd/csm" || site == "internal/store/archive.go:replaceArchive")
		case "replaceLocked":
			return class == siteCleanup && (site == "internal/store/firewall_settle.go:FirewallDB.importFirewall" ||
				site == "internal/store/firewall_settle.go:FirewallDB.ResetFirewallClock") ||
				class == siteFunnel && site == "internal/store/firewall_rows.go:FirewallDB.ReplaceFirewallState"
		case "commitRowsLocked":
			return class == siteCleanup && (site == "internal/store/firewall_settle.go:FirewallDB.importFirewall" ||
				site == "internal/store/firewall_settle.go:FirewallDB.finishImport") ||
				class == siteFunnel && site == "internal/store/firewall_rows.go:FirewallDB.replaceLocked"
		case nftCommandRef:
			return class == siteFunnel && site == "internal/daemon/control_firewall_batch.go:firewallRollbackCommand"
		}
		return false
	}
	switch firewallMutations[callee] {
	case recordLedger:
		// Only startup may mark unproven rows outside the owner.
		return (class == siteExecutor && strings.HasPrefix(site, "internal/admissionowner/")) ||
			(class == siteFunnel && site == "internal/daemon/firewall_startup.go:gateFirewallRows" && callee == "MarkBlockActionsUnverified")
	case recordExpiry:
		return class == siteCleanup && site == "internal/daemon/daemon.go:Daemon.heartbeat"
	case recordStartup:
		return (class == siteCleanup && strings.HasPrefix(site, "internal/daemon/")) ||
			(class == siteCleanup && (callee == "FinishClockReset" || callee == "FinishClockResetFromCopies") && site == "internal/store/firewall_settle.go:finishFirewallClockReset") ||
			(class == siteFunnel && strings.HasPrefix(site, "internal/daemon/firewall_startup.go:")) ||
			(class == siteManual && callee == "FinishClockReset" && site == "cmd/csm/store_reset_clock.go:runStoreResetClock")
	case recordRefresh:
		return class == siteCleanup || (class == siteFunnel && site == "internal/daemon/mailranges.go:mailRangesReapplyFn")
	}
	return class != siteExecutor
}

const (
	firewallStateRef      = "firewall state path"
	firewallStateWriteRef = "firewall state write"
	nftCommandRef         = "nft command"
	nftPackageRef         = "package uses nftables"
)

func directFirewallAccess(name string) bool {
	return name == firewallStateRef || name == nftCommandRef || name == "NETLINK_NETFILTER" ||
		name == "ReplaceFirewallState" || name == "ResetFirewallClock" || name == "SaveLeaseCheckpoint" || name == "SaveReplaceList" ||
		name == "replaceLocked" || name == "commitRowsLocked" || name == "Flush" || nftMutation(name)
}

func firewallMutationSites(calls map[string][]string, classes map[string]firewallRoute, unrelated firewallExclusions) map[string][]string {
	watched := map[string]bool{}
	for name := range firewallMutations {
		watched[name] = true
	}
	// Shared wrappers are watched at their callers as well as their bodies.
	// Direct store access is already checked below. Inside the engine the
	// recorder test follows it back to every exported operation.
	for site, route := range classes {
		if name := firewallSiteName(site); route.class == siteFunnel && !directFirewallAccess(name) {
			watched[name] = true
		}
	}
	sites := map[string][]string{}
	for site, callees := range calls {
		// The engine's underlying I/O is checked through its exported
		// operations. Other packages have to account for direct access.
		outside := path.Dir(site) != "internal/firewall"
		for i, reference := range callees {
			callee := firewallReferenceName(reference)
			direct := outside && directFirewallAccess(callee) && (callee != "Flush" || slices.Contains(callees, nftPackageRef))
			if (watched[callee] || direct) && !unrelated.excludes(site, callees, i) && !slices.Contains(sites[site], callee) {
				sites[site] = append(sites[site], callee)
			}
		}
	}
	return sites
}

func firewallSiteName(site string) string {
	return firewallReferenceName(site[strings.LastIndex(site, ":")+1:])
}

func firewallReferenceName(reference string) string {
	switch {
	case reference == firewallStateWriteRef:
		return firewallStateRef
	case strings.HasPrefix(reference, nftCommandRef+" "):
		return nftCommandRef
	}
	return reference[strings.LastIndex(reference, ".")+1:]
}

// firewallCallers maps each production function
// to the names it calls or hands on as values: every selected name, and
// plain function references, including values stored in containers or sent
// through channels. Selectors retain their receiver to distinguish name
// collisions. Package-level initializers keep their variable name so callers
// of a stored function can be classified too.
func firewallCallers(t *testing.T, root string) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	nftPackages := map[string]bool{}
	err := filepath.WalkDir(root, sourcewalk.IgnoreVanished(root, func(file string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, file)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if file != root && (strings.HasPrefix(d.Name(), ".") || d.Name() == "testdata" || d.Name() == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(file, ".go") || strings.HasSuffix(file, "_test.go") {
			return nil
		}
		fset := token.NewFileSet()
		f, perr := parser.ParseFile(fset, file, nil, parser.SkipObjectResolution)
		if perr != nil {
			return perr
		}
		for _, imp := range f.Imports {
			if name, _ := strconv.Unquote(imp.Path.Value); name == "github.com/google/nftables" {
				nftPackages[path.Dir(rel)] = true
			}
		}
		firewallDeclarations(rel, f, func(site string, body ast.Node) {
			out[site] = append(out[site], firewallReferences(t, fset, body)...)
		})
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	// A connection can be declared in a different file from its Flush.
	for site := range out {
		if nftPackages[path.Dir(site)] {
			out[site] = append(out[site], nftPackageRef)
		}
	}
	return out
}

func firewallExpression(t *testing.T, fset *token.FileSet, expr ast.Expr) string {
	t.Helper()
	var b bytes.Buffer
	if err := format.Node(&b, fset, expr); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// Only an immediate read consumes the path without handing it on.
func firewallStateRead(t *testing.T, fset *token.FileSet, stack []ast.Node) bool {
	for i := len(stack) - 1; i >= 0; i-- {
		call, ok := stack[i].(*ast.CallExpr)
		if !ok {
			return false
		}
		switch firewallExpression(t, fset, call.Fun) {
		case "filepath.Join":
			continue
		case "os.ReadFile", "os.Stat", "readClockResetState", "readClockResetFile":
			return true
		default:
			return false
		}
	}
	return false
}

// Collect references in every expression position, including method values
// and plain callbacks. A field declaration or struct field key is not a use.
func firewallReferences(t *testing.T, fset *token.FileSet, node ast.Node) []string {
	t.Helper()
	var refs []string
	ast.PreorderStack(node, nil, func(n ast.Node, stack []ast.Node) bool {
		if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			value, _ := strconv.Unquote(lit.Value)
			switch {
			case value == "state.json" || strings.HasSuffix(value, "/state.json"):
				if !firewallStateRead(t, fset, stack) {
					refs = append(refs, firewallStateRef)
				}
			case value == "nft" || strings.HasSuffix(value, "/nft"):
				// Pin the actual arguments of a read-only command.
				ref := nftCommandRef
				if len(stack) > 0 {
					if call, ok := stack[len(stack)-1].(*ast.CallExpr); ok {
						ref += " " + firewallExpression(t, token.NewFileSet(), call)
					}
				}
				refs = append(refs, ref)
			}
			return true
		}
		id, ok := n.(*ast.Ident)
		if !ok {
			return true
		}
		name := id.Name
		if len(stack) != 0 {
			switch parent := stack[len(stack)-1].(type) {
			case *ast.SelectorExpr:
				if parent.Sel == id {
					name = firewallExpression(t, fset, parent)
				}
			case *ast.Field:
				if slices.Contains(parent.Names, id) {
					return true
				}
			case *ast.KeyValueExpr:
				if parent.Key == id {
					return true
				}
			case *ast.ValueSpec:
				if slices.Contains(parent.Names, id) {
					return true
				}
			}
		}
		refs = append(refs, name)
		return true
	})
	// A reader can turn into a writer without another path literal.
	if slices.Contains(refs, firewallStateRef) {
		var effects firewallEffects
		for _, ref := range refs {
			if ref != firewallStateRef {
				effects.add(firewallReferenceName(ref))
			}
		}
		if effects.save {
			for i, ref := range refs {
				if ref == firewallStateRef {
					refs[i] = firewallStateWriteRef
				}
			}
		}
	}
	return refs
}

// Keep the same keys for the engine walk and the call site inventory.
func firewallDeclarations(rel string, f *ast.File, visit func(string, ast.Node)) {
	for _, decl := range f.Decls {
		if gen, ok := decl.(*ast.GenDecl); ok {
			for _, spec := range gen.Specs {
				values, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				if len(values.Names) == len(values.Values) {
					for i, value := range values.Values {
						// The value wrapper also visits a bare function alias.
						visit(rel+":"+values.Names[i].Name, &ast.ValueSpec{Values: []ast.Expr{value}})
					}
				} else {
					// A tuple initializer can hand the callback to either
					// result. Keep both names in the conservative inventory.
					for _, name := range values.Names {
						visit(rel+":"+name.Name, values)
					}
				}
			}
		} else if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil {
			visit(stampSiteKey(rel, decl), fn.Body)
		}
	}
}
