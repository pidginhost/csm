package privops

import (
	"slices"
	"testing"
)

// actionRecorders names the durable record of each operation that has one.
// The gates behind it are TestLedgerIntentPrecedesEngine (admissionowner),
// TestJournalIntentPrecedesState (firewall) and
// TestFirewallMutationsHaveRecorders (checks).
var actionRecorders = map[string][]string{
	"respond.block_ip":           {"ledger", "journal"},
	"integrate.firewall_ruleset": {"journal"},
	"operate.manual_firewall":    {"journal"},
}

// unrecordedActions change the host without a record that survives a crash
// between the intent and the outcome. Issue #6 tracks them. Take an entry out
// when its operation gets a recorder; a new operation needs one from the start.
var unrecordedActions = []string{
	"detect.af_alg_sockets",
	"detect.af_alg_writes",
	"detect.bpf_probe",
	"detect.file_placement_bpf",
	"detect.kernel_livepatch_probe",
	"detect.mail_queue_probe",
	"detect.os_updates",
	"detect.outbound_connections",
	"detect.parse_worker_memory",
	"detect.parse_worker_units",
	"detect.phptaint_worker_memory",
	"detect.phptaint_worker_units",
	"detect.process_exec",
	"detect.sensitive_file_writes",
	"detect.unexplained_root",
	"detect.yara_worker_memory",
	"detect.yara_worker_units",
	"integrate.antispam",
	"integrate.antispam_ip_map",
	"integrate.antispam_learn",
	"integrate.auditd_rules",
	"integrate.challenge_port_gate",
	"integrate.challenge_snippet",
	"integrate.modsec_include",
	"integrate.modsec_section",
	"integrate.panel_plugin",
	"integrate.php_shield",
	"integrate.php_shield_versions",
	"integrate.waf_vendor_rules",
	"integrate.web_peer_log",
	"operate.apply_hardening",
	"operate.clear_stalwart_ban",
	"operate.delete_forwarder",
	"operate.export_archives",
	"operate.harden_host",
	"operate.install_service",
	"operate.manual_remediation",
	"operate.rehash",
	"operate.release_mailbox",
	"operate.restore_backup",
	"operate.stalwart_setup",
	"operate.truncate_error_log",
	"operate.undo_hardening",
	"respond.af_alg_enforce",
	"respond.af_alg_kill",
	"respond.af_alg_marker",
	"respond.bpf_deny_egress",
	"respond.clean_file",
	"respond.database_cleanup",
	"respond.enforce_permissions",
	"respond.fix_wp_cron",
	"respond.forward_guard",
	"respond.freeze_mail",
	"respond.hold_outgoing_mail",
	"respond.kill_process",
	"respond.mail_delivery_gate",
	"respond.quarantine_file",
	"respond.quarantine_mail",
	"respond.reapply_hardening",
	"respond.remove_preload_entry",
	"respond.remove_privilege_bits",
	"respond.restart_mail_auth",
	"respond.suspend_mailbox",
	"respond.virtual_patch",
}

func TestEveryHostChangeHasRecorder(t *testing.T) {
	known := map[string]bool{}
	for _, op := range Operations() {
		known[op.ID] = true
		recorders, recorded := actionRecorders[op.ID]
		open := slices.Contains(unrecordedActions, op.ID)
		// A declared host write still needs a recorder if its risk was
		// understated, and a live tier still needs one if a write was missed.
		changes := op.ChangesHost() || op.Risk.Number() >= RiskReversible.Number()
		switch {
		case changes && len(recorders) == 0 && !open:
			t.Errorf("%s changes the host and names no recorder", op.ID)
		case !changes && (recorded || open):
			t.Errorf("%s changes nothing on the host and needs no recorder", op.ID)
		case recorded && open:
			t.Errorf("%s is listed both with and without a recorder", op.ID)
		}
		for i, r := range recorders {
			if r != "ledger" && r != "journal" {
				t.Errorf("%s names %q, which is not a recorder", op.ID, r)
			}
			if slices.Contains(recorders[:i], r) {
				t.Errorf("%s names recorder %q twice", op.ID, r)
			}
		}
	}
	for id := range actionRecorders {
		if !known[id] {
			t.Errorf("actionRecorders lists unknown operation %s", id)
		}
	}
	for _, id := range unrecordedActions {
		if !known[id] {
			t.Errorf("unrecordedActions lists unknown operation %s", id)
		}
	}
	if !slices.IsSorted(unrecordedActions) || len(slices.Compact(slices.Clone(unrecordedActions))) != len(unrecordedActions) {
		t.Error("unrecordedActions must be sorted and free of duplicates")
	}
}
