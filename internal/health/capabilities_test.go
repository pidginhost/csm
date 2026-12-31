package health

import (
	"testing"

	"github.com/pidginhost/csm/internal/bpf"
	"github.com/pidginhost/csm/internal/firewall"
)

// TestBPFCapabilityStringsAppearWhenProbed asserts that the dynamic BPF
// capability strings stay in sync with bpf.Probe(): a string is present iff
// the matching probe field is true. Runs on every platform; on macOS the
// stub returns all-false and the test verifies absence.
func TestBPFCapabilityStringsAppearWhenProbed(t *testing.T) {
	caps := Capabilities()
	saw := map[string]bool{}
	for _, c := range caps {
		saw[c] = true
	}
	probed := bpfCapabilities()
	if probed.LSMAttach && !saw["bpf-lsm-attach"] {
		t.Error("LSMAttach probed true but capability string missing")
	}
	if probed.CgroupSock && !saw["bpf-cgroup-sock"] {
		t.Error("CgroupSock probed true but capability string missing")
	}
	if probed.Tracepoint && !saw["bpf-tracepoint"] {
		t.Error("Tracepoint probed true but capability string missing")
	}
	if probed.Ringbuf && !saw["bpf-ringbuf"] {
		t.Error("Ringbuf probed true but capability string missing")
	}
	if !probed.LSMAttach && saw["bpf-lsm-attach"] {
		t.Error("LSMAttach probed false but capability string present")
	}
	if !probed.CgroupSock && saw["bpf-cgroup-sock"] {
		t.Error("CgroupSock probed false but capability string present")
	}
	if !probed.Tracepoint && saw["bpf-tracepoint"] {
		t.Error("Tracepoint probed false but capability string present")
	}
	if !probed.Ringbuf && saw["bpf-ringbuf"] {
		t.Error("Ringbuf probed false but capability string present")
	}
	// Keep the bpf import live on macOS, where every probed field is false
	// and none of the conditional branches above reference the package.
	_ = bpf.Capabilities{}
}

func TestIncidentCapabilityAlwaysPresent(t *testing.T) {
	if !contains(Capabilities(), "incidents.v1") {
		t.Error("incidents.v1 capability missing")
	}
}

func TestApacheShieldCapabilityAlwaysPresent(t *testing.T) {
	if !contains(Capabilities(), "php_shield.apache_lock.v1") {
		t.Error("php_shield.apache_lock.v1 capability missing")
	}
}

// Config loading rejects unknown keys, so an orchestrator must see this before
// it writes a backup block.
func TestScheduledBackupCapabilityAlwaysPresent(t *testing.T) {
	if !contains(Capabilities(), "store.backup.schedule.v1") {
		t.Error("store.backup.schedule.v1 capability missing")
	}
}

// Orchestrators check this before they write webui.require_mfa, which an
// older daemon rejects as an unknown key.
func TestWebUIMFACapabilityAlwaysPresent(t *testing.T) {
	if !contains(Capabilities(), "webui.mfa.totp.v1") {
		t.Error("webui.mfa.totp.v1 capability missing")
	}
}

func TestBPFEnforcementAvailableCapabilityAlwaysPresent(t *testing.T) {
	if !contains(Capabilities(), "bpf_enforcement.available.v1") {
		t.Error("bpf_enforcement.available.v1 capability missing")
	}
}

func TestPrefsAndUndoCapabilitiesAlwaysPresent(t *testing.T) {
	caps := Capabilities()
	for _, want := range []string{"webui.prefs.v1", "webui.undo.v1"} {
		if !contains(caps, want) {
			t.Errorf("%s capability missing", want)
		}
	}
}

func TestMailVisibilityCapabilitiesAlwaysPresent(t *testing.T) {
	caps := Capabilities()
	for _, want := range []string{"mail.filter.exfil.v1", "mail.queue.composition.v1", "mail.forward_guard.v1", "mail.antispam.v1"} {
		if !contains(caps, want) {
			t.Errorf("%s capability missing", want)
		}
	}
}

func TestForwarderDeleteCapabilityAlwaysPresent(t *testing.T) {
	if !contains(Capabilities(), "mail.forwarders.delete.v1") {
		t.Error("mail.forwarders.delete.v1 capability missing")
	}
	if !contains(Capabilities(), "mcp.readonly.v1") {
		t.Error("mcp.readonly.v1 capability missing")
	}
}

func TestDailySummaryCapabilityAlwaysPresent(t *testing.T) {
	if !contains(Capabilities(), "alerts.daily_summary.v1") {
		t.Error("alerts.daily_summary.v1 capability missing")
	}
}

func TestCustomerBlockCapabilityAlwaysPresent(t *testing.T) {
	if !contains(Capabilities(), "alerts.customer_block.v1") {
		t.Error("alerts.customer_block.v1 capability missing")
	}
}

func TestHTTPScannerProfileCapabilityAlwaysPresent(t *testing.T) {
	if !contains(Capabilities(), "detect.http_scanner_profile.v1") {
		t.Error("detect.http_scanner_profile.v1 capability missing")
	}
}

func TestChallengeStatsCapabilityAlwaysPresent(t *testing.T) {
	if !contains(Capabilities(), "challenge.stats.v1") {
		t.Error("challenge.stats.v1 capability missing")
	}
}

// TestConnectionTrackerCapabilityWhenBPFActive asserts the per-feature
// "bpf-connection-tracker" string appears iff the connection_tracker
// backend has been set to BPF.
func TestConnectionTrackerCapabilityWhenBPFActive(t *testing.T) {
	bpf.SetActive("connection_tracker", bpf.BackendBPF)
	if !contains(Capabilities(), "bpf-connection-tracker") {
		t.Error("bpf-connection-tracker missing when backend is BPF")
	}

	bpf.SetActive("connection_tracker", bpf.BackendLegacy)
	if contains(Capabilities(), "bpf-connection-tracker") {
		t.Error("bpf-connection-tracker present when backend is legacy")
	}

	bpf.SetActive("connection_tracker", bpf.BackendNone)
	if contains(Capabilities(), "bpf-connection-tracker") {
		t.Error("bpf-connection-tracker present when backend is none")
	}
}

func TestAFAlgCapabilityWhenBPFActive(t *testing.T) {
	bpf.SetActive("af_alg", bpf.BackendBPF)
	if !contains(Capabilities(), "bpf-af-alg-live") {
		t.Error("bpf-af-alg-live missing when AF_ALG backend is BPF")
	}

	bpf.SetActive("af_alg", bpf.BackendLegacy)
	if contains(Capabilities(), "bpf-af-alg-live") {
		t.Error("bpf-af-alg-live present when AF_ALG backend is legacy")
	}

	bpf.SetActive("af_alg", bpf.BackendNone)
	if contains(Capabilities(), "bpf-af-alg-live") {
		t.Error("bpf-af-alg-live present when AF_ALG backend is none")
	}
}

func TestExecMonitorCapabilityWhenBPFActive(t *testing.T) {
	bpf.SetActive("exec_monitor", bpf.BackendBPF)
	if !contains(Capabilities(), "bpf-exec-monitor") {
		t.Error("bpf-exec-monitor missing when exec backend is BPF")
	}

	bpf.SetActive("exec_monitor", bpf.BackendLegacy)
	if contains(Capabilities(), "bpf-exec-monitor") {
		t.Error("bpf-exec-monitor present when exec backend is legacy")
	}

	bpf.SetActive("exec_monitor", bpf.BackendNone)
	if contains(Capabilities(), "bpf-exec-monitor") {
		t.Error("bpf-exec-monitor present when exec backend is none")
	}
}

func TestSensitiveFilesCapabilityWhenBPFActive(t *testing.T) {
	bpf.SetActive("sensitive_files", bpf.BackendBPF)
	if !contains(Capabilities(), "bpf-sensitive-files") {
		t.Error("bpf-sensitive-files missing when sensitive_files backend is BPF")
	}

	bpf.SetActive("sensitive_files", bpf.BackendLegacy)
	if contains(Capabilities(), "bpf-sensitive-files") {
		t.Error("bpf-sensitive-files present when sensitive_files backend is legacy")
	}

	bpf.SetActive("sensitive_files", bpf.BackendNone)
	if contains(Capabilities(), "bpf-sensitive-files") {
		t.Error("bpf-sensitive-files present when sensitive_files backend is none")
	}
}

func contains(haystack []string, needle string) bool {
	for _, s := range haystack {
		if s == needle {
			return true
		}
	}
	return false
}

func TestFirewallCapabilitiesMatchPlatformSupport(t *testing.T) {
	caps := Capabilities()
	for _, want := range []string{"firewall.rollback.v1", "firewall.dos_exempt.v1", "firewall.protocol_allow.v1", "firewall.drop_ipv4_options.v1", "firewall.block_forwarded.v1", "firewall.tcp_in_allow.v1", "firewall.action_undo.v1"} {
		if got := contains(caps, want); got != firewall.Supported() {
			t.Errorf("%s present = %t, firewall supported = %t", want, got, firewall.Supported())
		}
	}
}

// A repeated string makes an orchestrator's feature-detect count wrong and is
// the shape a copy-pasted entry takes.
func TestCapabilitiesHaveNoDuplicates(t *testing.T) {
	seen := make(map[string]bool)
	for _, capability := range Capabilities() {
		if seen[capability] {
			t.Errorf("duplicate capability %q", capability)
		}
		seen[capability] = true
	}
}

// The phpanel agent checks this before relying on `csm rehash --fragment`.
func TestConfdRehashFragmentCapabilityAlwaysPresent(t *testing.T) {
	if !contains(Capabilities(), "confd.rehash.fragment.v1") {
		t.Error("confd.rehash.fragment.v1 capability missing")
	}
}

// The panel checks this before offering antispam on a Postfix host.
func TestCapabilitiesIncludeAntispamOnPostfix(t *testing.T) {
	if !contains(Capabilities(), "mail.antispam.postfix.v1") {
		t.Fatal("mail.antispam.postfix.v1 capability missing")
	}
}

func TestCapabilitiesIncludeLearning(t *testing.T) {
	if !contains(Capabilities(), "mail.antispam.learning.v1") {
		t.Fatal("mail.antispam.learning.v1 capability missing")
	}
}

// The panel checks this before offering learning on a Postfix host.
func TestCapabilitiesIncludeLearningOnPostfix(t *testing.T) {
	if !contains(Capabilities(), "mail.antispam.learning.postfix.v1") {
		t.Fatal("mail.antispam.learning.postfix.v1 capability missing")
	}
}

func TestPlacementCapabilityWhenBPFActive(t *testing.T) {
	restoreActive(t, "placement")
	bpf.SetActive("placement", bpf.BackendBPF)
	if !contains(Capabilities(), "bpf-file-placement") {
		t.Error("bpf-file-placement missing when placement backend is BPF")
	}

	bpf.SetActive("placement", bpf.BackendLegacy)
	if contains(Capabilities(), "bpf-file-placement") {
		t.Error("bpf-file-placement present when placement backend is legacy")
	}

	bpf.SetActive("placement", bpf.BackendNone)
	if contains(Capabilities(), "bpf-file-placement") {
		t.Error("bpf-file-placement present when placement backend is none")
	}
}

func TestSupportBundleCapability(t *testing.T) {
	if !contains(Capabilities(), "support_bundle.v1") {
		t.Error("support_bundle.v1 capability missing")
	}
}

func TestResponsePreviewCapability(t *testing.T) {
	if !contains(Capabilities(), "response.preview_diff.v1") {
		t.Error("missing response preview capability")
	}
}

func TestCapabilitiesAdvertiseKernelMitigationStatus(t *testing.T) {
	for _, c := range Capabilities() {
		if c == "status.kernel_mitigations.v1" {
			return
		}
	}
	t.Fatal("status.kernel_mitigations.v1 missing")
}

func TestJavaRuntimeExposureCapability(t *testing.T) {
	if !contains(Capabilities(), "detect.java_runtime_exposure.v1") {
		t.Fatal("missing JVM exposure capability")
	}
}

func TestOSSecurityUpdatesCapability(t *testing.T) {
	if !contains(Capabilities(), "detect.os_security_updates.v1") {
		t.Fatal("missing OS security updates capability")
	}
}

func TestJavaShellCapability(t *testing.T) {
	if !contains(Capabilities(), "detect.java_spawned_shell.v1") {
		t.Error("Java shell detection is missing from capabilities")
	}
}

func TestWPCommentFloodCapability(t *testing.T) {
	if !contains(Capabilities(), "detect.wp_comment_flood.v1") {
		t.Error("WordPress comment flood detection capability missing")
	}
}

func TestAdmissionPreviewEntriesCapability(t *testing.T) {
	if !contains(Capabilities(), "status.admission.preview_entries.v1") {
		t.Error("missing admission preview entries capability")
	}
}

func TestAuditTechniquesCapability(t *testing.T) {
	if !contains(Capabilities(), "audit.fields.attack_techniques.v1") {
		t.Error("missing audit technique capability")
	}
}
