package checks

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/platform"
)

func TestEvaluateDistroEOL_SupportedUbuntu(t *testing.T) {
	info := platform.Info{OS: platform.OSUbuntu, OSVersion: "24.04"}
	results := evaluateDistroEOL(info, "Ubuntu 24.04 LTS", distroTestNow)
	if len(results) != 1 {
		t.Fatalf("want 1 result, got %d", len(results))
	}
	r := results[0]
	if r.Status != "pass" {
		t.Errorf("Ubuntu 24.04 should pass, got %q (msg: %s)", r.Status, r.Message)
	}
	if r.Message != "Ubuntu 24.04 LTS" {
		t.Errorf("message = %q, want PRETTY_NAME", r.Message)
	}
}

func TestEvaluateDistroEOL_EOLUbuntu(t *testing.T) {
	info := platform.Info{OS: platform.OSUbuntu, OSVersion: "18.04"}
	results := evaluateDistroEOL(info, "Ubuntu 18.04 LTS", distroTestNow)
	r := results[0]
	if r.Status != "fail" {
		t.Errorf("Ubuntu 18.04 should fail, got %q", r.Status)
	}
	if !strings.Contains(r.Fix, "LTS") {
		t.Errorf("Fix should mention LTS for Debian family: %q", r.Fix)
	}
	if !strings.Contains(r.Message, "18") {
		t.Errorf("Message should contain major version, got %q", r.Message)
	}
}

func TestEvaluateDistroEOL_SupportedAlma(t *testing.T) {
	info := platform.Info{OS: platform.OSAlma, OSVersion: "10.0"}
	results := evaluateDistroEOL(info, "AlmaLinux 10.0", distroTestNow)
	r := results[0]
	if r.Status != "pass" {
		t.Errorf("Alma 10 should pass, got %q", r.Status)
	}
}

func TestEvaluateDistroEOL_EOLCentOS(t *testing.T) {
	info := platform.Info{OS: platform.OSCentOS, OSVersion: "7"}
	results := evaluateDistroEOL(info, "CentOS Linux 7 (Core)", distroTestNow)
	r := results[0]
	if r.Status != "fail" {
		t.Errorf("CentOS 7 should fail, got %q", r.Status)
	}
}

func TestEvaluateDistroEOL_CentOS8StillFails(t *testing.T) {
	info := platform.Info{OS: platform.OSCentOS, OSVersion: "8"}
	results := evaluateDistroEOL(info, "CentOS Linux 8", distroTestNow)
	r := results[0]
	if r.Status != "fail" {
		t.Errorf("CentOS 8 should fail, got %q", r.Status)
	}
	if !strings.Contains(r.Message, "CentOS") {
		t.Errorf("expected CentOS-specific message, got %q", r.Message)
	}
}

func TestEvaluateDistroEOL_UnknownOS(t *testing.T) {
	results := evaluateDistroEOL(platform.Info{}, "", distroTestNow)
	r := results[0]
	if r.Status != "warn" {
		t.Errorf("unknown OS should warn, got %q", r.Status)
	}
	if r.Message != "Unable to determine distribution version" {
		t.Errorf("unexpected message: %q", r.Message)
	}
}

func TestEvaluateDistroEOL_UnparseableVersion(t *testing.T) {
	info := platform.Info{OS: platform.OSUbuntu, OSVersion: "jammy"}
	results := evaluateDistroEOL(info, "Ubuntu jammy", distroTestNow)
	r := results[0]
	if r.Status != "warn" {
		t.Errorf("unparseable version should warn, got %q", r.Status)
	}
}

func TestEvaluateDistroEOL_UnknownDistroFallback(t *testing.T) {
	// Use an OS value not in distroEOLPolicy (e.g. an empty placeholder
	// we can't hit without adding new OS constants, so simulate with Debian
	// after clearing policy — instead just assert the path by using an OS
	// we haven't added to policy).
	info := platform.Info{OS: platform.OSFamily("openbsd"), OSVersion: "7.5"}
	results := evaluateDistroEOL(info, "OpenBSD 7.5", distroTestNow)
	r := results[0]
	if r.Status != "warn" {
		t.Errorf("unknown distro should warn, got %q", r.Status)
	}
}

// distroTestNow is a day on which each release these tests use has a known state.
var distroTestNow = time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)

func TestEvaluateDistroEOLFollowsSupportDates(t *testing.T) {
	for _, tc := range []struct {
		os      platform.OSFamily
		version string
		now     string
		status  string
		message string
	}{
		{platform.OSUbuntu, "20.04", "2025-05-31", "pass", ""},
		{platform.OSUbuntu, "20.04", "2025-06-01", "fail", "Ubuntu Pro"},
		{platform.OSUbuntu, "22.04", "2026-12-26", "pass", ""},
		{platform.OSUbuntu, "22.04", "2027-06-01", "fail", "2027-05-31"},
		{platform.OSUbuntu, "26.04", "2026-12-26", "pass", ""},
		// Interim releases get nine months.
		{platform.OSUbuntu, "23.10", "2026-12-26", "fail", "2024-07-31"},
		{platform.OSUbuntu, "26.10", "2027-07-31", "pass", ""},
		{platform.OSUbuntu, "26.10", "2027-08-01", "fail", "2027-07-31"},
		{platform.OSUbuntu, "28.04", "2028-06-01", "pass", ""},
		{platform.OSUbuntu, "16.04", "2026-12-26", "fail", ""},
		{platform.OSDebian, "10", "2026-12-26", "fail", ""},
		{platform.OSDebian, "11", "2026-08-31", "pass", "Debian LTS"},
		{platform.OSDebian, "11", "2026-09-01", "fail", "2026-08-31"},
		{platform.OSDebian, "12", "2026-07-11", "pass", ""},
		{platform.OSDebian, "12", "2026-07-12", "pass", "Debian LTS"},
		{platform.OSDebian, "14", "2026-12-26", "pass", ""},
		{platform.OSAlma, "8.10", "2029-05-31", "pass", ""},
		{platform.OSAlma, "8.10", "2029-06-01", "fail", "2029-05-31"},
		{platform.OSRocky, "9.9", "2026-12-26", "pass", ""},
		{platform.OSRHEL, "7.9", "2026-12-26", "fail", ""},
		{platform.OSRHEL, "10.1", "2026-12-26", "pass", ""},
		{platform.OSCloudLinux, "7.9", "2024-06-30", "pass", ""},
		{platform.OSCloudLinux, "7.9", "2026-12-26", "fail", "2027-06-30"},
		{platform.OSCloudLinux, "8.10", "2026-12-26", "pass", ""},
	} {
		now, err := time.Parse(time.DateOnly, tc.now)
		if err != nil {
			t.Fatal(err)
		}
		r := evaluateDistroEOL(platform.Info{OS: tc.os, OSVersion: tc.version}, "", now)[0]
		if r.Status != tc.status || !strings.Contains(r.Message, tc.message) || r.NotChecked {
			t.Errorf("%s %s on %s = %s (%s), want %s naming %q", tc.os, tc.version, tc.now, r.Status, r.Message, tc.status, tc.message)
		}
		if tc.status == "pass" && tc.message == "" && strings.Contains(r.Message, "LTS") {
			t.Errorf("%s %s on %s: unexpected note in %q", tc.os, tc.version, tc.now, r.Message)
		}
	}
}

func TestIsPrivateOrLoopback(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"127.0.0.1", true},
		{"::1", true},
		{"10.0.0.1", true},
		{"10.255.255.255", true},
		{"192.168.1.1", true},
		{"172.16.0.1", true},
		{"172.31.255.255", true},
		{"172.15.0.1", false},
		{"172.32.0.1", false},
		{"8.8.8.8", false},
		{"0.0.0.0", false},
		{"fd12:3456::1", true},
		{"fc00::1", true},
	}
	for _, c := range cases {
		got := isLocalBindAddress(c.ip)
		if got != c.want {
			t.Errorf("isLocalBindAddress(%q) = %v, want %v", c.ip, got, c.want)
		}
	}
}

func TestEvaluateAlgifAEAD_BlockedAndNotLoaded(t *testing.T) {
	confs := map[string]string{
		"/etc/modprobe.d/csm-disable-algif.conf": "install algif_aead /bin/false\n",
	}
	r := evaluateAlgifAEAD(false, confs)
	if r.Status != "pass" {
		t.Errorf("status = %q, want pass (msg: %s)", r.Status, r.Message)
	}
	if r.Name != "os_algif_aead_blocked" {
		t.Errorf("name = %q, want os_algif_aead_blocked", r.Name)
	}
}

func TestEvaluateAlgifAEAD_BlacklistDirectiveAlsoCounts(t *testing.T) {
	confs := map[string]string{
		"/etc/modprobe.d/local.conf": "blacklist algif_aead\n",
	}
	r := evaluateAlgifAEAD(false, confs)
	if r.Status != "pass" {
		t.Errorf("blacklist directive should pass, got %q", r.Status)
	}
}

func TestEvaluateAlgifAEAD_NotBlockedAndNotLoaded(t *testing.T) {
	r := evaluateAlgifAEAD(false, nil)
	if r.Status != "fail" {
		t.Errorf("status = %q, want fail", r.Status)
	}
	if !strings.Contains(r.Fix, "modprobe.d") {
		t.Errorf("fix should mention modprobe.d, got %q", r.Fix)
	}
	if !strings.Contains(r.Fix, "algif_aead") {
		t.Errorf("fix should name the module, got %q", r.Fix)
	}
}

func TestEvaluateAlgifAEAD_LoadedIsAlwaysFail(t *testing.T) {
	// Even if a blacklist file is present, a currently-loaded module is a fail —
	// the operator must unload it for the mitigation to take effect this boot.
	confs := map[string]string{
		"/etc/modprobe.d/csm-disable-algif.conf": "install algif_aead /bin/false\n",
	}
	r := evaluateAlgifAEAD(true, confs)
	if r.Status != "fail" {
		t.Errorf("loaded module should fail regardless of blacklist, got %q", r.Status)
	}
	if !strings.Contains(r.Fix, "modprobe -r") {
		t.Errorf("fix should include modprobe -r, got %q", r.Fix)
	}
}

func TestEvaluateAlgifAEAD_CommentedDirectiveDoesNotCount(t *testing.T) {
	confs := map[string]string{
		"/etc/modprobe.d/local.conf": "# blacklist algif_aead\n",
	}
	r := evaluateAlgifAEAD(false, confs)
	if r.Status != "fail" {
		t.Errorf("commented directive should not count as blacklisted, got %q", r.Status)
	}
}

func TestEvaluateAlgifAEAD_InstallReloadDirectiveDoesNotCount(t *testing.T) {
	// `install algif_aead /sbin/modprobe --ignore-install algif_aead` is the
	// idiomatic re-load form: it overrides the default load path but still
	// loads the module. It must NOT be treated as blocking.
	confs := map[string]string{
		"/etc/modprobe.d/local.conf": "install algif_aead /sbin/modprobe --ignore-install algif_aead\n",
	}
	r := evaluateAlgifAEAD(false, confs)
	if r.Status != "fail" {
		t.Errorf("install-via-modprobe re-load should NOT count as blocked, got %q", r.Status)
	}
}

func TestEvaluateAlgifAEAD_InstallWithoutReplacementIsIgnored(t *testing.T) {
	// Half-written `install algif_aead` (no replacement command) is malformed
	// and must not be claimed as a pass.
	confs := map[string]string{
		"/etc/modprobe.d/local.conf": "install algif_aead\n",
	}
	r := evaluateAlgifAEAD(false, confs)
	if r.Status != "fail" {
		t.Errorf("malformed install directive should not count as blocked, got %q", r.Status)
	}
}

func TestEvaluateAlgifAEAD_InstallViaWrapperWithModprobeInPathStillBlocks(t *testing.T) {
	// A wrapper binary whose path *contains* the substring "modprobe" but is
	// not /sbin/modprobe (or /usr/sbin/modprobe) does NOT re-load the module —
	// it just runs the wrapper. The check must classify this as a block, not
	// a re-load. Substring-style matching on the whole replacement line would
	// produce a false-negative here; basename matching does not.
	confs := map[string]string{
		"/etc/modprobe.d/local.conf": "install algif_aead /usr/local/bin/my-modprobe-wrapper /bin/false\n",
	}
	r := evaluateAlgifAEAD(false, confs)
	if r.Status != "pass" {
		t.Errorf("install via non-modprobe wrapper should count as blocked, got %q (msg: %s)", r.Status, r.Message)
	}
}

func TestEvaluateAlgifAEAD_BlockingParentAFAlgAlsoCounts(t *testing.T) {
	// algif_aead depends on af_alg. Blocking the parent module (af_alg)
	// is a sufficient mitigation — the AEAD submodule cannot load if its
	// parent cannot. Hardened CIS / hand-rolled images sometimes block
	// only the parent. The audit must recognise this state as protected.
	cases := []struct {
		desc string
		conf string
	}{
		{
			desc: "install af_alg /bin/false",
			conf: "install af_alg /bin/false\n",
		},
		{
			desc: "blacklist af_alg",
			conf: "blacklist af_alg\n",
		},
	}
	for _, c := range cases {
		t.Run(c.desc, func(t *testing.T) {
			confs := map[string]string{"/etc/modprobe.d/parent.conf": c.conf}
			r := evaluateAlgifAEAD(false, confs)
			if r.Status != "pass" {
				t.Errorf("%s should mark host as protected; got %q (msg: %s)", c.desc, r.Status, r.Message)
			}
		})
	}
}

func TestEvaluateAlgifAEAD_AFAlgInstallViaModprobeIsReloadNotBlock(t *testing.T) {
	// Same re-load discipline as for algif_aead: an `install af_alg`
	// directive that re-invokes /sbin/modprobe is loading the module
	// through an alternate path, not blocking it.
	confs := map[string]string{
		"/etc/modprobe.d/local.conf": "install af_alg /sbin/modprobe --ignore-install af_alg\n",
	}
	r := evaluateAlgifAEAD(false, confs)
	if r.Status != "fail" {
		t.Errorf("install-via-modprobe re-load of af_alg should NOT count as blocked; got %q", r.Status)
	}
}

func TestAuditAlgifAEAD_FailsWhenLoadedNoBlacklist(t *testing.T) {
	withMockOS(t, &mockOS{
		open: func(name string) (*os.File, error) {
			if name == "/proc/modules" {
				f, err := os.CreateTemp(t.TempDir(), "modules")
				if err != nil {
					return nil, err
				}
				_, _ = f.WriteString("algif_aead 16384 0 - Live 0x0\nbridge 200704 0 - Live 0x0\n")
				_, _ = f.Seek(0, 0)
				return f, nil
			}
			return nil, os.ErrNotExist
		},
		glob: func(pattern string) ([]string, error) {
			if pattern == "/etc/modprobe.d/*.conf" {
				return nil, nil
			}
			return nil, nil
		},
	})

	got := auditAlgifAEAD()
	if got.Status != "fail" {
		t.Errorf("status = %q, want fail (msg: %s)", got.Status, got.Message)
	}
	if !strings.Contains(got.Message, "loaded") {
		t.Errorf("message should mention loaded state, got %q", got.Message)
	}
}

func TestAuditAlgifAEAD_PassesWhenBlacklistedAndUnloaded(t *testing.T) {
	tmpDir := t.TempDir()
	confPath := filepath.Join(tmpDir, "csm-disable-algif.conf")
	if err := os.WriteFile(confPath, []byte("install algif_aead /bin/false\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	withMockOS(t, &mockOS{
		open: func(name string) (*os.File, error) {
			if name == "/proc/modules" {
				f, err := os.CreateTemp(t.TempDir(), "modules")
				if err != nil {
					return nil, err
				}
				_, _ = f.WriteString("bridge 200704 0 - Live 0x0\n")
				_, _ = f.Seek(0, 0)
				return f, nil
			}
			return nil, os.ErrNotExist
		},
		glob: func(pattern string) ([]string, error) {
			if pattern == "/etc/modprobe.d/*.conf" {
				return []string{confPath}, nil
			}
			return nil, nil
		},
		readFile: func(name string) ([]byte, error) {
			if name == confPath {
				return os.ReadFile(name)
			}
			return nil, os.ErrNotExist
		},
	})

	got := auditAlgifAEAD()
	if got.Status != "pass" {
		t.Errorf("status = %q, want pass (msg: %s)", got.Status, got.Message)
	}
}

func TestAuditAlgifAEAD_AppearsInOSAuditResults(t *testing.T) {
	results := auditOS()
	found := false
	for _, r := range results {
		if r.Name == "os_algif_aead_blocked" {
			found = true
			break
		}
	}
	if !found {
		t.Error("auditOS() did not include the algif_aead check")
	}
}

func TestAuditAlgifAEAD_WarnsWhenModprobeConfUnreadable(t *testing.T) {
	// On a host with a permission-hardened /etc/modprobe.d, glob may list a
	// file that ReadFile cannot open. Returning "fail" in that case would
	// claim "no blacklist exists" while in fact one might be present and
	// just unreadable. The wrapper must emit "warn" instead so the operator
	// notices the ambiguity.
	withMockOS(t, &mockOS{
		open: func(name string) (*os.File, error) {
			if name == "/proc/modules" {
				f, err := os.CreateTemp(t.TempDir(), "modules")
				if err != nil {
					return nil, err
				}
				_, _ = f.WriteString("bridge 200704 0 - Live 0x0\n")
				_, _ = f.Seek(0, 0)
				return f, nil
			}
			return nil, os.ErrNotExist
		},
		glob: func(pattern string) ([]string, error) {
			if pattern == "/etc/modprobe.d/*.conf" {
				return []string{"/etc/modprobe.d/locked.conf"}, nil
			}
			return nil, nil
		},
		readFile: func(name string) ([]byte, error) {
			return nil, os.ErrPermission
		},
	})

	got := auditAlgifAEAD()
	if got.Status != "warn" {
		t.Errorf("status = %q, want warn (msg: %s)", got.Status, got.Message)
	}
	if !strings.Contains(got.Message, "/etc/modprobe.d/locked.conf") {
		t.Errorf("message should name the unreadable file, got %q", got.Message)
	}
	if !strings.Contains(got.Message, "undetermined") {
		t.Errorf("message should signal the determination is undetermined, got %q", got.Message)
	}
}

func TestEvaluateAlgifAEAD_RecognisesCSMManagedMarker(t *testing.T) {
	// When the canonical CSM-managed marker file is present (the operator
	// ran `csm harden --copy-fail`), the audit message should call that out
	// explicitly so the operator can distinguish CSM-managed enforcement
	// from a hand-edited blacklist directive in some other modprobe.d file.
	confs := map[string]string{
		afAlgMarkerPath: canonicalAFAlgMarker,
	}
	r := evaluateAlgifAEAD(false, confs)
	if r.Status != "pass" {
		t.Fatalf("status = %q, want pass", r.Status)
	}
	if !strings.Contains(r.Message, "CSM-managed") {
		t.Errorf("message should mention CSM-managed enforcement; got %q", r.Message)
	}
}

func TestAuditAlgifAEAD_FailsOnBuiltInKernelEvenWithMarker(t *testing.T) {
	// Typical RHEL 8 / CloudLinux 8 case: CONFIG_CRYPTO_USER_API_AEAD=y,
	// the CSM marker is in place, modules show as not loaded, KernelCare
	// has no Copy Fail patch yet. The audit MUST report fail because the
	// modprobe blacklist is ineffective on a built-in kernel — the
	// previous behavior of returning pass was a false negative that
	// actively hid an exploitable host.
	confPath := "/etc/modprobe.d/csm-copy-fail-mitigation.conf"
	withMockOS(t, &mockOS{
		readFile: func(name string) ([]byte, error) {
			switch name {
			case "/proc/sys/kernel/osrelease":
				return []byte("4.18.0-553.44.1.lve.el8.x86_64\n"), nil
			case "/boot/config-4.18.0-553.44.1.lve.el8.x86_64":
				return []byte("CONFIG_CRYPTO_USER_API_AEAD=y\n"), nil
			case confPath:
				return []byte(canonicalAFAlgMarker), nil
			}
			return nil, os.ErrNotExist
		},
		open: func(name string) (*os.File, error) {
			if name == "/proc/modules" {
				f, err := os.CreateTemp(t.TempDir(), "modules")
				if err != nil {
					return nil, err
				}
				_, _ = f.WriteString("bridge 200704 0 - Live 0x0\n")
				_, _ = f.Seek(0, 0)
				return f, nil
			}
			return nil, os.ErrNotExist
		},
		glob: func(pattern string) ([]string, error) {
			if pattern == "/etc/modprobe.d/*.conf" {
				return []string{confPath}, nil
			}
			return nil, nil
		},
	})
	withMockCmd(t, &mockCmd{
		runAllowNonZero: func(name string, args ...string) ([]byte, error) {
			// kcarectl absent or no Copy Fail patch.
			return nil, nil
		},
	})

	got := auditAlgifAEAD()
	if got.Status != "fail" {
		t.Fatalf("status = %q, want fail (built-in kernel without livepatch is exploitable)", got.Status)
	}
	if !strings.Contains(got.Message, "built into the kernel") {
		t.Errorf("Message must explain the built-in case so the operator understands; got %q", got.Message)
	}
	if !strings.Contains(got.Fix, "KernelCare") || !strings.Contains(got.Fix, "seccomp") {
		t.Errorf("Fix must point at the actual remediations (KernelCare livepatch + seccomp); got %q", got.Fix)
	}
}

func TestAuditAlgifAEAD_PassesWhenLivepatchCoversCopyFail(t *testing.T) {
	// Same built-in kernel, but kcarectl reports a CVE-2026-31431
	// patch — the kernel is now actually safe. The audit must reflect
	// that and not keep nagging.
	withMockOS(t, &mockOS{
		readFile: func(name string) ([]byte, error) {
			switch name {
			case "/proc/sys/kernel/osrelease":
				return []byte("4.18.0-553.44.1.lve.el8.x86_64\n"), nil
			case "/boot/config-4.18.0-553.44.1.lve.el8.x86_64":
				return []byte("CONFIG_CRYPTO_USER_API_AEAD=y\n"), nil
			}
			return nil, os.ErrNotExist
		},
		open: func(name string) (*os.File, error) {
			if name == "/proc/modules" {
				f, err := os.CreateTemp(t.TempDir(), "modules")
				if err != nil {
					return nil, err
				}
				_, _ = f.Seek(0, 0)
				return f, nil
			}
			return nil, os.ErrNotExist
		},
	})
	withMockCmd(t, &mockCmd{
		run: func(name string, args ...string) ([]byte, error) {
			if name == "kcarectl" {
				return []byte("kpatch-cve: CVE-2026-31431\n"), nil
			}
			return nil, nil
		},
	})

	got := auditAlgifAEAD()
	if got.Status != "pass" {
		t.Errorf("livepatch-protected host should pass; got %q (%s)", got.Status, got.Message)
	}
	if !strings.Contains(got.Message, "KernelCare") {
		t.Errorf("Message should attribute the protection to KernelCare; got %q", got.Message)
	}
}

func TestNftInputDefaultDenyAcceptsPolicyBeforeHook(t *testing.T) {
	rules := `table inet filter {
    chain inbound {
        policy drop;
        type filter hook input priority filter;
    }
}`
	if !nftInputDefaultDeny(rules) {
		t.Fatal("input chain policy printed before hook was not detected")
	}
}

func TestNftInputDefaultDenyDoesNotResetAtNestedBlock(t *testing.T) {
	rules := `table inet filter {
    chain inbound {
        type filter hook input priority filter;
        jump {
            counter
        }
        policy drop;
    }
}`
	if !nftInputDefaultDeny(rules) {
		t.Fatal("nested block close reset input-chain state before policy")
	}
}

func TestNftInputDefaultDenyIgnoresRuleComments(t *testing.T) {
	rules := `table inet filter {
    chain inbound {
        type filter hook input priority filter; policy accept;
        counter comment "policy drop"
    }
    chain forward {
        type filter hook forward priority filter; policy drop;
        counter comment "hook input"
    }
}`
	if nftInputDefaultDeny(rules) {
		t.Fatal("nft rule comments were mistaken for input-chain policy metadata")
	}
}

func TestFedoraSupportEnd(t *testing.T) {
	info := platform.Info{OS: platform.OSFedora, OSVersion: "44", SupportEnd: "2027-05-19"}
	for _, tc := range []struct {
		day    int
		status string
	}{{19, "pass"}, {20, "fail"}} {
		result := evaluateDistroEOL(info, "Fedora Linux 44", supportDay(2027, 5, tc.day))[0]
		if result.Status != tc.status {
			t.Errorf("day %d: %+v", tc.day, result)
		}
	}
	info.SupportEnd = "unknown"
	if result := evaluateDistroEOL(info, "", distroTestNow)[0]; !result.NotChecked || result.Status != "warn" {
		t.Errorf("unknown support date: %+v", result)
	}
	info.OS, info.OSVersion, info.SupportEnd = platform.OSDebian, "13", "2000-01-01"
	if result := evaluateDistroEOL(info, "", distroTestNow)[0]; result.Status != "pass" {
		t.Errorf("overrode Debian policy: %+v", result)
	}
}

func TestDistroEOLUsesDerivativeSupportEndWithoutMajorVersion(t *testing.T) {
	for _, version := range []string{"", "rolling", "2026-stable"} {
		info := platform.Info{OS: "derivative", OSVersion: version, SupportEnd: "2027-05-19"}
		if got := evaluateDistroEOL(info, "", supportDay(2027, 5, 19))[0]; got.Status != "pass" || got.NotChecked || !strings.Contains(got.Message, "derivative") {
			t.Errorf("version %q on last supported day: %+v", version, got)
		}
		got := evaluateDistroEOL(info, "", supportDay(2027, 5, 20))[0]
		if got.Status != "fail" || got.NotChecked || !strings.Contains(got.Message, info.SupportEnd) || strings.Contains(got.Message, "major version") || strings.Contains(got.Fix, "LTS") {
			t.Errorf("version %q after support ended: %+v", version, got)
		}
	}
}

func TestServiceAuditKeepsFirewalld(t *testing.T) {
	withMockCmd(t, &mockCmd{run: func(string, ...string) ([]byte, error) {
		return []byte("firewalld.service enabled\nbluetooth.service enabled\n"), nil
	}})
	result := checkUnnecessaryServices()[0]
	if strings.Contains(result.Message+result.Fix, "firewalld") || !strings.Contains(result.Fix, "bluetooth") {
		t.Fatalf("service advice: %+v", result)
	}
}
