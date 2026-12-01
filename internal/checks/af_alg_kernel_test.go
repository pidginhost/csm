package checks

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigHasBuiltInAFAlgAEAD_DetectsYes(t *testing.T) {
	cfg := `CONFIG_CRYPTO_AEAD=y
CONFIG_CRYPTO_USER_API=y
CONFIG_CRYPTO_USER_API_AEAD=y
`
	if !configHasBuiltInAFAlgAEAD(cfg) {
		t.Error("=y line should be detected as built-in")
	}
}

func TestConfigHasBuiltInAFAlgAEAD_RejectsModule(t *testing.T) {
	cfg := `CONFIG_CRYPTO_USER_API_AEAD=m
`
	if configHasBuiltInAFAlgAEAD(cfg) {
		t.Error("=m (loadable module) must NOT be classified as built-in")
	}
}

func TestConfigHasBuiltInAFAlgAEAD_RejectsUnset(t *testing.T) {
	cfg := `# CONFIG_CRYPTO_USER_API_AEAD is not set
`
	if configHasBuiltInAFAlgAEAD(cfg) {
		t.Error("`is not set` form must NOT be classified as built-in")
	}
}

func TestConfigHasBuiltInAFAlgAEAD_RejectsAbsent(t *testing.T) {
	cfg := `CONFIG_KVM=y
CONFIG_X86_64=y
`
	if configHasBuiltInAFAlgAEAD(cfg) {
		t.Error("config without the key at all must return false")
	}
}

func TestConfigHasBuiltInAFAlgAEAD_TolerantOfWhitespace(t *testing.T) {
	cfg := "  CONFIG_CRYPTO_USER_API_AEAD=y  \n"
	if !configHasBuiltInAFAlgAEAD(cfg) {
		t.Error("leading/trailing whitespace should not defeat detection")
	}
}

func TestKcareReportsCopyFailPatched_PositiveMatch(t *testing.T) {
	// Real kcarectl --patch-info output shape, simplified.
	out := []byte(`kpatch-name: rhel8/4.18.0-553.X/CVE-2026-31431-copy-fail.patch
kpatch-cve: CVE-2026-31431
kpatch-cve-url: https://access.redhat.com/security/cve/CVE-2026-31431
`)
	if !kcareReportsCopyFailPatched(out) {
		t.Error("output containing CVE-2026-31431 should be detected as patched")
	}
}

func TestKcareReportsCopyFailPatched_NegativeWhenAbsent(t *testing.T) {
	// kcarectl output that lists OTHER CVEs but not Copy Fail.
	out := []byte(`kpatch-name: rhel8/4.18.0-553.X/CVE-2026-23001-foo.patch
kpatch-cve: CVE-2026-23001
kpatch-name: rhel8/4.18.0-553.X/CVE-2026-22998-bar.patch
kpatch-cve: CVE-2026-22998
`)
	if kcareReportsCopyFailPatched(out) {
		t.Error("output without CVE-2026-31431 must NOT be classified as patched")
	}
}

func TestKcareReportsCopyFailPatched_EmptyOutputIsNotPatched(t *testing.T) {
	if kcareReportsCopyFailPatched(nil) {
		t.Error("nil/empty kcarectl output must not be classified as patched")
	}
	if kcareReportsCopyFailPatched([]byte("")) {
		t.Error("empty kcarectl output must not be classified as patched")
	}
}

func TestKernelHasBuiltInAFAlgAEAD_ReadsBootConfig(t *testing.T) {
	// Mock /proc/sys/kernel/osrelease and /boot/config-<release>.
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
	})

	got := kernelHasBuiltInAFAlgAEAD()
	if !got {
		t.Error("expected built-in detection to succeed")
	}
}

func TestKernelHasBuiltInAFAlgAEAD_FallsBackToProcConfigGz(t *testing.T) {
	// Boot config absent (e.g. minimal image), but /proc/config.gz exposed.
	gzPayload := func(content string) []byte {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		_, _ = zw.Write([]byte(content))
		_ = zw.Close()
		return buf.Bytes()
	}

	withMockOS(t, &mockOS{
		readFile: func(name string) ([]byte, error) {
			switch name {
			case "/proc/sys/kernel/osrelease":
				return []byte("6.1.0-test\n"), nil
			case "/proc/config.gz":
				return gzPayload("CONFIG_CRYPTO_USER_API_AEAD=y\n"), nil
			}
			return nil, os.ErrNotExist
		},
	})

	got := kernelHasBuiltInAFAlgAEAD()
	if !got {
		t.Error("expected built-in detection via /proc/config.gz to succeed")
	}
}

func TestKernelHasBuiltInAFAlgAEAD_NoConfigAvailableIsFalseNotError(t *testing.T) {
	// A locked-down host with no readable kernel config — common on
	// some Debian/Ubuntu builds where /proc/config.gz isn't enabled
	// and /boot/config-* is mode 0600. The audit must not error here;
	// it simply cannot determine the build configuration.
	withMockOS(t, &mockOS{
		readFile: func(name string) ([]byte, error) {
			return nil, os.ErrNotExist
		},
	})

	got := kernelHasBuiltInAFAlgAEAD()
	if got {
		t.Error("config-unreadable host must default to NOT-built-in")
	}
}

func TestObserveAFAlgKernelStateLivepatch_True(t *testing.T) {
	withMockOS(t, &mockOS{})
	withMockCmd(t, &mockCmd{
		run: func(name string, args ...string) ([]byte, error) {
			if name == "kcarectl" {
				return []byte("kpatch-cve: CVE-2026-31431\n"), nil
			}
			return nil, nil
		},
	})
	if got := observeAFAlgKernelState(); got != (AFAlgKernelState{LivepatchActive: true}) {
		t.Errorf("unreadable config with matching livepatch: %+v", got)
	}
}

func TestObserveAFAlgKernelStateLivepatch_FalseWhenKcarectlAbsent(t *testing.T) {
	withMockOS(t, &mockOS{
		readFile: func(name string) ([]byte, error) {
			switch name {
			case "/proc/sys/kernel/osrelease":
				return []byte("test\n"), nil
			case "/boot/config-test":
				return []byte("CONFIG_CRYPTO_USER_API_AEAD=m\n"), nil
			}
			return nil, os.ErrNotExist
		},
	})
	withMockCmd(t, &mockCmd{
		run: func(name string, args ...string) ([]byte, error) {
			return nil, os.ErrNotExist
		},
	})
	if got := observeAFAlgKernelState(); got != (AFAlgKernelState{ConfigReadable: true, Modular: true}) {
		t.Errorf("modular kernel without KernelCare: %+v", got)
	}
}

func TestAFAlgKernelState_StringIsOperatorReadable(t *testing.T) {
	cases := []struct {
		state    AFAlgKernelState
		mustHave string
	}{
		{AFAlgKernelState{LivepatchActive: true}, "KernelCare"},
		{AFAlgKernelState{BuiltIn: true}, "built into the kernel"},
		{AFAlgKernelState{Modular: true, ConfigReadable: true}, "loadable module"},
		{AFAlgKernelState{ConfigReadable: true}, "not present"},
		{AFAlgKernelState{}, "config unreadable"},
	}
	for _, c := range cases {
		got := c.state.String()
		if !strings.Contains(got, c.mustHave) {
			t.Errorf("state %+v string %q should contain %q", c.state, got, c.mustHave)
		}
	}
}

func TestConfigHasModularAFAlgAEAD(t *testing.T) {
	cases := []struct {
		desc string
		cfg  string
		want bool
	}{
		{"=m present", "CONFIG_CRYPTO_USER_API_AEAD=m\n", true},
		{"=y present (built-in, NOT modular)", "CONFIG_CRYPTO_USER_API_AEAD=y\n", false},
		{"`is not set` form", "# CONFIG_CRYPTO_USER_API_AEAD is not set\n", false},
		{"absent", "CONFIG_KVM=y\n", false},
		{"whitespace tolerant", "  CONFIG_CRYPTO_USER_API_AEAD=m  \n", true},
	}
	for _, c := range cases {
		t.Run(c.desc, func(t *testing.T) {
			if got := configHasModularAFAlgAEAD(c.cfg); got != c.want {
				t.Errorf("configHasModularAFAlgAEAD(%q) = %v, want %v", c.cfg, got, c.want)
			}
		})
	}
}

func TestAFAlgKernelState_IsCopyFailExploitable(t *testing.T) {
	cases := []struct {
		desc  string
		state AFAlgKernelState
		want  bool
	}{
		{
			desc:  "livepatch alone wins (kernel patched)",
			state: AFAlgKernelState{BuiltIn: true, LivepatchActive: true, ConfigReadable: true},
			want:  false,
		},
		{
			desc:  "livepatch with modular kernel",
			state: AFAlgKernelState{Modular: true, LivepatchActive: true, ConfigReadable: true},
			want:  false,
		},
		{
			desc:  "built-in, no livepatch (typical RHEL 8 family case)",
			state: AFAlgKernelState{BuiltIn: true, ConfigReadable: true},
			want:  true,
		},
		{
			desc:  "modular, no livepatch (loadable module)",
			state: AFAlgKernelState{Modular: true, ConfigReadable: true},
			want:  true,
		},
		{
			desc:  "config readable AND no AF_ALG aead in build (hardened kernel)",
			state: AFAlgKernelState{ConfigReadable: true},
			want:  false,
		},
		{
			desc:  "config unreadable, no livepatch (conservative: assume vulnerable)",
			state: AFAlgKernelState{},
			want:  true,
		},
		{
			desc:  "config unreadable but livepatch covers it",
			state: AFAlgKernelState{LivepatchActive: true},
			want:  false,
		},
	}
	for _, c := range cases {
		t.Run(c.desc, func(t *testing.T) {
			if got := c.state.IsCopyFailExploitable(); got != c.want {
				t.Errorf("IsCopyFailExploitable() = %v, want %v\n  state: %+v\n  string: %s",
					got, c.want, c.state, c.state.String())
			}
		})
	}
}

func TestKernelConfigTextExport(t *testing.T) {
	withMockOS(t, &mockOS{
		readFile: func(name string) ([]byte, error) {
			switch name {
			case "/proc/sys/kernel/osrelease":
				return []byte("5.14.0-test\n"), nil
			case "/boot/config-5.14.0-test":
				return []byte("CONFIG_CRYPTO_USER_API_AEAD=m\n"), nil
			}
			return nil, os.ErrNotExist
		},
	})
	text, ok := KernelConfigText()
	if !ok || text != "CONFIG_CRYPTO_USER_API_AEAD=m\n" {
		t.Fatalf("KernelConfigText = %q, %v", text, ok)
	}

	withMockOS(t, &mockOS{readFile: func(string) ([]byte, error) { return nil, os.ErrNotExist }})
	if text, ok := KernelConfigText(); ok || text != "" {
		t.Fatalf("unreadable config = %q, %v, want \"\", false", text, ok)
	}
}

func TestKernelCarePatchInfo(t *testing.T) {
	withMockCmd(t, &mockCmd{
		run: func(name string, args ...string) ([]byte, error) {
			if name == "kcarectl" && len(args) == 1 && args[0] == "--patch-info" {
				return []byte("kpatch-cve: CVE-2026-31431\n"), nil
			}
			return nil, os.ErrNotExist
		},
	})
	if got := KernelCarePatchInfo(); got != "kpatch-cve: CVE-2026-31431\n" {
		t.Fatalf("KernelCarePatchInfo = %q", got)
	}
}

func TestKernelCarePatchInfoEmptyOnError(t *testing.T) {
	withMockCmd(t, &mockCmd{
		run: func(string, ...string) ([]byte, error) {
			return []byte("partial"), os.ErrNotExist
		},
	})
	if got := KernelCarePatchInfo(); got != "" {
		t.Fatalf("KernelCarePatchInfo on error = %q, want empty", got)
	}
}

func TestCopyFailLivepatchRequiresExactCVE(t *testing.T) {
	if kcareReportsCopyFailPatched([]byte("kpatch-cve: CVE-2026-314310")) {
		t.Fatal("wrong CVE reported as patched")
	}
}

func TestKernelCarePatchInfoDiscardsFailedCommandOutput(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kcarectl"), []byte("#!/bin/sh\necho 'kpatch-cve: CVE-2026-31431'\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	if got := KernelCarePatchInfo(); got != "" {
		t.Fatalf("accepted partial patch info %q", got)
	}
}

func TestAFAlgKernelStateFrom(t *testing.T) {
	cases := []struct {
		name      string
		config    string
		readable  bool
		patchInfo string
		want      AFAlgKernelState
	}{
		{"built in", "CONFIG_CRYPTO_USER_API_AEAD=y\n", true, "", AFAlgKernelState{BuiltIn: true, ConfigReadable: true}},
		{"module", "  CONFIG_CRYPTO_USER_API_AEAD=m\n", true, "", AFAlgKernelState{Modular: true, ConfigReadable: true}},
		{"not set", "# CONFIG_CRYPTO_USER_API_AEAD is not set\n", true, "", AFAlgKernelState{ConfigReadable: true}},
		{"unreadable", "", false, "", AFAlgKernelState{}},
		{"livepatched", "CONFIG_CRYPTO_USER_API_AEAD=y\n", true, "kpatch-cve: CVE-2026-31431\n", AFAlgKernelState{BuiltIn: true, ConfigReadable: true, LivepatchActive: true}},
		{"other cve", "CONFIG_CRYPTO_USER_API_AEAD=y\n", true, "kpatch-cve: CVE-2026-314310\n", AFAlgKernelState{BuiltIn: true, ConfigReadable: true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := AFAlgKernelStateFrom(tc.config, tc.readable, tc.patchInfo); got != tc.want {
				t.Fatalf("AFAlgKernelStateFrom = %+v, want %+v", got, tc.want)
			}
		})
	}
}
