package kmitigation

import (
	"testing"

	"github.com/pidginhost/csm/internal/bpf"
)

var testEntry = Entry{
	ID:          "cve-2026-31431-af-alg-block",
	CVEs:        []string{"CVE-2026-31431"},
	Kind:        KindBlock,
	DefaultMode: ModeBlock,
	Selector: Selector{KernelConfig: map[string][]string{
		"CONFIG_CRYPTO_USER_API_AEAD": {"y", "m"},
	}},
	Needs: Needs{LSMAttach: true, Ringbuf: true},
}

const missingAEAD = "kernel built without CONFIG_CRYPTO_USER_API_AEAD"

func TestApplicableKernelConfig(t *testing.T) {
	cases := []struct {
		name     string
		config   string
		readable bool
		want     Applicability
	}{
		{"built in", "CONFIG_CRYPTO=y\nCONFIG_CRYPTO_USER_API_AEAD=y\n", true, Applicability{Applicable: true}},
		{"module", "  CONFIG_CRYPTO_USER_API_AEAD=m  \n", true, Applicability{Applicable: true}},
		{"not set", "# CONFIG_CRYPTO_USER_API_AEAD is not set\n", true, Applicability{Reason: missingAEAD}},
		{"absent", "CONFIG_CRYPTO=y\n", true, Applicability{Reason: missingAEAD}},
		{"other value", "CONFIG_CRYPTO_USER_API_AEAD=n\n", true, Applicability{Reason: missingAEAD}},
		{"unreadable", "", false, Applicability{Applicable: true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Applicable(testEntry, HostFacts{KernelConfig: tc.config, KernelConfigReadable: tc.readable})
			if got != tc.want {
				t.Fatalf("Applicable = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestApplicableLivepatch(t *testing.T) {
	builtIn := "CONFIG_CRYPTO_USER_API_AEAD=y\n"
	patched := Applicability{Reason: "livepatched by KernelCare"}

	got := Applicable(testEntry, HostFacts{KernelConfig: builtIn, KernelConfigReadable: true, KernelCarePatchInfo: "kpatch-cve: CVE-2026-31431"})
	if got != patched {
		t.Fatalf("patched entry = %+v, want %+v", got, patched)
	}
	// Livepatch wins even where the config alone would rule the entry out.
	got = Applicable(testEntry, HostFacts{KernelConfig: "CONFIG_CRYPTO=y\n", KernelConfigReadable: true, KernelCarePatchInfo: "kpatch-cve: CVE-2026-31431"})
	if got != patched {
		t.Fatalf("patched entry without aead = %+v, want %+v", got, patched)
	}
	got = Applicable(testEntry, HostFacts{KernelConfig: builtIn, KernelConfigReadable: true, KernelCarePatchInfo: "kpatch-cve: CVE-2026-0001"})
	if !got.Applicable {
		t.Fatalf("other CVE patched = %+v, want applicable", got)
	}
	two := testEntry
	two.CVEs = []string{"CVE-2026-31431", "CVE-2026-0002"}
	got = Applicable(two, HostFacts{KernelConfig: builtIn, KernelConfigReadable: true, KernelCarePatchInfo: "kpatch-cve: CVE-2026-31431"})
	if !got.Applicable {
		t.Fatalf("one of two CVEs patched = %+v, want applicable", got)
	}
	info := "kpatch-cve: CVE-2026-31431\nkpatch-cve-url: https://example.org/CVE-2026-0002"
	if got := Applicable(two, HostFacts{KernelCarePatchInfo: info}); got != patched {
		t.Fatalf("both CVEs patched = %+v, want %+v", got, patched)
	}
}

func TestResolve(t *testing.T) {
	allCaps := bpf.Capabilities{LSMAttach: true, Ringbuf: true}
	yes := Applicability{Applicable: true}
	detectOnly := testEntry
	detectOnly.Kind = KindDetect
	detectOnly.DefaultMode = ModeDetect

	cases := []struct {
		name       string
		entry      Entry
		configured Configured
		observe    bool
		app        Applicability
		caps       bpf.Capabilities
		built      bool
		want       Resolution
	}{
		{"off by config", testEntry, ConfiguredOff, false, yes, allCaps, true, Resolution{ModeOff, "disabled by config"}},
		{"off beats not applicable", testEntry, ConfiguredOff, false, Applicability{Reason: "X"}, allCaps, true, Resolution{ModeOff, "disabled by config"}},
		{"not applicable", testEntry, ConfiguredAuto, false, Applicability{Reason: "X"}, allCaps, true, Resolution{ModeOff, "X"}},
		{"not applicable beats not built", testEntry, ConfiguredAuto, false, Applicability{Reason: "X"}, bpf.Capabilities{}, false, Resolution{ModeOff, "X"}},
		{"not built", testEntry, ConfiguredAuto, false, yes, allCaps, false, Resolution{ModeOff, "BPF support not compiled in"}},
		{"not built beats needs", testEntry, ConfiguredAuto, false, yes, bpf.Capabilities{}, false, Resolution{ModeOff, "BPF support not compiled in"}},
		{"no lsm", testEntry, ConfiguredAuto, false, yes, bpf.Capabilities{Ringbuf: true}, true, Resolution{ModeOff, "BPF LSM unavailable"}},
		{"no lsm no ringbuf", testEntry, ConfiguredAuto, false, yes, bpf.Capabilities{}, true, Resolution{ModeOff, "BPF LSM unavailable, BPF ring buffer unavailable"}},
		{"attach failed", testEntry, ConfiguredAuto, false, yes, bpf.Capabilities{LSMProbeError: "attach lsm/socket_create: permission denied", Ringbuf: true}, true, Resolution{ModeOff, "BPF LSM probe: attach lsm/socket_create: permission denied"}},
		{"no ringbuf", testEntry, ConfiguredAuto, false, yes, bpf.Capabilities{LSMAttach: true}, true, Resolution{ModeOff, "BPF ring buffer unavailable"}},
		{"auto enforce", testEntry, ConfiguredAuto, false, yes, allCaps, true, Resolution{ModeBlock, ""}},
		{"empty configured is auto", testEntry, "", false, yes, allCaps, true, Resolution{ModeBlock, ""}},
		{"auto observe", testEntry, ConfiguredAuto, true, yes, allCaps, true, Resolution{ModeDetect, "observe mode"}},
		{"block observe", testEntry, ConfiguredBlock, true, yes, allCaps, true, Resolution{ModeDetect, "observe mode"}},
		{"block enforce", testEntry, ConfiguredBlock, false, yes, allCaps, true, Resolution{ModeBlock, ""}},
		{"detect", testEntry, ConfiguredDetect, false, yes, allCaps, true, Resolution{ModeDetect, ""}},
		{"block on detect kind", detectOnly, ConfiguredBlock, false, yes, allCaps, true, Resolution{ModeDetect, "entry can only detect"}},
		{"auto on detect kind", detectOnly, ConfiguredAuto, false, yes, allCaps, true, Resolution{ModeDetect, ""}},
		{"auto on detect kind observe", detectOnly, ConfiguredAuto, true, yes, allCaps, true, Resolution{ModeDetect, ""}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Resolve(tc.entry, tc.configured, tc.observe, tc.app, tc.caps, tc.built)
			if got != tc.want {
				t.Fatalf("Resolve = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestApplicableDistinguishesCVEIdentifiers(t *testing.T) {
	for _, info := range []string{
		"kpatch-cve: CVE-2026-314310",
		"kpatch-name: bugs/CVE-2026-314312-other.patch",
		"kpatch-cve: CVE-2026-0001\nkpatch-description: related to CVE-2026-31431",
	} {
		if got := Applicable(testEntry, HostFacts{KernelCarePatchInfo: info}); !got.Applicable {
			t.Errorf("%s disabled mitigation: %s", info, got.Reason)
		}
	}
}
