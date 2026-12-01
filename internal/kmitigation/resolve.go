package kmitigation

import (
	"slices"
	"sort"
	"strings"

	"github.com/pidginhost/csm/internal/bpf"
)

// Applicable reports whether e applies to the host described by f. A
// KernelCare livepatch for every entry CVE rules the entry out first. An
// unreadable kernel config counts as a match, so an unknown kernel is
// treated as vulnerable.
func Applicable(e Entry, f HostFacts) Applicability {
	if livepatched(e.CVEs, f.KernelCarePatchInfo) {
		return Applicability{Reason: "livepatched by KernelCare"}
	}
	if !f.KernelConfigReadable {
		return Applicability{Applicable: true}
	}
	values := parseKernelConfig(f.KernelConfig)
	options := make([]string, 0, len(e.Selector.KernelConfig))
	for option := range e.Selector.KernelConfig {
		options = append(options, option)
	}
	sort.Strings(options)
	for _, option := range options {
		if !slices.Contains(e.Selector.KernelConfig[option], values[option]) {
			return Applicability{Reason: "kernel built without " + option}
		}
	}
	return Applicability{Applicable: true}
}

func livepatched(cves []string, patchInfo string) bool {
	if len(cves) == 0 || patchInfo == "" {
		return false
	}
	for _, cve := range cves {
		if !strings.Contains(patchInfo, cve) {
			return false
		}
	}
	return true
}

func parseKernelConfig(text string) map[string]string {
	values := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if option, value, ok := strings.Cut(line, "="); ok {
			values[option] = value
		}
	}
	return values
}

// Resolve decides the mode e runs in. Precedence: an operator off, then
// applicability, then the build, then kernel capabilities. Observe mode and
// a detect-kind entry lower block to detect.
func Resolve(e Entry, configured Configured, observe bool, app Applicability, caps bpf.Capabilities, built bool) Resolution {
	if configured == ConfiguredOff {
		return Resolution{Mode: ModeOff, Reason: "disabled by config"}
	}
	if !app.Applicable {
		return Resolution{Mode: ModeOff, Reason: app.Reason}
	}
	if !built {
		return Resolution{Mode: ModeOff, Reason: "BPF support not compiled in"}
	}
	if missing := e.Needs.missing(caps); len(missing) > 0 {
		return Resolution{Mode: ModeOff, Reason: "kernel lacks " + strings.Join(missing, ", ")}
	}

	want := e.DefaultMode
	switch configured {
	case ConfiguredDetect:
		want = ModeDetect
	case ConfiguredBlock:
		want = ModeBlock
	}
	if want != ModeBlock {
		return Resolution{Mode: ModeDetect}
	}
	if e.Kind != KindBlock {
		return Resolution{Mode: ModeDetect, Reason: "entry can only detect"}
	}
	if observe {
		return Resolution{Mode: ModeDetect, Reason: "observe mode"}
	}
	return Resolution{Mode: ModeBlock}
}

func (n Needs) missing(caps bpf.Capabilities) []string {
	var out []string
	if n.LSMAttach && !caps.LSMAttach {
		out = append(out, "BPF LSM attach")
	}
	if n.Ringbuf && !caps.Ringbuf {
		out = append(out, "BPF ring buffer")
	}
	return out
}
