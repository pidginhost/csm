package checks

import (
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"os/exec"
	"strings"

	"github.com/pidginhost/csm/internal/kernelcare"
)

// copyFailCVE is the CVE identifier used to match KernelCare/kpatch entries.
const copyFailCVE = "CVE-2026-31431"

// configHasBuiltInAFAlgAEAD reports whether the supplied kernel config text
// declares CRYPTO_USER_API_AEAD as built into the kernel image (=y) rather
// than as a loadable module (=m). On =y kernels, the modprobe blacklist
// mitigation is ineffective because there is no module to block from
// loading — the code is always present.
//
// The function tolerates the "is not set" comment form that kconfig uses
// for explicitly-disabled options. An unset CRYPTO_USER_API_AEAD returns
// false (not built-in; modular or absent).
func configHasBuiltInAFAlgAEAD(configText string) bool {
	for _, line := range strings.Split(configText, "\n") {
		line = strings.TrimSpace(line)
		if line == "CONFIG_CRYPTO_USER_API_AEAD=y" {
			return true
		}
	}
	return false
}

// configHasModularAFAlgAEAD reports whether CRYPTO_USER_API_AEAD is set
// to =m (loadable module) in the supplied kernel config. Used by the
// "is this host actually exploitable?" policy decision: a kernel built
// without =y AND without =m has no AF_ALG aead interface at all, so
// Copy Fail is not reachable on it.
func configHasModularAFAlgAEAD(configText string) bool {
	for _, line := range strings.Split(configText, "\n") {
		line = strings.TrimSpace(line)
		if line == "CONFIG_CRYPTO_USER_API_AEAD=m" {
			return true
		}
	}
	return false
}

// kcareReportsCopyFailPatched reports whether the supplied `kcarectl
// --patch-info` output advertises a patch covering the Copy Fail CVE.
// The kcarectl format emits per-patch records like:
//
//	kpatch-name: rhel8/.../CVE-2026-NNNNN-foo.patch
//	kpatch-cve: CVE-2026-NNNNN
//	kpatch-cve-url: ...
//
// Only the CVE fields identify the fixes. Descriptions can mention related bugs.
func kcareReportsCopyFailPatched(out []byte) bool {
	return kernelcare.Covers(string(out), copyFailCVE)
}

// kernelHasBuiltInAFAlgAEAD is the impure wrapper: it reads the kernel
// config from /boot/config-$(uname -r), falling back to /proc/config.gz,
// and asks configHasBuiltInAFAlgAEAD whether the AEAD interface is
// statically linked.
//
// Returns false when no config file is readable — the caller
// treats "config unknown" the same as "modular" so an inability to read
// the config never silently downgrades a real protection state.
func kernelHasBuiltInAFAlgAEAD() bool {
	cfg, _ := readKernelConfigText()
	if cfg == "" {
		return false
	}
	return configHasBuiltInAFAlgAEAD(cfg)
}

// readKernelConfigText returns the running kernel's .config text from
// /boot/config-$(uname -r), falling back to /proc/config.gz (gunzipped).
// Returns ("", false) when neither is readable so the caller can decide
// whether to treat "unknown" as conservatively-vulnerable.
func readKernelConfigText() (string, bool) {
	if uname, err := readKernelRelease(); err == nil {
		if data, err := osFS.ReadFile("/boot/config-" + uname); err == nil {
			return string(data), true
		}
	}
	if data, err := osFS.ReadFile("/proc/config.gz"); err == nil {
		zr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return "", false
		}
		defer func() { _ = zr.Close() }()
		var buf bytes.Buffer
		if _, err := buf.ReadFrom(zr); err != nil {
			return "", false
		}
		return buf.String(), true
	}
	return "", false
}

// readKernelRelease returns the running kernel release string (the same
// value `uname -r` would print). Used to find the matching config-* file
// under /boot.
func readKernelRelease() (string, error) {
	data, err := osFS.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

// KernelCarePatchInfo returns kcarectl --patch-info output, or "" when
// KernelCare is absent or the call fails. Kernel mitigations search it for
// the CVEs they cover.
func KernelCarePatchInfo() string {
	info, _ := kernelCarePatchInfo()
	return info
}

// kernelCarePatchInfo is KernelCarePatchInfo that also reports whether the
// answer is known. A timeout comes back as an empty answer without an error;
// a host without kcarectl has no livepatches.
func kernelCarePatchInfo() (string, bool) {
	out, err := cmdExec.Run("kcarectl", "--patch-info")
	if err != nil {
		return "", errors.Is(err, exec.ErrNotFound)
	}
	return string(out), len(out) > 0
}

// KernelConfigText returns the running kernel's build config and whether it
// was readable (/boot/config-$(uname -r), then /proc/config.gz).
func KernelConfigText() (string, bool) {
	return readKernelConfigText()
}

// AFAlgKernelState is the assembled view of how the running kernel
// exposes AF_ALG. Used by the hardening audit, by csm harden, and by
// the live-monitor coordinator to decide whether protection is needed.
type AFAlgKernelState struct {
	BuiltIn         bool // CONFIG_CRYPTO_USER_API_AEAD=y in the running kernel
	Modular         bool // CONFIG_CRYPTO_USER_API_AEAD=m (loadable module exists)
	ConfigReadable  bool // /boot/config-$(uname -r) or /proc/config.gz was parseable
	LivepatchActive bool // KernelCare/kpatch has applied a CVE-2026-31431 patch
}

// observeAFAlgKernelState assembles a kernel-state snapshot via the impure
// helpers above. The struct fields document precisely what we know vs
// what we couldn't determine — callers can apply policy without
// re-deriving the same probes.
func observeAFAlgKernelState() AFAlgKernelState {
	cfg, readable := readKernelConfigText()
	return AFAlgKernelStateFrom(cfg, readable, KernelCarePatchInfo())
}

// AFAlgKernelStateFrom builds the AF_ALG kernel state from the raw kernel
// config text and kcarectl --patch-info output. The daemon's kernel
// mitigation entry reads the same inputs, so a test can pin both to agree.
func AFAlgKernelStateFrom(configText string, configReadable bool, patchInfo string) AFAlgKernelState {
	state := AFAlgKernelState{LivepatchActive: kcareReportsCopyFailPatched([]byte(patchInfo))}
	if configReadable {
		state.ConfigReadable = true
		state.BuiltIn = configHasBuiltInAFAlgAEAD(configText)
		state.Modular = configHasModularAFAlgAEAD(configText)
	}
	return state
}

// IsCopyFailExploitable reports whether this kernel is currently
// vulnerable to Copy Fail (CVE-2026-31431). Used by the daemon's
// live-monitor coordinator to skip starting the listener entirely on
// hosts that don't need protection — saving the inotify watch + tick
// loop for hosts that actually face the threat.
//
// Conservative defaults: when the kernel config is unreadable, treat
// the host as exploitable (better to over-monitor than miss). When a
// KernelCare livepatch is in place, treat as patched regardless of the
// underlying config — the syscall path itself is fixed.
func (s AFAlgKernelState) IsCopyFailExploitable() bool {
	if s.LivepatchActive {
		return false
	}
	if s.ConfigReadable && !s.BuiltIn && !s.Modular {
		// Kernel was definitively built without the AF_ALG aead interface.
		// Nothing to exploit, no listener needed.
		return false
	}
	// Either: confirmed-vulnerable (=y or =m without livepatch), or
	// unknown (config unreadable). Both go to "exploitable" so we err
	// on the side of monitoring.
	return true
}

// String renders the kernel state for inclusion in operator-visible
// messages. The format is stable and short enough to embed in a single
// AuditResult.Message line.
func (s AFAlgKernelState) String() string {
	switch {
	case s.LivepatchActive:
		return "kernel patched by KernelCare (livepatch active for " + copyFailCVE + ")"
	case s.BuiltIn:
		return "AF_ALG is built into the kernel (CONFIG_CRYPTO_USER_API_AEAD=y) and no livepatch is active"
	case s.Modular:
		return "AF_ALG aead is a loadable module on this kernel"
	case s.ConfigReadable:
		return "AF_ALG aead is not present in this kernel build"
	default:
		return "kernel config unreadable; treating as potentially vulnerable"
	}
}

// ObserveAFAlgKernelState is the exported alias for cmd/csm and the
// daemon. Production code inside this package uses the unexported form
// directly.
func ObserveAFAlgKernelState() AFAlgKernelState { return observeAFAlgKernelState() }

// EnsureFile is a sentinel return value: callers can use os.IsNotExist
// to test for the "kernel-config file absent" case explicitly.
var ErrKernelConfigUnreadable = os.ErrNotExist
