package checks

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
)

const kernelRebootCheck = "kernel_reboot_pending"

// installedKernel is a packaged kernel. release is what uname -r prints once
// it runs. version is the package version, set on Debian family hosts only.
type installedKernel struct{ release, version string }

// CheckKernelReboot reports an installed kernel that is newer than the running
// one, unless KernelCare already brought the running kernel to that level.
func CheckKernelReboot(ctx context.Context, _ *config.Config, _ *state.Store) []alert.Finding {
	return checkKernelReboot(ctx, platform.Detect())
}

func checkKernelReboot(ctx context.Context, info platform.Info) []alert.Finding {
	query := rpmKernels
	switch {
	case info.IsRHELFamily():
	case info.IsDebianFamily():
		query = debianKernels
	default:
		markCheckSkipped(ctx, kernelRebootCheck)
		return nil
	}
	running, err := readKernelRelease()
	var kernels []installedKernel
	if err == nil {
		kernels, err = query(ctx)
	}
	if err != nil {
		// A reboot reported earlier is still due as far as CSM knows.
		markCheckIncomplete(ctx, kernelRebootCheck)
		if ctx.Err() != nil {
			return nil
		}
		return []alert.Finding{{
			Severity: alert.Warning,
			Check:    kernelRebootCheck,
			Message:  "CSM cannot tell whether a newer installed kernel waits for a reboot",
			Details:  fmt.Sprintf("The installed kernels could not be read: %v.", err),
			DedupKey: "unknown",
		}}
	}

	runningBase, flavour := splitKernelRelease(running)
	newest, newestBase := running, runningBase
	for _, kernel := range kernels {
		base, other := splitKernelRelease(kernel.release)
		if other == flavour && kernelVersionNewer(base, newestBase) {
			newest, newestBase = kernel.release, base
		}
	}
	installed := newest
	if newest == running {
		build := debianKernelBuild.FindStringSubmatch(kernelBanner())
		same := slices.IndexFunc(kernels, func(k installedKernel) bool { return k.release == running })
		if build == nil || same < 0 || kernels[same].version == build[1] {
			return nil
		}
		running += " (" + build[1] + ")"
		installed += " (" + kernels[same].version + ")"
	} else if patched := kernelCareLevel(ctx); patched != "" && !kernelVersionNewer(newestBase, patched) {
		return nil
	}

	details := "The fixes in the installed kernel protect this server only after a reboot into it."
	if patches, err := osFS.ReadDir("/sys/kernel/livepatch"); err == nil && len(patches) > 0 {
		details += "\nA live patch is loaded, but it does not name the kernel version whose fixes it contains."
	}
	return []alert.Finding{{
		Severity: alert.Warning,
		Check:    kernelRebootCheck,
		Message:  fmt.Sprintf("A newer installed kernel waits for a reboot: running %s, installed %s", running, installed),
		Details:  details,
	}}
}

var kernelReleaseName = regexp.MustCompile(`^\d+\.\d+\S*$`)

// rpmKernels asks the package database, because the service sandbox hides
// /lib/modules. Every kernel package provides its exact uname -r. The query
// includes rpm itself: a damaged database knows no package at all.
func rpmKernels(ctx context.Context) ([]installedKernel, error) {
	out, err := runPackageQuery(ctx, "rpm", "-q", "--qf", `[`+inventoryMark+`%{PROVIDENAME} %{PROVIDEVERSION}\n]`,
		"--whatprovides", "kernel-uname-r", "rpm")
	var kernels []installedKernel
	readable, none := false, false
	for line := range strings.SplitSeq(string(out), "\n") {
		if release, ok := strings.CutPrefix(line, inventoryMark+"kernel-uname-r "); ok {
			kernels = append(kernels, installedKernel{release: release})
		}
		readable = readable || strings.HasPrefix(line, inventoryMark+"rpm ")
		none = none || line == "no package provides kernel-uname-r"
	}
	return kernels, packageQueryError("rpm", readable, none, err)
}

func debianKernels(ctx context.Context) ([]installedKernel, error) {
	out, err := runPackageQuery(ctx, "dpkg-query", "-W", "-f", inventoryMark+`${db:Status-Status} ${Package} ${Version}\n`,
		"dpkg", "linux-image-*")
	var kernels []installedKernel
	readable := false
	for line := range strings.SplitSeq(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 4 || fields[1] != "installed" {
			continue
		}
		readable = readable || fields[2] == "dpkg"
		release := strings.TrimPrefix(strings.TrimPrefix(fields[2], "linux-image-"), "unsigned-")
		release = strings.TrimSuffix(release, "-unsigned")
		// Metapackages name no version.
		if kernelReleaseName.MatchString(release) {
			kernels = append(kernels, installedKernel{release: release, version: fields[3]})
		}
	}
	// dpkg-query exits 1 when no kernel package matches, as in a container.
	return kernels, packageQueryError("dpkg-query", readable, len(kernels) == 0, err)
}

func runPackageQuery(ctx context.Context, name string, args ...string) ([]byte, error) {
	return cmdExec.RunContextStdout(ctx, "env", append([]string{"LC_ALL=C", name}, args...)...)
}

// packageQueryError accepts exit 1 only when it means "no such package".
func packageQueryError(tool string, readable, none bool, err error) error {
	if err != nil && (!none || packageExitCode(err) != 1) {
		return fmt.Errorf("%s: %w", tool, err)
	}
	if !readable {
		return errors.New(tool + " does not list its own package")
	}
	return nil
}

// Debian can publish a fixed kernel under the release name of the old one.
// Its kernels carry the package version in the version banner.
var debianKernelBuild = regexp.MustCompile(`\bDebian (\S+) \(\d{4}-\d{2}-\d{2}\)`)

func kernelBanner() string {
	banner, err := osFS.ReadFile("/proc/version")
	if err != nil {
		return ""
	}
	return string(banner)
}

// kernelCareLevel is the kernel version whose fixes KernelCare applied to the
// running kernel, or "" without KernelCare or a usable answer.
func kernelCareLevel(ctx context.Context) string {
	if _, err := cmdExec.LookPath("kcarectl"); err != nil {
		return ""
	}
	out, err := cmdExec.RunContextStdout(ctx, "kcarectl", "--uname")
	release := strings.TrimSpace(string(out))
	if err != nil || !kernelReleaseName.MatchString(release) {
		return ""
	}
	base, _ := splitKernelRelease(release)
	return base
}

var kernelFlavour = regexp.MustCompile(`(-[a-z].*|\.(?:x86_64|aarch64).*)$`)

// splitKernelRelease separates the version from the architecture and the
// build variant. A cloud, realtime or debug kernel does not replace another.
func splitKernelRelease(release string) (base, flavour string) {
	flavour = kernelFlavour.FindString(release)
	return strings.TrimSuffix(release, flavour), flavour
}

var kernelVersionPart = regexp.MustCompile(`[0-9]+|[A-Za-z]+`)

// kernelVersionNewer orders versions the way rpm does: part by part, numbers
// by value, and a number after a word.
func kernelVersionNewer(a, b string) bool {
	as, bs := kernelVersionPart.FindAllString(a, -1), kernelVersionPart.FindAllString(b, -1)
	for i := range min(len(as), len(bs)) {
		x, y := strings.TrimLeft(as[i], "0"), strings.TrimLeft(bs[i], "0")
		if x == y {
			continue
		}
		xNumber, yNumber := as[i][0] <= '9', bs[i][0] <= '9'
		if xNumber != yNumber {
			return xNumber
		}
		if xNumber && len(x) != len(y) {
			return len(x) > len(y)
		}
		return x > y
	}
	return len(as) > len(bs)
}
