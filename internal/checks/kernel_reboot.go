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
	format := info.PackageFormat()
	if format != platform.FormatRPM && format != platform.FormatDeb {
		markCheckSkipped(ctx, kernelRebootCheck)
		return nil
	}
	// A container shares the host's kernel even when its image contains
	// kernel packages of its own.
	for _, marker := range []string{"/run/systemd/container", "/.dockerenv", "/run/.containerenv"} {
		if _, err := osFS.Stat(marker); err == nil {
			markCheckSkipped(ctx, kernelRebootCheck)
			return nil
		}
	}
	running, err := readKernelRelease()
	if err == nil && !validKernelRelease(running) {
		err = errors.New("invalid running kernel release")
	}
	var kernels []installedKernel
	if err == nil {
		if format == platform.FormatRPM {
			kernels, err = rpmKernels(ctx, running)
		} else {
			kernels, err = debianKernels(ctx)
		}
	}
	if err != nil {
		return kernelRebootUnknown(ctx, err)
	}

	runningBase, flavour := comparableKernelRelease(running)
	newest, newestBase := running, runningBase
	var newestBuild string
	newer := kernelVersionNewer
	if format == platform.FormatDeb {
		newer = func(a, b string) bool { return compareDebVersion(a, b) > 0 }
	}
	for _, kernel := range kernels {
		base, other := comparableKernelRelease(kernel.release)
		if other == flavour && newer(base, newestBase) {
			newest, newestBase = kernel.release, base
			if info.OS == platform.OSDebian {
				newestBuild = kernel.version
			}
		}
	}
	installed := newest
	if newest == running {
		if info.OS != platform.OSDebian {
			return nil
		}
		same := slices.IndexFunc(kernels, func(k installedKernel) bool { return k.release == running })
		if same < 0 {
			return nil
		}
		banner, readErr := osFS.ReadFile("/proc/version")
		if readErr != nil {
			return kernelRebootUnknown(ctx, errors.New("cannot read the running Debian build"))
		}
		build := debianKernelBuild.FindStringSubmatch(string(banner))
		if build == nil || !validVersion(build[1]) {
			return nil
		}
		version := kernels[same].version
		if compareDebVersion(version, build[1]) <= 0 || kernelCareCovers(info, newest, version) {
			return nil
		}
		running += " (" + build[1] + ")"
		installed += " (" + version + ")"
	} else if kernelCareCovers(info, newest, newestBuild) {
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

func kernelRebootUnknown(ctx context.Context, err error) []alert.Finding {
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

var kernelReleaseName = regexp.MustCompile(`^\d+\.\d+[A-Za-z0-9._+~-]*$`)

func validKernelRelease(s string) bool { return len(s) <= 128 && kernelReleaseName.MatchString(s) }

// rpmKernels asks the package database, because the service sandbox hides
// /lib/modules. Every kernel package provides its exact uname -r. The query
// includes rpm itself: a damaged database knows no package at all.
func rpmKernels(ctx context.Context, running string) ([]installedKernel, error) {
	// Oracle installs UEK alongside the stock kernel. Each advertises a
	// different RPM capability, so query the running kernel line.
	provider := "kernel-uname-r"
	if rpmUEK.MatchString(running) {
		provider = "kernel-uek-uname-r"
	}
	out, err := runPackageQuery(ctx, "rpm", "-q", "--qf", `[`+inventoryMark+`%{PROVIDENAME} %{PROVIDEVERSION}\n]`,
		"--whatprovides", provider, "rpm")
	if err != nil && packageExitCode(err) != 1 {
		return nil, queryError("rpm", err)
	}
	lines, parseErr := packageOutputLines(out)
	if parseErr != nil {
		return nil, parseErr
	}
	var kernels []installedKernel
	readable, none := false, false
	for _, line := range lines {
		if line == "no package provides "+provider {
			none = true
			continue
		}
		record, marked := strings.CutPrefix(line, inventoryMark)
		provide, release, ok := strings.Cut(record, " ")
		if !marked || !ok || provide == "" {
			return nil, errors.New("invalid rpm kernel record")
		}
		switch provide {
		case "rpm":
			if !validVersion(release) {
				return nil, errors.New("invalid rpm package version")
			}
			readable = true
		case provider:
			if !validKernelRelease(release) {
				return nil, errors.New("invalid rpm kernel release")
			}
			kernels = append(kernels, installedKernel{release: release})
		}
	}
	if none != (len(kernels) == 0) {
		return nil, errors.New("incomplete rpm kernel inventory")
	}
	return kernels, packageQueryError("rpm", readable, none, err)
}

func debianKernels(ctx context.Context) ([]installedKernel, error) {
	// A wildcard query returns status 1 for an empty match as well as a
	// failed lookup. Query the inventory once so every failure is unambiguous.
	lines, err := queryLines(ctx, "dpkg-query", "-W", "-f", inventoryMark+`${db:Status-Status} ${Package} ${Version}\n`)
	if err != nil {
		return nil, err
	}
	var kernels []installedKernel
	readable := false
	for _, line := range lines {
		record, ok := strings.CutPrefix(line, inventoryMark)
		status, rest, _ := strings.Cut(record, " ")
		pkg, version, _ := strings.Cut(rest, " ")
		if !ok || !validDebPackage(pkg) {
			return nil, errors.New("invalid dpkg package record")
		}
		if pkg != "dpkg" && !strings.HasPrefix(pkg, "linux-image-") {
			continue
		}
		switch status {
		case "config-files", "not-installed":
			continue
		case "installed":
		default:
			return nil, errors.New("incomplete dpkg kernel installation")
		}
		if !validVersion(version) {
			return nil, errors.New("invalid dpkg kernel version")
		}
		if pkg == "dpkg" {
			readable = true
			continue
		}
		release := strings.TrimPrefix(strings.TrimPrefix(pkg, "linux-image-"), "unsigned-")
		release = strings.TrimSuffix(release, "-unsigned")
		// Metapackages name no version.
		if validKernelRelease(release) {
			kernels = append(kernels, installedKernel{release: release, version: version})
		}
	}
	return kernels, packageQueryError("dpkg-query", readable, false, nil)
}

// packageQueryError accepts exit 1 only when it means "no such package".
func packageQueryError(tool string, readable, none bool, err error) error {
	if err != nil && (!none || packageExitCode(err) != 1) {
		return queryError(tool, err)
	}
	if !readable {
		return errors.New(tool + " does not list its own package")
	}
	return nil
}

// Debian can publish a fixed kernel under the release name of the old one.
// Its kernels carry the package version in the version banner.
var debianKernelBuild = regexp.MustCompile(`\bDebian (\S+) \(\d{4}-\d{2}-\d{2}\)`)

// The proc banner describes applied patches without running kcarectl,
// which updates a shared cache even for --uname.
func kernelCareCovers(info platform.Info, installed, build string) bool {
	data, err := osFS.ReadFile("/proc/kcare/effective_version")
	if err != nil {
		return false
	}
	banner := strings.TrimSpace(string(data))
	release := banner
	if rest, ok := strings.CutPrefix(banner, "Linux version "); ok {
		release, _, _ = strings.Cut(rest, " ")
	}
	if !validKernelRelease(release) {
		return false
	}
	target, flavour := splitKernelRelease(installed)
	patched, other := splitKernelRelease(release)
	if flavour != other {
		// KernelCare can omit the RPM architecture after a variant such as
		// .lve.el8. Match from the first architecture so a second one
		// cannot turn a different kernel into a match.
		arch := kernelFlavour.FindString(flavour)
		if info.PackageFormat() != platform.FormatRPM || !rpmArch.MatchString(arch) || strings.TrimSuffix(flavour, arch) != other {
			return false
		}
	}
	// A patch level from a different kernel series proves nothing about
	// this installation, even when it sorts above the installed version.
	series, _, _ := strings.Cut(target, "-")
	patchSeries, _, _ := strings.Cut(patched, "-")
	if series != patchSeries || rpmDistribution.FindString(patched) != rpmDistribution.FindString(target) || kernelVersionNewer(target, patched) {
		return false
	}
	if build != "" && target == patched {
		level := debianKernelBuild.FindStringSubmatch(banner)
		return level != nil && validVersion(level[1]) && compareDebVersion(level[1], build) >= 0
	}
	return true
}

var (
	kernelFlavour   = regexp.MustCompile(`(-(?:[a-zA-Z]|686(?:-|$)|64k(?:-|$)).*|\.(?:x86_64|aarch64|ppc64le|s390x|i686|riscv64).*)$`)
	rpmArch         = regexp.MustCompile(`^\.(?:x86_64|aarch64|ppc64le|s390x|i686|riscv64)$`)
	customKernelTag = regexp.MustCompile(`\.[a-zA-Z]`)
	fedoraRelease   = regexp.MustCompile(`^\.fc[0-9]+`)
	rpmDistribution = regexp.MustCompile(`\.el[0-9]+`)
	rpmUEK          = regexp.MustCompile(`\.(?:el[0-9]+)?uek(?:[._+]|$)`)
	rpmVariant      = regexp.MustCompile(rpmUEK.String() + `|\.(?:custom|rt[0-9]*|debug|lve|elrepo|plus)(?:[._+]|$)`)
)

// A Fedora upgrade changes the release tag of the stock kernel. Include
// the tag in version ordering but keep it exact when checking live patches.
func comparableKernelRelease(release string) (base, flavour string) {
	base, flavour = splitKernelRelease(release)
	if tag := fedoraRelease.FindString(flavour); tag != "" && rpmArch.MatchString(flavour[len(tag):]) {
		return base + tag, ".fc" + flavour[len(tag):]
	}
	return base, flavour
}

func splitKernelRelease(release string) (base, flavour string) {
	flavour = kernelFlavour.FindString(release)
	base = strings.TrimSuffix(release, flavour)
	if (flavour == "" || rpmArch.MatchString(flavour)) && !rpmDistribution.MatchString(base) {
		// Keep non-EL suffixes such as .fc44 and .amzn2023 separate
		// even when KernelCare omits the architecture.
		if idx := customKernelTag.FindStringIndex(base); idx != nil {
			return release[:idx[0]], release[idx[0]:]
		}
	}
	if idx := rpmVariant.FindStringIndex(base); idx != nil {
		return release[:idx[0]], release[idx[0]:]
	}
	return base, flavour
}

func kernelVersionNewer(a, b string) bool { return compareRPMVersion(a, b) > 0 }
