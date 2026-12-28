package checks

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/platform"
)

type kernelHost struct {
	family      platform.OSFamily
	provider    string
	running     string
	procVersion string
	installed   string
	queryErr    error
	kcare       string
	kcareErr    error
	livepatch   bool
}

func (h kernelHost) scan(t *testing.T) []alert.Finding {
	t.Helper()
	withMockOS(t, &mockOS{
		readFile: func(name string) ([]byte, error) {
			switch name {
			case "/proc/sys/kernel/osrelease":
				if h.running != "" {
					return []byte(h.running + "\n"), nil
				}
			case "/proc/kcare/effective_version":
				if h.kcare != "" || h.kcareErr != nil {
					return []byte(h.kcare), h.kcareErr
				}
			case "/proc/version":
				return []byte(h.procVersion), nil
			}
			return nil, os.ErrNotExist
		},
		readDir: func(name string) ([]os.DirEntry, error) {
			if h.livepatch && name == "/sys/kernel/livepatch" {
				return []os.DirEntry{testDirEntry{name: "lkp_Ubuntu", isDir: true}}, nil
			}
			return nil, nil // the kernel provides the directory without a patch too
		},
	})
	withMockCmd(t, &mockCmd{
		runContextStdout: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name != "rpm" && name != "dpkg-query" {
				t.Errorf("unexpected command %s", name)
			}
			if name == "rpm" {
				provider := h.provider
				if provider == "" {
					provider = "kernel-uname-r"
				}
				if i := slices.Index(args, "--whatprovides"); i < 0 || !slices.Equal(args[i+1:], []string{provider, "rpm"}) {
					t.Errorf("running %s: expected %s and rpm, got %v", h.running, provider, args)
				}
			}
			return []byte(h.installed), h.queryErr
		},
	})
	ctx, _ := withIncompleteCheckCollector(context.Background())
	got := checkKernelReboot(ctx, platform.Info{OS: h.family})
	unknown := len(got) == 1 && got[0].DedupKey == "unknown"
	if checkMarkedIncomplete(ctx, "kernel_reboot_pending") != unknown {
		t.Errorf("incomplete = %v for %+v", !unknown, got)
	}
	return got
}

func TestKernelRebootPending(t *testing.T) {
	const (
		rpmDB  = "csm rpm 4.14.3-32.el8_10\ncsm kernel(printk) 0x93a64734\n"
		dpkgDB = "csm installed dpkg 1.21.22\n"
		el8Old = "csm kernel-uname-r 4.18.0-553.el8_10.x86_64\n"
		el8New = "csm kernel-uname-r 4.18.0-553.201.1.el8_10.x86_64\n"
	)
	for name, tc := range map[string]struct {
		host kernelHost
		want string
	}{
		"rhel newer installed": {kernelHost{family: platform.OSAlma, running: "4.18.0-553.el8_10.x86_64", installed: rpmDB + el8New + el8Old},
			"running 4.18.0-553.el8_10.x86_64, installed 4.18.0-553.201.1.el8_10.x86_64"},
		"rhel after reboot": {kernelHost{family: platform.OSAlma, running: "4.18.0-553.201.1.el8_10.x86_64", installed: rpmDB + el8New + el8Old}, ""},
		"debug build is another kernel": {kernelHost{family: platform.OSRHEL, running: "5.14.0-741.36.1.el9_9.x86_64",
			installed: rpmDB + "csm kernel-uname-r 5.14.0-741.36.1.el9_9.x86_64\ncsm kernel-uname-r 5.14.0-741.38.1.el9_9.x86_64+debug\n"}, ""},
		"numbers are not text": {kernelHost{family: platform.OSCloudLinux, running: "4.18.0-553.99.1.lve.el8.x86_64",
			installed: rpmDB + "csm kernel-uname-r 4.18.0-553.126.2.lve.el8.x86_64\ncsm kernel-uname-r 4.18.0-553.99.1.lve.el8.x86_64\n"},
			"installed 4.18.0-553.126.2.lve.el8.x86_64"},
		"container without a kernel": {kernelHost{family: platform.OSAlma, running: "6.8.0-45-generic",
			installed: "no package provides kernel-uname-r\ncsm rpm 4.16.1.3-43.el9_9\n", queryErr: failedCommand(t, "1")}, ""},
		"ubuntu newer installed": {kernelHost{family: platform.OSUbuntu, running: "6.8.0-45-generic",
			installed: dpkgDB + "csm installed linux-image-6.8.0-45-generic 6.8.0-45.45\ncsm installed linux-image-6.8.0-101-generic 6.8.0-101.101\ncsm installed linux-image-generic 6.8.0-101.101\ncsm config-files linux-image-6.8.0-200-generic 6.8.0-200.200\n"},
			"installed 6.8.0-101-generic"},
		"other flavour": {kernelHost{family: platform.OSUbuntu, running: "6.8.0-45-generic",
			installed: dpkgDB + "csm installed linux-image-6.8.0-45-generic 6.8.0-45.45\ncsm installed linux-image-6.8.0-1015-aws 6.8.0-1015.16\n"}, ""},
		"unsigned image": {kernelHost{family: platform.OSUbuntu, running: "6.8.0-45-generic",
			installed: dpkgDB + "csm installed linux-image-unsigned-6.8.0-46-generic 6.8.0-46.46\n"}, "installed 6.8.0-46-generic"},
		"debian unsigned image": {kernelHost{family: platform.OSDebian, running: "6.12.43+deb13-amd64",
			installed: dpkgDB + "csm installed linux-image-6.12.74+deb13+1-amd64-unsigned 6.12.74-2\n"}, "installed 6.12.74+deb13+1-amd64"},
		"metapackage named by a number": {kernelHost{family: platform.OSDebian, running: "6.1.0-21-686-pae",
			installed: dpkgDB + "csm installed linux-image-6.1.0-21-686-pae 6.1.90-1\ncsm installed linux-image-686-pae 6.1.90-1\n"}, ""},
		"debian rebuild suffix": {kernelHost{family: platform.OSDebian, running: "6.12.74+deb13-amd64",
			installed: dpkgDB + "csm installed linux-image-6.12.74+deb13-amd64 6.12.74-1\ncsm installed linux-image-6.12.74+deb13+1-amd64 6.12.74-2\n"},
			"installed 6.12.74+deb13+1-amd64"},
		"debian 13 names": {kernelHost{family: platform.OSDebian, running: "6.12.43+deb13-amd64",
			installed: dpkgDB + "csm installed linux-image-6.12.43+deb13-amd64 6.12.43-1\ncsm installed linux-image-6.12.122+deb13-amd64 6.12.122-1\ncsm installed linux-image-6.12.130+deb13-amd64-dbg 6.12.130-1\n"},
			"installed 6.12.122+deb13-amd64"},
		// Debian can publish a fixed kernel under the same release name.
		"debian same name": {kernelHost{family: platform.OSDebian, running: "6.1.0-21-amd64",
			procVersion: "Linux version 6.1.0-21-amd64 (debian-kernel@lists.debian.org) (gcc-12 (Debian 12.2.0-14) 12.2.0, GNU ld (GNU Binutils for Debian) 2.40) #1 SMP PREEMPT_DYNAMIC Debian 6.1.90-1 (2024-05-03)\n",
			installed:   dpkgDB + "csm installed linux-image-6.1.0-21-amd64 6.1.94-1\n"},
			"running 6.1.0-21-amd64 (6.1.90-1), installed 6.1.0-21-amd64 (6.1.94-1)"},
		"debian same build": {kernelHost{family: platform.OSDebian, running: "6.1.0-21-amd64",
			procVersion: "Linux version 6.1.0-21-amd64 (debian-kernel@lists.debian.org) (gcc-12 (Debian 12.2.0-14) 12.2.0, GNU ld (GNU Binutils for Debian) 2.40) #1 SMP PREEMPT_DYNAMIC Debian 6.1.90-1 (2024-05-03)\n",
			installed:   dpkgDB + "csm installed linux-image-6.1.0-21-amd64 6.1.90-1\n"}, ""},
		"live patch covers it": {kernelHost{family: platform.OSAlma, running: "4.18.0-553.el8_10.x86_64", installed: rpmDB + el8New + el8Old,
			kcare: "4.18.0-553.201.1.el8_10.x86_64\n"}, ""},
		"live patch without architecture": {kernelHost{family: platform.OSAlma, running: "4.18.0-553.el8_10.x86_64", installed: rpmDB + el8New + el8Old,
			kcare: "4.18.0-553.201.1.el8_10\n"}, ""},
		"cloudlinux live patch without architecture": {kernelHost{family: platform.OSCloudLinux, running: "4.18.0-553.126.2.lve.el8.x86_64",
			installed: rpmDB + "csm kernel-uname-r 4.18.0-553.186.2.lve.el8.x86_64\ncsm kernel-uname-r 4.18.0-553.126.2.lve.el8.x86_64\n",
			kcare:     "4.18.0-553.197.1.lve.el8\n"}, ""},
		"cloudlinux live patch is older": {kernelHost{family: platform.OSCloudLinux, running: "4.18.0-553.126.2.lve.el8.x86_64",
			installed: rpmDB + "csm kernel-uname-r 4.18.0-553.186.2.lve.el8.x86_64\n",
			kcare:     "4.18.0-553.185.1.lve.el8\n"}, "installed 4.18.0-553.186.2.lve.el8.x86_64"},
		"cloudlinux live patch of the stock kernel": {kernelHost{family: platform.OSCloudLinux, running: "4.18.0-553.126.2.lve.el8.x86_64",
			installed: rpmDB + "csm kernel-uname-r 4.18.0-553.186.2.lve.el8.x86_64\n",
			kcare:     "4.18.0-553.197.1.el8_10\n"}, "installed 4.18.0-553.186.2.lve.el8.x86_64"},
		"live patch already names an architecture": {kernelHost{family: platform.OSAlma, running: "5.14.0-99.el9.aarch64.x86_64",
			installed: rpmDB + "csm kernel-uname-r 5.14.0-101.el9.aarch64.x86_64\n",
			kcare:     "5.14.0-101.el9.aarch64"}, "installed 5.14.0-101.el9.aarch64.x86_64"},
		"live patch variant already names an architecture": {kernelHost{family: platform.OSCloudLinux, running: "4.18.0-553.126.2.lve.el8.aarch64.x86_64",
			installed: rpmDB + "csm kernel-uname-r 4.18.0-553.186.2.lve.el8.aarch64.x86_64\n",
			kcare:     "4.18.0-553.197.1.lve.el8.aarch64"}, "installed 4.18.0-553.186.2.lve.el8.aarch64.x86_64"},
		"live patch prefix of ubuntu flavour": {kernelHost{family: platform.OSUbuntu, running: "6.8.0-45-generic.aarch64",
			installed: dpkgDB + "csm installed linux-image-6.8.0-46-generic.aarch64 6.8.0-46.46\n",
			kcare:     "6.8.0-46-generic"}, "installed 6.8.0-46-generic.aarch64"},
		"live patch prefix of dotted ubuntu flavour": {kernelHost{family: platform.OSUbuntu, running: "6.8.0-45.rt.aarch64",
			installed: dpkgDB + "csm installed linux-image-6.8.0-46.rt.aarch64 6.8.0-46.46\n",
			kcare:     "6.8.0-46.rt"}, "installed 6.8.0-46.rt.aarch64"},
		"live patch is older": {kernelHost{family: platform.OSAlma, running: "4.18.0-553.el8_10.x86_64", installed: rpmDB + el8New + el8Old,
			kcare: "4.18.0-553.200.1.el8_10.x86_64\n"}, "installed 4.18.0-553.201.1.el8_10.x86_64"},
		"live patch read fails": {kernelHost{family: platform.OSAlma, running: "4.18.0-553.el8_10.x86_64", installed: rpmDB + el8New + el8Old,
			kcare: "4.18.0-553.201.1.el8_10.x86_64\n", kcareErr: failedCommand(t, "1")}, "installed 4.18.0-553.201.1.el8_10.x86_64"},
		"invalid live patch banner": {kernelHost{family: platform.OSAlma, running: "4.18.0-553.el8_10.x86_64", installed: rpmDB + el8New + el8Old,
			kcare: "9 unexpected errors\n"}, "installed 4.18.0-553.201.1.el8_10.x86_64"},
	} {
		t.Run(name, func(t *testing.T) {
			got := tc.host.scan(t)
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("findings = %+v", got)
				}
				return
			}
			if len(got) != 1 || got[0].Check != "kernel_reboot_pending" || got[0].Severity != alert.Warning || !strings.Contains(got[0].Message, tc.want) {
				t.Fatalf("findings = %+v, want %q", got, tc.want)
			}
		})
	}
}

func TestKernelRebootNamesUnprovenLivePatch(t *testing.T) {
	host := kernelHost{family: platform.OSUbuntu, running: "6.8.0-45-generic", livepatch: true,
		installed: "csm installed dpkg 1.22\ncsm installed linux-image-6.8.0-46-generic 6.8.0-46.46\n"}
	got := host.scan(t)
	if len(got) != 1 || !strings.Contains(got[0].Details, "live patch is loaded") {
		t.Fatalf("findings = %+v", got)
	}
	host.livepatch = false
	if got = host.scan(t); len(got) != 1 || strings.Contains(got[0].Details, "live patch") {
		t.Fatalf("findings = %+v", got)
	}
}

func TestKernelRebootUnknownIsReported(t *testing.T) {
	for name, host := range map[string]kernelHost{
		"rpm fails":           {family: platform.OSAlma, running: "4.18.0-553.el8_10.x86_64", queryErr: failedCommand(t, "2")},
		"empty rpm database":  {family: platform.OSAlma, running: "4.18.0-553.el8_10.x86_64", installed: "no package provides kernel-uname-r\nno package provides rpm\n", queryErr: failedCommand(t, "2")},
		"rpm stops half way":  {family: platform.OSAlma, running: "4.18.0-553.el8_10.x86_64", installed: "csm rpm 4.14.3\n", queryErr: context.DeadlineExceeded},
		"rpm other failure":   {family: platform.OSAlma, running: "4.18.0-553.el8_10.x86_64", installed: "csm rpm 4.14.3\n", queryErr: failedCommand(t, "1")},
		"empty dpkg database": {family: platform.OSDebian, running: "6.1.0-21-amd64", queryErr: failedCommand(t, "1")},
		"dpkg fails":          {family: platform.OSDebian, running: "6.1.0-21-amd64", installed: "csm installed dpkg 1.21\n", queryErr: failedCommand(t, "2")},
		"no running release":  {family: platform.OSAlma, installed: "csm rpm 4.14.3\n"},
	} {
		t.Run(name, func(t *testing.T) {
			got := host.scan(t)
			if len(got) != 1 || got[0].Check != "kernel_reboot_pending" || !strings.HasPrefix(got[0].Message, "CSM cannot tell") {
				t.Fatalf("findings = %+v", got)
			}
		})
	}
}

func TestKernelRebootSkipsOtherSystems(t *testing.T) {
	ctx, collector := withIncompleteCheckCollector(context.Background())
	if got := checkKernelReboot(ctx, platform.Info{}); got != nil || !collector.wasSkipped("kernel_reboot_pending") {
		t.Fatalf("findings = %+v", got)
	}
}

func TestKernelRebootStaysQuietWhenCancelled(t *testing.T) {
	host := kernelHost{family: platform.OSAlma, running: "4.18.0-553.el8_10.x86_64", queryErr: context.Canceled}
	host.scan(t) // installs the fakes
	ctx, _ := withIncompleteCheckCollector(context.Background())
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	if got := checkKernelReboot(ctx, platform.Info{OS: host.family}); got != nil || !checkMarkedIncomplete(ctx, "kernel_reboot_pending") {
		t.Fatalf("findings = %+v", got)
	}
}

func TestKernelRebootComparisons(t *testing.T) {
	const rpmDB = "csm rpm 4.18\ncsm kernel-uname-r 5.14.0-101.el9.x86_64\n"
	const debDB = "csm installed dpkg 1.21\n"
	for name, tc := range map[string]struct {
		host kernelHost
		want string
	}{
		"other arch":               {kernelHost{family: platform.OSAlma, running: "5.14.0-99.el9.x86_64", installed: rpmDB, kcare: "5.14.0-101.el9.aarch64"}, "installed 5.14"},
		"other series":             {kernelHost{family: platform.OSAlma, running: "5.14.0-99.el9.x86_64", installed: rpmDB, kcare: "6.1.0-101.el9.x86_64"}, "installed 5.14"},
		"other flavour":            {kernelHost{family: platform.OSUbuntu, running: "6.8.0-45-generic", installed: debDB + "csm installed linux-image-6.8.0-46-generic 6.8.0-46.46\n", kcare: "6.8.0-1011-aws"}, "installed 6.8"},
		"older build":              {kernelHost{family: platform.OSDebian, running: "6.1.0-21-amd64", procVersion: "Linux version 6.1.0-21-amd64 #1 Debian 6.1.90-10 (2024-06-08)", installed: debDB + "csm installed linux-image-6.1.0-21-amd64 6.1.90-9\n"}, ""},
		"prerelease build":         {kernelHost{family: platform.OSDebian, running: "6.1.0-21-amd64", procVersion: "Linux version 6.1.0-21-amd64 #1 Debian 6.1.90-1 (2024-06-08)", installed: debDB + "csm installed linux-image-6.1.0-21-amd64 6.1.90-1~bpo1\n"}, ""},
		"version release boundary": {kernelHost{family: platform.OSAlma, running: "5.14.0-99.el9.x86_64", installed: "csm rpm 4.18\ncsm kernel-uname-r 5.14.0.1-1.el9.x86_64\n"}, "installed 5.14.0.1"},
		"other rpm flavour":        {kernelHost{family: platform.OSAlma, running: "5.14.0-99.el9.x86_64", installed: "csm rpm 4.18\ncsm kernel-uname-r 5.14.0-101.el9.rt.x86_64\n"}, ""},
		"oracle other kernel line": {kernelHost{family: platform.OSOracle, provider: "kernel-uek-uname-r", running: "6.12.0-100.28.2.el10uek.x86_64", installed: "csm rpm 4.19\ncsm kernel-uek-uname-r 6.12.0-100.28.2.el10uek.x86_64\ncsm kernel-uname-r 6.12.0-124.8.1.el10_1.x86_64\n"}, ""},
		"oracle newer uek":         {kernelHost{family: platform.OSOracle, provider: "kernel-uek-uname-r", running: "6.12.0-100.28.2.el10uek.x86_64", installed: "csm rpm 4.19\ncsm kernel-uek-uname-r 6.12.0-105.51.5.el10uek.x86_64\n"}, "installed 6.12.0-105.51.5.el10uek.x86_64"},
		"oracle stock kernel":      {kernelHost{family: platform.OSOracle, running: "6.12.0-124.8.1.el10_1.x86_64", installed: "csm rpm 4.19\ncsm kernel-uname-r 6.12.0-125.8.1.el10_1.x86_64\ncsm kernel-uek-uname-r 6.12.0-206.1.el10uek.x86_64\n"}, "installed 6.12.0-125.8.1.el10_1.x86_64"},
		"oracle uek removed":       {kernelHost{family: platform.OSOracle, provider: "kernel-uek-uname-r", running: "5.15.0-100.el9uek.aarch64", installed: "no package provides kernel-uek-uname-r\ncsm rpm 4.18\n", queryErr: failedCommand(t, "1")}, ""},
		"oracle uek incomplete":    {kernelHost{family: platform.OSOracle, provider: "kernel-uek-uname-r", running: "5.15.0-100.el9uek.aarch64", installed: "csm rpm 4.18\ncsm kernel-uname-r 5.15.0-101.el9.aarch64\n"}, "cannot tell"},
		"fedora release upgrade":   {kernelHost{family: platform.OSFedora, running: "6.18.1-200.fc43.x86_64", installed: "csm rpm 6.0\ncsm kernel-uname-r 6.19.1-300.fc44.x86_64\n", kcare: "6.19.1-400.fc43.x86_64"}, "installed 6.19.1-300.fc44.x86_64"},
		"fedora custom":            {kernelHost{family: platform.OSFedora, running: "6.18.1-200.fc44.x86_64", installed: "csm rpm 6.0\ncsm kernel-uname-r 6.19.1-300.local.fc44.x86_64\n"}, ""},
		"fedora foreign kernel":    {kernelHost{family: platform.OSFedora, running: "6.18.1-200.fc44.x86_64", installed: "csm rpm 6.0\ncsm kernel-uname-r 6.19.1-300.el10.x86_64\n"}, ""},
		"custom":                   {kernelHost{family: platform.OSAlma, running: "5.14.0-99.custom.x86_64", installed: rpmDB}, ""},
		"numeric architecture":     {kernelHost{family: platform.OSDebian, running: "6.1.0-21-686-pae", installed: debDB + "csm installed linux-image-6.1.0-22-686-pae 6.1.95-1\n"}, "installed 6.1.0-22-686-pae"},
		"invalid running":          {kernelHost{family: platform.OSAlma, running: " ", installed: rpmDB}, "cannot tell"},
		"invalid release":          {kernelHost{family: platform.OSAlma, running: "5.14.0-99.el9.x86_64", installed: rpmDB + "csm kernel-uname-r malformed\n"}, "cannot tell"},
		"invalid package":          {kernelHost{family: platform.OSDebian, running: "6.1.0-21-amd64", installed: debDB + "csm installed linux-image-6.1.0-22-amd64\n"}, "cannot tell"},
	} {
		t.Run(name, func(t *testing.T) {
			got := tc.host.scan(t)
			if tc.want == "" && len(got) != 0 || tc.want != "" && (len(got) != 1 || !strings.Contains(got[0].Message, tc.want)) {
				t.Fatalf("got %+v, want %q", got, tc.want)
			}
		})
	}
}

func TestKernelRebootInContainer(t *testing.T) {
	h := kernelHost{family: platform.OSUbuntu, running: "6.8.0-45-generic", installed: "csm installed dpkg 1.21\ncsm installed linux-image-6.8.0-46-generic 6.8.0-46.46\n"}
	h.scan(t)
	marker := t.TempDir()
	osFS.(*mockOS).stat = func(name string) (os.FileInfo, error) {
		if name == "/run/systemd/container" {
			return os.Stat(marker)
		}
		return nil, os.ErrNotExist
	}
	ctx, collector := withIncompleteCheckCollector(context.Background())
	if got := checkKernelReboot(ctx, platform.Info{OS: h.family}); got != nil || !collector.wasSkipped(kernelRebootCheck) {
		t.Fatalf("container: %+v", got)
	}
}

func TestKernelRebootRPMDistributionTags(t *testing.T) {
	for family, tag := range map[platform.OSFamily]string{
		platform.OSFedora: "fc44",
		platform.OSAmazon: "amzn2023",
		platform.OSOracle: "el10uek",
	} {
		t.Run(string(family), func(t *testing.T) {
			provider := "kernel-uname-r"
			if family == platform.OSOracle {
				provider = "kernel-uek-uname-r"
			}
			h := kernelHost{
				family:    family,
				provider:  provider,
				running:   "6.12.0-100." + tag + ".x86_64",
				installed: "csm rpm 4.19\ncsm " + provider + " 6.12.0-105." + tag + ".x86_64\n",
			}
			for _, patch := range []string{"6.12.0-106.el10_1", "6.12.0-106." + tag + ".aarch64", "6.12.0-104." + tag, "6.12.0-106." + tag + ".local"} {
				h.kcare = patch
				if got := h.scan(t); len(got) != 1 || !strings.Contains(got[0].Message, "installed 6.12.0-105."+tag+".x86_64") {
					t.Errorf("unrelated or older patch %q: %+v", patch, got)
				}
			}
			h.kcare = "6.12.0-106." + tag
			if got := h.scan(t); len(got) != 0 {
				t.Errorf("matching patch without architecture: %+v", got)
			}
		})
	}
}

func TestKernelRebootKernelCareBuild(t *testing.T) {
	h := kernelHost{family: platform.OSDebian, running: "6.1.0-21-amd64", procVersion: "Linux version 6.1.0-21-amd64 #1 Debian 6.1.90-1 (2024-06-08)", installed: "csm installed dpkg 1.21\ncsm installed linux-image-6.1.0-21-amd64 6.1.95-1\n"}
	for _, banner := range []string{"6.1.0-21-amd64", "Linux version 6.1.0-21-amd64 #1 Debian 6.1.94-1 (2024-06-08)"} {
		h.kcare = banner
		if len(h.scan(t)) != 1 {
			t.Fatal("release alone cannot prove build coverage")
		}
	}
	h.kcare = "Linux version 6.1.0-21-amd64 #1 Debian 6.1.95-1 (2024-06-08)"
	if len(h.scan(t)) != 0 {
		t.Fatal("covered build still reported")
	}
}

func TestKernelRebootRejectUnrelatedPatches(t *testing.T) {
	h := kernelHost{family: platform.OSAlma, running: "5.14.0-99.el9.x86_64", installed: "csm rpm 4.18\ncsm kernel-uname-r 5.14.0-101.el9.x86_64\n"}
	for _, version := range []string{"5.14.0-999.el8.x86_64", "5.14.0-999.local.x86_64", "5.14.0-999.error"} {
		h.kcare = version
		if len(h.scan(t)) != 1 {
			t.Errorf("%s cannot prove coverage", version)
		}
	}
	h.kcare = "Linux version 5.14.0-105.el9.x86_64 #1 SMP"
	if len(h.scan(t)) != 0 {
		t.Fatal("covered release still reported")
	}
}

func TestKernelRebootIncompleteKernelInventory(t *testing.T) {
	for name, h := range map[string]kernelHost{
		"ambiguous dpkg failure": {family: platform.OSDebian, running: "6.1.0-21-amd64", installed: "csm installed dpkg 1.21\n", queryErr: failedCommand(t, "1")},
		"unknown dpkg status":    {family: platform.OSDebian, running: "6.1.0-21-amd64", installed: "csm installed dpkg 1.21\ncsm broken linux-image-6.1.0-22-amd64 6.1.95-1\n"},
		"invalid rpm line":       {family: platform.OSAlma, running: "5.14.0-101.el9.x86_64", installed: "csm rpm 4.18\ncsm kernel-uname-r 5.14.0-101.el9.x86_64\ninvalid\n"},
	} {
		t.Run(name, func(t *testing.T) {
			got := h.scan(t)
			if len(got) != 1 || got[0].DedupKey != "unknown" {
				t.Fatal("unreadable inventory treated as complete")
			}
		})
	}
}

func TestKernelRebootPatchCoversInstalledDebianBuild(t *testing.T) {
	h := kernelHost{family: platform.OSDebian, running: "6.1.0-20-amd64", installed: "csm installed dpkg 1.21\ncsm installed linux-image-6.1.0-21-amd64 6.1.95-1\n", kcare: "Linux version 6.1.0-21-amd64 #1 Debian 6.1.90-1 (2024-06-08)"}
	if len(h.scan(t)) != 1 {
		t.Fatal("earlier build masked the required reboot")
	}
	h.kcare = "Linux version 6.1.0-21-amd64 #1 Debian 6.1.95-1 (2024-06-08)"
	if len(h.scan(t)) != 0 {
		t.Fatal("covered build still reported")
	}
}

func TestKernelRebootUnreadableDebianBuild(t *testing.T) {
	h := kernelHost{family: platform.OSDebian, running: "6.1.0-21-amd64", installed: "csm installed dpkg 1.21\ncsm installed linux-image-6.1.0-21-amd64 6.1.95-1\n"}
	h.scan(t)
	fs := osFS.(*mockOS)
	read := fs.readFile
	fs.readFile = func(name string) ([]byte, error) {
		if name == "/proc/version" {
			return nil, os.ErrPermission
		}
		return read(name)
	}
	ctx, _ := withIncompleteCheckCollector(t.Context())
	got := checkKernelReboot(ctx, platform.Info{OS: h.family})
	if len(got) != 1 || got[0].DedupKey != "unknown" || !checkMarkedIncomplete(ctx, kernelRebootCheck) {
		t.Fatal("unreadable Debian build could clear a previous warning")
	}
}
