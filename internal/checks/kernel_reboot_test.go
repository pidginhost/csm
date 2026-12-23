package checks

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/platform"
)

type kernelHost struct {
	family      platform.OSFamily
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
	hasKernelCare := h.kcare != "" || h.kcareErr != nil
	withMockCmd(t, &mockCmd{
		lookPath: func(name string) (string, error) {
			if name == "kcarectl" && hasKernelCare {
				return "/usr/bin/kcarectl", nil
			}
			return "", exec.ErrNotFound
		},
		runContextStdout: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "kcarectl" {
				if strings.Join(args, " ") != "--uname" {
					t.Errorf("kcarectl %v", args)
				}
				return []byte(h.kcare), h.kcareErr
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
		"live patch is older": {kernelHost{family: platform.OSAlma, running: "4.18.0-553.el8_10.x86_64", installed: rpmDB + el8New + el8Old,
			kcare: "4.18.0-553.200.1.el8_10.x86_64\n"}, "installed 4.18.0-553.201.1.el8_10.x86_64"},
		"live patch tool fails": {kernelHost{family: platform.OSAlma, running: "4.18.0-553.el8_10.x86_64", installed: rpmDB + el8New + el8Old,
			kcare: "4.18.0-553.201.1.el8_10.x86_64\n", kcareErr: failedCommand(t, "1")}, "installed 4.18.0-553.201.1.el8_10.x86_64"},
		"live patch tool prints an error": {kernelHost{family: platform.OSAlma, running: "4.18.0-553.el8_10.x86_64", installed: rpmDB + el8New + el8Old,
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
