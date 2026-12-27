package checks

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/pidginhost/csm/internal/config"
)

func TestSymlinkStandardStreams(t *testing.T) {
	h := newSymlinkHost(t)
	h.link("/dev/stdout", filepath.Join(h.web, "log"))
	h.link("/dev/stderr", filepath.Join(h.alice, "errors"))
	h.link("../errors", filepath.Join(h.web, "error_log"))
	h.want()
}

func TestSymlinkStandardStreamOfRunningProcess(t *testing.T) {
	const root = "/home/alice/public_html"
	withMockOS(t, &linkedOS{
		dirs:  map[string]string{root: "log"},
		links: map[string]string{root + "/log": "/proc/42/fd/1", "/proc/42/fd/1": "/home/bob/log"},
	})
	withAccountHomeRoots(t, "/home")
	withJailMountRoots(t)
	if got := accountSymlinkAttacks(context.Background(), nil, "alice", "/home/alice"); len(got) != 0 {
		t.Errorf("standard stream depended on the process running at scan time: %+v", got)
	}
}

func TestSymlinkResolvesDirectoryBeforeParent(t *testing.T) {
	h := newSymlinkHost(t)
	h.file(filepath.Join(h.alice, "releases", "5", "index"), "release")
	h.file(filepath.Join(h.alice, "shared", "logo"), "image")
	h.link("releases/5", filepath.Join(h.alice, "current"))
	h.link("../current/../../shared", filepath.Join(h.web, "assets"))
	got, err := os.ReadFile(filepath.Join(h.web, "assets", "logo"))
	if err != nil || string(got) != "image" {
		t.Fatalf("read logo = %q, %v", got, err)
	}
	h.want()
}

func TestSymlinkJudgesRelativeHopBeforeNextLink(t *testing.T) {
	h := newSymlinkHost(t)
	h.link(filepath.Join(h.alice, "x", "ok"), filepath.Join(h.home, "victim", "x", "back"))
	h.link("../../victim/x/back", filepath.Join(h.web, "relative"))
	h.link("../../victim/x/gone", filepath.Join(h.web, "missing"))
	h.want("alice/public_html/missing", "alice/public_html/relative")
}

func TestSymlinkRevisitedDirectoryCountsLinksOnce(t *testing.T) {
	h := newSymlinkHost(t)
	h.link("../../z", filepath.Join(h.web, "a", "b", "alias"))
	h.link(h.victims, filepath.Join(h.web, "z", "link"))
	h.link(h.victims, filepath.Join(h.web, "z", "sub", "link"))
	h.want("alice/public_html/z/link", "alice/public_html/z/sub/link")
}

func TestSymlinkOutsideDocumentRoot(t *testing.T) {
	h := newInputHost(t)
	withAccountHomeRoots(t, "/home")
	withJailMountRoots(t)
	h.link(t, "/home/alice/public_html", "/srv/site")
	h.link(t, "/srv/site/stock", "/etc")
	h.link(t, "/srv/site/other", "/home/bob")
	lstat := h.lstat
	h.lstat = func(path string) (os.FileInfo, error) {
		info, err := lstat(path)
		if path == "/srv/site/stock" {
			return mockOwnerInfo{info, 0}, err
		}
		return mockOwnerInfo{info, 1001}, err
	}
	got := accountSymlinkAttacks(context.Background(), nil, "alice", "/home/alice")
	if len(got) != 1 || got[0].FilePath != "/srv/site/other" || got[0].TenantID != "alice" {
		t.Fatalf("findings = %+v, want only the user-owned link", got)
	}
}

func TestSymlinkBudgetAtDocumentRootKeepsEarlierLinks(t *testing.T) {
	h := newSymlinkHost(t)
	h.remove(h.web)
	h.link("x", h.web)
	h.link(h.victims, filepath.Join(h.alice, "x", "link"))
	st := newCrontabTestStore(t)
	const previous = "alice: Symlink to another user's directory:"
	h.wantStored(st, "first scan", previous)
	old := symlinkMaxWork
	symlinkMaxWork = 500
	t.Cleanup(func() { symlinkMaxWork = old })
	h.remove(h.web)
	h.link(strings.Repeat("./", 300)+"x", h.web)
	h.wantStored(st, "stopped in public_html", previous, "alice: Symlinks take too long to follow, the rest were not checked:")
}

func TestCheckDNSConnectionsStatusRead(t *testing.T) {
	for name, tc := range map[string]struct {
		status     string
		err        error
		want       int
		incomplete bool
	}{
		"unreadable":      {err: syscall.EIO, incomplete: true},
		"exited":          {err: syscall.ESRCH},
		"missing uid":     {status: "Name:\tperl\n", incomplete: true},
		"real server uid": {status: "Uid:\t110\t110\t0\t110\n", want: 1},
	} {
		t.Run(name, func(t *testing.T) {
			fs := withDNSServerProcesses(t, dnsProc{"/usr/bin/perl", 0, "4711"})
			read := fs.readFile
			fs.readFile = func(path string) ([]byte, error) {
				if path == "/proc/42/status" {
					return []byte(tc.status), tc.err
				}
				return read(path)
			}
			ctx, gaps := withIncompleteCheckCollector(context.Background())
			got := CheckDNSConnections(ctx, &config.Config{}, nil)
			if len(got) != tc.want || gaps.contains("dns_connections") != tc.incomplete {
				t.Fatalf("got %d findings, incomplete %t, want %d, %t", len(got), gaps.contains("dns_connections"), tc.want, tc.incomplete)
			}
		})
	}
}

func TestCheckDNSConnectionsServerTools(t *testing.T) {
	for _, path := range []string{"/usr/sbin/named-checkzone", "/usr/bin/pdnsutil", "/usr/bin/unbound-control"} {
		t.Run(filepath.Base(path), func(t *testing.T) {
			withDNSServerProcesses(t, dnsProc{path, 0, "4711"})
			got := CheckDNSConnections(context.Background(), &config.Config{}, nil)
			if len(got) != 1 || got[0].Check != "dns_connection" {
				t.Fatalf("got %+v, want the connection of a non-server program", got)
			}
		})
	}
}

func TestCheckDNSConnectionsProgramChanged(t *testing.T) {
	fs := withDNSServerProcesses(t, dnsProc{"/usr/sbin/named", 0, "4711"})
	// The socket survives exec. The new program is also owned by root.
	stat, readlink := fs.stat, fs.readlink
	changed := false
	fs.stat = func(path string) (os.FileInfo, error) {
		if path == "/proc/42/exe" {
			changed = true
		}
		return stat(path)
	}
	fs.readlink = func(path string) (string, error) {
		if changed && path == "/proc/42/exe" {
			return "/usr/bin/perl", nil
		}
		return readlink(path)
	}
	got := CheckDNSConnections(context.Background(), &config.Config{}, nil)
	if !changed || len(got) != 1 || got[0].Check != "dns_connection" {
		t.Fatalf("changed = %t, findings = %+v, want the new holder reported", changed, got)
	}
}
