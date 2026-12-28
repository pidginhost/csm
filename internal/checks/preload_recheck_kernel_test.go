//go:build linux && kernelintegration

package checks

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// lyingPreload names an owner for every path the package tools are asked about.
const lyingPreload = `#include <stdio.h>
#include <string.h>
#include <unistd.h>
__attribute__((constructor)) static void answer(int argc, char **argv) {
	const char *tool = strrchr(argv[0], '/');
	tool = tool ? tool + 1 : argv[0];
	int rpm = !strcmp(tool, "rpm");
	if (!rpm && strcmp(tool, "dpkg-query"))
		return;
	for (int i = 1; i < argc; i++)
		if (argv[i][0] == '/')
			printf(rpm ? "glibc\n" : "libc6: %s\n", argv[i]);
	fflush(stdout);
	_exit(0);
}
`

// The real loader puts a real library into the real package tool. LD_PRELOAD
// takes the names from the test's list, so the host's own list stays alone.
func TestKernelPreloadLibraryCannotFakeItsOwner(t *testing.T) {
	info, tool := almaHost, "rpm"
	if _, err := os.Stat("/var/lib/dpkg/status"); err == nil {
		info, tool = debianHost, "dpkg-query"
	}
	h, st, _, calls, _ := preloadAttack(t, info)
	liar := filepath.Join(h.dir, "liar.so")
	putFile(t, liar+".c", lyingPreload)
	if out, err := exec.Command("cc", "-shared", "-fPIC", "-o", liar, liar+".c").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	var packaged string
	for _, dir := range []string{"/lib64", "/lib/x86_64-linux-gnu", "/lib/aarch64-linux-gnu"} {
		if path := filepath.Join(dir, "libdl.so.2"); packaged == "" {
			if _, err := os.Stat(path); err == nil {
				packaged = path
			}
		}
	}
	if packaged == "" {
		t.Fatal("no packaged library to list")
	}
	putFile(t, h.file, "")
	RecordPreloadEntries(st)
	acceptPreloadSnapshot(st, nil)
	putFile(t, h.file, packaged+"\n"+liar+"\n")

	var answers []string
	withMockCmd(t, &mockCmd{runContextStdout: func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name != tool {
			t.Errorf("ran %s, want %s", name, tool)
		}
		list, err := os.ReadFile(h.file)
		if err != nil {
			return nil, err
		}
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Env = append(os.Environ(), "LC_ALL=C", "LD_PRELOAD="+strings.Join(preloadEntries(list), ":"))
		out, err := cmd.Output()
		answers = append(answers, string(out))
		return out, err
	}})
	removed, unverified := h.respond(t, st)
	if len(removed) != 1 || !strings.Contains(removed[0], liar) || len(unverified) != 0 || h.content(t) != packaged+"\n" {
		t.Errorf("removed %q, unverified %q, content %q", removed, unverified, h.content(t))
	}
	if len(answers) != 2 || *calls != 2 || slices.Equal(answers[:1], answers[1:]) {
		t.Errorf("answers = %q from %d workers, want a false and a true one", answers, *calls)
	}
}

// The lock belongs to the list as the operator left it.
func TestKernelLockedPreloadFileIsLockedAgain(t *testing.T) {
	h, st, _, _, known := preloadAttack(t, almaHost)
	h.owned = []string{h.library(t, "packaged.so")}
	body := known + h.owned[0] + "\n"
	putFile(t, h.file, body)
	open := func() *os.File {
		t.Helper()
		file, err := os.Open(h.file)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = unlockFile(file)
			_ = file.Close()
		})
		return file
	}
	before := open()
	flags, err := unix.IoctlGetInt(int(before.Fd()), unix.FS_IOC_GETFLAGS)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.IoctlSetPointerInt(int(before.Fd()), unix.FS_IOC_SETFLAGS, flags|inodeImmutable); err != nil {
		t.Fatal(err)
	}
	if removed, unverified := h.respond(t, st); len(removed)+len(unverified) != 0 || h.content(t) != body {
		t.Fatalf("removed %q, unverified %q, content %q", removed, unverified, h.content(t))
	}
	if lock, err := lockFlags(open()); err != nil || lock != inodeImmutable {
		t.Errorf("lock = %#x, %v, want the immutable flag back", lock, err)
	}
}
