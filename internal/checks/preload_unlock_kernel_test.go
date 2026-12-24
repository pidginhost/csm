//go:build linux && kernelintegration

package checks

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/pidginhost/csm/internal/actionlog"
)

// Clearing these flags takes a capability of the initial user namespace, so
// only the kernel job can show that a locked file is replaced.
func TestKernelLockedPreloadFileIsReplaced(t *testing.T) {
	for name, flag := range map[string]int{"immutable": inodeImmutable, "append only": inodeAppendOnly} {
		t.Run(name, func(t *testing.T) {
			h := newPreloadHost(t)
			known := h.library(t, "known.so")
			putFile(t, h.file, known+"\n"+h.library(t, "new.so")+"\n")
			file, err := os.Open(h.file)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_, _ = unlockFile(file)
				_ = file.Close()
			})
			flags, err := unix.IoctlGetInt(int(file.Fd()), unix.FS_IOC_GETFLAGS)
			if err != nil {
				t.Fatal(err)
			}
			if err := unix.IoctlSetPointerInt(int(file.Fd()), unix.FS_IOC_SETFLAGS, flags|flag); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(h.file, h.file+".moved"); err == nil {
				t.Fatal("the flag does not lock the file here")
			}
			got := RemoveNewPreloadEntries(t.Context(), almaHost, PreloadRequest{Known: []string{known}}, false)
			if got.Status != string(actionlog.Applied) || !got.Unlocked || h.content(t) != known+"\n" {
				t.Errorf("result %+v, content %q", got, h.content(t))
			}
		})
	}
}
