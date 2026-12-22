package checks

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestLoaderReplacementPreservesAccessACL(t *testing.T) {
	home := shellTestDir(t)
	withShellCleanRoots(t, home, t.TempDir())
	path := filepath.Join(home, "alice", ".profile")
	writeShellTestFile(t, path, "export EDITOR=vi\n"+testLoaderMarker, 0640)
	const undefined = 0xffffffff
	// A user namespace may only map the running user's ID. A named user
	// entry still needs an extended ACL even when it names the owner.
	uid := uint32(os.Geteuid())
	acl := binary.LittleEndian.AppendUint32(nil, 2)
	for _, e := range []struct {
		tag, perm uint16
		id        uint32
	}{
		{1, 6, undefined}, {2, 4, uid}, {4, 0, undefined}, {16, 4, undefined}, {32, 0, undefined},
	} {
		acl = binary.LittleEndian.AppendUint16(acl, e.tag)
		acl = binary.LittleEndian.AppendUint16(acl, e.perm)
		acl = binary.LittleEndian.AppendUint32(acl, e.id)
	}
	const attr = "system.posix_acl_access"
	if err := unix.Setxattr(path, attr, acl, 0); err != nil {
		t.Fatal(err)
	}
	if res := cleanShellLoaderFile(path); !res.Success {
		t.Fatalf("cleanup: %v", res)
	}
	got := make([]byte, len(acl))
	n, err := unix.Getxattr(path, attr, got)
	if err != nil || n != len(acl) || !bytes.Equal(acl, got) {
		t.Fatalf("access ACL changed: %v", err)
	}
}
