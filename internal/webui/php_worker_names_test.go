package webui

import (
	"os"
	"path/filepath"
	"testing"
)

// Accounts come and go while the daemon runs, and a removed account's UID can
// go to a new one: every sample names the workers from the current file.
func TestPHPWorkersAreNamedFromTheCurrentPasswd(t *testing.T) {
	root := t.TempDir()
	passwd := filepath.Join(t.TempDir(), "passwd")
	for pid, uid := range map[string]string{"10": "1001", "11": "1002"} {
		if err := os.MkdirAll(filepath.Join(root, pid), 0o700); err != nil {
			t.Fatal(err)
		}
		for file, text := range map[string]string{"cmdline": "lsphp", "status": "Uid:\t" + uid + "\t0\t0\t0\n"} {
			if err := os.WriteFile(filepath.Join(root, pid, file), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, step := range []struct{ passwd, first, second string }{
		{"alice:x:1001:1001::/home/alice:/bin/bash\n", "alice", "1002"},
		{"bob:x:1001:1001::/home/bob:/bin/bash\ncarol:x:1002:1002::/home/carol:/bin/bash\n", "bob", "carol"},
	} {
		if err := os.WriteFile(passwd, []byte(step.passwd), 0o600); err != nil {
			t.Fatal(err)
		}
		counts := countPHPWorkers(root, passwd)
		if len(counts) != 2 || counts[step.first] != 1 || counts[step.second] != 1 {
			t.Errorf("workers = %v, want %s and %s", counts, step.first, step.second)
		}
	}
	// Without a readable file the numbers are still counted.
	if counts := countPHPWorkers(root, passwd+".missing"); counts["1001"] != 1 || counts["1002"] != 1 {
		t.Errorf("workers without a passwd file = %v", counts)
	}
}
