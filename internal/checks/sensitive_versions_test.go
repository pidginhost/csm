package checks

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pidginhost/csm/internal/integrity"
)

type replaceAfterSensitiveRead struct {
	OS
	next string
}

func (fs replaceAfterSensitiveRead) ReadRegularFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return data, os.Rename(fs.next, path)
}

func TestSensitiveVersionBelongsToReadFile(t *testing.T) {
	dir := t.TempDir()
	path, next := filepath.Join(dir, "passwd"), filepath.Join(dir, "new")
	for _, p := range []string{path, next} {
		if err := os.WriteFile(p, []byte("same"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	old := osFS
	t.Cleanup(func() { SetOS(old) })
	SetOS(replaceAfterSensitiveRead{old, next})
	versions := make(map[string]string)
	_, contents := NextSensitiveDigestsWithVersions(nil, []string{path}, versions)
	after, err := os.Stat(path)
	if err != nil || os.SameFile(before, after) || string(contents[path]) != "same" {
		t.Fatal("expected a replacement after reading the first version")
	}
	if versions[path] != integrity.FileChangeKey(before) {
		t.Fatal("the read cannot acknowledge the replacement")
	}
}
