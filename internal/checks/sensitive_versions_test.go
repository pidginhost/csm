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

func TestSensitiveRecheckFollowsOnlySharedTargets(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "etc/systemd/system")
	unit := filepath.Join(dir, "job.service")
	alias := filepath.Join(dir, "boot.target.wants/alias.service")
	other := filepath.Join(dir, "other.service")
	vendor := filepath.Join(root, "vendor/job.service")
	putFile(t, vendor, "one")
	putFile(t, other, "two")
	replaceWatchLink(t, unit, vendor)
	replaceWatchLink(t, alias, vendor)
	paths := []string{unit, alias, other}
	versions := make(map[string]string)
	prev, _ := NextSensitiveDigestsWithVersions(nil, paths, versions)
	otherVersion := versions[other]
	putFile(t, other, "unrelated")
	putFile(t, vendor, "updated")
	changed := map[string]struct{}{unit: {}}
	next, data := RecheckSensitiveDigests(prev, paths, changed, versions)
	if len(next) != 2 || len(data) != 2 || string(data[unit]) != "updated" || string(data[alias]) != "updated" ||
		next[alias].WatchedTarget != unit || versions[other] == "" || versions[other] != otherVersion {
		t.Fatalf("recheck did not isolate the changed target: %+v, %v", next, versions)
	}
	// This link now points at another watched unit. Only the link
	// belongs in the comparison and its old content version must go.
	replaceWatchLink(t, alias, other)
	next, data = RecheckSensitiveDigests(prev, paths, map[string]struct{}{alias: {}}, versions)
	if len(next) != 1 || len(data) != 0 || next[alias].WatchedTarget != other || versions[alias] != "" || versions[other] != otherVersion {
		t.Fatalf("recheck read through a watched link: %+v, %v", next, versions)
	}
}
