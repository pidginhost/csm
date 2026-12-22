package wpcheck

import (
	"os"
	"path/filepath"
	"testing"
)

// Home directories can sit behind a link. Core files there still verify.
func TestReadVersionFileUnderLinkedHome(t *testing.T) {
	root := coreInstall(t, stoppedCache(t), "6.9.4")
	link := filepath.Join(t.TempDir(), "home")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	if version, _, err := ReadVersionFile(link); err != nil || version != "6.9.4" {
		t.Errorf("version = %q, %v", version, err)
	}
}
