package checks

import (
	"os"
	"path/filepath"
	"testing"
)

// The account can replace a folder with a link after CSM found the site. The
// configuration of another account would then hand over a working login.
func TestWPConfigStaysInsideTheAccount(t *testing.T) {
	base := t.TempDir()
	home, data := filepath.Join(base, "home"), filepath.Join(base, "data")
	withAccountHomeRoots(t, home)
	for dir, db := range map[string]string{
		filepath.Join(home, "bob", "public_html"):   "bob_wp",
		filepath.Join(home, "alice", "public_html"): "alice_wp",
		filepath.Join(data, "carol", "public_html"): "carol_wp",
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "wp-config.php"), []byte(ownerTestConfig(db, "user")), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{
		filepath.Join(home, "alice", "stolen"): filepath.Join(home, "bob", "public_html"),
		filepath.Join(home, "alice", "own"):    filepath.Join(home, "alice", "public_html"),
		filepath.Join(home, "carol"):           filepath.Join(data, "carol"),
	} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	for path, want := range map[string]string{
		"bob/public_html":   "bob_wp",
		"alice/public_html": "alice_wp",
		"alice/own":         "alice_wp",
		"carol/public_html": "carol_wp",
		"alice/stolen":      "",
	} {
		creds, complete := parseWPConfigChecked(filepath.Join(home, path, "wp-config.php"))
		if creds.dbName != want || complete != (want != "") {
			t.Errorf("%s: database %q, complete %t, want %q", path, creds.dbName, complete, want)
		}
	}
}
