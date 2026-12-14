package scripts

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
)

var releaseHeading = regexp.MustCompile(`(?m)^## \[(\d+\.\d+\.\d+)\]`)

// upgradeBaseline names the release the cPanel upgrade test must start from:
// the newest one in the changelog, or the one before it when that newest one
// is the tag being built.
func upgradeBaseline(changelog, tag string) (string, error) {
	releases := releaseHeading.FindAllStringSubmatch(changelog, 2)
	if len(releases) < 2 {
		return "", fmt.Errorf("changelog lists %d releases, want at least 2", len(releases))
	}
	if strings.TrimPrefix(tag, "v") == releases[0][1] {
		return releases[1][1], nil
	}
	return releases[0][1], nil
}

func TestUpgradeBaselineFollowsTag(t *testing.T) {
	changelog := "## [Unreleased]\n\n## [2.1.0] - 2026-01-02\n\n## [2.0.0] - 2026-01-01\n"
	for tag, want := range map[string]string{"": "2.1.0", "v2.1.0": "2.0.0", "v2.0.0": "2.1.0"} {
		got, err := upgradeBaseline(changelog, tag)
		if err != nil || got != want {
			t.Errorf("tag %q: got %q, %v; want %q", tag, got, err, want)
		}
	}
	if _, err := upgradeBaseline("## [Unreleased]\n\n## [2.0.0] - 2026-01-01\n", ""); err == nil {
		t.Error("a changelog with one release must fail")
	}
}

// Hosts upgrade from the latest release, so the pin must follow every release.
func TestUpgradeBaselineIsLatestRelease(t *testing.T) {
	changelog, err := os.ReadFile("../CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}
	want, err := upgradeBaseline(string(changelog), os.Getenv("CI_COMMIT_TAG"))
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile("../build/integration-upgrade.json")
	if err != nil {
		t.Fatal(err)
	}
	var pin struct{ Version, URL, SHA256 string }
	if err = json.Unmarshal(body, &pin); err != nil {
		t.Fatal(err)
	}
	if pin.Version != want {
		t.Fatalf("build/integration-upgrade.json pins %s; pin the latest release %s (see docs/src/cpanel-release-tests.md)", pin.Version, want)
	}
	if url := fmt.Sprintf("https://github.com/pidginhost/csm/releases/download/v%[1]s/csm-%[1]s-1.x86_64.rpm", want); pin.URL != url {
		t.Errorf("pinned URL %q, want %q", pin.URL, url)
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(pin.SHA256) {
		t.Errorf("pinned SHA-256 %q is not 64 lowercase hex digits", pin.SHA256)
	}
}
