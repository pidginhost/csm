package signatures

import (
	"bytes"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/yara"
)

func TestForgeUpdateCreatesRulesDir(t *testing.T) {
	pubHex, priv := genSigningKey(t)
	zipData := buildForgeZip(t)

	swapDefaultTransport(t, &forgeRoundTripper{
		releases: []byte(`{"tag_name":"v2026.04.11"}`),
		zipBody:  zipData,
		sigBody:  sign(priv, zipData),
	})

	rulesDir := filepath.Join(t.TempDir(), "missing", "rules")
	if _, _, err := ForgeUpdateFromURL(rulesDir, "core", "v2026.01.01", pubHex, "https://mirror.example/yara-forge-rules-{tier}.zip", nil, yara.TestCompile); err != nil {
		t.Fatalf("ForgeUpdate: %v", err)
	}
	if _, err := os.Stat(filepath.Join(rulesDir, "yara-forge-core.yar")); err != nil {
		t.Fatalf("installed file missing: %v", err)
	}
}

// The recorded version says what was installed, not what is still there: a
// deleted tier file has to come back without waiting for a newer release.
func TestForgeUpdateReinstallsMissingTier(t *testing.T) {
	pubHex, priv := genSigningKey(t)
	zipData := buildForgeZip(t)

	swapDefaultTransport(t, &forgeRoundTripper{
		releases: []byte(`{"tag_name":"v2026.04.11"}`),
		zipBody:  zipData,
		sigBody:  sign(priv, zipData),
	})

	rulesDir := t.TempDir()
	version, count, err := ForgeUpdateFromURL(rulesDir, "core", "v2026.04.11", pubHex, "https://mirror.example/yara-forge-rules-{tier}.zip", nil, yara.TestCompile)
	if err != nil || version != "v2026.04.11" || count != 1 {
		t.Fatalf("missing tier: version %q, %d rules, %v; want a reinstall of 1 rule", version, count, err)
	}
	if _, err := os.Stat(filepath.Join(rulesDir, "yara-forge-core.yar")); err != nil {
		t.Fatalf("installed file missing: %v", err)
	}
}

func TestForgeUpdateKeepsExistingTierWhenInstallFails(t *testing.T) {
	pubHex, priv := genSigningKey(t)
	zipData := buildForgeZip(t)

	swapDefaultTransport(t, &forgeRoundTripper{
		releases: []byte(`{"tag_name":"v2026.04.11"}`),
		zipBody:  zipData,
		sigBody:  sign(priv, zipData),
	})

	rulesDir := t.TempDir()
	oldTier := filepath.Join(rulesDir, "yara-forge-extended.yar")
	if err := os.WriteFile(oldTier, []byte("rule old_tier { condition: true }\n"), 0600); err != nil {
		t.Fatal(err)
	}

	prev := forgeAtomicWrite
	forgeAtomicWrite = func(string, os.FileMode, []byte) error {
		return errors.New("disk full")
	}
	t.Cleanup(func() { forgeAtomicWrite = prev })

	_, _, err := ForgeUpdateFromURL(rulesDir, "core", "v2026.01.01", pubHex, "https://mirror.example/yara-forge-rules-{tier}.zip", nil, yara.TestCompile)
	if err == nil || !strings.Contains(err.Error(), "installing rules") {
		t.Fatalf("err = %v, want installing rules", err)
	}
	if _, statErr := os.Stat(oldTier); statErr != nil {
		t.Fatalf("existing tier was not preserved: %v", statErr)
	}
	if _, statErr := os.Stat(filepath.Join(rulesDir, "yara-forge-core.yar")); !os.IsNotExist(statErr) {
		t.Fatalf("new tier should not exist after failed install, stat err=%v", statErr)
	}
}

func TestForgeUpdateRemovesInactiveTierAfterInstall(t *testing.T) {
	pubHex, priv := genSigningKey(t)
	zipData := buildForgeZip(t)

	swapDefaultTransport(t, &forgeRoundTripper{
		releases: []byte(`{"tag_name":"v2026.04.11"}`),
		zipBody:  zipData,
		sigBody:  sign(priv, zipData),
	})

	rulesDir := t.TempDir()
	oldTier := filepath.Join(rulesDir, "yara-forge-extended.yar")
	if err := os.WriteFile(oldTier, []byte("rule old_tier { condition: true }\n"), 0600); err != nil {
		t.Fatal(err)
	}

	if _, _, err := ForgeUpdateFromURL(rulesDir, "core", "v2026.01.01", pubHex, "https://mirror.example/yara-forge-rules-{tier}.zip", nil, yara.TestCompile); err != nil {
		t.Fatalf("ForgeUpdate: %v", err)
	}
	if _, err := os.Stat(oldTier); !os.IsNotExist(err) {
		t.Fatalf("inactive tier should be removed after successful install, stat err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(rulesDir, "yara-forge-core.yar")); err != nil {
		t.Fatalf("new tier missing: %v", err)
	}
}

func TestForgeUpdateCleanupFailureKeepsNewTier(t *testing.T) {
	pubHex, priv := genSigningKey(t)
	zipData := buildForgeZip(t)

	swapDefaultTransport(t, &forgeRoundTripper{
		releases: []byte(`{"tag_name":"v2026.04.11"}`),
		zipBody:  zipData,
		sigBody:  sign(priv, zipData),
	})

	rulesDir := t.TempDir()
	staleTier := filepath.Join(rulesDir, "yara-forge-extended.yar")
	if err := os.Mkdir(staleTier, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staleTier, "child"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}

	_, _, err := ForgeUpdateFromURL(rulesDir, "core", "v2026.01.01", pubHex, "https://mirror.example/yara-forge-rules-{tier}.zip", nil, yara.TestCompile)
	if err == nil || !strings.Contains(err.Error(), "removing inactive Forge tier extended") {
		t.Fatalf("err = %v, want inactive tier removal failure", err)
	}
	if _, statErr := os.Stat(filepath.Join(rulesDir, "yara-forge-core.yar")); statErr != nil {
		t.Fatalf("new tier should remain after cleanup failure: %v", statErr)
	}
}

func TestForgeUpdateSameTierCleanupFailureKeepsExistingRules(t *testing.T) {
	pubHex, priv := genSigningKey(t)
	zipData := buildForgeZip(t)

	swapDefaultTransport(t, &forgeRoundTripper{
		releases: []byte(`{"tag_name":"v2026.04.11"}`),
		zipBody:  zipData,
		sigBody:  sign(priv, zipData),
	})

	rulesDir := t.TempDir()
	active := filepath.Join(rulesDir, "yara-forge-core.yar")
	oldRules := []byte("rule old_core { condition: true }\n")
	if err := os.WriteFile(active, oldRules, 0600); err != nil {
		t.Fatal(err)
	}
	staleTier := filepath.Join(rulesDir, "yara-forge-extended.yar")
	if err := os.Mkdir(staleTier, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staleTier, "child"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}

	_, _, err := ForgeUpdateFromURL(rulesDir, "core", "v2026.01.01", pubHex, "https://mirror.example/yara-forge-rules-{tier}.zip", nil, yara.TestCompile)
	if err == nil || !strings.Contains(err.Error(), "removing inactive Forge tier extended") {
		t.Fatalf("err = %v, want inactive tier removal failure", err)
	}
	got, readErr := os.ReadFile(active)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if !bytes.Equal(got, oldRules) {
		t.Fatalf("active rules changed after failed cleanup: got %q, want %q", got, oldRules)
	}
}

func TestForgeLatestPointerURL(t *testing.T) {
	tests := []struct {
		name   string
		tmpl   string
		tier   string
		want   string
		wantOK bool
	}{
		{"versioned", "https://host/csm/yara-forge/{version}/yara-forge-rules-{tier}.zip", "core", "https://host/csm/yara-forge/latest", true},
		{"tier placeholder in host", "https://rules-{tier}.example/csm/{version}/rules.zip", "core", "https://rules-core.example/csm/latest", true},
		{"version also in filename", "https://host/csm/{version}/rules-{version}.zip", "core", "https://host/csm/latest", true},
		{"version final path segment", "https://host/csm/{version}", "core", "https://host/csm/latest", true},
		{"no version placeholder", "https://mirror.example/yara-forge-rules-{tier}.zip", "core", "", false},
		{"version not on a path boundary", "https://host/yf-{version}/rules.zip", "core", "", false},
		{"version in host", "https://{version}.example/csm/rules.zip", "core", "", false},
		{"version in host and path", "https://{version}.example/csm/{version}/rules.zip", "core", "", false},
		{"version in query", "https://host/csm/rules.zip?version={version}", "core", "", false},
		{"version before path segment", "https://host/csm/rules-{version}/{version}/rules.zip", "core", "", false},
	}
	for _, tt := range tests {
		got, ok := forgeLatestPointerURL(tt.tmpl, tt.tier)
		if got != tt.want || ok != tt.wantOK {
			t.Errorf("%s: forgeLatestPointerURL(%q) = (%q, %v), want (%q, %v)", tt.name, tt.tmpl, got, ok, tt.want, tt.wantOK)
		}
	}
}

func TestForgeValidTag(t *testing.T) {
	for _, v := range []string{"20260705", "v2026.04.11", "2026-07-05", "core_1"} {
		if !forgeValidTag(v) {
			t.Errorf("forgeValidTag(%q) = false, want true", v)
		}
	}
	for _, v := range []string{"", "   ", "..", "../../../../etc", "a/b", "20260705/..", `a\..\b`, "20260705%2f..", "20260705%2F..", "20260705%2e%2e", "has space", "münchen", string([]byte{'2', '0', 0xff}), strings.Repeat("a", 100)} {
		if forgeValidTag(v) {
			t.Errorf("forgeValidTag(%q) = true, want false", v)
		}
	}
}

// The mirror only holds versions it has signed and published, so resolving the
// latest tag from the mirror pointer (not the GitHub API) can never request a
// version the mirror lacks. GitHub being ahead must not win.
func TestForgeResolveLatestTagPrefersMirror(t *testing.T) {
	swapDefaultTransport(t, &forgeRoundTripper{
		releases:      []byte(`{"tag_name":"20260628"}`),
		latestPointer: []byte("20260705\n"),
	})
	got, err := forgeResolveLatestTag("https://mirror.example/yara-forge/{version}/yara-forge-rules-{tier}.zip", "core")
	if err != nil {
		t.Fatalf("forgeResolveLatestTag: %v", err)
	}
	if got != "20260705" {
		t.Fatalf("got %q, want mirror pointer tag 20260705", got)
	}
}

// A mirror that predates the latest pointer (404) must not break updates: the
// resolver falls back to the GitHub release tag, preserving prior behavior.
func TestForgeResolveLatestTagFallsBackToGitHub(t *testing.T) {
	swapDefaultTransport(t, &forgeRoundTripper{
		releases: []byte(`{"tag_name":"20260705"}`),
	})
	got, err := forgeResolveLatestTag("https://mirror.example/yara-forge/{version}/yara-forge-rules-{tier}.zip", "core")
	if err != nil {
		t.Fatalf("forgeResolveLatestTag: %v", err)
	}
	if got != "20260705" {
		t.Fatalf("got %q, want GitHub fallback tag 20260705", got)
	}
}

// A download_url without {version} has no version-scoped mirror directory, so
// resolution must go straight to GitHub without probing a bogus pointer.
func TestForgeResolveLatestTagUnversionedURLUsesGitHub(t *testing.T) {
	swapDefaultTransport(t, &forgeRoundTripper{
		releases: []byte(`{"tag_name":"v2026.04.11"}`),
	})
	got, err := forgeResolveLatestTag("https://mirror.example/yara-forge-rules-{tier}.zip", "core")
	if err != nil {
		t.Fatalf("forgeResolveLatestTag: %v", err)
	}
	if got != "v2026.04.11" {
		t.Fatalf("got %q, want GitHub tag v2026.04.11", got)
	}
}

func TestForgeResolveLatestTagRejectsUnsafeGitHubFallback(t *testing.T) {
	swapDefaultTransport(t, &forgeRoundTripper{
		releases: []byte(`{"tag_name":"20260705%2f.."}`),
	})
	_, err := forgeResolveLatestTag("https://mirror.example/yara-forge-rules-{tier}.zip", "core")
	if err == nil || !strings.Contains(err.Error(), "GitHub release has invalid tag") {
		t.Fatalf("err = %v, want unsafe GitHub tag error", err)
	}
}

// A tampered pointer must not be able to redirect the versioned download URL
// via path traversal.
func TestForgeResolveLatestTagRejectsUnsafePointer(t *testing.T) {
	swapDefaultTransport(t, &forgeRoundTripper{
		releases:      []byte(`{"tag_name":"20260705"}`),
		latestPointer: []byte("../../../../etc\n"),
	})
	if _, err := forgeResolveLatestTag("https://mirror.example/yara-forge/{version}/yara-forge-rules-{tier}.zip", "core"); err == nil {
		t.Fatal("expected error for unsafe pointer tag, got nil")
	}
}

func TestForgeResolveLatestTagMirrorServerErrorDoesNotFallBack(t *testing.T) {
	rt := &forgeRoundTripper{
		releases:     []byte(`{"tag_name":"20260705"}`),
		latestStatus: http.StatusServiceUnavailable,
	}
	swapDefaultTransport(t, rt)

	_, err := forgeResolveLatestTag("https://mirror.example/yara-forge/{version}/yara-forge-rules-{tier}.zip", "core")
	if err == nil || !strings.Contains(err.Error(), "mirror latest pointer returned 503") {
		t.Fatalf("err = %v, want mirror pointer 503 error", err)
	}
	if rt.githubRequests != 0 {
		t.Fatalf("GitHub fallback was used after mirror 503: requests=%d", rt.githubRequests)
	}
}

func TestForgeResolveLatestTagMirrorNetworkErrorDoesNotFallBack(t *testing.T) {
	rt := &forgeRoundTripper{
		releases:  []byte(`{"tag_name":"20260705"}`),
		latestErr: errors.New("dial failed"),
	}
	swapDefaultTransport(t, rt)

	_, err := forgeResolveLatestTag("https://mirror.example/yara-forge/{version}/yara-forge-rules-{tier}.zip", "core")
	if err == nil || !strings.Contains(err.Error(), "dial failed") {
		t.Fatalf("err = %v, want mirror network error", err)
	}
	if rt.githubRequests != 0 {
		t.Fatalf("GitHub fallback was used after mirror network error: requests=%d", rt.githubRequests)
	}
}

// End to end: with the mirror pointer naming 20260705 and GitHub stale at
// 20260628, the update must resolve, download, and install 20260705 -- the
// exact 404 scenario the pointer eliminates.
func TestForgeUpdateResolvesVersionFromMirror(t *testing.T) {
	pubHex, priv := genSigningKey(t)
	zipData := buildForgeZip(t)
	swapDefaultTransport(t, &forgeRoundTripper{
		releases:      []byte(`{"tag_name":"20260628"}`),
		latestPointer: []byte("20260705\n"),
		zipBody:       zipData,
		sigBody:       sign(priv, zipData),
	})
	rulesDir := t.TempDir()
	newVersion, _, err := ForgeUpdateFromURL(rulesDir, "core", "20260628", pubHex, "https://mirror.example/yara-forge/{version}/yara-forge-rules-{tier}.zip", nil, yara.TestCompile)
	if err != nil {
		t.Fatalf("ForgeUpdateFromURL: %v", err)
	}
	if newVersion != "20260705" {
		t.Fatalf("newVersion = %q, want 20260705 (from mirror pointer)", newVersion)
	}
}

func TestExtractRuleName(t *testing.T) {
	tests := []struct {
		line string
		want string
	}{
		{"rule SUSP_XOR_Encoded {", "SUSP_XOR_Encoded"},
		{"private rule PRIV_Helper {", "PRIV_Helper"},
		{"rule Webshell_PHP : webshell {", "Webshell_PHP"},
		{"rule NoOpenBrace", "NoOpenBrace"},
		{"not a rule", ""},
		{"", ""},
		{"ruler of the world", ""},
	}
	for _, tt := range tests {
		got := yara.RuleNameFromLine(tt.line)
		if got != tt.want {
			t.Errorf("yara.RuleNameFromLine(%q) = %q, want %q", tt.line, got, tt.want)
		}
	}
}

func TestFilterDisabledRules(t *testing.T) {
	input := []byte("// header comment\nrule Keep_This {\n    strings:\n        $a = \"safe\"\n    condition:\n        $a\n}\n\nrule Remove_Me {\n    strings:\n        $b = \"bad\"\n    condition:\n        $b\n}\n\nrule Also_Keep {\n    condition:\n        true\n}\n")
	disabled := []string{"Remove_Me"}
	result := yara.StripRules(input, disabled)
	resultStr := string(result)

	if !strings.Contains(resultStr, "Keep_This") {
		t.Error("Keep_This should be preserved")
	}
	if strings.Contains(resultStr, "Remove_Me") {
		t.Error("Remove_Me should be filtered out")
	}
	if !strings.Contains(resultStr, "Also_Keep") {
		t.Error("Also_Keep should be preserved")
	}
}

func TestFilterDisabledRulesPrivate(t *testing.T) {
	input := []byte("private rule Helper {\n    condition:\n        true\n}\n\nrule Main_Rule {\n    condition:\n        Helper\n}\n")
	disabled := []string{"Helper"}
	result := yara.StripRules(input, disabled)
	resultStr := string(result)

	if strings.Contains(resultStr, "private rule Helper") {
		t.Error("private rule Helper declaration should be filtered out")
	}
	if !strings.Contains(resultStr, "Main_Rule") {
		t.Error("Main_Rule should be preserved")
	}
}

func TestFilterDisabledRulesEmpty(t *testing.T) {
	input := []byte("rule Foo { condition: true }")
	result := yara.StripRules(input, nil)
	if string(result) != string(input) {
		t.Error("empty disabled list should return input unchanged")
	}
}

// The daemon compile-tests a downloaded tier in a locked-down worker, not in
// its own process: the check it passes decides, and a failure installs
// nothing and keeps the tier on disk.
func TestForgeUpdateUsesCompileCheck(t *testing.T) {
	pubHex, priv := genSigningKey(t)
	zipData := buildForgeZip(t)
	swapDefaultTransport(t, &forgeRoundTripper{
		releases: []byte(`{"tag_name":"v2026.04.11"}`),
		zipBody:  zipData,
		sigBody:  sign(priv, zipData),
	})
	rulesDir := t.TempDir()
	oldTier := filepath.Join(rulesDir, "yara-forge-core.yar")
	if err := os.WriteFile(oldTier, []byte("rule old_tier { condition: true }\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var checked string
	check := func(source string) error {
		checked = source
		return errors.New("compile worker refused")
	}
	_, _, err := ForgeUpdateFromURL(rulesDir, "core", "v2026.01.01", pubHex, "https://mirror.example/yara-forge-rules-{tier}.zip", nil, check)
	if err == nil || !strings.Contains(err.Error(), "compile worker refused") {
		t.Fatalf("err = %v, want the compile check's error", err)
	}
	if !strings.Contains(checked, "rule") {
		t.Fatalf("compile check got %q, want the downloaded tier", checked)
	}
	if data, readErr := os.ReadFile(oldTier); readErr != nil || !strings.Contains(string(data), "old_tier") {
		t.Fatalf("existing tier changed after a failed compile check: %q, %v", data, readErr)
	}
}

// Downloaded rules must never compile in this process by omission: a caller
// that passes no compile check is refused before anything is written.
func TestForgeUpdateRequiresCompileCheck(t *testing.T) {
	pubHex, priv := genSigningKey(t)
	zipData := buildForgeZip(t)
	swapDefaultTransport(t, &forgeRoundTripper{
		releases: []byte(`{"tag_name":"v2026.04.11"}`),
		zipBody:  zipData,
		sigBody:  sign(priv, zipData),
	})
	rulesDir := t.TempDir()
	if _, _, err := ForgeUpdateFromURL(rulesDir, "core", "v2026.01.01", pubHex, "https://mirror.example/yara-forge-rules-{tier}.zip", nil, nil); err == nil {
		t.Fatal("a Forge update with no compile check was accepted")
	}
	if _, err := os.Stat(filepath.Join(rulesDir, "yara-forge-core.yar")); !os.IsNotExist(err) {
		t.Fatalf("a tier was written without a compile check: %v", err)
	}
}

func TestForgeUpdateWithoutUsableActiveTier(t *testing.T) {
	pubHex, priv := genSigningKey(t)
	data := buildForgeZip(t)
	const tag = "v2026.04.11"
	swapDefaultTransport(t, &forgeRoundTripper{releases: []byte(`{"tag_name":"v2026.04.11"}`), zipBody: data, sigBody: sign(priv, data)})
	for _, tc := range []string{"empty", "directory", "write failure"} {
		t.Run(tc, func(t *testing.T) {
			dir := t.TempDir()
			active := filepath.Join(dir, "yara-forge-core.yar")
			old := filepath.Join(dir, "yara-forge-extended.yar")
			if err := os.WriteFile(old, []byte("rule previous { condition: true }"), 0600); err != nil {
				t.Fatal(err)
			}
			if tc == "directory" {
				if err := os.Mkdir(active, 0700); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(active, nil, 0600); err != nil {
				t.Fatal(err)
			}
			if tc == "write failure" {
				prev := forgeAtomicWrite
				forgeAtomicWrite = func(string, os.FileMode, []byte) error { return errors.New("disk full") }
				t.Cleanup(func() { forgeAtomicWrite = prev })
			}
			version, count, err := ForgeUpdateFromURL(dir, "core", tag, pubHex, "https://mirror.example/yara-forge-rules-{tier}.zip", nil, yara.TestCompile)
			if tc == "empty" {
				info, statErr := os.Stat(active)
				if err != nil || version != tag || count != 1 || statErr != nil || info.Size() == 0 {
					t.Fatalf("empty tier not replaced: %q, %d rules, %v, stat %v", version, count, err, statErr)
				}
				return
			}
			if err == nil {
				t.Error("expected install error")
			}
			if _, statErr := os.Stat(old); statErr != nil {
				t.Errorf("previous tier lost: %v", statErr)
			}
		})
	}
}
