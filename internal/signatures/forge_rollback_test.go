package signatures

import (
	"archive/zip"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/yara"
)

// forgeRelease is the text of a Forge tier. An empty date leaves out the
// Creation Date line; the first rule set's own header still carries a date.
func forgeRelease(date, rule string) string {
	header := "/*\n * YARA-Forge YARA Rule Package\n * Name: core \n"
	if date != "" {
		header += " * Creation Date: " + date + "\n"
	}
	return header + " */\n\n/*\n * YARA Rule Set\n * Creation Date: 2099-01-01\n */\nrule " + rule + " { condition: true }\n"
}

func TestForgeUpdateRefusesAnOlderRelease(t *testing.T) {
	const url = "https://mirror.example/yara-forge/{version}/yara-forge-rules-{tier}.zip"
	for name, tc := range map[string]struct {
		installedDate, installedTag string
		offeredDate, offeredTag     string
		tier                        string // tier file on disk, core when empty
		refused                     bool
	}{
		"newer release":                      {"2026-12-13", "20261213", "2026-12-20", "20261220", "", false},
		"older release":                      {"2026-12-20", "20261220", "2026-12-13", "20261213", "", true},
		"older release under a newer name":   {"2026-12-20", "20261220", "2026-12-13", "20261227", "", true},
		"older release, no recorded version": {"2026-12-20", "", "2026-12-13", "20261227", "", true},
		"older release in another tier":      {"2026-12-20", "", "2026-12-13", "20261227", "extended", true},
		"undated release":                    {"2026-12-20", "20261220", "", "20261227", "", true},
		"undated release after an undated":   {"", "20261220", "", "20261227", "", false},
		"older undated release":              {"", "20261220", "", "20261213", "", true},
		"older dated release over undated":   {"", "20261220", "2026-12-13", "20261213", "", true},
		"withdrawal on the same day":         {"2026-12-20", "20261220", "2026-12-20", "20261220.0900", "", false},
		"withdrawn release on the same day":  {"2026-12-20 09:00", "20261220.0900", "2026-12-20", "99999999", "", true},
		"withdrawal with a time":             {"2026-12-20", "20261220", "2026-12-20 09:00", "20261220.0900", "", false},
		"older name on the same day":         {"2026-12-20", "20261220.0900", "2026-12-20", "20261220", "", true},
		// Whoever controls the pointer could otherwise stop every later
		// update by naming a version far in the future once.
		"recorded version is from the future": {"2026-12-20", "99999999", "2026-12-27", "20261227", "", false},
	} {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			zw := zip.NewWriter(&buf)
			w, err := zw.Create("packages/core/yara-rules-core.yar")
			if err != nil {
				t.Fatal(err)
			}
			if _, err = w.Write([]byte(forgeRelease(tc.offeredDate, "offered"))); err != nil {
				t.Fatal(err)
			}
			if err = zw.Close(); err != nil {
				t.Fatal(err)
			}
			pubHex, priv := genSigningKey(t)
			swapDefaultTransport(t, &forgeRoundTripper{
				latestPointer: []byte(tc.offeredTag + "\n"),
				zipBody:       buf.Bytes(),
				sigBody:       sign(priv, buf.Bytes()),
			})
			dir := t.TempDir()
			installed := forgeRelease(tc.installedDate, "installed")
			path := filepath.Join(dir, "yara-forge-core.yar")
			if tc.tier != "" {
				path = filepath.Join(dir, "yara-forge-"+tc.tier+".yar")
			}
			if err = os.WriteFile(path, []byte(installed), 0o600); err != nil {
				t.Fatal(err)
			}

			version, _, err := ForgeUpdateFromURL(dir, "core", tc.installedTag, pubHex, url, nil, yara.TestCompile)
			if errors.Is(err, ErrUpdateRollback) != tc.refused || err != nil && !tc.refused {
				t.Fatalf("err = %v, want refused %v", err, tc.refused)
			}
			if tc.refused {
				if got, readErr := os.ReadFile(path); readErr != nil || string(got) != installed {
					t.Errorf("a refused release changed the installed tier: %v", readErr)
				}
				return
			}
			got, readErr := os.ReadFile(filepath.Join(dir, "yara-forge-core.yar"))
			if readErr != nil || !strings.Contains(string(got), "rule offered") || version != tc.offeredTag {
				t.Errorf("installed version %q, %v; want the offered release", version, readErr)
			}
		})
	}
}

// The tag decides only between different rules. The same rules under an older
// or renamed tag take nothing away, and the recorded tag follows the mirror.
func TestForgeUpdateAcceptsTheInstalledRulesUnderAnyTag(t *testing.T) {
	const kept, dropped = "rule kept { condition: true }\n", "rule dropped { condition: true }\n"
	base := forgeRelease("2026-12-20", "first")
	for name, tc := range map[string]struct {
		installed, installedTag string
		offered, offeredTag     string
		extended                string // date of a second tier on disk
		disabled                []string
		refused                 bool
	}{
		"false tag recorded once":    {base + kept, "99999999", base + kept, "20261220", "", nil, false},
		"mirror renamed its tags":    {base + kept, "20261220", base + kept, "v1.4", "", nil, false},
		"undated rules":              {kept, "20261220", kept, "20261213", "", nil, false},
		"a rule was disabled since":  {base + dropped + kept, "20261220", base + dropped + kept, "v1.4", "", []string{"dropped"}, false},
		"a rule is missing":          {base + dropped + kept, "20261220", base + kept, "v1.4", "", nil, true},
		"another tier on disk newer": {base + kept, "20261220", base + kept, "v1.4", "2026-12-27", nil, true},
	} {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			zw := zip.NewWriter(&buf)
			w, err := zw.Create("packages/core/yara-rules-core.yar")
			if err != nil {
				t.Fatal(err)
			}
			if _, err = w.Write([]byte(tc.offered)); err != nil {
				t.Fatal(err)
			}
			if err = zw.Close(); err != nil {
				t.Fatal(err)
			}
			pubHex, priv := genSigningKey(t)
			swapDefaultTransport(t, &forgeRoundTripper{latestPointer: []byte(tc.offeredTag), zipBody: buf.Bytes(), sigBody: sign(priv, buf.Bytes())})
			dir := t.TempDir()
			path := filepath.Join(dir, "yara-forge-core.yar")
			if err = os.WriteFile(path, []byte(tc.installed), 0o600); err != nil {
				t.Fatal(err)
			}
			if tc.extended != "" {
				if err = os.WriteFile(filepath.Join(dir, "yara-forge-extended.yar"), []byte(forgeRelease(tc.extended, "extended")), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			version, _, err := ForgeUpdateFromURL(dir, "core", tc.installedTag, pubHex, "https://mirror.example/{version}/yara-forge-rules-{tier}.zip", tc.disabled, yara.TestCompile)
			if tc.refused {
				if !errors.Is(err, ErrUpdateRollback) {
					t.Fatalf("err = %v, want a refusal", err)
				}
				return
			}
			if err != nil || version != tc.offeredTag {
				t.Fatalf("version %q, %v; want %q recorded", version, err, tc.offeredTag)
			}
			got, err := os.ReadFile(path)
			if err != nil || !strings.Contains(string(got), "rule kept") || len(tc.disabled) > 0 && strings.Contains(string(got), "rule dropped") {
				t.Errorf("installed rules are wrong after the update: %v\n%s", err, got)
			}
		})
	}
}

// A tier file that is gone leaves nothing to roll back, so removing it is how
// an operator accepts an older release.
func TestForgeUpdateInstallsAnOlderReleaseWithoutATier(t *testing.T) {
	pubHex, priv := genSigningKey(t)
	data := buildForgeZip(t)
	swapDefaultTransport(t, &forgeRoundTripper{latestPointer: []byte("20261213"), zipBody: data, sigBody: sign(priv, data)})
	version, _, err := ForgeUpdateFromURL(t.TempDir(), "core", "20261220", pubHex, "https://mirror.example/{version}/yara-forge-rules-{tier}.zip", nil, yara.TestCompile)
	if err != nil || version != "20261213" {
		t.Fatalf("version %q, %v; want 20261213 installed", version, err)
	}
}

// Every tag the pointer may hold has a place in one order.
func TestCompareForgeTags(t *testing.T) {
	ascending := []string{
		"beta", "nightly",
		"v1.0-dev", "v1.0-alpha2", "1.0-alpha10", "1.0-beta1", "V1.0-RC1", "v1.0", "v1.0-hotfix", "v1.0.1", "v1.9", "v1.10",
		"v2026.04.11", "2026-4-12", "2026.07.05-rc1", "20260705", "v20260706", "20260706-hotfix", "20260706.0900", "20260706.0901", "20260707",
		"20260707T100000Z", "2026070812",
	}
	for i, a := range ascending {
		if !forgeValidTag(a) {
			t.Fatalf("%q is not a tag the pointer accepts", a)
		}
		for j, b := range ascending {
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got := compareForgeTags(a, b); got != want {
				t.Errorf("compareForgeTags(%q, %q) = %d, want %d", a, b, got, want)
			}
		}
	}
	for _, same := range [][2]string{{"20260705", "v2026.07.05"}, {"2026-7-5", "2026_07_05"}, {"v1.0", "1.00"}} {
		if got := compareForgeTags(same[0], same[1]); got != 0 {
			t.Errorf("compareForgeTags(%q, %q) = %d, want 0", same[0], same[1], got)
		}
	}
}

func TestForgeUpdateKeepsNewestInstalledDate(t *testing.T) {
	const url = "https://mirror.example/{version}/{tier}.zip"
	offer := func(t *testing.T, dir, tag string, compile func(string) error) error {
		t.Helper()
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		w, err := zw.Create(forgeTierAsset["core"])
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.Write([]byte(forgeRelease("2026-12-20", "offered"))); err != nil {
			t.Fatal(err)
		}
		if err = zw.Close(); err != nil {
			t.Fatal(err)
		}
		pub, priv := genSigningKey(t)
		swapDefaultTransport(t, &forgeRoundTripper{latestPointer: []byte("20261220"), zipBody: buf.Bytes(), sigBody: sign(priv, buf.Bytes())})
		_, _, err = ForgeUpdateFromURL(dir, "core", tag, pub, url, nil, compile)
		return err
	}
	install := func(t *testing.T, dir, tier, date string) string {
		t.Helper()
		path := filepath.Join(dir, "yara-forge-"+tier+".yar")
		if err := os.WriteFile(path, []byte(forgeRelease(date, tier)), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	t.Run("tier changed during compile", func(t *testing.T) {
		dir := t.TempDir()
		path := install(t, dir, "core", "2026-12-13")
		err := offer(t, dir, "20261213", func(string) error {
			install(t, dir, "core", "2026-12-27")
			return nil
		})
		if !errors.Is(err, ErrUpdateRollback) {
			t.Errorf("err = %v, want rollback refusal", err)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != forgeRelease("2026-12-27", "core") {
			t.Errorf("newer tier overwritten: %v", err)
		}
	})
	t.Run("tag no longer describes the installed file", func(t *testing.T) {
		dir := t.TempDir()
		path := install(t, dir, "core", "2026-12-13")
		err := offer(t, dir, "20261213", func(string) error {
			return forgeAtomicWrite(path, 0o600, []byte(forgeRelease("2026-12-20", "later")))
		})
		if err == nil {
			t.Error("overwrote a same-day release without its tag")
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != forgeRelease("2026-12-20", "later") {
			t.Errorf("concurrent update lost: %v", err)
		}
	})
	t.Run("failed replacement", func(t *testing.T) {
		dir := t.TempDir()
		install(t, dir, "core", "2026-12-06")
		path := install(t, dir, "extended", "2026-12-13")
		prev := forgeAtomicWrite
		t.Cleanup(func() { forgeAtomicWrite = prev })
		full := errors.New("disk full")
		forgeAtomicWrite = func(string, os.FileMode, []byte) error { return full }
		if err := offer(t, dir, "20261206", yara.TestCompile); !errors.Is(err, full) {
			t.Fatalf("install error = %v", err)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != forgeRelease("2026-12-13", "extended") {
			t.Errorf("lost newest tier on write failure: %v", err)
		}
	})
	t.Run("cleanup failed with a newer inactive tier", func(t *testing.T) {
		dir := t.TempDir()
		active := install(t, dir, "core", "2026-12-06")
		newest := install(t, dir, "extended", "2026-12-13")
		if err := os.MkdirAll(filepath.Join(dir, "yara-forge-full.yar", "child"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := offer(t, dir, "20261206", yara.TestCompile); err == nil || !strings.Contains(err.Error(), "removing inactive") {
			t.Fatalf("cleanup error = %v", err)
		}
		for path, want := range map[string]string{
			active: forgeRelease("2026-12-06", "core"),
			newest: forgeRelease("2026-12-13", "extended"),
		} {
			if got, err := os.ReadFile(path); err != nil || string(got) != want {
				t.Errorf("changed %s on cleanup failure: %v", filepath.Base(path), err)
			}
		}
	})
	t.Run("tag belongs to older tier", func(t *testing.T) {
		dir := t.TempDir()
		install(t, dir, "core", "2026-12-13")
		install(t, dir, "extended", "2026-12-20")
		if err := offer(t, dir, "99999999", yara.TestCompile); err != nil {
			t.Fatalf("a stale tag blocked a newer release: %v", err)
		}
	})
	t.Run("signed date advances past all tiers", func(t *testing.T) {
		dir := t.TempDir()
		install(t, dir, "core", "")
		install(t, dir, "extended", "2026-12-13")
		if err := offer(t, dir, "99999999", yara.TestCompile); err != nil {
			t.Fatalf("a stale tag blocked a newer dated release: %v", err)
		}
	})
}
