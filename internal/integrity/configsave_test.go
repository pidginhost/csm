package integrity

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/config"
)

func TestSignAndSavePreservingRoundTrips(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "csm.yaml")

	original := []byte(`hostname: example.com

# Keep this comment
thresholds:
  mail_queue_warn: 500

integrity:
  binary_hash: "sha256:stale"
  config_hash: "sha256:stale"
`)
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}

	edited, err := config.YAMLEdit(original, []config.YAMLChange{
		{Path: []string{"thresholds", "mail_queue_warn"}, Value: 750},
	})
	if err != nil {
		t.Fatal(err)
	}
	clone, err := config.LoadBytes(edited)
	if err != nil {
		t.Fatal(err)
	}
	clone.ConfigFile = path

	if serr := SignAndSavePreserving(path, "", edited, clone, "sha256:newbinary"); serr != nil {
		t.Fatalf("save: %v", serr)
	}

	final, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(final), "# Keep this comment") {
		t.Errorf("operator comment was lost")
	}
	if !strings.Contains(string(final), "mail_queue_warn: 750") {
		t.Errorf("edit not reflected: %s", final)
	}
	if stripIntegrityBlock(string(final)) != stripIntegrityBlock(string(edited)) {
		t.Errorf("non-integrity bytes drifted:\nfinal = %q\nedited = %q", final, edited)
	}

	loaded, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.Integrity.BinaryHash != "sha256:newbinary" {
		t.Errorf("binary_hash = %q", loaded.Integrity.BinaryHash)
	}
	stable, _ := HashConfigStable(path)
	if loaded.Integrity.ConfigHash != stable {
		t.Errorf("config_hash mismatch:\n  got  = %q\n  want = %q", loaded.Integrity.ConfigHash, stable)
	}

	expected := *clone
	expected.Integrity.BinaryHash = "sha256:newbinary"
	expected.Integrity.ConfigHash = loaded.Integrity.ConfigHash
	if !reflect.DeepEqual(loaded, &expected) {
		t.Errorf("loaded != intended clone")
	}
}

func TestSignConfigFilePreservingFollowsConfigSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "etc", "csm.yaml")
	link := filepath.Join(dir, "opt", "csm.yaml")
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("hostname: prod\nintegrity:\n  binary_hash: \"sha256:old\"\n  config_hash: \"sha256:old\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	original, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}

	configHash, _, err := SignConfigFilePreserving(link, "", "sha256:newbin")
	if err != nil {
		t.Fatalf("SignConfigFilePreserving: %v", err)
	}
	if configHash == "" {
		t.Fatal("config hash is empty")
	}
	linkInfo, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if linkInfo.Mode()&os.ModeSymlink == 0 {
		t.Fatal("config symlink was replaced, want symlink preserved")
	}
	final, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(final), "binary_hash: sha256:newbin") {
		t.Fatalf("target config was not signed through symlink:\n%s", final)
	}
	backup, err := os.ReadFile(target + ".bak")
	if err != nil || string(backup) != string(original) {
		t.Fatalf("backup must be beside the resolved config: %v", err)
	}
}

func TestSignConfigFilePreservingSnapshotCarriesConfdPolicy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "csm.yaml")
	confDir := filepath.Join(dir, "conf.d")
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`hostname: prod
confd:
  integrity_exempt:
    - 10-runtime.yaml
integrity:
  binary_hash: ""
  config_hash: ""
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confDir, "10-runtime.yaml"), []byte("thresholds:\n  mail_queue_warn: 500\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	signed, err := SignConfigFilePreservingSnapshot(path, confDir, "sha256:binary")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(signed.ConfD.IntegrityExempt, []string{"10-runtime.yaml"}) {
		t.Fatalf("signed exemption list = %v", signed.ConfD.IntegrityExempt)
	}
	wantHash, err := HashConfDir(confDir, signed.ConfD.IntegrityExempt)
	if err != nil {
		t.Fatal(err)
	}
	if signed.Integrity.ConfdHash != wantHash {
		t.Fatalf("signed confd_hash = %q, want %q", signed.Integrity.ConfdHash, wantHash)
	}
}

func TestSignAndSavePreservingRejectsDrift(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "csm.yaml")
	if err := os.WriteFile(path, []byte("hostname: a\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Bytes claim hostname: b but intendedClone says hostname: a.
	bogus := []byte("hostname: b\nintegrity:\n  binary_hash: \"\"\n  config_hash: \"\"\n")
	applied, _ := config.LoadBytes([]byte("hostname: a\n"))
	applied.ConfigFile = path

	err := SignAndSavePreserving(path, "", bogus, applied, "sha256:bin")
	if err == nil {
		t.Fatal("expected drift error, got nil")
	}
	if !strings.Contains(err.Error(), "drift") && !strings.Contains(err.Error(), "mismatch") {
		t.Errorf("error does not mention drift/mismatch: %v", err)
	}

	unchanged, _ := os.ReadFile(path)
	if string(unchanged) != "hostname: a\n" {
		t.Errorf("file touched despite drift: %q", unchanged)
	}
}

// Every save keeps the previous file next to it, so a bad edit from the UI,
// a rehash or the installer can be put back by hand.
func TestSignAndSavePreservingKeepsPreviousFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "csm.yaml")
	original := []byte("hostname: example.com\nthresholds:\n  mail_queue_warn: 500\nintegrity:\n  binary_hash: \"sha256:stale\"\n  config_hash: \"sha256:stale\"\n")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	save := func(value int) {
		t.Helper()
		current, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		edited, err := config.YAMLEdit(current, []config.YAMLChange{{Path: []string{"thresholds", "mail_queue_warn"}, Value: value}})
		if err != nil {
			t.Fatal(err)
		}
		clone, err := config.LoadBytes(edited)
		if err != nil {
			t.Fatal(err)
		}
		clone.ConfigFile = path
		if err := SignAndSavePreserving(path, "", edited, clone, "sha256:binary"); err != nil {
			t.Fatalf("save: %v", err)
		}
	}

	save(600)
	backup, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatalf("no backup after the first save: %v", err)
	}
	if string(backup) != string(original) {
		t.Fatalf("backup = %q, want the file as it was before the save", backup)
	}
	info, err := os.Stat(path + ".bak")
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("backup mode = %o, want 600", info.Mode().Perm())
	}

	afterFirst, _ := os.ReadFile(path)
	save(700)
	backup, _ = os.ReadFile(path + ".bak")
	if string(backup) != string(afterFirst) {
		t.Fatal("second save did not replace the backup with the previous version")
	}
	save(700)
	unchangedBackup, err := os.ReadFile(path + ".bak")
	if err != nil || string(unchangedBackup) != string(backup) {
		t.Fatalf("unchanged save replaced the previous backup: %v", err)
	}
}

func TestSignAndSavePreservingFirstWriteNeedsNoBackup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "csm.yaml")
	data := []byte("hostname: acme.example\nintegrity:\n  binary_hash: ''\n  config_hash: ''\n")
	cfg, err := config.LoadBytes(data)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConfigFile = path
	if err = SignAndSavePreserving(path, "", data, cfg, "sha256:test"); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Load(path)
	if err != nil || loaded.Hostname != "acme.example" {
		t.Fatalf("first write did not produce a loadable config: %v", err)
	}
	if _, err := os.Stat(path + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("first write created a backup: %v", err)
	}
}

func TestSignAndSavePreservingAddsMissingIntegrityBlock(t *testing.T) {
	for name, data := range map[string]string{
		"at the end":         "hostname: example.com\nthresholds:\n  mail_queue_warn: 500\n",
		"no final newline":   "hostname: example.com\nthresholds:\n  mail_queue_warn: 500",
		"comments after it":  "hostname: example.com\n\n\n# last words\n\n",
		"null block":         "integrity:\n\nhostname: example.com\n",
		"empty inline block": "integrity: {}\nhostname: example.com\n",
		"part of the block":  "integrity: {binary_hash: \"\"} # signed\nhostname: example.com\n",
		"part, over lines":   "integrity: {\n  immutable: false, # note\n}\nhostname: example.com\n",
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "csm.yaml")
			clone, err := config.LoadBytes([]byte(data))
			if err != nil {
				t.Fatal(err)
			}
			clone.ConfigFile = path
			for range 2 {
				if err = SignAndSavePreserving(path, "", []byte(data), clone, "sha256:bin"); err != nil {
					t.Fatalf("save: %v", err)
				}
				final, readErr := os.ReadFile(path)
				if readErr != nil {
					t.Fatal(readErr)
				}
				loaded, loadErr := config.LoadBytes(final)
				if loadErr != nil {
					t.Fatal(loadErr)
				}
				if loaded.Integrity.BinaryHash != "sha256:bin" || loaded.Integrity.ConfigHash != HashConfigStableBytes(final) {
					t.Fatalf("signature does not match the saved file: %+v\n%s", loaded.Integrity, final)
				}
				if strings.Contains(data, "# last words") && !strings.Contains(string(final), "# last words") {
					t.Fatalf("comment lost:\n%s", final)
				}
				data = string(final)
			}
		})
	}
}
