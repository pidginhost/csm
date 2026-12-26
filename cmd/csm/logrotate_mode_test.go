package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/build/packaging"
	"gopkg.in/yaml.v3"
)

// logrotate skips a config that group or others can write, so CSM's logs
// would never rotate.

func TestPackagedLogrotateConfigHasMode0644(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("..", "..", "build", "nfpm.yaml"))
	if err != nil {
		t.Fatalf("read nfpm package manifest: %v", err)
	}
	var manifest struct {
		Contents []struct {
			Src      string `yaml:"src"`
			Dst      string `yaml:"dst"`
			Packager string `yaml:"packager"`
			FileInfo struct {
				Mode string `yaml:"mode"`
			} `yaml:"file_info"`
		} `yaml:"contents"`
	}
	if err := yaml.Unmarshal(body, &manifest); err != nil {
		t.Fatalf("parse nfpm package manifest: %v", err)
	}
	for _, entry := range manifest.Contents {
		if entry.Dst == "/etc/logrotate.d/csm" {
			if entry.FileInfo.Mode != "0644" {
				t.Fatalf("/etc/logrotate.d/csm mode = %q, want 0644 (otherwise it takes the build checkout's mode)", entry.FileInfo.Mode)
			}
			if entry.Src != "build/packaging/logrotate.conf" {
				t.Errorf("package ships %s, not the file csm install writes", entry.Src)
			}
			// csm install and rehash write it on Debian. A conffile that they
			// also update makes dpkg stop an upgrade with a question.
			if entry.Packager != "rpm" {
				t.Errorf("packager = %q, want rpm only", entry.Packager)
			}
			return
		}
	}
	t.Fatal("package manifest must install /etc/logrotate.d/csm")
}

func TestWriteLogrotateResetsAGroupWritableConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "csm")
	if err := os.WriteFile(path, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0664); err != nil {
		t.Fatal(err)
	}
	if err := writeLogrotate(path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0644 {
		t.Fatalf("mode = %o, want 644", mode)
	}
}

func TestWriteLogrotateReplacesOnlyItsOwnConfig(t *testing.T) {
	// The file CSM 2.0 installed.
	const shipped = `/var/log/csm/monitor.log {
    weekly
    rotate 4
    compress
    missingok
    notifempty
    create 0640 root root
}

/var/run/csm/php_events.log {
    daily
    rotate 7
    compress
    missingok
    notifempty
    create 0640 root root
    maxsize 5M
}
`
	const operator = "/var/log/csm/audit.jsonl {\n    daily\n    rotate 365\n}\n"
	for _, tc := range []struct {
		name, existing, want string
		warns                bool
	}{
		{"missing", "", packaging.LogrotateConfig, false},
		{"older version", shipped, packaging.LogrotateConfig, false},
		{"current version", packaging.LogrotateConfig, packaging.LogrotateConfig, false},
		{"operator's own", operator, operator, true},
		{"operator edit", packaging.LogrotateConfig + "\n# keep\n", packaging.LogrotateConfig + "\n# keep\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "csm")
			if tc.existing != "" {
				if err := os.WriteFile(path, []byte(tc.existing), 0644); err != nil {
					t.Fatal(err)
				}
			}
			stderr := captureStderr(t, func() {
				if err := writeLogrotate(path); err != nil {
					t.Fatal(err)
				}
			})
			got, err := os.ReadFile(path)
			if err != nil || string(got) != tc.want {
				t.Errorf("content %q (%v), want %q", got, err, tc.want)
			}
			if strings.Contains(stderr, path) != tc.warns {
				t.Errorf("stderr = %q, want a warning: %v", stderr, tc.warns)
			}
		})
	}
}

// A changed config is only an upgrade for hosts that hold a listed version:
// add its digest and keep the older ones.
func TestShippedLogrotateConfigIsRecognized(t *testing.T) {
	if sum := fmt.Sprintf("%x", sha256.Sum256([]byte(packaging.LogrotateConfig))); !slices.Contains(shippedLogrotateConfigs, sum) {
		t.Errorf("add %s to shippedLogrotateConfigs", sum)
	}
}
