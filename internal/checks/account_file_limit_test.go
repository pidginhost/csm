package checks

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
)

// tenantOwned makes files the test creates count as an account's own.
func tenantOwned(t *testing.T) {
	t.Helper()
	old := fileOwnerTrusted
	fileOwnerTrusted = func(os.FileInfo) bool { return false }
	t.Cleanup(func() { fileOwnerTrusted = old })
}

func writeScanFixture(t *testing.T, path, body string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func sparseFile(t *testing.T, path, head string, size int64) string {
	t.Helper()
	writeScanFixture(t, path, head)
	if err := os.Truncate(path, size); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestAccountFileReadLimit(t *testing.T) {
	path := sparseFile(t, filepath.Join(t.TempDir(), "file"), "x", accountFileMaxBytes+1)
	readers := map[string]func(string) ([]byte, error){
		"ReadFile": realOS{}.ReadFile, "ReadRegularFile": realOS{}.ReadRegularFile,
	}
	for name, read := range readers {
		if data, err := read(path); err != nil || len(data) != accountFileMaxBytes+1 {
			t.Errorf("%s limited CSM's own file: %d bytes, %v", name, len(data), err)
		}
	}
	tenantOwned(t)
	for name, read := range readers {
		if _, err := read(path); !errors.Is(err, errAccountFileTooLarge) {
			t.Errorf("%s read an oversized account file: %v", name, err)
		}
	}
	if err := os.Truncate(path, accountFileMaxBytes); err != nil {
		t.Fatal(err)
	}
	for name, read := range readers {
		if data, err := read(path); err != nil || len(data) != accountFileMaxBytes {
			t.Errorf("%s refused a file at the limit: %d bytes, %v", name, len(data), err)
		}
	}
}

// On a panel an incomplete scan keeps stale results for every account, so one
// account's oversized file must not make it incomplete. A plain host tracks
// each site by itself, so there only the unread site stays open.
func TestOversizedWPConfigHoldsBackNoOtherSite(t *testing.T) {
	for panel, want := range map[platform.Panel]bool{platform.PanelCPanel: true, platform.PanelNone: false} {
		t.Run(string(panel), func(t *testing.T) {
			withInventoryPanel(t, panel)
			tenantOwned(t)
			root := t.TempDir()
			sparseFile(t, filepath.Join(root, "alice", "wp-config.php"), "<?php\n", accountFileMaxBytes+1)
			got := scanWPCronCandidates(context.Background(), root, root, "alice", 3, map[string]struct{}{root: {}}, map[string]wpCronCandidate{})
			if got != want {
				t.Errorf("scan complete = %t, want %t", got, want)
			}
		})
	}
}

func oversizedRead(paths ...string) func(string) ([]byte, error) {
	return func(name string) ([]byte, error) {
		for _, p := range paths {
			if p == name {
				return nil, &os.PathError{Op: "read", Path: name, Err: errAccountFileTooLarge}
			}
		}
		return nil, os.ErrNotExist
	}
}

func requireOversizedFinding(t *testing.T, findings []alert.Finding, check, path string) {
	t.Helper()
	for _, f := range findings {
		if f.Check == check && f.FilePath == path && f.Severity == alert.High && strings.Contains(f.Message, "too large") {
			return
		}
	}
	t.Errorf("no %s finding for %s in %v", check, path, findings)
}

func TestOversizedCrontabIsReported(t *testing.T) {
	path := filepath.Join(cronSpoolDir(), "alice")
	withMockOS(t, &mockOS{
		glob: func(pattern string) ([]string, error) {
			if pattern == filepath.Join(cronSpoolDir(), "*") {
				return []string{path}, nil
			}
			return nil, nil
		},
		readFile: oversizedRead(path),
	})
	requireOversizedFinding(t, CheckCrontabs(context.Background(), &config.Config{}, newCrontabTestStore(t)), "suspicious_crontab", path)
	requireOversizedFinding(t, makeAccountCrontabCheck("alice")(context.Background(), &config.Config{}, nil), "suspicious_crontab", path)
}

func TestOversizedForwarderFilesAreReported(t *testing.T) {
	const alias, filter = "/etc/valiases/example.com", "/etc/vfilters/example.com"
	withMockOS(t, &mockOS{
		open:     func(string) (*os.File, error) { return os.Open(os.DevNull) },
		readFile: oversizedRead(alias, filter),
	})
	for path, audit := range map[string]func(string, string, map[string]bool, *config.Config) ([]alert.Finding, bool){
		alias: auditValiasFileWithStatus, filter: auditVfilterFileWithStatus,
	} {
		findings, complete := audit(path, "example.com", nil, &config.Config{})
		requireOversizedFinding(t, findings, "email_suspicious_forwarder", path)
		if !complete {
			t.Errorf("%s keeps the whole audit incomplete", path)
		}
	}
}

func TestOversizedMailFiltersAreReported(t *testing.T) {
	db := withTestStore(t)
	tenantOwned(t)
	homes := t.TempDir()
	withAccountHomeRoots(t, homes)
	filter := sparseFile(t, filepath.Join(homes, "alice", "etc", "example.com", "info", "filter"), "", accountFileMaxBytes+1)
	sieve := sparseFile(t, filepath.Join(homes, "alice", "mail", "example.com", "info", "sieve", "a.sieve"), "", accountFileMaxBytes+1)
	findings := CheckMailFilters(context.Background(), &config.Config{}, nil)
	requireOversizedFinding(t, findings, "email_filter_forwarder", filter)
	requireOversizedFinding(t, findings, "email_filter_forwarder", sieve)
	if db.GetMetaString("email:mailfilter_last_refresh") == "" {
		t.Error("one account's file keeps the host baseline from completing")
	}
}
