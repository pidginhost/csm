package store

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/pidginhost/csm/internal/firewall"
)

func TestLoadRowsUsesTheStateDirectoryAsItsAnchor(t *testing.T) {
	h := newSettleHost(t, "rows")
	t.Chdir(filepath.Dir(h.path))
	d, _, err := OpenFirewall(filepath.Base(h.path), noMark)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if rows, err := ReadFirewallRows(h.path); err != nil || !reflect.DeepEqual(rows, oneBlock("database")) {
		t.Errorf("absolute path missed the open database: %+v, %v", rows, err)
	}
	other := t.TempDir()
	if err := os.Symlink(h.dir, filepath.Join(other, "firewall")); err != nil {
		t.Fatal(err)
	}
	if rows, err := ReadFirewallRows(other); err == nil || errors.Is(err, firewall.ErrStateUninitialized) {
		t.Errorf("linked firewall directory accepted: %+v, %v", rows, err)
	}
}

func TestReadFirewallRowsRefusesUnfinishedOfflineChanges(t *testing.T) {
	for _, marker := range []string{"replace_list.json", "firewall/clock_reset.json"} {
		t.Run(marker, func(t *testing.T) {
			h := newSettleHost(t, "rows")
			if err := os.WriteFile(filepath.Join(h.path, marker), []byte("{"), 0600); err != nil {
				t.Fatal(err)
			}
			before := filesOf(t, h.dir)
			if rows, err := ReadFirewallRows(h.path); err == nil || errors.Is(err, firewall.ErrStateUninitialized) || len(rows.Blocked) != 0 {
				t.Errorf("rows during interrupted operation: %+v, %v", rows, err)
			}
			if !reflect.DeepEqual(before, filesOf(t, h.dir)) {
				t.Error("a read changed the files")
			}
		})
	}
}

func TestReadFirewallRowsRefusesDanglingStateDirectory(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "active")
	if err := os.Symlink(filepath.Join(root, "absent"), path); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{path, path + "/", filepath.Join(path, "state")} {
		if rows, err := ReadFirewallRows(dir); err == nil || errors.Is(err, firewall.ErrStateUninitialized) {
			t.Errorf("treated unavailable state %s as fresh: %+v, %v", dir, rows, err)
		}
	}
	if err := os.Mkdir(filepath.Join(root, "absent"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFirewallRows(filepath.Join(path, "state")); !errors.Is(err, firewall.ErrStateUninitialized) {
		t.Fatalf("new installation below a working alias: %v", err)
	}
}
