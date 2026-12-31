package store

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/pidginhost/csm/internal/safepath"
)

const exportStagePrefix = ".csm-export-"

// A copy keeps every name and permission. A move can even keep the inode.
// Only collect the original directory under the store that created it.
func exportLedgerName(state, stage os.FileInfo) string {
	return fmt.Sprintf("%s-%d-%d.snap", stage.Name(), state.Sys().(*syscall.Stat_t).Ino, stage.Sys().(*syscall.Stat_t).Ino)
}

// The caller holds the lock on csm.db. Loose files, even ones with the
// old snapshot names, could be the operator's own copies.
func removeExportSnapshots(statePath string) error {
	root, err := safepath.OpenDir(statePath)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	var first error
	for {
		entries, err := root.ReadDirN(128)
		for _, e := range entries {
			if !e.IsDir() || !strings.HasPrefix(e.Name(), exportStagePrefix) || !IsExportScratch(e.Name()) {
				continue
			}
			stage, openErr := root.Walk(e.Name())
			if openErr == nil {
				openErr = errors.Join(removeExportStage(root, stage), stage.Close())
			}
			if first == nil {
				first = openErr
			}
		}
		if err == io.EOF {
			return first
		}
		if err != nil {
			return errors.Join(first, err)
		}
	}
}

type exportEntry struct {
	parent *safepath.Dir
	info   os.FileInfo
}

// A recursive removal would also delete files added after the directory walk.
func (e exportEntry) remove() error {
	name := e.info.Name()
	current, err := e.parent.Stat(name)
	if err != nil {
		return err
	}
	if !os.SameFile(current, e.info) {
		return fmt.Errorf("%s changed during export cleanup", name)
	}
	if current.IsDir() {
		return e.parent.RemoveDir(name)
	}
	return e.parent.Remove(name)
}

func removeExportStage(root, stage *safepath.Dir) error {
	plan, hasFirewall, err := exportEntries(root, stage)
	if err != nil || len(plan) == 0 {
		return err
	}
	if hasFirewall {
		fw, openErr := stage.Walk("firewall")
		if openErr != nil {
			return openErr
		}
		defer func() { _ = fw.Close() }()
		copies, _, checkErr := exportEntries(stage, fw)
		if checkErr != nil || len(copies) == 0 {
			return checkErr
		}
		plan = append(plan, copies...)
	}
	for _, entry := range slices.Backward(plan) {
		if err = entry.remove(); err != nil {
			return err
		}
	}
	return nil
}

// An empty plan leaves the entire export alone. Create the ledger first
// and remove it last so an interrupted cleanup can resume.
func exportEntries(parent, dir *safepath.Dir) ([]exportEntry, bool, error) {
	info, err := dir.Info()
	if err != nil {
		return nil, false, err
	}
	if info.Mode().Perm() != 0o700 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() || !parent.SameMount(dir) {
		return nil, false, nil
	}
	plan := []exportEntry{{parent, info}}
	var ledger string
	if info.Name() != "firewall" {
		state, infoErr := parent.Info()
		if infoErr != nil {
			return nil, false, infoErr
		}
		ledger = exportLedgerName(state, info)
		snap, statErr := dir.Stat(ledger)
		if os.IsNotExist(statErr) {
			return nil, false, nil
		}
		if statErr != nil {
			return nil, false, statErr
		}
		if !privateExportFile(snap) {
			return nil, false, nil
		}
		plan = append(plan, exportEntry{dir, snap})
	}
	entries, err := dir.ReadDir()
	if err != nil {
		return nil, false, err
	}
	var hasFirewall bool
	for _, e := range entries {
		name := e.Name()
		if ledger != "" {
			if name == ledger {
				continue
			}
			if name == "firewall" && e.IsDir() {
				hasFirewall = true
				continue
			}
			if !strings.HasPrefix(name, ".session-free-") || !IsExportScratch(name) {
				return nil, false, nil
			}
		} else if !exportFirewallFile(name) {
			return nil, false, nil
		}
		if !e.Type().IsRegular() {
			return nil, false, nil
		}
		file, statErr := dir.Stat(name)
		if statErr != nil {
			return nil, false, statErr
		}
		if !privateExportFile(file) {
			return nil, false, nil
		}
		plan = append(plan, exportEntry{dir, file})
	}
	return plan, hasFirewall, nil
}

func privateExportFile(info os.FileInfo) bool {
	return info.Mode() == 0o600 && checkDatabaseOwner(info) == nil
}

func exportFirewallFile(name string) bool {
	if name == FirewallJournalName || strings.HasPrefix(name, firewallJournalTemp) && IsExportScratch(name) {
		return true
	}
	if match := unfinishedName.FindStringSubmatch(name); match != nil {
		name = match[1]
	}
	return name == firewallStateCopy || name == firewallLeaseCopy || name == filepath.Base(clockResetPath)
}
