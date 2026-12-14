package txn

import (
	"os"
	"testing"

	"github.com/pidginhost/csm/internal/antispam"
)

func TestUninstallRestoresRoundcubeWithoutApplyingCSMSettings(t *testing.T) {
	f := newFake(t)
	const original = "<?php\n$config['junk_mbox'] = 'Junk';\n"
	const path = antispam.RoundcubeIncludePath
	writeTest(t, f.root+path, original, 0o640)
	wantOK(t, f.host().Apply(roundcubeApply(f)))
	wantBackups(t, f, map[string]string{path: original})
	f.reset()
	wantOK(t, f.host().Uninstall())
	if f.file(path) != original || f.file(antispam.RecordPath) != "<absent>" {
		t.Fatal("lost the original include or kept the installation record")
	}
	wantMode(t, f.root+path, 0o640, os.Getgid())
	wantBackups(t, f, nil)
	if f.count(roundcubePHPCommand) != 0 {
		t.Fatal("evaluated a restored operator include as a CSM install")
	}
}

func TestUninstallKeepsCopyIfRestoreChangesDuringReload(t *testing.T) {
	f := newFake(t)
	writeTest(t, f.root+actionsPath, foreignActions, 0o640)
	wantOK(t, f.host().Apply(enforce()))
	f.reset()
	const edit = "actions { reject = 50; }\n"
	f.onCall = func(line string) {
		if line == "systemctl reload rspamd.service" {
			writeTest(t, f.root+actionsPath, edit, 0o640)
		}
	}
	r := f.host().Uninstall()
	if r.OK || r.FailedStep != StepComplete || f.file(actionsPath) != edit {
		t.Fatalf("restore conflict was not preserved: %+v", r)
	}
	wantBackups(t, f, map[string]string{actionsPath: foreignActions})
}

func TestUninstallDoesNotRestoreThroughChangedParent(t *testing.T) {
	f := newFake(t)
	writeTest(t, f.root+actionsPath, foreignActions, 0o640)
	wantOK(t, f.host().Apply(enforce()))
	f.reset()
	dir := f.root + antispam.RspamdLocalDir
	before := f.file(actionsPath)
	f.onCall = func(line string) {
		if line == "systemctl reload exim.service" && f.count(line) == 1 {
			if err := os.Rename(dir, dir+".moved"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(dir+".moved", dir); err != nil {
				t.Fatal(err)
			}
		}
	}
	r := f.host().Uninstall()
	if r.OK || r.FailedStep != StepRspamdFiles || f.file(actionsPath) != before {
		t.Fatalf("redirected restore: %+v", r)
	}
	wantBackups(t, f, map[string]string{actionsPath: foreignActions})
}
