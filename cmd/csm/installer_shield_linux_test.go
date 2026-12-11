//go:build linux

package main

import (
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
)

func TestDeployShieldConfigKeepsExistingSymlink(t *testing.T) {
	for _, dangling := range []bool{false, true} {
		name := "live"
		if dangling {
			name = "dangling"
		}
		t.Run(name, func(t *testing.T) {
			inst, conf := setupShieldConfigTest(t)
			target := conf + ".target"
			const edited = "<?php return array('blocked_paths' => array('/custom/'));\n"
			if !dangling {
				if err := os.WriteFile(target, []byte(edited), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink(target, conf); err != nil {
				t.Fatal(err)
			}
			inst.deployShieldConfig()
			if got, err := os.Readlink(conf); err != nil || got != target {
				t.Fatalf("config symlink changed: %q, %v", got, err)
			}
			data, err := os.ReadFile(target)
			if dangling {
				if !os.IsNotExist(err) {
					t.Fatalf("dangling symlink target created: %v", err)
				}
			} else if err != nil || string(data) != edited {
				t.Fatalf("operator config changed: %v", err)
			}
		})
	}
}

func TestUninstallStillRemovesShieldConfig(t *testing.T) {
	var events []string
	inst := uninstallRecorder(&events, func() error { return nil })
	inst.operations.removeCommandLink = func(string, string) error { return nil }
	if err := inst.Uninstall(false); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{phpShieldConfPath, phpShieldExemptListPath} {
		if !slices.Contains(events, "remove "+path) {
			t.Errorf("uninstall kept %s", path)
		}
	}
}

func TestDeployShieldConfigKeepsFileCreatedDuringConfigLoad(t *testing.T) {
	for _, symlink := range []bool{false, true} {
		name := "regular"
		if symlink {
			name = "symlink"
		}
		t.Run(name, func(t *testing.T) {
			inst, conf := setupShieldConfigTest(t)
			inst.ConfigPath = filepath.Join(t.TempDir(), "config.fifo")
			if err := syscall.Mkfifo(inst.ConfigPath, 0600); err != nil {
				t.Fatal(err)
			}
			const edited = "<?php return array('allowed_ips' => array());\n"
			created := make(chan error, 1)
			go func() {
				// Opening the writer waits until the installer has checked the
				// destination and started reading its configuration.
				f, err := os.OpenFile(inst.ConfigPath, os.O_WRONLY, 0600)
				if err != nil {
					created <- err
					return
				}
				defer func() { _ = f.Close() }()
				target := conf
				if symlink {
					target += ".target"
				}
				if err = os.WriteFile(target, []byte(edited), 0600); err == nil && symlink {
					err = os.Symlink(target, conf)
				}
				if err == nil {
					_, err = f.WriteString("hostname: example.com\n")
				}
				created <- err
			}()
			inst.deployShieldConfig()
			if err := <-created; err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(conf)
			if err != nil {
				t.Fatal(err)
			}
			if string(data) != edited {
				t.Fatal("concurrently created Shield config was overwritten")
			}
			if symlink {
				if target, err := os.Readlink(conf); err != nil || target != conf+".target" {
					t.Fatalf("config symlink changed: %q, %v", target, err)
				}
			}
		})
	}
}

// Uninstall puts back the per-directory settings CSM switched off while the
// Shield files still exist, then removes the Shield and its prelude list.
func TestUninstallRestoresShieldOverridesFirst(t *testing.T) {
	var events []string
	inst := uninstallRecorder(&events, func() error { return nil })
	inst.operations.removeCommandLink = func(string, string) error { return nil }
	inst.operations.restoreShieldOverrides = func(statePath string) (int, error) {
		events = append(events, "restore "+statePath)
		return 2, nil
	}
	if err := inst.Uninstall(false); err != nil {
		t.Fatal(err)
	}
	restore := slices.Index(events, "restore "+inst.StatePath)
	removeShield := slices.Index(events, "remove "+phpShieldPath)
	if restore < 0 || removeShield < 0 || restore > removeShield {
		t.Fatalf("events = %v, want restore before Shield removal", events)
	}
	if !slices.Contains(events, "remove "+phpShieldPreludeListPath) {
		t.Errorf("uninstall kept %s", phpShieldPreludeListPath)
	}
}

// Package removal puts the switched-off settings back, but only once the
// daemon is stopped: a running one would switch them straight off again.
func TestRestorePHPShieldOverridesNeedsStoppedDaemon(t *testing.T) {
	for _, live := range []bool{true, false} {
		var events []string
		inst := uninstallRecorder(&events, func() error { return nil })
		inst.operations.daemonLive = func() bool { return live }
		inst.operations.restoreShieldOverrides = func(statePath string) (int, error) {
			events = append(events, "restore "+statePath)
			return 1, nil
		}
		err := inst.RestorePHPShieldOverrides()
		restored := slices.Contains(events, "restore "+inst.StatePath)
		if live && (err == nil || restored) {
			t.Fatalf("daemon live: err %v, restored %v", err, restored)
		}
		if !live && (err != nil || !restored) {
			t.Fatalf("daemon stopped: err %v, restored %v", err, restored)
		}
	}
}

func TestShieldRestoreHoldsDaemonLock(t *testing.T) {
	var events []string
	inst := uninstallRecorder(&events, func() error { return nil })
	inst.operations.acquireStateLock = func(string) (func(), error) { return nil, os.ErrPermission }
	inst.operations.restoreShieldOverrides = func(string) (int, error) { t.Fatal("restore ran without state lock"); return 0, nil }
	if err := inst.RestorePHPShieldOverrides(); err == nil {
		t.Fatal("lock failure ignored")
	}
}

func TestShieldUninstallPreservesRecoveryOnError(t *testing.T) {
	var events []string
	inst := uninstallRecorder(&events, func() error { return nil })
	inst.operations.removeCommandLink = func(string, string) error { return nil }
	inst.operations.restoreShieldOverrides = func(string) (int, error) { return 0, os.ErrPermission }
	if err := inst.Uninstall(true); err == nil || len(events) != 0 {
		t.Fatalf("uninstall continued after restore failure: err=%v events=%v", err, events)
	}
}
