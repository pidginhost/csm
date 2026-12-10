package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/phpshield"
)

func setupShieldExemptDoctor(t *testing.T, shield string, accounts []string, listed []string) *config.Config {
	t.Helper()
	dir := t.TempDir()
	script := filepath.Join(dir, "php_shield.php")
	if shield != "" {
		if err := os.WriteFile(script, []byte(shield), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	list := filepath.Join(dir, "shield", "exempt")
	if listed != nil {
		if err := phpshield.WriteExemptList(list, listed); err != nil {
			t.Fatal(err)
		}
	}
	prevOwner := phpShieldListOwner
	phpShieldListOwner = os.Geteuid()
	t.Cleanup(func() { phpShieldListOwner = prevOwner })
	prevScript, prevList, prevResolve := phpShieldPath, phpShieldExemptListPath, resolvePHPShieldExemptHome
	t.Cleanup(func() {
		phpShieldPath, phpShieldExemptListPath, resolvePHPShieldExemptHome = prevScript, prevList, prevResolve
	})
	phpShieldPath, phpShieldExemptListPath = script, list
	resolvePHPShieldExemptHome = func(name string) (string, error) {
		if name == "ghost" {
			return "", errors.New("no such account")
		}
		return "/home/" + name, nil
	}
	cfg := &config.Config{}
	cfg.PHPShield.ExemptAccounts = accounts
	return cfg
}

func TestPHPShieldExemptDoctor(t *testing.T) {
	for _, tc := range []struct {
		name, shield     string
		accounts, listed []string
		status, message  string
	}{
		{"not installed", "", []string{"alice"}, nil, "", ""},
		{"old shield honours opt-out files", "<?php // 2.1.0", nil, nil, "warn", "switch it off"},
		{"none exempt", shieldContent, nil, []string{}, "ok", "no account"},
		{"exempt listed", shieldContent, []string{"alice", "bob"}, []string{"/home/alice", "/home/bob"}, "ok", "alice, bob"},
		{"unknown account", shieldContent, []string{"alice", "ghost"}, []string{"/home/alice"}, "warn", "ghost"},
		{"unresolved with stale list", shieldContent, []string{"ghost"}, []string{"/home/ghost"}, "warn", "/home/ghost"},
		{"list not applied", shieldContent, []string{"alice"}, []string{}, "warn", "restart"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := setupShieldExemptDoctor(t, tc.shield, tc.accounts, tc.listed)
			checks := phpShieldExemptDoctorChecks(cfg)
			if tc.status == "" {
				if len(checks) != 0 {
					t.Fatalf("checks = %+v, want none", checks)
				}
				return
			}
			if len(checks) != 1 || checks[0].Status != tc.status || !strings.Contains(checks[0].Message, tc.message) {
				t.Fatalf("checks = %+v, want one %s mentioning %q", checks, tc.status, tc.message)
			}
			if tc.status == "warn" && checks[0].Fix == "" {
				t.Fatal("warning without a fix")
			}
		})
	}
}
