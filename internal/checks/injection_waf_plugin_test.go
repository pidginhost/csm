package checks

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/platform"
)

// Tests for functions that are at 0% coverage and not already tested
// in waf_test.go, plugincheck_test.go, or emailpasswd_test.go.

// --- checkEngineMode (waf.go:345, 0%) ------------------------------------

func TestCheckEngineMode_On(t *testing.T) {
	withMockOS(t, &mockOS{
		open: func(name string) (*os.File, error) {
			if strings.Contains(name, "modsecurity") {
				tmp := t.TempDir() + "/modsec.conf"
				_ = os.WriteFile(tmp, []byte("SecRuleEngine On\n"), 0644)
				return os.Open(tmp)
			}
			return nil, os.ErrNotExist
		},
	})
	info := platform.Info{OS: platform.OSUbuntu, WebServer: platform.WSApache, ApacheConfigDir: "/etc/apache2"}
	if mode := checkEngineMode(info, nil); mode != "on" {
		t.Errorf("got %q, want on", mode)
	}
}

func TestCheckEngineMode_DetectionOnly(t *testing.T) {
	withMockOS(t, &mockOS{
		open: func(name string) (*os.File, error) {
			if strings.Contains(name, "modsecurity") {
				tmp := t.TempDir() + "/modsec.conf"
				_ = os.WriteFile(tmp, []byte("SecRuleEngine DetectionOnly\n"), 0644)
				return os.Open(tmp)
			}
			return nil, os.ErrNotExist
		},
	})
	info := platform.Info{OS: platform.OSUbuntu, WebServer: platform.WSApache, ApacheConfigDir: "/etc/apache2"}
	if mode := checkEngineMode(info, nil); mode != "detectiononly" {
		t.Errorf("got %q, want detectiononly", mode)
	}
}

func TestCheckEngineMode_NoConfig(t *testing.T) {
	withMockOS(t, &mockOS{open: func(string) (*os.File, error) { return nil, os.ErrNotExist }})
	info := platform.Info{OS: platform.OSUbuntu, WebServer: platform.WSApache, ApacheConfigDir: "/etc/apache2"}
	if mode := checkEngineMode(info, nil); mode != "" {
		t.Errorf("got %q, want empty", mode)
	}
}

func TestCheckEngineMode_SkipsComments(t *testing.T) {
	withMockOS(t, &mockOS{
		open: func(name string) (*os.File, error) {
			if strings.Contains(name, "modsecurity") {
				tmp := t.TempDir() + "/modsec.conf"
				_ = os.WriteFile(tmp, []byte("# SecRuleEngine On\nSecRuleEngine Off\n"), 0644)
				return os.Open(tmp)
			}
			return nil, os.ErrNotExist
		},
	})
	info := platform.Info{OS: platform.OSUbuntu, WebServer: platform.WSApache, ApacheConfigDir: "/etc/apache2"}
	if mode := checkEngineMode(info, nil); mode != "off" {
		t.Errorf("got %q, want off", mode)
	}
}

func TestCheckEngineMode_LastDirectiveInFileWins(t *testing.T) {
	withMockOS(t, &mockOS{open: func(string) (*os.File, error) {
		tmp := t.TempDir() + "/modsec.conf"
		if err := os.WriteFile(tmp, []byte("SecRuleEngine On\nSecRuleEngine DetectionOnly\n"), 0644); err != nil {
			t.Fatal(err)
		}
		return os.Open(tmp)
	}})
	info := platform.Info{OS: platform.OSUbuntu, WebServer: platform.WSApache, ApacheConfigDir: "/etc/apache2"}
	if mode := checkEngineMode(info, nil); mode != "detectiononly" {
		t.Fatalf("mode = %q, want last directive detectiononly", mode)
	}
}

func TestCheckEngineMode_RejectsDirectiveNamePrefix(t *testing.T) {
	withMockOS(t, &mockOS{open: func(string) (*os.File, error) {
		tmp := t.TempDir() + "/modsec.conf"
		if err := os.WriteFile(tmp, []byte("SecRuleEngineOverride Off\n"), 0644); err != nil {
			t.Fatal(err)
		}
		return os.Open(tmp)
	}})
	info := platform.Info{OS: platform.OSUbuntu, WebServer: platform.WSApache, ApacheConfigDir: "/etc/apache2"}
	if mode := checkEngineMode(info, nil); mode != "" {
		t.Fatalf("mode = %q from a different directive name, want unknown", mode)
	}
}

func TestCheckEngineMode_CPanelUsesGeneratedGlobalConfig(t *testing.T) {
	withMockOS(t, &mockOS{open: func(name string) (*os.File, error) {
		if !strings.HasPrefix(name, "/etc/apache2/") {
			t.Fatalf("cPanel engine mode read unexpected candidate %s", name)
		}
		if name != "/etc/apache2/conf.d/modsec/modsec2.cpanel.conf" {
			return nil, os.ErrNotExist
		}
		tmp := t.TempDir() + "/modsec.conf"
		if err := os.WriteFile(tmp, []byte("SecRuleEngine DetectionOnly\n"), 0644); err != nil {
			t.Fatal(err)
		}
		return os.Open(tmp)
	}})

	if mode := checkEngineMode(cpanelInfo(), nil); mode != "detectiononly" {
		t.Fatalf("mode = %q, want detectiononly from cPanel global config", mode)
	}
}

// cPanel spells the modsec include directory both ways across EA4 and the
// older /usr/local/apache layout, and CSM already writes virtual patches to
// both. Betting on one spelling would silently stop reporting the engine mode
// on the other.
func TestCheckEngineMode_CPanelAcceptsEitherIncludeSpelling(t *testing.T) {
	withMockOS(t, &mockOS{open: func(name string) (*os.File, error) {
		if name != "/etc/apache2/conf.d/modsec2.cpanel.conf" {
			return nil, os.ErrNotExist
		}
		tmp := t.TempDir() + "/modsec.conf"
		if err := os.WriteFile(tmp, []byte("SecRuleEngine Off\n"), 0644); err != nil {
			t.Fatal(err)
		}
		return os.Open(tmp)
	}})

	if mode := checkEngineMode(cpanelInfo(), nil); mode != "off" {
		t.Fatalf("mode = %q, want off from the flat conf.d spelling", mode)
	}
}

func TestCheckEngineMode_CPanelGlobalConfigFailureStaysUnknown(t *testing.T) {
	// A distro file can coexist with cPanel's generated configuration. If
	// cPanel's effective file cannot be read, treating a distro candidate as
	// host-wide would create a false unprotected Critical.
	withMockOS(t, &mockOS{open: func(name string) (*os.File, error) {
		if !strings.HasPrefix(name, "/etc/apache2/") {
			t.Fatalf("cPanel engine mode fell through to candidate file %s", name)
		}
		if !strings.HasSuffix(name, "modsec2.cpanel.conf") {
			return nil, os.ErrNotExist
		}
		return nil, os.ErrPermission
	}})

	if mode := checkEngineMode(cpanelInfo(), nil); mode != "" {
		t.Fatalf("mode = %q, want unknown when authoritative cPanel state is unavailable", mode)
	}
}

// --- deployVirtualPatches (waf.go:498, 0%) --------------------------------

func TestDeployVirtualPatches_NoSource(t *testing.T) {
	withMockOS(t, &mockOS{readFile: func(string) ([]byte, error) { return nil, os.ErrNotExist }})
	deployVirtualPatches(nil) // should not panic
}

func TestDeployVirtualPatches_NoDest(t *testing.T) {
	withMockOS(t, &mockOS{
		readFile: func(name string) ([]byte, error) {
			if strings.Contains(name, "csm_modsec_custom") {
				return []byte("# CSM Custom ModSecurity Rules"), nil
			}
			return nil, os.ErrNotExist
		},
		stat: func(string) (os.FileInfo, error) { return nil, os.ErrNotExist },
	})
	deployVirtualPatches(nil) // should not panic
}

// --- autoUpdateWAFRules (waf.go:549, 0%) ----------------------------------

func TestAutoUpdateWAFRules_NoVendors(t *testing.T) {
	withMockCmd(t, &mockCmd{run: func(string, ...string) ([]byte, error) { return nil, fmt.Errorf("not found") }})
	if autoUpdateWAFRules(func() bool { return true }) {
		t.Error("expected false")
	}
}

func TestAutoUpdateWAFRules_WithVendors(t *testing.T) {
	withMockCmd(t, &mockCmd{
		run: func(name string, args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "modsec_get_vendors" {
				return []byte("  vendor_id: OWASP\n  vendor_id: comodo\n"), nil
			}
			if len(args) > 0 && args[0] == "modsec_update_vendor" {
				return []byte("result: 1"), nil
			}
			return nil, nil
		},
	})
	if !autoUpdateWAFRules(func() bool { return true }) {
		t.Error("expected true")
	}
}

// --- findAllWPInstalls (plugincheck.go:185, 0%) ---------------------------

func TestFindAllWPInstalls_DeduplicatesAndSkips(t *testing.T) {
	paths := []string{
		"/home/alice/public_html/wp-config.php",
		"/home/alice/public_html/staging/wp-config.php",
		"/home/alice/public_html/blog/wp-config.php",
	}
	withMockOS(t, &mockOS{
		glob: func(pattern string) ([]string, error) {
			if strings.Contains(pattern, "public_html/wp-config") {
				return []string{
					"/home/alice/public_html/wp-config.php",
					"/home/alice/public_html/staging/wp-config.php",
				}, nil
			}
			if strings.Contains(pattern, "public_html/*/wp-config") {
				return []string{"/home/alice/public_html/blog/wp-config.php"}, nil
			}
			return nil, nil
		},
		lstat: func(name string) (os.FileInfo, error) {
			return mockPathInfo(name, paths)
		},
	})
	results, _ := findAllWPInstalls(context.Background())
	for _, r := range results {
		if strings.Contains(strings.ToLower(r), "staging") {
			t.Errorf("should have skipped staging: %s", r)
		}
	}
	if len(results) != 2 {
		t.Errorf("expected 2, got %d: %v", len(results), results)
	}
}

// --- discoverShadowFiles (emailpasswd.go, partially covered) ---------------

func TestDiscoverShadowFiles_Found(t *testing.T) {
	withMockOS(t, &mockOS{
		glob: func(pattern string) ([]string, error) {
			if strings.Contains(pattern, "shadow") {
				return []string{"/home/alice/etc/example.com/shadow", "/home/bob/etc/bob.org/shadow"}, nil
			}
			return nil, nil
		},
	})
	files, _ := discoverShadowFiles(context.Background(), 0)
	if len(files) != 2 {
		t.Fatalf("expected 2, got %d", len(files))
	}
	if files[0].account != "alice" || files[0].domain != "example.com" {
		t.Errorf("first: account=%q domain=%q", files[0].account, files[0].domain)
	}
}

func TestDiscoverShadowFiles_Empty(t *testing.T) {
	withMockOS(t, &mockOS{glob: func(string) ([]string, error) { return nil, nil }})
	if files, _ := discoverShadowFiles(context.Background(), 0); len(files) != 0 {
		t.Errorf("expected empty, got %d", len(files))
	}
}
