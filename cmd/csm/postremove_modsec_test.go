package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/modsec"
	"github.com/pidginhost/csm/internal/platform"
)

// Package removal takes out every rule file the daemon installs, and nothing
// an operator wrote.
func TestPostremoveRemovesModSecRules(t *testing.T) {
	source := modSecRemovalScript(t)
	for _, managed := range []bool{true, false} {
		root := t.TempDir()
		fn := strings.ReplaceAll(source, "/etc/", root+"/etc/")
		header := "# csm-managed-version: 1\n# CSM ModSecurity rules. CSM rewrites this file; disable single rules on\n# the ModSec Rules page of the CSM Web UI.\n"
		if !managed {
			header = "# mine\n"
		}
		var files []string
		for _, info := range []platform.Info{
			{OS: platform.OSDebian, WebServer: platform.WSApache},
			{OS: platform.OSRHEL, WebServer: platform.WSApache},
			{OS: platform.OSDebian, WebServer: platform.WSNginx},
		} {
			p, ok := modsec.DefaultPaths(info)
			if !ok {
				t.Fatal("no paths")
			}
			for _, path := range []string{p.Include, p.Rules, p.Overrides} {
				path = root + path
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if managed && path == root+p.Overrides {
					if err := modsec.WriteOverrides(path, []int{9900112}); err != nil {
						t.Fatal(err)
					}
				} else if err := os.WriteFile(path, []byte(header), 0o644); err != nil {
					t.Fatal(err)
				}
				files = append(files, path)
			}
		}
		operator := root + "/etc/nginx/conf.d/site.conf"
		if err := os.WriteFile(operator, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if out, err := runPostremoveChallengeFunction(t, fn, "remove_modsec_rules"); err != nil {
			t.Fatalf("remove_modsec_rules: %v: %s", err, out)
		}
		for _, path := range files {
			if _, err := os.Stat(path); os.IsNotExist(err) != managed {
				t.Errorf("managed=%v: %s: %v", managed, path, err)
			}
		}
		if _, err := os.Stat(operator); err != nil {
			t.Error(err)
		}
	}
}

func TestPostremoveLeavesForeignModSecDependencies(t *testing.T) {
	source := modSecRemovalScript(t)
	root := t.TempDir()
	dir := root + "/etc/nginx/conf.d"
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"rules", "overrides"} {
		if err := os.WriteFile(dir+"/csm-modsecurity."+suffix, []byte("# operator\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := runPostremoveChallengeFunction(t, strings.ReplaceAll(source, "/etc/", root+"/etc/"), "remove_modsec_rules"); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	for _, suffix := range []string{"rules", "overrides"} {
		if data, err := os.ReadFile(dir + "/csm-modsecurity." + suffix); err != nil || string(data) != "# operator\n" {
			t.Errorf("lost %s: %v", suffix, err)
		}
	}
}

func modSecRemovalScript(t *testing.T) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("..", "..", "build", "packaging", "scripts", "postremove.sh"))
	if err != nil {
		t.Fatal(err)
	}
	script := string(body)
	start := strings.Index(script, "remove_modsec_rules() {")
	if start < 0 || !strings.Contains(script, "\nremove_modsec_rules || true\n") {
		t.Fatal("postremove.sh does not define and call remove_modsec_rules")
	}
	return script[start : start+strings.Index(script[start:], "\n}\n")+2]
}
