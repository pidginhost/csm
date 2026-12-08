package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/pidginhost/csm/internal/firewall"
	"gopkg.in/yaml.v3"
)

// Turning the firewall on with the shipped port list must not cut SSH, while
// a config that omits tcp_in must not gain public SSH on upgrade.
func TestDefaultTCPInKeepsSSHOpen(t *testing.T) {
	if slices.Contains(firewall.DefaultConfig().TCPIn, 22) {
		t.Error("built-in fallback tcp_in must not list 22")
	}
	installed := filepath.Join(t.TempDir(), "csm.yaml")
	if err := deployDefaultConfig(installed); err != nil {
		t.Fatalf("deployDefaultConfig: %v", err)
	}
	sources := map[string][]byte{
		"documented reference": documentedReferenceYAML(t),
	}
	for name, path := range map[string]string{
		"installer template": installed,
		"packaged default":   filepath.Join("..", "..", "build", "packaging", "csm.yaml.default"),
		"production example": filepath.Join("..", "..", "configs", "csm.yaml.production.example"),
	} {
		data, err := os.ReadFile(path) // #nosec G304 -- test-owned or repository fixture path
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		sources[name] = data
	}
	for name, data := range sources {
		var raw struct {
			Firewall struct {
				TCPIn []int `yaml:"tcp_in"`
			} `yaml:"firewall"`
		}
		if err := yaml.Unmarshal(data, &raw); err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		if !slices.Contains(raw.Firewall.TCPIn, 22) {
			t.Errorf("%s tcp_in lacks 22", name)
		}
	}
}
