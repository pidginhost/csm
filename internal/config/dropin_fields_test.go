package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDropInFieldsFollowMergeOrder(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"10.yaml": "auto_response: null\ninfra_ips: null\n",
		"20.yaml": "auto_response:\n  dry_run: off\ninfra_ips: [192.0.2.2]\n",
		"30.yaml": "auto_response:\ninfra_ips:\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	main := []byte("auto_response:\n  enabled: true\n  dry_run: true\ninfra_ips: [192.0.2.1]\n")
	paths := []string{"auto_response.enabled", "auto_response.dry_run", "infra_ips"}
	merged, fields, err := MergeBytesWithDirTracked(main, dir, paths)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadBytes(merged)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AutoResponse.Enabled || cfg.AutoResponseDryRunEnabled() || len(cfg.InfraIPs) != 1 || cfg.InfraIPs[0] != "192.0.2.2" {
		t.Fatal("drop-ins did not reset the section and replace the list")
	}
	if fields["auto_response.enabled"] != DropInReset || fields["auto_response.dry_run"] != DropInSet || fields["infra_ips"] != DropInReset {
		t.Errorf("wrong source after reset and partial replacement: %v", fields)
	}
}
