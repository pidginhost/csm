package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDropInFieldsIgnoreRepeatedBlankSections(t *testing.T) {
	dir := t.TempDir()
	for _, file := range []string{"10.yaml", "20.yaml"} {
		body := []byte("auto_response:\n  # dry_run: true\ninfra_ips:\n  # - 192.0.2.1\n")
		if err := os.WriteFile(filepath.Join(dir, file), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	paths := []string{"auto_response.dry_run", "infra_ips"}
	for _, main := range []string{"{}", "auto_response:\ninfra_ips:\n"} {
		_, fields, err := MergeBytesWithDirTracked([]byte(main), dir, paths)
		if err != nil {
			t.Fatal(err)
		}
		for _, path := range paths {
			if fields[path] != NoDropIn {
				t.Errorf("commented sections marked %s as changed with main %q", path, main)
			}
		}
	}
}

func TestDropInFieldsBlankResetsConfiguredScalar(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "10.yaml"), []byte("auto_response:\n  dry_run:\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const path = "auto_response.dry_run"
	main := []byte("auto_response:\n  dry_run: false\n")
	merged, fields, err := MergeBytesWithDirTracked(main, dir, []string{path})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadBytes(merged)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.AutoResponseDryRunEnabled() || fields[path] != DropInReset {
		t.Fatal("blank value did not report the reset to the default")
	}
}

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
