package config

import "testing"

func TestLoadKeepsExplicitDomlogLimit(t *testing.T) {
	cfg, err := LoadBytes([]byte("thresholds:\n  domlog_max_files: 500\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Thresholds.DomlogMaxFiles; got != 500 {
		t.Errorf("explicit domlog limit = %d, want 500", got)
	}
	if hasResult(Validate(cfg), "error", "thresholds.domlog_max_files") {
		t.Error("validation rejected the previous packaged limit")
	}
}
