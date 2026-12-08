package config

import "testing"

func TestWebUIRequireMFA(t *testing.T) {
	for _, tc := range []struct {
		name, yaml string
		want       bool
	}{
		{"omitted", "webui:\n  enabled: true\n", false},
		{"off", "webui:\n  require_mfa: false\n", false},
		{"on", "webui:\n  require_mfa: true\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := LoadBytes([]byte(tc.yaml))
			if err != nil {
				t.Fatal(err)
			}
			if cfg.WebUI.RequireMFA != tc.want {
				t.Fatalf("require_mfa = %v, want %v", cfg.WebUI.RequireMFA, tc.want)
			}
		})
	}
}

func TestWebUIRequireMFANeedsRestart(t *testing.T) {
	old, err := LoadBytes([]byte("webui:\n  require_mfa: false\n"))
	if err != nil {
		t.Fatal(err)
	}
	next, err := LoadBytes([]byte("webui:\n  require_mfa: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !RestartRequired(Diff(old, next)) {
		t.Fatal("changing webui.require_mfa does not ask for a restart")
	}
}
