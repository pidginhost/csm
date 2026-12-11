package config

import "testing"

func phpShieldExemptResults(results []ValidationResult) map[string]string {
	out := map[string]string{}
	for _, r := range results {
		if r.Field == "php_shield.exempt_accounts" {
			out[r.Message] = r.Level
		}
	}
	return out
}

// A name accepted by an earlier release must not stop the daemon: loading
// warns, Settings save refuses.
func TestPHPShieldExemptAccountNames(t *testing.T) {
	for name, valid := range map[string]bool{
		"alice": true, "web_01": true, "user.name": true, "a-b": true,
		"": false, ".": false, "..": false, "../root": false, "a/b": false,
		"-x": false, ".hidden": false, "a b": false, "averyveryveryverylongaccountname1": false,
	} {
		cfg := &Config{}
		cfg.PHPShield.ExemptAccounts = []string{name}
		load := phpShieldExemptResults(Validate(cfg))
		save := phpShieldExemptResults(ValidateDeepSection(cfg, "php_shield"))
		if valid {
			if len(load) != 0 || len(save) != 0 {
				t.Errorf("%q: load=%v save=%v, want accepted", name, load, save)
			}
			continue
		}
		if len(load) != 1 || len(save) != 1 {
			t.Errorf("%q: load=%v save=%v, want one result each", name, load, save)
		}
		for _, level := range load {
			if level != "warn" {
				t.Errorf("%q: load level %s, want warn", name, level)
			}
		}
		for _, level := range save {
			if level != "error" {
				t.Errorf("%q: save level %s, want error", name, level)
			}
		}
	}
}
