package config

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func loadAntispam(t *testing.T, body string) (*Config, error) {
	t.Helper()
	return LoadBytes([]byte("email_protection:\n  antispam:\n" + body))
}

func TestLoadBytesAntispamDefaults(t *testing.T) {
	cfg, err := LoadBytes([]byte(""))
	if err != nil {
		t.Fatal(err)
	}
	as := cfg.EmailProtection.Antispam
	if as.Enabled {
		t.Error("antispam must default off")
	}
	if !as.DryRun {
		t.Error("antispam must default to dry_run=true")
	}
	if as.RspamdSocket != "/run/rspamd/csm-normal.sock" || as.RejectScore != 15 || as.TagScore != 6 {
		t.Errorf("defaults = %+v", as)
	}
}

func TestLoadBytesAntispamNullFieldsTakeDefaults(t *testing.T) {
	cfg, err := loadAntispam(t, "    enabled: true\n    dry_run: null\n    rspamd_socket: ~\n    reject_score: null\n    tag_score:\n")
	if err != nil {
		t.Fatal(err)
	}
	as := cfg.EmailProtection.Antispam
	if !as.DryRun || as.RspamdSocket != "/run/rspamd/csm-normal.sock" || as.RejectScore != 15 || as.TagScore != 6 {
		t.Errorf("null fields did not take defaults: %+v", as)
	}
}

func TestLoadBytesAntispamExplicitValuesKept(t *testing.T) {
	cfg, err := loadAntispam(t, "    enabled: true\n    dry_run: false\n    rspamd_socket: /var/run/rspamd/scan.sock\n    reject_score: 20\n    tag_score: 8\n")
	if err != nil {
		t.Fatal(err)
	}
	want := AntispamConfig{Enabled: true, DryRun: false, RspamdSocket: "/var/run/rspamd/scan.sock", RejectScore: 20, TagScore: 8,
		Learning: AntispamLearningConfig{Reporter: "domain"}}
	if !reflect.DeepEqual(cfg.EmailProtection.Antispam, want) {
		t.Errorf("got %+v, want %+v", cfg.EmailProtection.Antispam, want)
	}
}

func TestLoadBytesAntispamEnabledRejectsBadValues(t *testing.T) {
	for name, body := range map[string]string{
		"zero reject":          "    reject_score: 0\n",
		"zero tag":             "    tag_score: 0\n",
		"negative tag":         "    tag_score: -1\n",
		"tag not below reject": "    reject_score: 6\n    tag_score: 6\n",
		"reject over max":      "    reject_score: 1001\n",
		"empty socket":         "    rspamd_socket: \"\"\n",
		"relative socket":      "    rspamd_socket: run/x.sock\n",
		"expansion in socket":  "    rspamd_socket: \"/run/$x.sock\"\n",
		"newline in socket":    "    rspamd_socket: |\n      /run/x.sock\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := loadAntispam(t, "    enabled: true\n"+body); err == nil {
				t.Fatal("invalid antispam config accepted")
			}
		})
	}
}

// yaml.v3 silently truncates floats into ints and converts non-string scalars
// into strings, so these types must be checked before decoding.
func TestLoadBytesAntispamTypeErrorsFailEvenWhenDisabled(t *testing.T) {
	for name, tc := range map[string]struct{ body, want string }{
		"fractional score":     {"    reject_score: 6.5\n", "whole number"},
		"fractional via alias": {"    reject_score: &r 6.5\n    tag_score: *r\n", "whole number"},
		"string score":         {"    tag_score: \"6\"\n", "whole number"},
		"list socket":          {"    rspamd_socket: [x]\n", "must be a string"},
		"map socket":           {"    rspamd_socket: {path: /run/rspamd/scan.sock}\n", "must be a string"},
		"boolean socket":       {"    rspamd_socket: false\n", "must be a string"},
		"integer socket":       {"    rspamd_socket: 6\n", "must be a string"},
		"fractional socket":    {"    rspamd_socket: 6.5\n", "must be a string"},
		"timestamp socket":     {"    rspamd_socket: 2026-10-09\n", "must be a string"},
		"boolean socket alias": {"    dry_run: &off false\n    rspamd_socket: *off\n", "must be a string"},
		"inherited socket":     {"    <<: {rspamd_socket: false}\n", "must be a string"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := loadAntispam(t, "    enabled: false\n"+tc.body)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestLoadBytesAntispamDisabledSkipsRangeChecks(t *testing.T) {
	for _, tc := range []struct {
		name, value, want string
	}{
		{"empty", `""`, ""},
		{"quoted number", `"6"`, "6"},
		{"quoted boolean", `"false"`, "false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := loadAntispam(t, "    enabled: false\n    reject_score: 0\n    rspamd_socket: "+tc.value+"\n")
			if err != nil {
				t.Fatalf("dormant values blocked a disabled config: %v", err)
			}
			if as := cfg.EmailProtection.Antispam; as.RspamdSocket != tc.want || as.RejectScore != 0 {
				t.Errorf("dormant values changed: %+v", as)
			}
		})
	}
}

func TestLoadBytesAntispamSocketAliases(t *testing.T) {
	for _, tc := range []struct {
		name, body, want string
	}{
		{"null", "    dry_run: &unset null\n    rspamd_socket: *unset\n", "/run/rspamd/csm-normal.sock"},
		{"string", "    <<: {rspamd_socket: &socket /run/rspamd/scan.sock}\n    rspamd_socket: *socket\n", "/run/rspamd/scan.sock"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := loadAntispam(t, "    enabled: true\n"+tc.body)
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.EmailProtection.Antispam.RspamdSocket; got != tc.want {
				t.Errorf("socket = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestLoadWithDirAntispamRejectsSocketTypeCoercion(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "csm.yaml")
	confd := filepath.Join(dir, "conf.d")
	must(t, os.MkdirAll(confd, 0o700))
	must(t, os.WriteFile(main, []byte("email_protection:\n  antispam:\n    enabled: false\n    rspamd_socket: /run/rspamd/scan.sock\n"), 0o600))
	must(t, os.WriteFile(filepath.Join(confd, "20-antispam.yaml"), []byte("email_protection:\n  antispam:\n    rspamd_socket: false\n"), 0o600))
	if _, err := LoadWithDir(main, confd); err == nil || !strings.Contains(err.Error(), "email_protection.antispam.rspamd_socket must be a string") {
		t.Fatalf("err = %v, want socket type error", err)
	}
}

func TestAntispamObserveModeConflict(t *testing.T) {
	_, err := LoadBytes([]byte("mode: observe\nemail_protection:\n  antispam:\n    enabled: true\n"))
	if err == nil || !strings.Contains(err.Error(), "email_protection.antispam.enabled") {
		t.Fatalf("err = %v, want observe conflict naming email_protection.antispam.enabled", err)
	}
}

func TestLoadWithDirAntispamFragmentKeepsDefaults(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "csm.yaml")
	confd := filepath.Join(dir, "conf.d")
	must(t, os.MkdirAll(confd, 0o700))
	must(t, os.WriteFile(main, []byte("hostname: main-host\n"), 0o600))
	must(t, os.WriteFile(filepath.Join(confd, "20-antispam.yaml"), []byte("email_protection:\n  antispam:\n    enabled: true\n"), 0o600))

	cfg, err := LoadWithDir(main, confd)
	if err != nil {
		t.Fatal(err)
	}
	as := cfg.EmailProtection.Antispam
	if !as.Enabled || !as.DryRun || as.RspamdSocket != "/run/rspamd/csm-normal.sock" || as.RejectScore != 15 || as.TagScore != 6 {
		t.Errorf("fragment lost defaults: %+v", as)
	}
}

func TestAntispamChangesAreHotReloadable(t *testing.T) {
	load := func(body string) *Config {
		cfg, err := LoadBytes([]byte("hostname: x\nemail_protection:\n  antispam:\n" + body))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	off := load("    enabled: false\n")
	on := load("    enabled: true\n    dry_run: false\n    reject_score: 20\n")
	if RestartRequired(Diff(off, on)) {
		t.Fatal("antispam changes must apply on reload; the reconciler handles them")
	}
}

func TestLoadBytesAntispamFeeds(t *testing.T) {
	cfg, err := LoadBytes([]byte("email_protection:\n  antispam:\n    enabled: true\n    feeds:\n      enabled: [psbl, spamhaus_dqs]\n      spamhaus_dqs_key_file: /etc/csm/spamhaus-dqs.key\n"))
	if err != nil {
		t.Fatal(err)
	}
	feeds := cfg.EmailProtection.Antispam.Feeds
	if !slices.Equal(feeds.Enabled, []string{"psbl", "spamhaus_dqs"}) || feeds.SpamhausDQSKeyFile != "/etc/csm/spamhaus-dqs.key" {
		t.Fatalf("feeds = %+v", feeds)
	}
}

func TestLoadBytesAntispamFeedsRejectsBadValues(t *testing.T) {
	for _, body := range []string{
		"feeds:\n      enabled: [nope]\n",
		"feeds:\n      enabled: [spamhaus_dqs]\n",
		"feeds:\n      enabled: [spamhaus_dqs]\n      spamhaus_dqs_key_file: relative.key\n",
	} {
		_, err := LoadBytes([]byte("email_protection:\n  antispam:\n    enabled: true\n    " + body))
		if err == nil || !strings.Contains(err.Error(), "email_protection.antispam.feeds") {
			t.Errorf("%q: err = %v", body, err)
		}
	}
}

func TestLoadBytesAntispamFeedsDefaultsEmpty(t *testing.T) {
	cfg, err := LoadBytes([]byte("email_protection:\n  antispam:\n    enabled: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if f := cfg.EmailProtection.Antispam.Feeds; len(f.Enabled) != 0 || f.SpamhausDQSKeyFile != "" {
		t.Fatalf("feeds = %+v", f)
	}
}

func TestAntispamLearningDefaultsOff(t *testing.T) {
	for _, body := range []string{"{}", "email_protection:\n  antispam:\n    enabled: true\n    learning:\n", "email_protection:\n  antispam:\n    enabled: true\n    learning:\n      enabled:\n"} {
		cfg, err := LoadBytes([]byte(body))
		if err != nil {
			t.Fatalf("%q: %v", body, err)
		}
		if cfg.EmailProtection.Antispam.Learning.Enabled {
			t.Fatalf("%q: learning enabled by default", body)
		}
	}
}

func TestAntispamLearningRequiresAntispam(t *testing.T) {
	for _, body := range []string{
		"    enabled: false\n    learning:\n      enabled: true\n",
		"    learning:\n      enabled: true\n",
	} {
		_, err := loadAntispam(t, body)
		if err == nil || !strings.Contains(err.Error(), "email_protection.antispam.learning.enabled") {
			t.Fatalf("%q: err = %v, want error naming email_protection.antispam.learning.enabled", body, err)
		}
	}
	cfg, err := loadAntispam(t, "    enabled: true\n    learning:\n      enabled: true\n")
	if err != nil || !cfg.EmailProtection.Antispam.Learning.Enabled {
		t.Fatalf("enabled antispam with learning: cfg=%+v err=%v", cfg, err)
	}
}

func TestAntispamLearningRejectsNonBool(t *testing.T) {
	for _, value := range []string{`"yes"`, `1`, `"true"`, `[true]`} {
		for _, enabled := range []string{"true", "false"} {
			_, err := loadAntispam(t, "    enabled: "+enabled+"\n    learning:\n      enabled: "+value+"\n")
			if err == nil || !strings.Contains(err.Error(), "email_protection.antispam.learning.enabled") {
				t.Fatalf("antispam %s, learning %s: err = %v, want type error", enabled, value, err)
			}
		}
	}
}

func TestAntispamLearningObserveConflict(t *testing.T) {
	_, err := LoadBytes([]byte("mode: observe\nemail_protection:\n  antispam:\n    enabled: true\n    learning:\n      enabled: true\n"))
	if err == nil || !strings.Contains(err.Error(), "email_protection.antispam.learning.enabled") {
		t.Fatalf("err = %v, want observe conflict naming email_protection.antispam.learning.enabled", err)
	}
}

func TestAntispamLearningHotReloadable(t *testing.T) {
	load := func(body string) *Config {
		cfg, err := LoadBytes([]byte("hostname: x\nemail_protection:\n  antispam:\n    enabled: true\n" + body))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	steps := []*Config{
		load(""),
		load("    learning:\n      enabled: true\n"),
		load("    learning:\n      enabled: true\n      redis_socket: /run/redis-csm/redis.sock\n"),
		load("    learning:\n      enabled: true\n      redis_socket: /run/redis-csm/redis.sock\n      reporter: mailbox\n"),
	}
	for i := 1; i < len(steps); i++ {
		changes := Diff(steps[i-1], steps[i])
		if len(changes) == 0 || RestartRequired(changes) {
			t.Fatalf("step %d: changes %+v; learning changes must apply on reload, the reconciler handles them", i, changes)
		}
	}
}

func TestLoadWithDirAntispamLearningFragment(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "csm.yaml")
	confd := filepath.Join(dir, "conf.d")
	must(t, os.MkdirAll(confd, 0o700))
	must(t, os.WriteFile(main, []byte("email_protection:\n  antispam:\n    enabled: true\n"), 0o600))
	must(t, os.WriteFile(filepath.Join(confd, "20-learning.yaml"), []byte("email_protection:\n  antispam:\n    learning:\n      enabled: true\n"), 0o600))
	cfg, err := LoadWithDir(main, confd)
	if err != nil {
		t.Fatal(err)
	}
	as := cfg.EmailProtection.Antispam
	if !as.Enabled || !as.Learning.Enabled || !as.DryRun {
		t.Fatalf("fragment merge: %+v", as)
	}
	must(t, os.WriteFile(filepath.Join(confd, "20-learning.yaml"), []byte("email_protection:\n  antispam:\n    learning:\n      enabled: 1\n"), 0o600))
	if _, err := LoadWithDir(main, confd); err == nil || !strings.Contains(err.Error(), "email_protection.antispam.learning.enabled") {
		t.Fatalf("fragment type coercion: err = %v", err)
	}
}

// Exemptions are recipient mailboxes or domains. Case is lowered before
// validation, so an operator may write them as the mail shows them.
func TestLoadBytesAntispamExempt(t *testing.T) {
	cfg, err := loadAntispam(t, "    enabled: true\n    exempt: [Postmaster@Example.COM, example.org, a.b+c@mail.example.net]\n")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := cfg.EmailProtection.Antispam.Exempt, []string{"postmaster@example.com", "example.org", "a.b+c@mail.example.net"}; !slices.Equal(got, want) {
		t.Fatalf("exempt = %q, want %q", got, want)
	}
	for _, body := range []string{"", "    exempt: []\n", "    exempt: null\n"} {
		cfg, err := loadAntispam(t, "    enabled: true\n"+body)
		if err != nil {
			t.Fatalf("%q: %v", body, err)
		}
		if got := cfg.EmailProtection.Antispam.Exempt; len(got) != 0 {
			t.Fatalf("%q: exempt = %q, want none", body, got)
		}
	}
}

// A list too long to install must not stop a daemon that already runs with it.
func TestAntispamExemptTooLongWarns(t *testing.T) {
	const field = "email_protection.antispam.exempt"
	exempt := func(n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "      - mailbox%05d@example.com\n", i)
		}
		return "    exempt:\n" + b.String()
	}
	for _, tc := range []struct {
		name, body string
		want       int
	}{
		{"fits", "    enabled: true\n" + exempt(10000), 0},
		{"too long", "    enabled: true\n" + exempt(50000), 1},
		{"too long but off", "    enabled: false\n" + exempt(50000), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := loadAntispam(t, tc.body)
			if err != nil {
				t.Fatal(err)
			}
			got := slices.DeleteFunc(Validate(cfg), func(r ValidationResult) bool { return r.Field != field })
			if len(got) != tc.want || slices.ContainsFunc(got, func(r ValidationResult) bool { return r.Level != "warn" }) {
				t.Fatalf("results %+v, want %d warnings", got, tc.want)
			}
		})
	}
}

func TestLoadBytesAntispamExemptRejectsBadEntries(t *testing.T) {
	for name, entry := range map[string]string{
		"quote":          `"x\""`,
		"space":          `"a b"`,
		"wildcard":       `"*"`,
		"wildcard local": `"*@example.com"`,
		"two at signs":   `"a@b@example.com"`,
		"empty":          `""`,
		"no local part":  `"@example.com"`,
		"no domain":      `"a@"`,
		"non-ascii":      `"caf\u00e9.example.com"`,
		"newline":        `"example.com\n"`,
		"lua escape":     `"a\\@example.com"`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := loadAntispam(t, "    enabled: true\n    exempt: [example.com, "+entry+"]\n")
			if err == nil || !strings.Contains(err.Error(), "email_protection.antispam.exempt") {
				t.Fatalf("err = %v, want an exempt error", err)
			}
		})
	}
	// A disabled block is not range-checked.
	if _, err := loadAntispam(t, "    enabled: false\n    exempt: [\"*\"]\n"); err != nil {
		t.Fatalf("dormant exempt entry blocked a disabled config: %v", err)
	}
}

// yaml.v3 turns non-string scalars into strings and nulls into empty
// entries, so the list is checked before decoding, enabled or not.
func TestLoadBytesAntispamExemptTypes(t *testing.T) {
	for _, enabled := range []string{"false", "true"} {
		for name, body := range map[string]string{
			"scalar":       "exempt: example.com",
			"map":          "exempt: {example.com: true}",
			"null entry":   "exempt: [example.com, null]",
			"integer":      "exempt: [12]",
			"boolean":      "exempt: [true]",
			"null alias":   "exempt: [&unset null, *unset]",
			"merged entry": "<<: {exempt: [example.com, 12]}",
		} {
			t.Run(enabled+"/"+name, func(t *testing.T) {
				_, err := loadAntispam(t, "    enabled: "+enabled+"\n    "+body+"\n")
				if err == nil || !strings.Contains(err.Error(), "email_protection.antispam.exempt") || !strings.Contains(err.Error(), "string") {
					t.Fatalf("expected an exempt type error, got %v", err)
				}
			})
		}
	}
}

func TestAntispamLearningReporterDefaultsDomain(t *testing.T) {
	for _, body := range []string{
		"{}",
		"email_protection:\n  antispam:\n    enabled: true\n",
		"email_protection:\n  antispam:\n    enabled: true\n    learning:\n",
		"email_protection:\n  antispam:\n    enabled: true\n    learning:\n      enabled: true\n",
		"email_protection:\n  antispam:\n    enabled: true\n    learning:\n      enabled: true\n      reporter: null\n",
		"email_protection:\n  antispam:\n    enabled: true\n    learning:\n      enabled: true\n      reporter: &unset null\n      redis_socket: *unset\n",
	} {
		cfg, err := LoadBytes([]byte(body))
		if err != nil {
			t.Fatalf("%q: %v", body, err)
		}
		if l := cfg.EmailProtection.Antispam.Learning; l.Reporter != "domain" || l.RedisSocket != "" {
			t.Fatalf("%q: learning = %+v, want reporter domain and no Redis socket", body, l)
		}
	}
	for _, reporter := range []string{"domain", "mailbox"} {
		cfg, err := loadAntispam(t, "    enabled: true\n    learning:\n      enabled: true\n      reporter: "+reporter+"\n")
		if err != nil || cfg.EmailProtection.Antispam.Learning.Reporter != reporter {
			t.Fatalf("reporter %s: cfg=%+v err=%v", reporter, cfg, err)
		}
	}
}

func TestAntispamLearningReporterRejectsOther(t *testing.T) {
	for _, value := range []string{"user", `""`, "Domain", "mailboxes"} {
		_, err := loadAntispam(t, "    enabled: true\n    learning:\n      enabled: true\n      reporter: "+value+"\n")
		if err == nil || !strings.Contains(err.Error(), "email_protection.antispam.learning.reporter") {
			t.Fatalf("reporter %s: err = %v, want an error naming email_protection.antispam.learning.reporter", value, err)
		}
	}
	// yaml.v3 would coerce these into strings, so the type fails the load
	// even while learning or antispam is off.
	for _, value := range []string{"1", "true", "[domain]", "{domain: true}"} {
		for _, prefix := range []string{"    enabled: true\n    learning:\n      enabled: true\n", "    enabled: true\n    learning:\n", "    enabled: false\n    learning:\n"} {
			_, err := loadAntispam(t, prefix+"      reporter: "+value+"\n")
			if err == nil || !strings.Contains(err.Error(), "email_protection.antispam.learning.reporter must be a string") {
				t.Fatalf("%q reporter %s: err = %v, want a type error", prefix, value, err)
			}
		}
	}
	if _, err := loadAntispam(t, "    enabled: false\n    learning:\n      <<: {reporter: 1}\n"); err == nil || !strings.Contains(err.Error(), "email_protection.antispam.learning.reporter must be a string") {
		t.Fatalf("inherited reporter: err = %v, want a type error", err)
	}
	// A disabled learning block is not range-checked.
	cfg, err := loadAntispam(t, "    enabled: true\n    learning:\n      enabled: false\n      reporter: user\n")
	if err != nil || cfg.EmailProtection.Antispam.Learning.Reporter != "user" {
		t.Fatalf("dormant reporter: cfg=%+v err=%v", cfg, err)
	}
}

func TestAntispamLearningRedisSocketValidation(t *testing.T) {
	const learning = "    enabled: true\n    learning:\n      enabled: true\n"
	cfg, err := loadAntispam(t, learning+"      redis_socket: /run/redis-csm/redis.sock\n")
	if err != nil || cfg.EmailProtection.Antispam.Learning.RedisSocket != "/run/redis-csm/redis.sock" {
		t.Fatalf("valid socket: cfg=%+v err=%v", cfg, err)
	}
	// Empty is the same as unset.
	cfg, err = loadAntispam(t, learning+"      redis_socket: \"\"\n")
	if err != nil || cfg.EmailProtection.Antispam.Learning.RedisSocket != "" {
		t.Fatalf("empty socket: cfg=%+v err=%v", cfg, err)
	}
	for name, value := range map[string]string{
		"relative":   "run/redis.sock",
		"quote":      `"/run/redis\"csm.sock"`,
		"space":      `"/run/redis csm.sock"`,
		"dot dot":    "/run/redis/../csm.sock",
		"trailing /": "/run/redis/",
		"newline":    "|\n        /run/redis.sock",
	} {
		t.Run(name, func(t *testing.T) {
			_, loadErr := loadAntispam(t, learning+"      redis_socket: "+value+"\n")
			if loadErr == nil || !strings.Contains(loadErr.Error(), "email_protection.antispam.learning") || !strings.Contains(loadErr.Error(), "redis_socket") || strings.Contains(loadErr.Error(), "rspamd_socket") {
				t.Fatalf("err = %v, want an error naming email_protection.antispam.learning and redis_socket", loadErr)
			}
		})
	}
	for _, value := range []string{"6", "false", "[/run/redis.sock]", "{path: /run/redis.sock}"} {
		for _, prefix := range []string{learning, "    enabled: true\n    learning:\n", "    enabled: false\n    learning:\n"} {
			_, loadErr := loadAntispam(t, prefix+"      redis_socket: "+value+"\n")
			if loadErr == nil || !strings.Contains(loadErr.Error(), "email_protection.antispam.learning.redis_socket must be a string") {
				t.Fatalf("%q redis_socket %s: err = %v, want a type error", prefix, value, loadErr)
			}
		}
	}
	// A disabled learning block is not range-checked.
	cfg, err = loadAntispam(t, "    enabled: true\n    learning:\n      redis_socket: run/redis.sock\n")
	if err != nil || cfg.EmailProtection.Antispam.Learning.RedisSocket != "run/redis.sock" {
		t.Fatalf("dormant socket: cfg=%+v err=%v", cfg, err)
	}
}
