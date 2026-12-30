package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/advisory"
	"github.com/pidginhost/csm/internal/config"
)

func TestAdvisoryDoctorCheck(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	install := func(t *testing.T, cfg *config.Config, built time.Time, ecosystems ...string) {
		t.Helper()
		feed := advisory.Feed{Generated: built, Sources: []advisory.Source{{Name: "a", License: "b"}}}
		for _, e := range ecosystems {
			feed.Records = append(feed.Records, advisory.Record{Ecosystem: e, Package: "p", ID: "x", Ranges: []advisory.Range{{}}})
		}
		var b bytes.Buffer
		if err := advisory.WriteInstalled(&b, feed); err != nil {
			t.Fatal(err)
		}
		writeFeedFile(t, cfg, b.Bytes())
	}
	all := []string{advisory.NPM, advisory.Composer, advisory.WordPressPlugin}
	for name, tc := range map[string]struct {
		setup  func(*testing.T, *config.Config)
		status string
		say    string
	}{
		"current":  {func(t *testing.T, c *config.Config) { install(t, c, now.Add(-20*time.Hour), all...) }, "ok", "1 WordPress plugin"},
		"missing":  {func(*testing.T, *config.Config) {}, "warn", "not been downloaded"},
		"outdated": {func(t *testing.T, c *config.Config) { install(t, c, now.AddDate(0, 0, -8), all...) }, "warn", "8 days old"},
		"own limit": {func(t *testing.T, c *config.Config) {
			c.Advisories.MaxAge = "12h"
			install(t, c, now.Add(-20*time.Hour), all...)
		}, "warn", "old"},
		"damaged": {func(t *testing.T, c *config.Config) { writeFeedFile(t, c, []byte("junk")) }, "warn", "cannot be read"},
		"no plugins": {func(t *testing.T, c *config.Config) {
			install(t, c, now, advisory.NPM, advisory.Composer)
		}, "warn", "no WordPress plugin"},
		"turned off": {func(_ *testing.T, c *config.Config) { off := false; c.Advisories.Enabled = &off }, "ok", "off"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := &config.Config{StatePath: t.TempDir()}
			tc.setup(t, cfg)
			got := advisoryDoctorCheck(cfg, now)
			if got.Status != tc.status || !strings.Contains(got.Message, tc.say) {
				t.Errorf("check = %+v, want %s mentioning %q", got, tc.status, tc.say)
			}
			if (got.Fix != "") != (tc.status == "warn") {
				t.Errorf("fix = %q for status %s", got.Fix, got.Status)
			}
		})
	}
}

func writeFeedFile(t *testing.T, cfg *config.Config, data []byte) {
	t.Helper()
	path := advisory.Path(cfg.StatePath)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestAdvisoryDoctorMissingKey(t *testing.T) {
	cfg, err := config.LoadBytes([]byte("hostname: test\nadvisories:\n  url: https://mirror.example/{version}/feed\n"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.StatePath = t.TempDir()
	if got := advisoryDoctorCheck(cfg, time.Now()); got.Status != "warn" || !strings.Contains(got.Fix, "advisories.signing_key") {
		t.Errorf("missing key advice: %+v", got)
	}
}

func TestAdvisoryDoctorMissingFeed(t *testing.T) {
	for name, settings := range map[string]string{
		"defaults":  "",
		"empty key": "advisories:\n  signing_key: ''\n",
		"custom":    "advisories:\n  url: https://mirror.example/{version}/feed\n  signing_key: " + strings.Repeat("ab", 32) + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := config.LoadBytes([]byte("hostname: test\n" + settings))
			if err != nil {
				t.Fatal(err)
			}
			cfg.StatePath = t.TempDir()
			got := advisoryDoctorCheck(cfg, time.Now())
			if got.Status != "warn" || !strings.Contains(got.Fix, "journalctl") || !strings.Contains(got.Fix, "HTTPS") || strings.Contains(got.Fix, "signing_key") {
				t.Errorf("missing feed advice: %+v", got)
			}
		})
	}
}
