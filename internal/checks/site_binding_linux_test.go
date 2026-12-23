package checks

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/state"
	"github.com/pidginhost/csm/internal/yara"
)

// outsideFixRoots points every fix root of 4.21.0 at an unrelated
// directory: the temporary fixture tree is below /tmp, where a quarantine
// needs no site.
func outsideFixRoots(t *testing.T) {
	t.Helper()
	other := []string{t.TempDir()}
	perms, quarantine, htaccess := fixPermissionsAllowedRoots, fixQuarantineAllowedRoots, fixHtaccessAllowedRoots
	t.Cleanup(func() {
		fixPermissionsAllowedRoots, fixQuarantineAllowedRoots, fixHtaccessAllowedRoots = perms, quarantine, htaccess
	})
	fixPermissionsAllowedRoots, fixQuarantineAllowedRoots, fixHtaccessAllowedRoots = other, other, other
}

func diskBinding(t *testing.T, root string, uid uint32) *alert.SiteBinding {
	t.Helper()
	info, err := os.Stat(root)
	if err != nil {
		t.Fatal(err)
	}
	st := info.Sys().(*syscall.Stat_t)
	return &alert.SiteBinding{Root: root, Dev: uint64(st.Dev), Ino: st.Ino, UID: uid}
}

func reportFindings(discover bool, paths ...string) namedCheck {
	return namedCheck{"site_binding_test", func(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding {
		if discover {
			siteRootsFrom(ctx, cfg)
		}
		var out []alert.Finding
		for _, p := range paths {
			out = append(out, alert.Finding{Check: "webshell", Severity: alert.Critical, Message: "Webshell found: " + p, FilePath: p})
		}
		return out
	}}
}

func TestRunBindsFindingsToTheirSite(t *testing.T) {
	h := newPlainSiteHost(t)
	outsideFixRoots(t)
	a, b := h.p("var/www/a"), h.p("var/www/a/b")
	want := map[string]*alert.SiteBinding{
		a + "/x.php":         diskBinding(t, a, 0),
		b + "/deep/x.php":    diskBinding(t, b, uidAlice),
		a:                    nil,
		b:                    nil,
		h.p("var/www/a-old"): nil,
		h.p("srv/x.php"):     nil,
		"relative/x.php":     nil,
		"":                   nil,
	}
	var paths []string
	for p := range want {
		paths = append(paths, p)
	}
	findings, _ := runParallel(h.cfg, nil, []namedCheck{reportFindings(true, paths...)}, "test", true)
	if len(findings) != len(want) {
		t.Fatalf("%d findings, want %d", len(findings), len(want))
	}
	for _, f := range findings {
		if !reflect.DeepEqual(f.Site, want[f.FilePath]) {
			t.Errorf("%q bound to %+v, want %+v", f.FilePath, f.Site, want[f.FilePath])
		}
	}
	if h.detections != 1 {
		t.Fatalf("run made %d discoveries, want the check's own", h.detections)
	}
}

// The documentation tells an operator to start a deep scan when a finding
// names another site. The scan must find the file and record its new site.
func TestDeepScanRenewsTheRecordedSite(t *testing.T) {
	h := newSiteActionHost(t)
	path := h.plant(t, h.p("var/www/c/shop"), "x.php")
	if err := os.WriteFile(path, []byte("dormant malware"), 0o644); err != nil {
		t.Fatal(err)
	}
	yara.SetActive(&deepYARATestBackend{})
	t.Cleanup(func() { yara.SetActive(nil) })
	st, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	var deep []namedCheck
	for _, c := range checksForTier(TierDeep) {
		if c.name == "yara_deep" {
			deep = append(deep, c)
		}
	}
	scan := func() (stored alert.Finding) {
		findings, purge := runParallel(h.cfg, nil, deep, "deep", true)
		StoreLatestScanFindings(st, purge, findings)
		for _, f := range st.LatestFindings() {
			if f.FilePath == path {
				stored = f
			}
		}
		return stored
	}
	if f := scan(); !reflect.DeepEqual(f.Site, diskBinding(t, h.p("var/www/c"), uidBob)) {
		t.Fatalf("first scan bound %+v", f)
	}
	h.serve(t, "var/www/c/shop")
	f := scan()
	if f.Site == nil || f.Site.Root != h.p("var/www/c/shop") {
		t.Fatalf("second scan bound %+v", f.Site)
	}
	if res := h.operator(f.Site).ApplyFix(t.Context(), "webshell", "", "", path); !res.Success {
		t.Errorf("fix after the scan: %+v", res)
	}
}

func TestRunWithoutDiscoveryBindsNothing(t *testing.T) {
	h := newPlainSiteHost(t)
	outsideFixRoots(t)
	h.noDiscovery(t, func() {
		findings, _ := runParallel(h.cfg, nil, []namedCheck{reportFindings(false, h.p("var/www/c/x.php"))}, "test", true)
		if len(findings) != 1 || findings[0].Site != nil {
			t.Fatalf("findings %+v, want one unbound", findings)
		}
	})
}

// Files the fix roots of 4.21.0 cover need no binding, and account_roots
// alone is no site.
func TestRunBindsOnlyDiscoveredSites(t *testing.T) {
	h := newPlainSiteHost(t)
	outsideFixRoots(t)
	fixQuarantineAllowedRoots = []string{h.p("var/www/c")}
	h.modelConfiguredPaths(t, nil)
	h.dir(t, "srv/own")
	h.cfg.AccountRoots = []string{h.p("srv/own")}
	findings, _ := runParallel(h.cfg, nil, []namedCheck{reportFindings(true, h.p("var/www/c/x.php"), h.p("srv/own/x.php"))}, "test", true)
	for _, f := range findings {
		if f.Site != nil {
			t.Errorf("%s bound to %+v", f.FilePath, f.Site)
		}
	}
}

// Only quarantine may act in the temp trees. The other fixes need the site
// there, so its files are bound too, and quarantine still takes them without
// asking for a site.
func TestRunBindsSitesBelowTempTrees(t *testing.T) {
	h := newSiteActionHost(t)
	fixQuarantineAllowedRoots = nil
	prev := quarantineExtraRoots
	t.Cleanup(func() { quarantineExtraRoots = prev })
	quarantineExtraRoots = []string{h.p("var/www")}
	path := h.plant(t, h.p("var/www/c"), "x.php")
	findings, _ := runParallel(h.cfg, nil, []namedCheck{reportFindings(true, path)}, "test", true)
	want := diskBinding(t, h.p("var/www/c"), uidBob)
	if len(findings) != 1 || !reflect.DeepEqual(findings[0].Site, want) {
		t.Fatalf("findings %+v, want one bound to %+v", findings, want)
	}
	if res := h.operator(findings[0].Site).ApplyFix(context.Background(), "world_writable_php", "", "", path); !res.Success {
		t.Errorf("permission fix: %+v", res)
	}
	stale := *want
	stale.Ino++
	h.noDiscovery(t, func() {
		if res := h.operator(&stale).ApplyFix(context.Background(), "webshell", "", "", path); !res.Success {
			t.Errorf("quarantine: %+v", res)
		}
	})
}

func TestAutomaticQuarantineRecordsTheBinding(t *testing.T) {
	h := newPlainSiteHost(t)
	outsideFixRoots(t)
	cfg, _ := fileResponseFixture(t, "")
	withQuarantineDir(t, t.TempDir())
	path := h.file(t, "var/www/c/evil.php")
	bound := alert.Finding{Check: "webshell", Severity: alert.Critical, Message: "Webshell found: " + path, FilePath: path, Site: diskBinding(t, h.p("var/www/c"), uidBob)}
	h.noDiscovery(t, func() {
		if actions := AutoQuarantineFiles(cfg, []alert.Finding{bound}); len(actions) != 1 || actions[0].RemediationStatus != "quarantined" {
			t.Fatalf("actions %+v", actions)
		}
	})
	metas, err := filepath.Glob(filepath.Join(quarantineDir, "*.meta"))
	if err != nil || len(metas) != 1 {
		t.Fatalf("metadata files %v, %v", metas, err)
	}
	data, err := os.ReadFile(metas[0])
	if err != nil {
		t.Fatal(err)
	}
	var meta QuarantineMeta
	if err := json.Unmarshal(data, &meta); err != nil || !reflect.DeepEqual(meta.Site, bound.Site) {
		t.Fatalf("recorded binding %+v, %v; want %+v", meta.Site, err, bound.Site)
	}
}

// quarantineMeta4210 is the record as 4.21.0 declares it.
type quarantineMeta4210 struct {
	OriginalPath          string    `json:"original_path"`
	Owner                 int       `json:"owner_uid"`
	Group                 int       `json:"group_gid"`
	Mode                  string    `json:"mode"`
	Size                  int64     `json:"size"`
	QuarantineAt          time.Time `json:"quarantined_at"`
	OriginalModTime       time.Time `json:"original_mtime,omitzero"`
	Reason                string    `json:"reason"`
	FindingID             string    `json:"finding_id,omitempty"`
	MessageID             string    `json:"message_id,omitempty"`
	SpoolDir              string    `json:"spool_dir,omitempty"`
	RestoreAction         string    `json:"restore_action,omitempty"`
	ExpectedCurrentSHA256 string    `json:"expected_current_sha256,omitempty"`
}

func TestQuarantineRecordReadableByEarlierVersions(t *testing.T) {
	when := time.Unix(1700000000, 0).UTC()
	meta := QuarantineMeta{OriginalPath: "/srv/shop/x.php", Owner: 1001, Group: 1001, Mode: "-rw-r--r--", Size: 7,
		QuarantineAt: when, OriginalModTime: when, Reason: "test", FindingID: "id"}
	old := quarantineMeta4210{OriginalPath: meta.OriginalPath, Owner: 1001, Group: 1001, Mode: meta.Mode, Size: 7,
		QuarantineAt: when, OriginalModTime: when, Reason: "test", FindingID: "id"}
	oldJSON, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	if got, marshalErr := json.Marshal(meta); marshalErr != nil || string(got) != string(oldJSON) {
		t.Fatalf("record without a binding changed: %s, %v", got, marshalErr)
	}
	meta.Site = &alert.SiteBinding{Root: "/srv/shop", Dev: 3, Ino: 9, UID: 1001}
	data, err := json.Marshal(meta)
	if err != nil {
		t.Fatal(err)
	}
	var got quarantineMeta4210
	if err := json.Unmarshal(data, &got); err != nil || got != old {
		t.Fatalf("4.21.0 reads %+v, %v; want %+v", got, err, old)
	}
	var again QuarantineMeta
	if err := json.Unmarshal(data, &again); err != nil || !reflect.DeepEqual(again, meta) {
		t.Fatalf("round trip %+v, %v", again, err)
	}
}

func TestRunBindsPerformanceFixesToScannedSite(t *testing.T) {
	h := newPlainSiteHost(t)
	outsideFixRoots(t)
	root := h.p("var/www/a/b")
	h.wordpress(t, "var/www/a/b/shop, west", "shop_wp", "")
	if err := os.WriteFile(filepath.Join(root, "shop, west", ".user.ini"), []byte("display_errors = On\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeSizedFile(t, filepath.Join(root, "error_log"), 2*testMiB)
	findings, _ := runParallel(h.cfg, errorLogTestStore(t), []namedCheck{
		{"perf_error_logs", CheckErrorLogBloat},
		{"perf_wp_config", CheckWPConfig},
	}, "test", true)
	want := diskBinding(t, root, uidAlice)
	counts := map[string]int{}
	for _, f := range findings {
		counts[f.Check]++
		if !reflect.DeepEqual(f.Site, want) {
			t.Errorf("%s bound to %+v, want %+v", f.Check, f.Site, want)
		}
	}
	if len(findings) != 2 || counts["perf_error_logs"] != 1 || counts["perf_wp_config"] != 1 {
		t.Fatalf("got %v, want one finding per check", counts)
	}
	if h.detections != 1 {
		t.Fatalf("got %d discoveries, want one", h.detections)
	}
}
