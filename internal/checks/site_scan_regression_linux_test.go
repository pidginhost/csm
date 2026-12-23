//go:build linux

package checks

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/safepath"
)

func TestSiteScanIdentityCoversWholeFile(t *testing.T) {
	h := newAccountSiteHost(t)
	path := h.put(t, "var/www/c/c99.php", "sample")
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	ctx := WithSiteRoots(context.Background(), h.cfg)
	identity := func(limit int64) string {
		t.Helper()
		info, err := file.Stat()
		if err != nil {
			t.Fatal(err)
		}
		return accountFileIdentity(ContextWithScanOptions(ctx, AccountScanOptions{MaxFileBytes: limit}), path, info)
	}
	if got := identity(5); got != "" {
		t.Error("a file above the scan limit received an identity")
	}
	if _, err := file.WriteAt([]byte("a"), contentFingerprintMaxBytes); err != nil {
		t.Fatal(err)
	}
	const size = contentFingerprintMaxBytes + 1
	before := identity(size)
	if before == "" {
		t.Fatal("no identity at the scan limit")
	}
	if _, err := file.WriteAt([]byte("b"), size-1); err != nil {
		t.Fatal(err)
	}
	if after := identity(size); after == "" || after == before {
		t.Error("the identity did not include the last byte")
	}
}

func TestSiteScanCleanChecksSiteAtInstall(t *testing.T) {
	h := newSiteActionHost(t)
	site := h.p("var/www/c")
	path := h.plant(t, filepath.Join(site, "deep/wp-content/plugins/shop"), "load.php")
	if err := os.WriteFile(path, []byte(injectedPlugin), 0o644); err != nil {
		t.Fatal(err)
	}
	before := cleanAfterTempCreated
	t.Cleanup(func() { cleanAfterTempCreated = before })
	changed := false
	cleanAfterTempCreated = func(string) {
		replaceSiteKeepingParent(t, site)
		changed = true
	}
	binding := diskBinding(t, site, uidBob)
	res, eligible := h.operator(binding).QuarantineFindingFile(siteScanFinding(path, binding))
	if !changed || !eligible || res.Success || res.Refused || !strings.Contains(res.Error, "site") || len(h.quarantined(t)) != 2 {
		t.Errorf("changed %t, eligible %t, result %+v, copies %v", changed, eligible, res, h.quarantined(t))
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != injectedPlugin {
		t.Errorf("plugin changed: %q, %v", data, err)
	}
}

func TestSiteScanWordPressRootBelowHome(t *testing.T) {
	h := newAccountSiteHost(t)
	const site = "home/bob/wp-content"
	path := h.put(t, site+"/plugins/shop/load.php", criticalPHP)
	h.own(uidBob, site)
	h.declare(t, site)
	rows := h.scan(context.Background(), "bob")
	h.siteFinding(t, rows, site+"/plugins/shop/load.php")
	reads := 0
	for _, body := range h.yara.scans() {
		if body == criticalPHP {
			reads++
		}
	}
	if reads != 1 {
		t.Errorf("YARA read %s %d times", path, reads)
	}
}

// No home check reads these directories, so the site check must name what it
// left out. The home walk reports nothing about the site directory itself.
func TestSiteScanWordPressRootBelowHomeNamesItsGaps(t *testing.T) {
	const site = "home/bob/wp-content"
	for name, tc := range map[string]struct {
		arrange func(t *testing.T, h *accountSiteHost)
		want    string
	}{
		"link": {func(t *testing.T, h *accountSiteHost) {
			h.put(t, "shared/shop/load.php", criticalPHP)
			h.link(t, h.p("shared"), site+"/plugins")
		}, "does not follow the symbolic link @/" + site + "/plugins in the site"},
		"unreadable directory": {func(t *testing.T, h *accountSiteHost) {
			osFS = eaccesOS{OS: osFS, deny: map[string]bool{h.p(site + "/plugins/shop"): true}}
		}, "could not read @/" + site + "/plugins/shop in the site"},
		"unreadable site": {func(t *testing.T, h *accountSiteHost) {
			osFS = eaccesOS{OS: osFS, deny: map[string]bool{h.p(site): true}}
		}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			h := newAccountSiteHost(t)
			h.dir(t, site)
			if name != "link" {
				h.put(t, site+"/plugins/shop/load.php", "<?php\n")
			}
			h.own(uidBob, site)
			h.declare(t, site)
			prev := osFS
			t.Cleanup(func() { osFS = prev })
			tc.arrange(t, h)
			gaps := h.siteGapRows(RunAccountScan(h.cfg, nil, "bob"))
			if tc.want == "" {
				wantRows(t, "gaps", gaps, nil)
			} else if len(gaps) != 1 || !strings.Contains(gaps[0], tc.want) {
				t.Errorf("gaps %q, want one with %q", gaps, tc.want)
			}
		})
	}
}

func TestSiteScanRejectedZipRecords(t *testing.T) {
	for name, signature := range map[string]string{
		"zip64 end": "PK\x06\x06", "zip64 locator": "PK\x06\x07",
		"descriptor": "PK\x07\x08", "archive extra": "PK\x06\x08", "digital signature": "PK\x05\x05",
	} {
		t.Run(name, func(t *testing.T) {
			h := newAccountSiteHost(t)
			useZipLister(t, inProcessZipLister{})
			h.put(t, "var/www/c/office365.zip", strings.Repeat("x", 1200)+signature)
			gaps := h.siteGapRows(RunAccountScan(h.cfg, nil, "bob"))
			if len(gaps) != 1 || !strings.Contains(gaps[0], "could not check the archive @/var/www/c/office365.zip") {
				t.Errorf("archive gaps %q", gaps)
			}
		})
	}
}

func TestSiteScanNamesFailedIdentityRead(t *testing.T) {
	h := newAccountSiteHost(t)
	path := h.put(t, "var/www/c/run.cgix", "sample")
	prev := osFS
	t.Cleanup(func() { osFS = prev })
	osFS = unreadableFileOS{OS: prev, deny: map[string]bool{path: true}}
	rows := RunAccountScan(h.cfg, nil, "bob")
	f := h.siteFinding(t, rows, "var/www/c/run.cgix")
	if gaps := h.siteGapRows(rows); len(gaps) != 1 || !strings.Contains(gaps[0], "could not read @/var/www/c/run.cgix") || f.ScanQuarantineRefusal == "" {
		t.Errorf("gaps %q, refusal %q", gaps, f.ScanQuarantineRefusal)
	}
}

func TestSiteScanKeepsCompanionDigest(t *testing.T) {
	h := newAccountSiteHost(t)
	path := h.put(t, "var/www/c/neighbor.php", criticalPHP)
	dir, err := openTenantDirectory(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dir.Close() }()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	h.yara.onScan = func() {
		if err := os.WriteFile(path, []byte(criticalPHP[:len(criticalPHP)-1]+"X"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ctx := WithSiteRoots(ContextWithScanOptions(context.Background(), FullScanOptions(h.cfg, false)), h.cfg)
	rows, _ := scanCompanionFile(ctx, h.cfg, dir, path, info, 4096)
	f := h.siteFinding(t, rows, "var/www/c/neighbor.php")
	if f.ScanFileIdentity == "" || !strings.HasSuffix(f.ScanFileIdentity, ":"+f.ContentSHA256) || f.ContentSHA256 == FileContentSHA256(path) {
		t.Errorf("identity %q does not match the scanned content %q", f.ScanFileIdentity, f.ContentSHA256)
	}
}

// A second open of a page need not see the bytes read by the phishing check.
type editedPageOS struct {
	OS
	page  string
	opens int
	size  int
}

func (fs *editedPageOS) Open(name string) (*os.File, error) {
	if name == fs.page {
		fs.opens++
		if fs.opens == 2 {
			if err := os.WriteFile(name, []byte(strings.Repeat(" ", fs.size)), 0o644); err != nil {
				return nil, err
			}
		}
	}
	return fs.OS.Open(name)
}

func TestSiteScanBindsInspectedPage(t *testing.T) {
	h := newAccountSiteHost(t)
	page := h.put(t, "var/www/c/login.html", officePhishHTML+strings.Repeat(" ", 3500))
	digest := FileContentSHA256(page)
	prev := osFS
	t.Cleanup(func() { osFS = prev })
	osFS = &editedPageOS{OS: prev, page: page, size: len(officePhishHTML) + 3500}
	ctx := WithSiteRoots(ContextWithScanOptions(context.Background(), FullScanOptions(h.cfg, false)), h.cfg)
	ctx = context.WithValue(ctx, accountSitesKey{}, &accountSites{})
	var rows []alert.Finding
	scanForPhishing(ctx, filepath.Dir(page), 1, "bob", h.cfg, &rows)
	f := h.siteFinding(t, rows, "var/www/c/login.html")
	if !strings.HasSuffix(f.ScanFileIdentity, ":"+digest) {
		t.Errorf("page identity %q does not match %q", f.ScanFileIdentity, digest)
	}
}

func TestSiteScanChecksContentAfterPackageLookup(t *testing.T) {
	h := newAccountSiteHost(t)
	const name = "var/www/c/wp-includes/c99.php"
	path := h.put(t, name, "first")
	if err := os.Link(path, h.p("other-name")); err != nil {
		t.Fatal(err)
	}
	f := h.siteFinding(t, RunAccountScan(h.cfg, nil, "bob"), name)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	stubPackageListing(t, func(filename string) (bool, bool) {
		if err := os.WriteFile(filename, []byte("other"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(filename, info.ModTime(), info.ModTime()); err != nil {
			t.Fatal(err)
		}
		return false, true
	})
	res, eligible := h.operator(f.Site).QuarantineFindingFile(f)
	if !eligible || res.Success || !res.Refused || len(h.quarantined(t)) != 0 {
		t.Errorf("eligible %t, result %+v", eligible, res)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "other" {
		t.Errorf("file holds %q, %v", data, err)
	}
}

func TestSiteScanBindsInspectedPHP(t *testing.T) {
	h := newAccountSiteHost(t)
	path := h.put(t, "var/www/c"+pluginFile, criticalPHP)
	digest := FileContentSHA256(path)
	prev := osFS
	t.Cleanup(func() { osFS = prev })
	osFS = &editedPageOS{OS: prev, page: path, size: len(criticalPHP)}
	ctx := WithSiteRoots(ContextWithScanOptions(context.Background(), FullScanOptions(h.cfg, false)), h.cfg)
	ctx = context.WithValue(ctx, accountSitesKey{}, &accountSites{})
	var rows []alert.Finding
	scanDirForObfuscatedPHP(ctx, filepath.Dir(path), 1, h.cfg, &rows)
	f := h.siteFinding(t, rows, "var/www/c"+pluginFile)
	if !strings.HasSuffix(f.ScanFileIdentity, ":"+digest) || f.ContentSHA256 != digest {
		t.Errorf("identity %q, hash %q, want %q", f.ScanFileIdentity, f.ContentSHA256, digest)
	}
}

func TestSiteScanChecksFileAtUse(t *testing.T) {
	for _, name := range []string{"var/www/c/c99.php", "var/www/c/wp-includes/c99.php"} {
		t.Run(filepath.Dir(name), func(t *testing.T) {
			h := newAccountSiteHost(t)
			path := h.put(t, name, injectedPlugin)
			stubPackageListing(t, func(string) (bool, bool) { return true, true })
			if err := os.Link(path, h.p("other-name")); err != nil {
				t.Fatal(err)
			}
			f := h.siteFinding(t, RunAccountScan(h.cfg, nil, "bob"), name)
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			prev, opens := openSiteParent, 0
			t.Cleanup(func() { openSiteParent = prev })
			edited := injectedPlugin[:len(injectedPlugin)-1] + "X"
			openSiteParent = func(dir string) (*safepath.Dir, error) {
				if opens++; opens == 2 {
					if err := os.WriteFile(path, []byte(edited), 0o644); err != nil {
						t.Fatal(err)
					}
					if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
						t.Fatal(err)
					}
				}
				return prev(dir)
			}
			res, eligible := h.operator(f.Site).QuarantineFindingFile(f)
			if opens < 2 || !eligible || res.Success || !res.Refused || len(h.quarantined(t)) != 0 {
				t.Errorf("opens %d, eligible %t, result %+v", opens, eligible, res)
			}
			if data, err := os.ReadFile(path); err != nil || string(data) != edited {
				t.Errorf("file holds %q, %v", data, err)
			}
		})
	}
}

// editScannedSource quarantines a scanned file with a second name. hook
// installs the edit, which keeps size and mtime, at one point of the move.
func editScannedSource(t *testing.T, hook func(edit func())) {
	t.Helper()
	h := newAccountSiteHost(t)
	const name = "var/www/c/c99.php"
	path := h.put(t, name, "<?php // scanned\n")
	if err := os.Link(path, h.p("other-name")); err != nil {
		t.Fatal(err)
	}
	f := h.siteFinding(t, RunAccountScan(h.cfg, nil, "bob"), name)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	const edited = "<?php // changed\n"
	edits := 0
	hook(func() {
		edits++
		// A coarse clock could give the edit the change time of the file.
		for deadline := time.Now().Add(5 * time.Second); ; {
			if err := os.WriteFile(path, []byte(edited), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
				t.Fatal(err)
			}
			if now, err := os.Stat(path); err != nil || time.Now().After(deadline) {
				t.Fatalf("the edit left no trace: %v", err)
			} else if !SameFileVersion(now, info) {
				return
			}
		}
	})
	res, eligible := h.operator(f.Site).QuarantineFindingFile(f)
	if edits != 1 || !eligible || res.Success || !res.Refused {
		t.Errorf("edits %d, eligible %t, result %+v, want a refusal", edits, eligible, res)
	}
	if moved := h.quarantined(t); len(moved) != 0 {
		t.Errorf("quarantine holds %q", moved)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != edited {
		t.Errorf("file holds %q, %v", data, err)
	}
}

func TestSiteScanRefusesEditBeforeCopy(t *testing.T) {
	editScannedSource(t, func(edit func()) {
		prev := quarantineBeforeLease
		t.Cleanup(func() { quarantineBeforeLease = prev })
		quarantineBeforeLease = func(string) error { edit(); return nil }
	})
}

func TestSiteScanRefusesEditDuringCopy(t *testing.T) {
	editScannedSource(t, func(edit func()) {
		prev := quarantineCopyByFD
		t.Cleanup(func() { quarantineCopyByFD = prev })
		quarantineCopyByFD = func(fd *os.File, dst string, metadata []byte, size int64) error {
			err := prev(fd, dst, metadata, size)
			edit()
			return err
		}
	})
}

func TestSiteScanContentIdentityLimit(t *testing.T) {
	h := newAccountSiteHost(t)
	info, err := os.Stat(h.put(t, "var/www/c/c99.php", "sample"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := WithSiteRoots(context.Background(), h.cfg)
	identity := func(limit int64) string {
		return accountContentIdentity(ContextWithScanOptions(ctx, AccountScanOptions{MaxFileBytes: limit}), info, "digest")
	}
	if got := identity(info.Size() - 1); got != "" {
		t.Errorf("content above the limit received the identity %q", got)
	}
	if identity(info.Size()) == "" {
		t.Error("no identity at the limit")
	}
}

func TestSiteScanOversizedNameFinding(t *testing.T) {
	h := newAccountSiteHost(t)
	const name = "var/www/c/run.cgix"
	h.put(t, name, "sample")
	opts := FullScanOptions(h.cfg, false)
	opts.MaxFileBytes = 5
	rows := RunAccountScanWithOptions(context.Background(), h.cfg, nil, "bob", opts)
	h.wantMoved(t, h.siteFinding(t, rows, name), "size")
}

func TestSiteScanBindsIndexedPHP(t *testing.T) {
	h := newAccountSiteHost(t)
	const name = "home/bob/public_html/wp-content/languages/load.php"
	path := h.put(t, name, criticalPHP)
	digest := FileContentSHA256(path)
	prev := osFS
	t.Cleanup(func() { osFS = prev })
	osFS = &editedPageOS{OS: prev, page: path, size: len(criticalPHP)}
	ctx := WithSiteRoots(ContextWithScanOptions(context.Background(), FullScanOptions(h.cfg, false)), h.cfg)
	rows := checkFileIndexAnalyzeNewFiles(ctx, h.cfg, []string{path})
	f := h.siteFinding(t, rows, name)
	if !strings.HasSuffix(f.ScanFileIdentity, ":"+digest) || f.ContentSHA256 != digest {
		t.Errorf("identity %q, hash %q, want %q", f.ScanFileIdentity, f.ContentSHA256, digest)
	}
}

func TestSiteScanPHPDigestUsesBothWindows(t *testing.T) {
	const head, middle, tail = "first", "middle", "last"
	data := strings.NewReader("-----" + middle + "----")
	const size = int64(len(head + middle + tail))
	want := fmt.Sprintf("%x", sha256.Sum256([]byte(head+middle+tail)))
	if got := phpWindowDigest(data, size, []byte(head), []byte(tail)); got != want {
		t.Errorf("digest %q, want %q", got, want)
	}
	if got := phpWindowDigest(strings.NewReader(head), size, []byte(head), []byte(tail)); got != "" {
		t.Errorf("digest with a missing middle %q", got)
	}
}

type replacedIndexOS struct {
	OS
	path string
	read bool
}

func (fs *replacedIndexOS) Open(name string) (*os.File, error) {
	file, err := fs.OS.Open(name)
	if name == fs.path && err == nil {
		fs.read = true
	}
	return file, err
}

func (fs *replacedIndexOS) Stat(name string) (os.FileInfo, error) {
	if name == fs.path && fs.read {
		fs.read = false
		if err := os.Rename(name+".new", name); err != nil {
			return nil, err
		}
	}
	return fs.OS.Stat(name)
}

func TestSiteScanIndexedPHPKeepsOriginalFile(t *testing.T) {
	h := newAccountSiteHost(t)
	const name = "var/www/c/wp-content/languages/load.php"
	path := h.put(t, name, criticalPHP)
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	h.put(t, name+".new", criticalPHP)
	prev := osFS
	t.Cleanup(func() { osFS = prev })
	osFS = &replacedIndexOS{OS: prev, path: path}
	ctx := WithSiteRoots(ContextWithScanOptions(context.Background(), FullScanOptions(h.cfg, false)), h.cfg)
	rows := checkFileIndexAnalyzeNewFiles(ctx, h.cfg, []string{path})
	f := h.siteFinding(t, rows, name)
	after, err := os.Stat(path)
	if err != nil || os.SameFile(before, after) {
		t.Fatal("index fixture did not replace the file")
	}
	if want := scanIdentityPrefix(before) + f.ContentSHA256; f.ScanFileIdentity != want {
		t.Errorf("index identity %q, want %q", f.ScanFileIdentity, want)
	}
}
