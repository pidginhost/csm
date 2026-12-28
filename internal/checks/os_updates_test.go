package checks

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/platform"
)

// osUpdateCapture is what the package tools printed on one release. The files
// under testdata hold real output, cut down to a few packages on Debian.
type osUpdateCapture map[string]string

func loadOSUpdateCapture(t *testing.T, release string) osUpdateCapture {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "os_updates", release+".txt"))
	if err != nil {
		t.Fatal(err)
	}
	capture := osUpdateCapture{}
	for _, section := range strings.Split("\n"+string(data), "\n== ")[1:] {
		name, body, _ := strings.Cut(section, "\n")
		capture[name] = body
	}
	return capture
}

func failedCommand(t *testing.T, code string) error {
	t.Helper()
	err := exec.Command("sh", "-c", "exit "+code).Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("no exit error for %s: %v", code, err)
	}
	return err
}

// dnfHost is a RHEL family host with real metadata directories.
type dnfHost struct {
	t        *testing.T
	cache    string
	capture  osUpdateCapture
	fail     map[string]error
	commands []string
}

func newDNFHost(t *testing.T, capture osUpdateCapture) *dnfHost {
	t.Helper()
	h := &dnfHost{t: t, cache: t.TempDir(), capture: capture, fail: map[string]error{}}
	old := dnfSystemCache
	dnfSystemCache = h.cache
	t.Cleanup(func() { dnfSystemCache = old })
	t.Setenv("TMPDIR", t.TempDir())
	withMockCmd(t, &mockCmd{
		lookPath: func(string) (string, error) { return "/usr/bin/dnf", nil },
		runContextStdout: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "rpm" {
				if !slices.Equal(args, []string{"-q", "--qf", `%{NAME}\n`, "rpm"}) {
					t.Errorf("unexpected rpm query %q", args)
				}
				return []byte("rpm\n"), h.fail["rpm"]
			}
			line := name + " " + strings.Join(args, " ")
			h.commands = append(h.commands, line)
			for section, marker := range map[string]string{"updateinfo": " updateinfo ", "advisory": " advisory ", "upgrades": " repoquery ", "repos": " repolist "} {
				if strings.Contains(line, marker) {
					return []byte(h.capture[section]), h.fail[section]
				}
			}
			t.Errorf("unexpected command %q", line)
			return nil, nil
		},
	})
	return h
}

func (h *dnfHost) repo(id, hash string, advisories bool, age time.Duration) string {
	h.t.Helper()
	dir := filepath.Join(h.cache, id+"-"+hash, "repodata")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		h.t.Fatal(err)
	}
	repomd := filepath.Join(dir, "repomd.xml")
	index := "<repomd/>"
	if advisories {
		index = `<repomd><data type="updateinfo"><location href="repodata/` + strings.Repeat("a", 64) + `-updateinfo.xml.gz"/></data></repomd>`
	}
	if err := os.WriteFile(repomd, []byte(index), 0o600); err != nil {
		h.t.Fatal(err)
	}
	if advisories {
		if err := os.WriteFile(filepath.Join(dir, strings.Repeat("a", 64)+"-updateinfo.xml.gz"), []byte("advisories"), 0o600); err != nil {
			h.t.Fatal(err)
		}
	}
	stamp := time.Now().Add(-age)
	if err := os.Chtimes(repomd, stamp, stamp); err != nil {
		h.t.Fatal(err)
	}
	return filepath.Join(h.cache, id+"-"+hash)
}

func (h *dnfHost) standardRepos() {
	h.repo("baseos", "a4ba83fa826b3b88", true, time.Hour)
	h.repo("appstream", "7992bedf6cf283a9", true, time.Hour)
	h.repo("extras", "51010d403f6dc12e", false, time.Hour)
	h.repo("crb", "47f2899d10f358c8", true, time.Hour)
	h.repo("nginx-mainline", "f354473966140c6b", false, time.Hour)
}

func runOSUpdates(t *testing.T, family platform.OSFamily) (pending, unknown *alert.Finding, incomplete bool) {
	t.Helper()
	ctx, _ := withIncompleteCheckCollector(context.Background())
	for _, f := range checkOSUpdates(ctx, platform.Info{OS: family}) {
		switch f.Check {
		case "os_security_updates":
			if pending != nil {
				t.Fatalf("two update findings")
			}
			pending = &f
		case "os_security_updates_unknown":
			if unknown != nil {
				t.Fatalf("two unknown findings")
			}
			unknown = &f
		default:
			t.Fatalf("unexpected finding %+v", f)
		}
	}
	return pending, unknown, checkMarkedIncomplete(ctx, "os_security_updates")
}

func TestOSUpdatesReadRealDNFOutput(t *testing.T) {
	for release, want := range map[string]struct {
		message string
		lines   []string
	}{
		"alma8": {"24 installed packages have pending security updates, highest severity Important",
			[]string{"curl.x86_64 7.61.1-34.el8_10.21 (Moderate)", "expat.x86_64 2.5.0-12.el8_10 (Important)",
				"dbus-common.noarch 1:1.12.8-29.el8_10 (Important)", "shadow-utils.x86_64 2:4.6-24.el8_10 (Important)"}},
		"alma9":  {},
		"alma10": {},
	} {
		t.Run(release, func(t *testing.T) {
			capture := loadOSUpdateCapture(t, release)
			h := newDNFHost(t, capture)
			h.standardRepos()
			pending, unknown, incomplete := runOSUpdates(t, platform.OSAlma)
			if pending == nil || unknown == nil || incomplete {
				t.Fatalf("pending %+v, unknown %+v, incomplete %v", pending, unknown, incomplete)
			}
			if pending.Severity != alert.High {
				t.Errorf("severity = %v, want High for an Important advisory", pending.Severity)
			}
			// Every advisory row names a package the finding must list once.
			listed := strings.Split(pending.Details, "\n")
			for _, row := range strings.Split(strings.TrimSpace(capture["updateinfo"]), "\n") {
				nevra := strings.Fields(row)[2]
				arch := nevra[strings.LastIndex(nevra, ".")+1:]
				parts := strings.Split(nevra, "-")
				prefix := strings.Join(parts[:len(parts)-2], "-") + "." + arch + " "
				n := 0
				for _, line := range listed {
					if strings.HasPrefix(line, prefix) {
						n++
					}
				}
				if n != 1 {
					t.Errorf("%s listed %d times", prefix, n)
				}
			}
			if want.message != "" && pending.Message != want.message {
				t.Errorf("message = %q, want %q", pending.Message, want.message)
			}
			for _, line := range want.lines {
				if !slices.Contains(listed, line) {
					t.Errorf("missing line %q in\n%s", line, pending.Details)
				}
			}
			// nginx.org publishes no advisories; systemd is a plain bug fix
			// from a repository that does.
			if !strings.Contains(unknown.Details, "nginx-mainline") || !strings.Contains(unknown.Details, "nginx.x86_64") {
				t.Errorf("repository without advisories not named:\n%s", unknown.Details)
			}
			if strings.Contains(unknown.Details, "systemd") || strings.Contains(pending.Details, "systemd") {
				t.Errorf("bug fix reported as security or unknown:\n%s\n%s", pending.Details, unknown.Details)
			}
			for _, repo := range []string{"baseos", "appstream", "extras", "crb"} {
				if strings.Contains(unknown.Details, repo) {
					t.Errorf("current repository %s reported as unknown:\n%s", repo, unknown.Details)
				}
			}
		})
	}
}

// Every command must stay offline and away from the shared lock files.
func TestOSUpdatesNeverLockOrDownload(t *testing.T) {
	h := newDNFHost(t, loadOSUpdateCapture(t, "alma9"))
	h.standardRepos()
	for _, name := range []string{"baseos.solv", "baseos-updateinfo.solvx", "expired_repos.json", "metadata_lock.pid"} {
		if err := os.WriteFile(filepath.Join(h.cache, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	runner := cmdExec.(*mockCmd)
	inner := runner.runContextStdout
	private := ""
	runner.runContextStdout = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "rpm" {
			return inner(ctx, name, args...)
		}
		for _, arg := range args {
			if dir, ok := strings.CutPrefix(arg, "--setopt=cachedir="); ok {
				private = dir
			}
		}
		if !slices.Contains(args, "-C") || private == "" || private == h.cache || !slices.Contains(args, "--setopt=logdir="+private) {
			t.Errorf("command uses the shared cache or the network: %v", args)
		}
		for name, linked := range map[string]bool{
			"baseos-a4ba83fa826b3b88": true, "baseos.solv": true, "baseos-updateinfo.solvx": true,
			"expired_repos.json": false, "metadata_lock.pid": false,
		} {
			// The enabled list determines which metadata to link.
			linked = linked && !slices.Contains(args, "repolist")
			target, err := os.Readlink(filepath.Join(private, name))
			if linked != (err == nil) || linked && target != filepath.Join(h.cache, name) {
				t.Errorf("%s: link %q, %v", name, target, err)
			}
		}
		return inner(ctx, name, args...)
	}
	if pending, _, _ := runOSUpdates(t, platform.OSRocky); pending == nil {
		t.Fatal("no finding")
	}
	if len(h.commands) != 3 {
		t.Errorf("commands = %q", h.commands)
	}
	if _, err := os.Stat(private); !os.IsNotExist(err) {
		t.Errorf("private cache left behind: %v", err)
	}
	if _, err := os.Stat(filepath.Join(h.cache, "baseos-a4ba83fa826b3b88", "repodata", "repomd.xml")); err != nil {
		t.Errorf("cleanup reached the system cache: %v", err)
	}
}

func TestOSUpdatesClearAfterTheUpdate(t *testing.T) {
	h := newDNFHost(t, osUpdateCapture{"repos": loadOSUpdateCapture(t, "alma8")["repos"]})
	h.standardRepos()
	if pending, unknown, incomplete := runOSUpdates(t, platform.OSAlma); pending != nil || unknown != nil || incomplete {
		t.Fatalf("up to date host: pending %+v, unknown %+v, incomplete %v", pending, unknown, incomplete)
	}
}

func TestOSUpdatesFailedQueryIsUnknown(t *testing.T) {
	timeout := context.DeadlineExceeded
	for name, breakHost := range map[string]func(*dnfHost){
		"unreadable rpm db":  func(h *dnfHost) { h.fail["rpm"] = failedCommand(t, "1") },
		"updateinfo exit":    func(h *dnfHost) { h.fail["updateinfo"] = failedCommand(t, "1") },
		"upgrades timeout":   func(h *dnfHost) { h.fail["upgrades"] = timeout },
		"repolist exit":      func(h *dnfHost) { h.fail["repos"] = failedCommand(t, "1") },
		"unreadable row":     func(h *dnfHost) { h.capture["updateinfo"] += "ALSA-1 something new\n" },
		"unreadable upgrade": func(h *dnfHost) { h.capture["upgrades"] += "csm baseos openssl\n" },
		"no repositories":    func(h *dnfHost) { h.capture["repos"] = "" },
		"no repo header":     func(h *dnfHost) { h.capture["repos"] = "something else\n" },
		"no metadata":        func(h *dnfHost) { dnfSystemCache = filepath.Join(h.cache, "missing") },
		"empty metadata":     func(h *dnfHost) { dnfSystemCache = h.t.TempDir() },
		"no dnf": func(*dnfHost) {
			cmdExec.(*mockCmd).lookPath = func(string) (string, error) { return "", exec.ErrNotFound }
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newDNFHost(t, loadOSUpdateCapture(t, "alma8"))
			h.standardRepos()
			breakHost(h)
			pending, unknown, incomplete := runOSUpdates(t, platform.OSAlma)
			if pending != nil || unknown == nil || !incomplete {
				t.Fatalf("pending %+v, unknown %+v, incomplete %v", pending, unknown, incomplete)
			}
			if unknown.Severity != alert.Warning {
				t.Errorf("severity = %v", unknown.Severity)
			}
		})
	}
}

func TestOSUpdatesUnusableRepositoryMetadata(t *testing.T) {
	for name, tc := range map[string]struct {
		prepare func(*dnfHost)
		want    string
	}{
		"never downloaded": {func(h *dnfHost) {
			h.repo("baseos", "a4ba83fa826b3b88", true, time.Hour)
		}, "Repository appstream is enabled"},
		"stale": {func(h *dnfHost) {
			h.repo("baseos", "a4ba83fa826b3b88", true, time.Hour)
			h.repo("appstream", "7992bedf6cf283a9", true, 8*24*time.Hour)
		}, "repository appstream is more than 7 days old"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newDNFHost(t, osUpdateCapture{"repos": "repo id     repo name\nappstream   AppStream\nbaseos      BaseOS\n"})
			tc.prepare(h)
			pending, unknown, incomplete := runOSUpdates(t, platform.OSAlma)
			if pending != nil || unknown == nil || incomplete {
				t.Fatalf("pending %+v, unknown %+v, incomplete %v", pending, unknown, incomplete)
			}
			if !strings.Contains(unknown.Details, tc.want) || strings.Contains(unknown.Details, "baseos") {
				t.Errorf("details = %q", unknown.Details)
			}
		})
	}
}

// A refresh that finds nothing new leaves repomd.xml alone and only touches
// the primary index, so a repository that rarely changes is not stale.
func TestOSUpdatesUnchangedRepositoryIsNotStale(t *testing.T) {
	for _, dnf5 := range []bool{false, true} {
		for name, tc := range map[string]struct {
			age     time.Duration
			content string
			stale   bool
		}{
			"refreshed today": {time.Hour, "cached", false},
			"not refreshed":   {8 * 24 * time.Hour, "cached", true},
			"empty primary":   {time.Hour, "", true},
		} {
			t.Run(fmt.Sprintf("%s dnf5=%t", name, dnf5), func(t *testing.T) {
				h := newDNFHost(t, osUpdateCapture{"repos": "repo id     repo name\nfedora      Fedora 44\n", "advisory": "[\n]\n"})
				repodata := filepath.Join(h.repo("fedora", "cff72538bc9825a4", false, 30*24*time.Hour), "repodata")
				index := `<repomd><data type="primary"><location href="repodata/a-primary.xml.zst"/></data><data type="primary_zck"><location href="repodata/b-primary.xml.zck"/></data></repomd>`
				for file, content := range map[string]string{"repomd.xml": index, "b-primary.xml.zck": tc.content} {
					if err := os.WriteFile(filepath.Join(repodata, file), []byte(content), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				for file, age := range map[string]time.Duration{"repomd.xml": 30 * 24 * time.Hour, "b-primary.xml.zck": tc.age} {
					stamp := time.Now().Add(-age)
					if err := os.Chtimes(filepath.Join(repodata, file), stamp, stamp); err != nil {
						t.Fatal(err)
					}
				}
				_, gaps, err := dnfSecurityUpdates(context.Background(), h.cache, dnf5)
				if err != nil {
					t.Fatal(err)
				}
				if stale := strings.Contains(strings.Join(gaps, "\n"), osMetadataStale); stale != tc.stale {
					t.Fatalf("stale = %v, gaps %q", stale, gaps)
				}
			})
		}
	}
}

// dnf answers nothing at all while a required repository has no metadata.
func TestOSUpdatesFailedQueryNamesTheMissingRepository(t *testing.T) {
	h := newDNFHost(t, osUpdateCapture{"repos": "repo id     repo name\nappstream   AppStream\nbaseos      BaseOS\n"})
	h.repo("baseos", "a4ba83fa826b3b88", true, time.Hour)
	h.fail["updateinfo"] = failedCommand(t, "1")
	_, unknown, incomplete := runOSUpdates(t, platform.OSAlma)
	if unknown == nil || !incomplete || !strings.Contains(unknown.Details, "Repository appstream is enabled") ||
		!strings.Contains(unknown.Details, "exit status 1") {
		t.Fatalf("unknown %+v, incomplete %v", unknown, incomplete)
	}
}

// A repository gets a new directory when its address changes, so an old one
// next to a current one is not a stale repository.
func TestOSUpdatesUseTheNewestMetadataDirectory(t *testing.T) {
	h := newDNFHost(t, osUpdateCapture{"repos": "repo id     repo name\nbaseos      BaseOS\n"})
	h.repo("baseos", "0000000000000000", false, 90*24*time.Hour)
	h.repo("baseos", "a4ba83fa826b3b88", true, time.Hour)
	h.repo("baseos", "ffffffffffffffff", false, 90*24*time.Hour)
	if _, unknown, _ := runOSUpdates(t, platform.OSAlma); unknown != nil {
		t.Fatalf("unknown = %+v", unknown)
	}
}

// Changing a repository URL and then changing it back leaves another
// repomd.xml newer than the one in the last refreshed directory.
func TestOSUpdatesUseTheLastRefreshedDirectory(t *testing.T) {
	for _, dnf5 := range []bool{false, true} {
		t.Run(fmt.Sprintf("dnf5=%t", dnf5), func(t *testing.T) {
			h := newDNFHost(t, osUpdateCapture{
				"repos":    "repo id   repo name\nupdates   Updates\n",
				"advisory": "[]\n",
				"upgrades": "csm updates tool 1.2-3 x86_64\n",
			})
			h.repo("updates", "aaaaaaaaaaaaaaaa", false, 10*24*time.Hour)
			current := h.repo("updates", "bbbbbbbbbbbbbbbb", false, time.Hour)
			dir := filepath.Join(current, "repodata")
			index := filepath.Join(dir, "repomd.xml")
			xml := `<repomd><data type="updateinfo"><location href="repodata/advisories.gz"/></data><data type="primary"><location href="repodata/primary.gz"/></data></repomd>`
			for file, content := range map[string]string{"repomd.xml": xml, "advisories.gz": "cached", "primary.gz": "cached"} {
				if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			stamp := time.Now().Add(-30 * 24 * time.Hour)
			if err := os.Chtimes(index, stamp, stamp); err != nil {
				t.Fatal(err)
			}
			pending, gaps, err := dnfSecurityUpdates(t.Context(), h.cache, dnf5)
			if err != nil || len(pending) != 0 || len(gaps) != 0 {
				t.Errorf("selected abandoned metadata: pending %v, gaps %v, err %v", pending, gaps, err)
			}
			// A broken active index cannot be replaced with a clean old one.
			if err := os.Remove(filepath.Join(dir, "advisories.gz")); err != nil {
				t.Fatal(err)
			}
			if _, _, err := dnfSecurityUpdates(t.Context(), h.cache, dnf5); err == nil {
				t.Fatal("abandoned metadata concealed missing advisories")
			}
		})
	}
}

func TestDNFRejectsInvalidCachedAdvisories(t *testing.T) {
	const valid = `<data type="updateinfo"><location href="repodata/valid.gz"/></data>`
	for name, tc := range map[string]struct {
		index string
		bad   func(path string) error
	}{
		"missing":        {`<data type="updateinfo"><location href="repodata/missing.gz"/></data>`, nil},
		"index itself":   {`<data type="updateinfo_zck"><location href="repodata/repomd.xml"/></data>`, nil},
		"empty variant":  {valid + `<data type="updateinfo_zck"><location href="repodata/bad.zck"/></data>`, func(path string) error { return os.WriteFile(path, nil, 0o600) }},
		"linked variant": {valid + `<data type="updateinfo_zck"><location href="repodata/bad.zck"/></data>`, func(path string) error { return os.Symlink("valid.gz", path) }},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for file, content := range map[string]string{"repomd.xml": "<repomd>" + tc.index + "</repomd>", "valid.gz": "cached"} {
				if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.bad != nil {
				if err := tc.bad(filepath.Join(dir, "bad.zck")); err != nil {
					t.Fatal(err)
				}
			}
			if _, _, err := readRepoIndex(dir); err == nil {
				t.Fatal("unusable advisories accepted")
			}
		})
	}
}

func TestDNFInvalidLocationsSkipFileLookup(t *testing.T) {
	dir := t.TempDir()
	valid := filepath.Join(dir, "advisories.gz")
	if err := os.WriteFile(valid, []byte("cached"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		kind, href              string
		wantAdvisories, wantErr bool
	}{
		{"primary", "repodata/..", true, false},
		{"primary_zck", "other/primary.zck", true, false},
		{"primary_zck", "repodata/repomd.xml", true, false},
		{"updateinfo_zck", "repodata/nested/advisories.zck", false, true},
		{"updateinfo_zck", "repodata/.", false, true},
	} {
		t.Run(tc.kind+"/"+tc.href, func(t *testing.T) {
			index := fmt.Sprintf(`<repomd>
				<data type="%s"><location href="%s"/></data>
				<data type="updateinfo"><location href="repodata/advisories.gz"/></data>
			</repomd>`, tc.kind, tc.href)
			if err := os.WriteFile(filepath.Join(dir, "repomd.xml"), []byte(index), 0o600); err != nil {
				t.Fatal(err)
			}
			withMockOS(t, &mockOS{readFile: os.ReadFile, lstat: func(path string) (os.FileInfo, error) {
				if path != valid {
					t.Errorf("unexpected lookup of %q for %q", path, tc.href)
					return nil, os.ErrNotExist
				}
				return os.Lstat(path)
			}})
			advisories, refreshed, err := readRepoIndex(dir)
			if (err != nil) != tc.wantErr || advisories != tc.wantAdvisories || !refreshed.IsZero() {
				t.Fatalf("advisories %v, refresh %v, error %v", advisories, refreshed, err)
			}
		})
	}
}

// dnf refuses these files itself. They must neither stop the check, which
// would hide the updates of every other repository, nor confirm a refresh.
func TestDNFUnsafePrimaryIsLeftToDNF(t *testing.T) {
	dir := t.TempDir()
	valid := filepath.Join(dir, "cached")
	if err := os.WriteFile(valid, []byte("metadata"), 0o600); err != nil {
		t.Fatal(err)
	}
	stamp := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := os.Chtimes(valid, stamp, stamp); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("cached", filepath.Join(dir, "linked.zck")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "directory"), 0o700); err != nil {
		t.Fatal(err)
	}
	withMockOS(t, &mockOS{readFile: os.ReadFile, lstat: func(path string) (os.FileInfo, error) {
		if filepath.Base(path) == "unreadable.gz" {
			return nil, os.ErrPermission
		}
		return os.Lstat(path)
	}})
	for _, tc := range []struct {
		primary, zck string
		want         time.Time
	}{
		{"../other.gz", "cached", stamp},
		{"../cached", "missing", time.Time{}},
		{"cached", "repomd.xml", stamp},
		{"missing", "linked.zck", time.Time{}},
		{"directory", "missing", time.Time{}},
		{"unreadable.gz", "cached", stamp},
	} {
		t.Run(tc.primary+"/"+tc.zck, func(t *testing.T) {
			index := fmt.Sprintf(`<repomd><data type="primary"><location href="repodata/%s"/></data><data type="primary_zck"><location href="repodata/%s"/></data></repomd>`, tc.primary, tc.zck)
			if err := os.WriteFile(filepath.Join(dir, "repomd.xml"), []byte(index), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, refreshed, err := readRepoIndex(dir); err != nil || !refreshed.Equal(tc.want) {
				t.Fatalf("refresh %v, error %v", refreshed, err)
			}
		})
	}
}

// dnf leaves out a repository without its primary file. The updates of the
// other repositories must still be listed.
func TestOSUpdatesDamagedPrimaryKeepsOtherRepositories(t *testing.T) {
	for name, content := range map[string]*string{"missing": nil, "empty": new(string)} {
		t.Run(name, func(t *testing.T) {
			h := newDNFHost(t, loadOSUpdateCapture(t, "alma9"))
			h.standardRepos()
			dir := filepath.Join(h.cache, "extras-51010d403f6dc12e", "repodata")
			index := `<repomd><data type="primary"><location href="repodata/primary.gz"/></data></repomd>`
			if err := os.WriteFile(filepath.Join(dir, "repomd.xml"), []byte(index), 0o600); err != nil {
				t.Fatal(err)
			}
			if content != nil {
				if err := os.WriteFile(filepath.Join(dir, "primary.gz"), []byte(*content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if pending, _, incomplete := runOSUpdates(t, platform.OSAlma); pending == nil || incomplete {
				t.Fatalf("pending %+v, incomplete %v", pending, incomplete)
			}
		})
	}
}

func TestOSUpdatesMissingPrimaryRetriesWithoutTheRepository(t *testing.T) {
	for _, dnf5 := range []bool{false, true} {
		t.Run(fmt.Sprintf("dnf5=%t", dnf5), func(t *testing.T) {
			h := newDNFHost(t, osUpdateCapture{
				"repos":      "repo id   repo name\nupdates   Updates\nextras    Extras\n",
				"updateinfo": "EX-2026:1 Important/Sec. tool-2-1.x86_64\n",
				"advisory":   `[{"type":"security","severity":"Important","nevra":"tool-2-1.x86_64"}]`,
				"upgrades":   "csm updates tool 2-2 x86_64\n",
			})
			h.repo("updates", "7608c6d2bd2ece7d", true, time.Hour)
			repo := h.repo("extras", "51010d403f6dc12e", false, time.Hour)
			index := `<repomd><data type="primary"><location href="repodata/primary.gz"/></data><data type="primary_zck"><location href="repodata/primary.zck"/></data></repomd>`
			if err := os.WriteFile(filepath.Join(repo, "repodata", "repomd.xml"), []byte(index), 0o600); err != nil {
				t.Fatal(err)
			}
			runner := cmdExec.(*mockCmd)
			inner := runner.runContextStdout
			failure := failedCommand(t, "1")
			runner.runContextStdout = func(ctx context.Context, name string, args ...string) ([]byte, error) {
				if name == "dnf" && !slices.Contains(args, "repolist") && !slices.Contains(args, dnfAllowOmission) {
					if !slices.Contains(args, "--setopt=extras.skip_if_unavailable=false") {
						t.Fatalf("missing strict query for extras: %q", args)
					}
					return nil, failure
				}
				return inner(ctx, name, args...)
			}
			pending, gaps, err := dnfSecurityUpdates(t.Context(), h.cache, dnf5)
			want := []osUpdate{{"tool.x86_64", "2-2", "Important"}}
			if !errors.Is(err, errOmittedRepository) || len(gaps) != 1 || !strings.Contains(gaps[0], "left out") || !slices.Equal(pending, want) {
				t.Fatalf("pending %v, gaps %q, err %v", pending, gaps, err)
			}
		})
	}
}

// An advisory whose package no repository offers yet is still pending.
func TestOSUpdatesAdvisoryWithoutAnOffer(t *testing.T) {
	h := newDNFHost(t, osUpdateCapture{
		"repos":      "repo id     repo name\nbaseos      BaseOS\n",
		"updateinfo": "EX-2026:1 Low/Sec. tool-1:1.2-3.el9.x86_64\n",
	})
	h.repo("baseos", "a4ba83fa826b3b88", true, time.Hour)
	pending, _, _ := runOSUpdates(t, platform.OSAlma)
	if pending == nil || !strings.HasPrefix(pending.Details, "tool.x86_64 1:1.2-3.el9 (Low)\n") || pending.Severity != alert.Warning {
		t.Fatalf("pending %+v", pending)
	}
}

func TestOSUpdatesUnratedAdvisory(t *testing.T) {
	h := newDNFHost(t, osUpdateCapture{
		"repos":      "repo id     repo name\nbaseos      BaseOS\n",
		"updateinfo": "EX-2026:1 Unknown/Sec. tool-1.2-3.el9.x86_64\n",
		"upgrades":   "csm baseos tool 1.2-3.el9 x86_64\n",
	})
	h.repo("baseos", "a4ba83fa826b3b88", true, time.Hour)
	pending, unknown, _ := runOSUpdates(t, platform.OSAlma)
	if pending == nil || unknown != nil || pending.Severity != alert.Warning ||
		pending.Message != "1 installed package has a pending security update" ||
		!strings.HasPrefix(pending.Details, "tool.x86_64 1.2-3.el9\n") {
		t.Fatalf("pending %+v, unknown %+v", pending, unknown)
	}
}

// newAPTHost answers with captured apt output and a list refresh time.
func newAPTHost(t *testing.T, capture osUpdateCapture, refreshed time.Time, fail map[string]error) *[]string {
	t.Helper()
	stamp := t.TempDir()
	if err := os.Chtimes(stamp, refreshed, refreshed); err != nil {
		t.Fatal(err)
	}
	withMockOS(t, &mockOS{stat: func(name string) (os.FileInfo, error) {
		if !strings.HasPrefix(name, "/var/lib/apt/lists/") || !strings.HasSuffix(name, "InRelease") || refreshed.IsZero() {
			return nil, os.ErrNotExist
		}
		return os.Stat(stamp)
	}})
	commands := &[]string{}
	withMockCmd(t, &mockCmd{runContextStdout: func(_ context.Context, name string, args ...string) ([]byte, error) {
		*commands = append(*commands, name+" "+strings.Join(args, " "))
		section := "packages"
		if name == "apt-cache" {
			section = "sources"
			if args[len(args)-1] != "policy" {
				section = "policy"
			}
		}
		return []byte(capture[section]), fail[section]
	}})
	return commands
}

func TestOSUpdatesReadRealAPTOutput(t *testing.T) {
	for release, want := range map[string]struct {
		family  platform.OSFamily
		pending []string
		nginx   bool
	}{
		"ubuntu2004": {platform.OSUbuntu, []string{"libc6 2.31-0ubuntu9.18", "openssl 1.1.1f-1ubuntu2.24"}, true},
		"ubuntu2204": {platform.OSUbuntu, []string{"dpkg 1.21.1ubuntu2.7", "openssl 3.0.2-0ubuntu1.31", "perl-base 5.34.0-3ubuntu1.13"}, true},
		"ubuntu2404": {platform.OSUbuntu, []string{"dpkg 1.22.6ubuntu6.7", "openssl 3.0.13-0ubuntu3.18", "passwd 1:4.13+dfsg1-4ubuntu3.4", "perl-base 5.38.2-3.2ubuntu0.9"}, true},
		"ubuntu2604": {platform.OSUbuntu, []string{"openssl 3.5.5-1ubuntu3.8", "passwd 1:4.17.4-2ubuntu3.2", "perl-base 5.40.1-7ubuntu0.7", "tar 1.35+dfsg-4ubuntu0.5"}, true},
		"debian11":   {platform.OSDebian, []string{"openssl 1.1.1w-0+deb11u8"}, false},
		"debian12":   {platform.OSDebian, []string{"openssl 3.0.22-1~deb12u2"}, true},
		"debian13":   {platform.OSDebian, []string{"openssl 3.5.10-1~deb13u1"}, true},
	} {
		t.Run(release, func(t *testing.T) {
			commands := newAPTHost(t, loadOSUpdateCapture(t, release), time.Now(), nil)
			pending, unknown, incomplete := runOSUpdates(t, want.family)
			if pending == nil || incomplete {
				t.Fatalf("pending %+v, incomplete %v", pending, incomplete)
			}
			list, _, _ := strings.Cut(pending.Details, "\n\n")
			got := strings.Split(list, "\n")
			for _, line := range want.pending {
				if !slices.Contains(got, line) {
					t.Errorf("missing %q in %q", line, got)
				}
			}
			// The archives rate nothing, so CSM must not invent a severity.
			if pending.Severity != alert.Warning || strings.Contains(pending.Message, "severity") {
				t.Errorf("severity %v, message %q", pending.Severity, pending.Message)
			}
			if slices.ContainsFunc(got, func(line string) bool { return strings.HasPrefix(line, "nginx") }) {
				t.Errorf("third-party update reported as security: %q", got)
			}
			// On 20.04 apt has a plain update that the security archive lacks.
			if release == "ubuntu2004" && slices.ContainsFunc(got, func(line string) bool { return strings.HasPrefix(line, "apt ") }) {
				t.Errorf("bug fix reported as security: %q", got)
			}
			if want.nginx != (unknown != nil) || unknown != nil && !strings.Contains(unknown.Details, "nginx.org") {
				t.Errorf("unknown = %+v", unknown)
			}
			for _, command := range *commands {
				if strings.HasPrefix(command, "apt-cache") &&
					(!strings.Contains(command, "Dir::Cache::pkgcache=") || !strings.Contains(command, "Dir::Cache::srcpkgcache=")) {
					t.Errorf("command writes the package cache: %q", command)
				}
				if strings.Contains(command, "apt-get") {
					t.Errorf("command can take the package lock: %q", command)
				}
			}
		})
	}
}

const aptTestSources = `Package files:
 100 /var/lib/dpkg/status
     release a=now
 500 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages
     release v=24.04,o=Ubuntu,a=noble-updates,n=noble,l=Ubuntu,c=main,b=amd64
     origin archive.ubuntu.com
 500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages
     release v=24.04,o=Ubuntu,a=noble-security,n=noble,l=Ubuntu,c=main,b=amd64
     origin security.ubuntu.com
Pinned packages:
`

func TestOSUpdatesAPTVersionTable(t *testing.T) {
	const dpkg = "dpkg:\n  Installed: 1\n  Candidate: 1\n  Version table:\n *** 1 100\n        100 /var/lib/dpkg/status\n"
	for name, tc := range map[string]struct {
		policy  string
		pending string
	}{
		// The candidate is a later bug fix; the security release below it is
		// still missing from this host.
		"security release below the candidate": {`tool:
  Installed: 1.0
  Candidate: 1.2
  Version table:
     1.2 500 (phased 10%)
        500 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages
     1.1 500
        500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages
 *** 1.0 100
        100 /var/lib/dpkg/status
`, "tool 1.2"},
		"plain update": {`tool:
  Installed: 1.0
  Candidate: 1.2
  Version table:
     1.2 500
        500 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages
 *** 1.0 500
        500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages
        100 /var/lib/dpkg/status
`, ""},
		// apt will not install a version pinned away by the administrator.
		"security release pinned away": {`tool:
  Installed: 1.0
  Candidate: 1.0
  Version table:
     1.1 -1
         -1 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages
 *** 1.0 100
        100 /var/lib/dpkg/status
`, ""},
		"downgrade candidate": {`tool:
  Installed: 2.0
  Candidate: 1.0
  Version table:
 *** 2.0 100
        100 /var/lib/dpkg/status
     1.0 1001
       1001 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages
`, ""},
		"priority with one digit": {`tool:
  Installed: 1.0
  Candidate: 1.1
  Version table:
     1.1 1
          1 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages
 *** 1.0 100
        100 /var/lib/dpkg/status
`, "tool 1.1"},
	} {
		t.Run(name, func(t *testing.T) {
			newAPTHost(t, osUpdateCapture{"packages": "installed dpkg\ninstalled tool\nconfig-files gone\n", "sources": aptTestSources, "policy": dpkg + tc.policy}, time.Now(), nil)
			pending, unknown, incomplete := runOSUpdates(t, platform.OSUbuntu)
			if unknown != nil || incomplete {
				t.Fatalf("unknown %+v, incomplete %v", unknown, incomplete)
			}
			if tc.pending == "" {
				if pending != nil {
					t.Fatalf("pending = %+v", pending)
				}
				return
			}
			if pending == nil || !strings.HasPrefix(pending.Details, tc.pending+"\n") {
				t.Fatalf("pending = %+v, want %q", pending, tc.pending)
			}
		})
	}
}

func TestOSUpdatesAPTUnknown(t *testing.T) {
	noSecurity := strings.Split(aptTestSources, " 500 http://security")[0]
	for name, tc := range map[string]struct {
		change     func(osUpdateCapture)
		fail       map[string]error
		refreshed  time.Time
		want       string
		incomplete bool
	}{
		"no security repository": {change: func(c osUpdateCapture) { c["sources"] = noSecurity }, refreshed: time.Now(), want: "No security repository"},
		"stale lists":            {refreshed: time.Now().Add(-8 * 24 * time.Hour), want: "more than 7 days old"},
		"no lists":               {want: "never been downloaded"},
		"package query":          {fail: map[string]error{"packages": failedCommand(t, "2")}, refreshed: time.Now(), want: "exit status 2", incomplete: true},
		"sources query":          {fail: map[string]error{"sources": failedCommand(t, "100")}, refreshed: time.Now(), want: "exit status 100", incomplete: true},
		"policy timeout":         {fail: map[string]error{"policy": context.DeadlineExceeded}, refreshed: time.Now(), want: "deadline", incomplete: true},
		"empty package database": {change: func(c osUpdateCapture) { c["packages"] = "" }, refreshed: time.Now(), want: "dpkg", incomplete: true},
		"missing answer":         {change: func(c osUpdateCapture) { c["policy"] = "" }, refreshed: time.Now(), want: "apt-cache", incomplete: true},
	} {
		t.Run(name, func(t *testing.T) {
			capture := loadOSUpdateCapture(t, "ubuntu2404")
			capture["sources"] = aptTestSources
			capture["packages"] = "installed dpkg\n"
			capture["policy"] = "dpkg:\n  Installed: 1\n  Candidate: 1\n  Version table:\n *** 1 100\n        100 /var/lib/dpkg/status\n"
			if tc.change != nil {
				tc.change(capture)
			}
			newAPTHost(t, capture, tc.refreshed, tc.fail)
			pending, unknown, incomplete := runOSUpdates(t, platform.OSDebian)
			if pending != nil || unknown == nil || incomplete != tc.incomplete {
				t.Fatalf("pending %+v, unknown %+v, incomplete %v", pending, unknown, incomplete)
			}
			if !strings.Contains(unknown.Details, tc.want) {
				t.Errorf("details = %q, want %q", unknown.Details, tc.want)
			}
		})
	}
}

// A name starting with a dash would be read as an option.
func TestOSUpdatesAPTRejectsOptionNames(t *testing.T) {
	commands := newAPTHost(t, osUpdateCapture{"packages": "installed dpkg\ninstalled -oDir::Etc=/tmp\n", "sources": aptTestSources}, time.Now(), nil)
	_, unknown, incomplete := runOSUpdates(t, platform.OSDebian)
	if unknown == nil || !incomplete {
		t.Fatalf("unknown %+v, incomplete %v", unknown, incomplete)
	}
	for _, command := range *commands {
		if strings.Contains(command, "Dir::Etc") {
			t.Fatalf("command = %q", command)
		}
	}
}

func TestOSUpdatesSkipOtherSystemsAndCancelledScans(t *testing.T) {
	withMockCmd(t, &mockCmd{runContextStdout: func(context.Context, string, ...string) ([]byte, error) {
		return nil, context.Canceled
	}})
	ctx, collector := withIncompleteCheckCollector(context.Background())
	if got := checkOSUpdates(ctx, platform.Info{}); got != nil || !collector.wasSkipped("os_security_updates") {
		t.Errorf("unsupported system: %+v", got)
	}
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	if got := checkOSUpdates(ctx, platform.Info{OS: platform.OSDebian}); got != nil {
		t.Errorf("cancelled scan: %+v", got)
	}
}

// A failed query must not clear the updates an earlier run found, and a
// later complete run must clear both findings.
func TestOSUpdatesOwnBothFindings(t *testing.T) {
	names := latestPurgeCheckNamesForChecks([]namedCheck{{name: "os_security_updates"}})
	for _, name := range []string{"os_security_updates", "os_security_updates_unknown"} {
		if !slices.Contains(names, name) {
			t.Errorf("a completed run does not clear %s", name)
		}
	}
	if len(perRunFindingNames["os_security_updates"]) != 0 {
		t.Error("an incomplete run must keep the unknown finding")
	}
	if checkThrottleMin["os_security_updates"] < 60 {
		t.Error("the package queries run on every deep scan")
	}
}

// Another package on the list is not worth another alert; a worse rating is.
func TestOSUpdatesAlertAgainOnlyForAWorseRating(t *testing.T) {
	one := osUpdatesFinding([]osUpdate{{"a.noarch", "2", "Moderate"}})
	two := osUpdatesFinding([]osUpdate{{"a.noarch", "2", "Moderate"}, {"b.noarch", "2", "Low"}})
	worse := osUpdatesFinding([]osUpdate{{"a.noarch", "2", "Moderate"}, {"b.noarch", "2", "Critical"}})
	if one.Key() != two.Key() || one.Key() == worse.Key() {
		t.Fatalf("keys %q, %q, %q", one.Key(), two.Key(), worse.Key())
	}
}

func TestFedoraDNF5SecurityUpdates(t *testing.T) {
	// Captured fields from Fedora 44. DNF5 caches the zchunk variant of
	// updateinfo and writes its solver files inside each repo directory.
	h := newDNFHost(t, osUpdateCapture{
		"repos": "repo id               repo name\nupdates               Fedora 44 - aarch64 - Updates\n",
		"advisory": `[
          {"name":"FEDORA-2026-09fb7171e0","type":"security","severity":"Important","nevra":"dnf5-plugins-5.4.10.0-1.fc44.aarch64","buildtime":1797470667}
        ]`,
		"upgrades": "csm updates dnf5-plugins 5.4.10.0-1.fc44 aarch64\ncsm updates curl 8.18.0-17.fc44 aarch64\n",
	})
	repo := h.repo("updates", "7608c6d2bd2ece7d", false, time.Hour)
	// A top-level solver file belongs to DNF4. DNF5 should only see
	// downloaded metadata from the system cache.
	if err := os.WriteFile(filepath.Join(h.cache, "updates.solv"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	index := `<repomd><data type="updateinfo"><location href="repodata/a.xml.zst"/></data><data type="updateinfo_zck"><location href="repodata/b.xml.zck"/></data></repomd>`
	for file, content := range map[string]string{"repomd.xml": index, "b.xml.zck": "cached"} {
		if err := os.WriteFile(filepath.Join(repo, "repodata", file), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	runner := cmdExec.(*mockCmd)
	inner := runner.runContextStdout
	runner.runContextStdout = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "dnf" {
			var cache string
			for _, arg := range args {
				if value, ok := strings.CutPrefix(arg, "--setopt=cachedir="); ok {
					cache = value
				}
			}
			if cache == "" || cache == h.cache || !slices.Contains(args, "-C") || !slices.Contains(args, "--setopt=system_cachedir="+cache) || !slices.Contains(args, "--setopt=persistdir="+cache) {
				t.Errorf("DNF5 must use a private cache and offline mode: %v", args)
			}
			if slices.Contains(args, "advisory") {
				if _, err := os.Lstat(filepath.Join(cache, "updates.solv")); !os.IsNotExist(err) {
					t.Errorf("DNF5 shares a system solver file: %v", err)
				}
				dest := filepath.Join(cache, filepath.Base(repo))
				if st, err := os.Lstat(dest); err != nil || !st.IsDir() {
					t.Fatal("solver directory is not private")
				}
				if target, err := os.Readlink(filepath.Join(dest, "repodata")); err != nil || target != filepath.Join(repo, "repodata") || !slices.Contains(args, "--json") {
					t.Fatalf("metadata or JSON option missing: %q, %v", target, args)
				}
			}
			if slices.Contains(args, "repoquery") && !strings.HasSuffix(args[len(args)-1], `\n`) {
				t.Error("missing DNF5 row separator")
			}
		}
		return inner(ctx, name, args...)
	}
	pending, gaps, err := dnfSecurityUpdates(context.Background(), h.cache, true)
	want := []osUpdate{{"dnf5-plugins.aarch64", "5.4.10.0-1.fc44", "Important"}}
	if err != nil || len(gaps) != 0 || !slices.Equal(pending, want) {
		t.Fatalf("updates %v, gaps %v, err %v", pending, gaps, err)
	}
	for _, bad := range []string{"", "null", "[{}]", `[{"type":"security","nevra":"bad"}]`} {
		if _, _, err := advisoryVersions([]string{bad}, true); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
