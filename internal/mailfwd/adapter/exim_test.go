package adapter

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/mailfwd/policy"
	"github.com/pidginhost/csm/internal/platform"
)

func TestBuildEximConfArgv(t *testing.T) {
	name, args := buildEximConfArgv("/usr/bin/systemd-run")
	if name != "/usr/bin/systemd-run" {
		t.Fatalf("name = %q, want /usr/bin/systemd-run", name)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{"--quiet", "--collect", "--wait", "--property=RuntimeMaxSec=120s"} {
		if !strings.Contains(joined, want) {
			t.Errorf("args missing %s: %v", want, args)
		}
	}
	if strings.Contains(joined, "--scope") {
		t.Errorf("args must not use --scope because it inherits csm.service's sandbox: %v", args)
	}
	if len(args) == 0 || args[len(args)-1] != buildEximConfScript {
		t.Errorf("argv must end with %q, got %v", buildEximConfScript, args)
	}

	// Without systemd-run (non-systemd host), invoke buildeximconf directly.
	name, args = buildEximConfArgv("")
	if name != buildEximConfScript {
		t.Errorf("name = %q, want %q", name, buildEximConfScript)
	}
	if args != nil {
		t.Errorf("direct invocation must preserve the bare script with nil args, got %v", args)
	}
}

func TestRunBuildEximConfCommandFallsBackWhenSystemdBusUnavailable(t *testing.T) {
	var calls []string
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(append([]string{name}, args...), " "))
		switch name {
		case "/usr/bin/systemd-run":
			return []byte("System has not been booted with systemd as init system (PID 1). Can't operate.\nFailed to connect to bus: Host is down"), errors.New("exit status 1")
		case buildEximConfScript:
			return nil, nil
		default:
			t.Fatalf("unexpected command %q", name)
			return nil, nil
		}
	}

	if err := runBuildEximConfCommand(context.Background(), "/usr/bin/systemd-run", run); err != nil {
		t.Fatalf("runBuildEximConfCommand returned error: %v", err)
	}
	if len(calls) != 2 {
		t.Fatalf("calls = %v, want systemd-run then direct buildeximconf", calls)
	}
	if !strings.HasPrefix(calls[0], "/usr/bin/systemd-run ") {
		t.Fatalf("first call = %q, want systemd-run", calls[0])
	}
	if calls[1] != buildEximConfScript {
		t.Fatalf("second call = %q, want %q", calls[1], buildEximConfScript)
	}
}

func TestRunBuildEximConfCommandDoesNotFallbackWhenTransientServiceFails(t *testing.T) {
	var calls []string
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, strings.Join(append([]string{name}, args...), " "))
		if name != "/usr/bin/systemd-run" {
			t.Fatalf("unexpected fallback to %q", name)
		}
		if strings.HasSuffix(calls[len(calls)-1], "/bin/true") {
			return nil, nil
		}
		return []byte("Failed to connect to bus: buildeximconf dependency unavailable"), errors.New("exit status 1")
	}

	err := runBuildEximConfCommand(context.Background(), "/usr/bin/systemd-run", run)
	if err == nil {
		t.Fatal("expected transient service failure to be returned")
	}
	if len(calls) != 2 {
		t.Fatalf("calls = %v, want an availability probe and one buildeximconf invocation", calls)
	}
}

func bothSignals() policy.Config {
	return policy.Config{
		Enabled: true,
		HoldSignals: policy.HoldSignals{
			BounceBackscatter: true,
			BadSenderIP:       true,
		},
	}
}

// testAdapter returns an adapter writing under a temp dir with fake side effects.
func testAdapter(t *testing.T) (*EximAdapter, *fakeState) {
	t.Helper()
	dir := t.TempDir()
	fs := &fakeState{}
	a := &EximAdapter{
		localConf:     filepath.Join(dir, "exim.conf.local"),
		stateRoot:     dir,
		badIPsPath:    filepath.Join(dir, "forward_guard", "bad_ips"),
		quarantineDir: filepath.Join(dir, "forward_quarantine", "held"),
		rebuild:       fs.rebuild,
		chown:         func(p, u string) error { fs.chownUser = u; fs.chownPath = p; return nil },
		mkdirAll:      os.MkdirAll,
	}
	return a, fs
}

type fakeState struct {
	rebuilds    int
	rebuildErr  error
	rebuildErrs []error
	chownUser   string
	chownPath   string
}

func (fs *fakeState) rebuild() error {
	fs.rebuilds++
	if len(fs.rebuildErrs) > 0 {
		err := fs.rebuildErrs[0]
		fs.rebuildErrs = fs.rebuildErrs[1:]
		return err
	}
	return fs.rebuildErr
}

func TestRenderRouterBothSignals(t *testing.T) {
	a, _ := testAdapter(t)
	router, err := a.renderRouter(bothSignals().HoldSignals)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"csm_forward_guard:",
		"driver = accept",
		"domains = ! +local_domains",
		"def:parent_local_part",
		"{eq{$sender_address}{}}",             // null-sender clause
		"lsearch{" + a.badIPsPath + "}{1}{0}", // bad-IP clause uses the configured path
		"transport = csm_forward_hold",
	} {
		if !strings.Contains(router, want) {
			t.Errorf("router missing %q\n%s", want, router)
		}
	}
}

func TestRenderRouterOnlyBounceOmitsBadIPClause(t *testing.T) {
	a, _ := testAdapter(t)
	router, err := a.renderRouter(policy.HoldSignals{BounceBackscatter: true})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(router, "lsearch") {
		t.Errorf("bad-IP clause present when only bounce enabled:\n%s", router)
	}
	if !strings.Contains(router, "{eq{$sender_address}{}}") {
		t.Errorf("null-sender clause missing:\n%s", router)
	}
}

func TestRenderRouterNoEnforceableSignalErrors(t *testing.T) {
	a, _ := testAdapter(t)
	if _, err := a.renderRouter(policy.HoldSignals{Malware: true, AuthFail: true}); err == nil {
		t.Fatal("expected error: no routing-time-enforceable signal")
	}
}

func TestRenderRouterSpamFlaggedHoldsTaggedForwards(t *testing.T) {
	a, _ := testAdapter(t)
	router, err := a.renderRouter(policy.HoldSignals{SpamFlagged: true})
	if err != nil {
		t.Fatal(err)
	}
	want := "  condition = ${if and{ {def:parent_local_part} {or{ {match{$h_x-spam-status:}{\\N(?im)^Yes[[:blank:]]*(,|$)\\N}} } } }{yes}{no}}\n"
	if !strings.Contains(router, want) {
		t.Errorf("router missing spam-only condition %q\n%s", want, router)
	}
}

// Exim joins repeated $h_ fields with newlines, trimming each field's outer
// whitespace. Test the pattern from both rendered contexts, including the
// transport's config-string quoting, rather than a second copy of it.
func TestSpamFlaggedMatchesVerdictInAnyHeader(t *testing.T) {
	a, _ := testAdapter(t)
	sig := policy.HoldSignals{SpamFlagged: true}
	router, err := a.renderRouter(sig)
	if err != nil {
		t.Fatal(err)
	}
	transport := a.renderTransport(sig)
	_, quoted, ok := strings.Cut(transport, "  headers_add = ")
	if !ok {
		t.Fatal("transport has no headers_add")
	}
	quoted, _, _ = strings.Cut(quoted, "\n")
	headers, err := strconv.Unquote(quoted)
	if err != nil {
		t.Fatalf("transport header quoting: %v", err)
	}
	for name, rendered := range map[string]string{"router": router, "transport": headers} {
		t.Run(name, func(t *testing.T) {
			_, rest, ok := strings.Cut(rendered, "match{$h_x-spam-status:}{")
			if !ok {
				t.Fatal("missing spam header match")
			}
			pattern, _, ok := strings.Cut(rest, "}")
			if !ok {
				t.Fatal("unterminated spam header pattern")
			}
			pattern = strings.TrimSuffix(strings.TrimPrefix(pattern, `\N`), `\N`)
			re, err := regexp.Compile(pattern)
			if err != nil {
				t.Fatal(err)
			}
			for _, tc := range []struct {
				name, value string
				want        bool
			}{
				{"absent", "", false},
				{"not spam", "No, score=0", false},
				{"tagged", "Yes, score=8", true},
				{"bare verdict", "Yes", true},
				{"mixed case", "yEs, score=8", true},
				{"later tagged header", "No, score=0\nYes, score=8", true},
				{"earlier tagged header", "Yes, score=8\nNo, score=0", true},
				{"folded score", "Yes,\n score=8", true},
				{"space before comma", "Yes \t, score=8", true},
				{"prefix only", "Yesterday", false},
				{"not a verdict", "Yes indeed", false},
				{"embedded word", "No, test=Yes", false},
				{"continuation text", "No,\n Yes, score=8", false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					if got := re.MatchString(tc.value); got != tc.want {
						t.Errorf("spam verdict in %q = %t, want %t", tc.value, got, tc.want)
					}
				})
			}
		})
	}
}

func TestRenderTransportReasonsNameOnlyEnabledSignals(t *testing.T) {
	a, _ := testAdapter(t)
	tr := a.renderTransport(policy.HoldSignals{BounceBackscatter: true, SpamFlagged: true})
	want := `X-CSM-Reasons: ${if eq{$sender_address}{}{bounce_backscatter,}}${if match{$h_x-spam-status:}{\\N(?im)^Yes[[:blank:]]*(,|$)\\N}{spam_flagged,}}"`
	if !strings.Contains(tr, want) {
		t.Errorf("transport reasons = want %q\n%s", want, tr)
	}
	if strings.Contains(tr, "bad_sender_ip") {
		t.Errorf("disabled bad_sender_ip named in reasons:\n%s", tr)
	}
}

func TestRenderTransportMatchesQuarantineContract(t *testing.T) {
	a, _ := testAdapter(t)
	tr := a.renderTransport(bothSignals().HoldSignals)
	for _, want := range []string{
		"csm_forward_hold:",
		"driver = appendfile",
		"directory = " + a.quarantineDir,
		"maildir_format",
		"user = mailnull", // NOT root (never_users)
		"X-CSM-Forwarder: $parent_local_part@$parent_domain",
		"X-CSM-Recipient: $local_part@$domain",
		"X-CSM-Sender: $sender_address",
		"X-CSM-Reasons: ${if eq{$sender_address}{}{bounce_backscatter,}}${if eq{${lookup{$sender_host_address}lsearch{" + a.badIPsPath + "}{1}{0}}}{1}{bad_sender_ip,}}\"",
	} {
		if !strings.Contains(tr, want) {
			t.Errorf("transport missing %q\n%s", want, tr)
		}
	}
}

func TestApplyInjectsIntoSkeletonAndSideEffects(t *testing.T) {
	a, fs := testAdapter(t)
	if err := a.Apply(bothSignals(), []string{"198.51.100.7", "203.0.113.9"}); err != nil {
		t.Fatal(err)
	}
	conf, _ := os.ReadFile(a.localConf)
	s := string(conf)

	// Router under @ROUTERSTART@, transport under @TRANSPORTSTART@.
	// cPanel orders @ROUTEREND@ before @ROUTERSTART@ in the skeleton; content
	// injected after @ROUTERSTART@ is what lands in the routers section.
	rIdx := strings.Index(s, "@ROUTERSTART@")
	routerIdx := strings.Index(s, routerBegin)
	if rIdx < 0 || routerIdx <= rIdx {
		t.Errorf("router block not placed after @ROUTERSTART@")
	}
	tIdx := strings.Index(s, "@TRANSPORTSTART@")
	if tIdx < 0 || strings.Index(s, transportBegin) <= tIdx {
		t.Errorf("transport block not placed after @TRANSPORTSTART@")
	}

	// bad_ips written in lsearch format.
	bad, _ := os.ReadFile(a.badIPsPath)
	if !strings.Contains(string(bad), "198.51.100.7: 1") || !strings.Contains(string(bad), "203.0.113.9: 1") {
		t.Errorf("bad_ips contents = %q", bad)
	}
	// quarantine chowned to mailnull; rebuild ran.
	if fs.chownUser != "mailnull" {
		t.Errorf("chown user = %q, want mailnull", fs.chownUser)
	}
	if fs.rebuilds != 1 {
		t.Errorf("rebuilds = %d, want 1", fs.rebuilds)
	}
}

// exim appends held copies as the transport user and reads the bad-IP lookup
// as its own non-root user, so a root-only directory anywhere above either
// path makes every hold defer with "Permission denied".
func TestApplyMakesGuardPathsReachableByNonRootExim(t *testing.T) {
	for _, version := range []int{239, 255} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			testApplyMakesGuardPathsReachable(t, version)
		})
	}
}

func testApplyMakesGuardPathsReachable(t *testing.T, systemdVersion int) {
	a, _ := testAdapter(t)
	parent := filepath.Dir(a.quarantineDir)
	private := filepath.Join(a.stateRoot, "state")
	for _, dir := range []string{parent, private, filepath.Dir(a.badIPsPath)} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, dir := range []string{a.stateRoot, parent} {
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}

	for range 2 {
		// 239 preserves the legacy directory mode; 255 reapplies the unit's
		// 0711 on each start. Apply runs out of the daemon sandbox in both.
		if systemdVersion == 255 {
			if err := os.Chmod(a.stateRoot, 0711); err != nil {
				t.Fatal(err)
			}
		}
		if err := a.Apply(bothSignals(), nil); err != nil {
			t.Fatal(err)
		}
	}

	for dir, want := range map[string]os.FileMode{
		a.stateRoot:     0711,
		parent:          0711,
		a.quarantineDir: 0700, // owned by the transport user; stays private
		private:         0700,
	} {
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s mode = %#o, want %#o", dir, got, want)
		}
	}
	info, err := os.Stat(filepath.Dir(a.badIPsPath))
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got&0011 != 0011 {
		t.Errorf("bad-IP lookup dir mode = %#o, want group and other search bits", got)
	}
}

func TestApplyNeverNarrowsGuardPathModes(t *testing.T) {
	a, _ := testAdapter(t)
	if err := os.Chmod(a.stateRoot, 0755); err != nil {
		t.Fatal(err)
	}

	if err := a.Apply(bothSignals(), nil); err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(a.stateRoot)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0755 {
		t.Errorf("state root mode = %#o, want 0755 left as is", got)
	}
}

func TestGuardLookupDirectoryPermissions(t *testing.T) {
	for _, refresh := range []bool{false, true} {
		for _, existing := range []bool{false, true} {
			t.Run(fmt.Sprintf("refresh=%t/existing=%t", refresh, existing), func(t *testing.T) {
				a, _ := testAdapter(t)
				if err := os.Chmod(a.stateRoot, 0700); err != nil {
					t.Fatal(err)
				}
				dir := filepath.Dir(a.badIPsPath)
				if existing {
					if err := os.MkdirAll(dir, 0700); err != nil {
						t.Fatal(err)
					}
				}
				if refresh {
					// Apply or systemd already prepared the shared parent; lookup
					// refresh has no reason to change its mode or the quarantine.
					if err := os.Chmod(a.stateRoot, 0711); err != nil {
						t.Fatal(err)
					}
				}
				// Model a daemon/service with umask 0077 without changing the
				// process-wide umask while other tests may be running.
				a.mkdirAll = func(path string, mode os.FileMode) error {
					return os.MkdirAll(path, mode&0700)
				}
				var err error
				if refresh {
					err = a.RefreshBadIPs([]string{"192.0.2.1"})
				} else {
					err = a.Apply(bothSignals(), []string{"192.0.2.1"})
				}
				if err != nil {
					t.Fatal(err)
				}
				assertMode(t, dir, 0711)
				assertMode(t, a.badIPsPath, 0644)
				assertMode(t, a.stateRoot, 0711)
			})
		}
	}
	// Default umask must not grant directory listings either.
	a, _ := testAdapter(t)
	if err := a.Apply(bothSignals(), nil); err != nil {
		t.Fatal(err)
	}
	assertMode(t, filepath.Dir(a.badIPsPath), 0711)
}

func TestMakeSearchableRejectsSymlinkAncestors(t *testing.T) {
	for _, nested := range []bool{false, true} {
		t.Run(fmt.Sprintf("nested=%t", nested), func(t *testing.T) {
			root := t.TempDir()
			private := filepath.Join(root, "state")
			if err := os.MkdirAll(filepath.Join(private, "child"), 0700); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(root, "forward_guard")
			if err := os.Symlink(private, link); err != nil {
				t.Fatal(err)
			}
			dir := link
			if nested {
				dir = filepath.Join(link, "child")
			}
			if err := makeSearchable(root, dir); err == nil {
				t.Fatal("expected symlink rejection")
			}
			assertMode(t, private, 0700)
			assertMode(t, filepath.Join(private, "child"), 0700)
		})
	}
}

func TestMakeSearchablePreservesSpecialModes(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700|os.ModeSticky); err != nil {
		t.Fatal(err)
	}
	if err := makeSearchable(root, root); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(root)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode() & (os.ModePerm | os.ModeSticky); got != 0711|os.ModeSticky {
		t.Fatalf("directory mode = %v, want searchable with sticky bit preserved", got)
	}
}

func assertMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Errorf("%s mode = %#o, want %#o", path, got, want)
	}
}

func TestMakeSearchableRefusesDirOutsideRootWithoutChanges(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	outside := filepath.Join(base, "outside", "dir")
	for _, dir := range []string{root, outside} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}

	if err := makeSearchable(root, outside); err == nil {
		t.Fatal("expected error for a directory outside the root")
	}
	for _, dir := range []string{base, filepath.Dir(outside), outside} {
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0700 {
			t.Errorf("%s mode = %#o, want 0700 untouched", dir, got)
		}
	}
}

func TestApplyRejectsDisabledAndDryRunPolicies(t *testing.T) {
	cases := []struct {
		name string
		cfg  policy.Config
	}{
		{
			name: "disabled",
			cfg: policy.Config{
				Enabled: false,
				HoldSignals: policy.HoldSignals{
					BounceBackscatter: true,
					BadSenderIP:       true,
				},
			},
		},
		{
			name: "dry_run",
			cfg: policy.Config{
				Enabled: true,
				DryRun:  true,
				HoldSignals: policy.HoldSignals{
					BounceBackscatter: true,
					BadSenderIP:       true,
				},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, fs := testAdapter(t)
			if err := a.Apply(tc.cfg, []string{"198.51.100.7"}); err == nil {
				t.Fatal("expected Apply to reject non-enforcing policy")
			}
			if fs.rebuilds != 0 {
				t.Fatalf("rebuilds = %d, want 0", fs.rebuilds)
			}
			if _, err := os.Stat(a.localConf); !os.IsNotExist(err) {
				t.Fatalf("local conf was written for rejected policy: %v", err)
			}
			if _, err := os.Stat(a.badIPsPath); !os.IsNotExist(err) {
				t.Fatalf("bad IP lookup was written for rejected policy: %v", err)
			}
		})
	}
}

func TestApplyFailsBeforeSideEffectsWhenCPanelMarkersMissing(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{
			name:    "router_marker_missing",
			content: strings.Replace(platform.EximLocalSkeleton, "@ROUTERSTART@\n", "", 1),
		},
		{
			name:    "transport_marker_missing",
			content: strings.Replace(platform.EximLocalSkeleton, "@TRANSPORTSTART@\n", "", 1),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, fs := testAdapter(t)
			if err := os.WriteFile(a.localConf, []byte(tc.content), 0644); err != nil {
				t.Fatal(err)
			}
			if err := a.Apply(bothSignals(), []string{"198.51.100.7"}); err == nil {
				t.Fatal("expected Apply to reject exim.conf.local without required cPanel marker")
			}
			got, err := os.ReadFile(a.localConf)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.content {
				t.Fatalf("local conf changed despite marker error:\n%s", got)
			}
			if fs.rebuilds != 0 {
				t.Fatalf("rebuilds = %d, want 0", fs.rebuilds)
			}
			if _, err := os.Stat(a.badIPsPath); !os.IsNotExist(err) {
				t.Fatalf("bad IP lookup was written despite marker error: %v", err)
			}
		})
	}
}

func TestApplyIsIdempotent(t *testing.T) {
	a, _ := testAdapter(t)
	if err := a.Apply(bothSignals(), []string{"198.51.100.7"}); err != nil {
		t.Fatal(err)
	}
	first, _ := os.ReadFile(a.localConf)
	if err := a.Apply(bothSignals(), []string{"198.51.100.7"}); err != nil {
		t.Fatal(err)
	}
	second, _ := os.ReadFile(a.localConf)
	if string(first) != string(second) {
		t.Errorf("re-apply changed the file (not idempotent)\nfirst:\n%s\nsecond:\n%s", first, second)
	}
	if strings.Count(string(second), routerBegin) != 1 {
		t.Errorf("router block duplicated: %d copies", strings.Count(string(second), routerBegin))
	}
}

func TestApplyRemovesDuplicateManagedBlocksOnReapply(t *testing.T) {
	a, _ := testAdapter(t)
	router, err := a.renderRouter(bothSignals().HoldSignals)
	if err != nil {
		t.Fatal(err)
	}
	transport := a.renderTransport(bothSignals().HoldSignals)
	existing := strings.Replace(platform.EximLocalSkeleton, "@ROUTERSTART@\n", "@ROUTERSTART@\n"+router+"\n"+router+"\n", 1)
	existing = strings.Replace(existing, "@TRANSPORTSTART@\n", "@TRANSPORTSTART@\n"+transport+"\n"+transport+"\n", 1)
	if err = os.WriteFile(a.localConf, []byte(existing), 0644); err != nil {
		t.Fatal(err)
	}

	if err = a.Apply(bothSignals(), []string{"198.51.100.7"}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(a.localConf)
	if err != nil {
		t.Fatal(err)
	}
	s := string(got)
	if strings.Count(s, routerBegin) != 1 {
		t.Fatalf("router block count = %d, want 1\n%s", strings.Count(s, routerBegin), s)
	}
	if strings.Count(s, transportBegin) != 1 {
		t.Fatalf("transport block count = %d, want 1\n%s", strings.Count(s, transportBegin), s)
	}
}

func TestApplyPreservesExistingLocalConfContent(t *testing.T) {
	a, _ := testAdapter(t)
	// Pre-existing exim.conf.local with an operator's own ACL content.
	existing := strings.Replace(platform.EximLocalSkeleton, "@BEGINACL@\n", "@BEGINACL@\nwarn message = operator rule\n", 1)
	if err := os.WriteFile(a.localConf, []byte(existing), 0644); err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(bothSignals(), nil); err != nil {
		t.Fatal(err)
	}
	s, _ := os.ReadFile(a.localConf)
	if !strings.Contains(string(s), "warn message = operator rule") {
		t.Error("operator's existing ACL content was lost")
	}
	if !strings.Contains(string(s), routerBegin) {
		t.Error("router block not added")
	}
}

func TestApplyRollsBackOnRebuildFailure(t *testing.T) {
	a, fs := testAdapter(t)
	prior := strings.Replace(platform.EximLocalSkeleton, "@CONFIG@\n", "@CONFIG@\n# operator marker\n", 1)
	if err := os.WriteFile(a.localConf, []byte(prior), 0644); err != nil {
		t.Fatal(err)
	}
	fs.rebuildErrs = []error{errors.New("buildeximconf boom"), nil}

	if err := a.Apply(bothSignals(), nil); err == nil {
		t.Fatal("expected apply error on rebuild failure")
	}
	// exim.conf.local restored to the prior content (no half-installed router).
	s, _ := os.ReadFile(a.localConf)
	if strings.Contains(string(s), routerBegin) {
		t.Errorf("router block left behind after rollback:\n%s", s)
	}
	if !strings.Contains(string(s), "# operator marker") {
		t.Errorf("prior content not restored:\n%s", s)
	}
	if fs.rebuilds != 2 {
		t.Errorf("rebuilds = %d, want 2 (failed apply + rollback rebuild)", fs.rebuilds)
	}
}

func TestApplyReportsRollbackRebuildFailure(t *testing.T) {
	a, fs := testAdapter(t)
	prior := strings.Replace(platform.EximLocalSkeleton, "@CONFIG@\n", "@CONFIG@\n# operator marker\n", 1)
	if err := os.WriteFile(a.localConf, []byte(prior), 0644); err != nil {
		t.Fatal(err)
	}
	fs.rebuildErrs = []error{errors.New("new config failed"), errors.New("rollback failed")}

	err := a.Apply(bothSignals(), nil)
	if err == nil {
		t.Fatal("expected apply error")
	}
	if !strings.Contains(err.Error(), "rollback failed") {
		t.Fatalf("error did not report rollback failure: %v", err)
	}
	s, readErr := os.ReadFile(a.localConf)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(s) != prior {
		t.Fatalf("prior content not restored before failed rollback rebuild:\n%s", s)
	}
	if fs.rebuilds != 2 {
		t.Errorf("rebuilds = %d, want 2", fs.rebuilds)
	}
}

func TestRemoveStripsBlocksAndRebuilds(t *testing.T) {
	a, fs := testAdapter(t)
	if err := a.Apply(bothSignals(), nil); err != nil {
		t.Fatal(err)
	}
	if err := a.Remove(); err != nil {
		t.Fatal(err)
	}
	s, _ := os.ReadFile(a.localConf)
	if strings.Contains(string(s), routerBegin) || strings.Contains(string(s), transportBegin) {
		t.Errorf("managed blocks remain after Remove:\n%s", s)
	}
	// Markers must remain intact for cPanel.
	if !strings.Contains(string(s), "@ROUTERSTART@") || !strings.Contains(string(s), "@TRANSPORTSTART@") {
		t.Errorf("cPanel markers damaged by Remove:\n%s", s)
	}
	if fs.rebuilds != 2 { // one for Apply, one for Remove
		t.Errorf("rebuilds = %d, want 2", fs.rebuilds)
	}
}

func TestRemoveStripsDuplicateManagedBlocks(t *testing.T) {
	a, _ := testAdapter(t)
	router, err := a.renderRouter(bothSignals().HoldSignals)
	if err != nil {
		t.Fatal(err)
	}
	transport := a.renderTransport(bothSignals().HoldSignals)
	existing := strings.Replace(platform.EximLocalSkeleton, "@ROUTERSTART@\n", "@ROUTERSTART@\n"+router+"\n"+router+"\n", 1)
	existing = strings.Replace(existing, "@TRANSPORTSTART@\n", "@TRANSPORTSTART@\n"+transport+"\n"+transport+"\n", 1)
	if err = os.WriteFile(a.localConf, []byte(existing), 0644); err != nil {
		t.Fatal(err)
	}

	if err = a.Remove(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(a.localConf)
	if err != nil {
		t.Fatal(err)
	}
	s := string(got)
	if strings.Contains(s, routerBegin) || strings.Contains(s, transportBegin) {
		t.Fatalf("managed blocks remain after Remove:\n%s", s)
	}
	if !strings.Contains(s, "@ROUTERSTART@") || !strings.Contains(s, "@TRANSPORTSTART@") {
		t.Fatalf("cPanel markers damaged by Remove:\n%s", s)
	}
}

func TestRemoveRollsBackOnRebuildFailure(t *testing.T) {
	a, fs := testAdapter(t)
	if err := a.Apply(bothSignals(), nil); err != nil {
		t.Fatal(err)
	}
	installed, err := os.ReadFile(a.localConf)
	if err != nil {
		t.Fatal(err)
	}
	fs.rebuildErrs = []error{errors.New("remove config failed"), nil}

	if err = a.Remove(); err == nil {
		t.Fatal("expected remove error on rebuild failure")
	}
	after, err := os.ReadFile(a.localConf)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(installed) {
		t.Fatalf("installed config not restored after failed remove:\n%s", after)
	}
	if fs.rebuilds != 3 {
		t.Errorf("rebuilds = %d, want 3 (apply + failed remove + rollback rebuild)", fs.rebuilds)
	}
}

func TestStatusReflectsInstalled(t *testing.T) {
	a, _ := testAdapter(t)
	if st, _ := a.Status(); st.Installed {
		t.Error("status installed before apply")
	}
	if err := a.Apply(bothSignals(), nil); err != nil {
		t.Fatal(err)
	}
	if st, _ := a.Status(); !st.Installed {
		t.Error("status not installed after apply")
	}
	if err := a.Remove(); err != nil {
		t.Fatal(err)
	}
	if st, _ := a.Status(); st.Installed {
		t.Error("status installed after remove")
	}
}

func TestStatusErrorsOnPartialInstall(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{
			name:    "router_only",
			content: strings.Replace(platform.EximLocalSkeleton, "@ROUTERSTART@\n", "@ROUTERSTART@\n"+routerBegin+"\n"+routerEnd+"\n", 1),
		},
		{
			name:    "transport_only",
			content: strings.Replace(platform.EximLocalSkeleton, "@TRANSPORTSTART@\n", "@TRANSPORTSTART@\n"+transportBegin+"\n"+transportEnd+"\n", 1),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, _ := testAdapter(t)
			if err := os.WriteFile(a.localConf, []byte(tc.content), 0644); err != nil {
				t.Fatal(err)
			}
			if _, err := a.Status(); err == nil {
				t.Fatal("expected Status error for partial install")
			}
		})
	}
}

func TestRefreshBadIPsOnlyRewritesLookup(t *testing.T) {
	a, fs := testAdapter(t)
	existing := strings.Replace(platform.EximLocalSkeleton, "@CONFIG@\n", "@CONFIG@\n# operator setting\n", 1)
	if err := os.WriteFile(a.localConf, []byte(existing), 0644); err != nil {
		t.Fatal(err)
	}

	if err := a.RefreshBadIPs([]string{"198.51.100.7", "203.0.113.9"}); err != nil {
		t.Fatal(err)
	}

	conf, err := os.ReadFile(a.localConf)
	if err != nil {
		t.Fatal(err)
	}
	if string(conf) != existing {
		t.Fatalf("RefreshBadIPs changed exim.conf.local:\n%s", conf)
	}
	if fs.rebuilds != 0 {
		t.Fatalf("RefreshBadIPs ran buildeximconf %d time(s), want 0", fs.rebuilds)
	}
	if fs.chownPath != "" || fs.chownUser != "" {
		t.Fatalf("RefreshBadIPs touched quarantine ownership path=%q user=%q", fs.chownPath, fs.chownUser)
	}
	bad, err := os.ReadFile(a.badIPsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(bad), "198.51.100.7: 1") || !strings.Contains(string(bad), "203.0.113.9: 1") {
		t.Fatalf("bad_ips contents = %q", bad)
	}
}

// Exim looks senders up by $sender_host_address: IPv6 compressed and in lower
// case. An lsearch key ends at a colon unless it is quoted.
func TestBadIPLookupHoldsIPv6(t *testing.T) {
	a, _ := testAdapter(t)
	if err := a.RefreshBadIPs([]string{" 192.0.2.9 ", "2001:DB8:0:0::9", "::ffff:192.0.2.10", "", "2001:db8::1%eth0", "not an address", "192.0.2.0/24"}); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(a.badIPsPath)
	if want := "192.0.2.9: 1\n\"2001:db8::9\": 1\n192.0.2.10: 1\n"; err != nil || string(got) != want {
		t.Fatalf("bad_ips = %q, error=%v; want %q", got, err, want)
	}
}

func TestReadLocalConfErrorsAreNotTreatedAsMissing(t *testing.T) {
	a, _ := testAdapter(t)
	if err := os.RemoveAll(a.localConf); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(a.localConf, 0700); err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(bothSignals(), nil); err == nil {
		t.Fatal("expected Apply to return read error")
	}
	if err := a.Remove(); err == nil {
		t.Fatal("expected Remove to return read error")
	}
	if _, err := a.Status(); err == nil {
		t.Fatal("expected Status to return read error")
	}
}
