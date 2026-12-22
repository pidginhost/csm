package checks

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/platform"
	"github.com/pidginhost/csm/internal/state"
)

// unreadableDirOS fails reads of one directory the way the kernel does,
// while its Glob hides the failure as filepath.Glob does. It serves an
// empty process table.
type unreadableDirOS struct {
	OS
	dir string
}

func (o unreadableDirOS) ReadDir(name string) ([]os.DirEntry, error) {
	if filepath.Clean(name) == o.dir {
		return nil, &os.PathError{Op: "open", Path: name, Err: syscall.EACCES}
	}
	return o.OS.ReadDir(name)
}

func (o unreadableDirOS) Glob(pattern string) ([]string, error) {
	if strings.HasPrefix(pattern, "/proc/") {
		return nil, nil
	}
	matches, err := o.OS.Glob(pattern)
	var out []string
	for _, m := range matches {
		if !strings.HasPrefix(m, o.dir+string(filepath.Separator)) {
			out = append(out, m)
		}
	}
	return out, err
}

// A configured pattern that cannot be listed proves nothing removed: the
// stateful web-root scans keep what they found there before. On a panel host
// the WordPress checks replace their whole finding set on every pass.
func TestWebRootScansKeepFindingsUnderUnreadablePattern(t *testing.T) {
	for _, panel := range []platform.Panel{platform.PanelNone, platform.PanelCPanel} {
		for _, c := range []struct {
			runner, finding string
			fn              CheckFunc
			clears          bool
		}{
			{"perf_wp_config", "perf_wp_config", CheckWPConfig, panel != platform.PanelNone},
			{"perf_wp_transients", "perf_wp_transients", CheckWPTransientBloat, panel != platform.PanelNone},
			{"suspicious_processes", "docroot_binary_exec", CheckSuspiciousProcesses, false},
		} {
			t.Run(string(panel)+"/"+c.finding, func(t *testing.T) {
				withInventoryPanel(t, panel)
				root := t.TempDir()
				if err := os.MkdirAll(filepath.Join(root, "alice", "public_html"), 0o755); err != nil {
					t.Fatal(err)
				}
				withMockOS(t, unreadableDirOS{OS: osFS, dir: root})
				enabled := true
				cfg := &config.Config{AccountRoots: []string{filepath.Join(root, "*", "public_html")}}
				cfg.Performance.Enabled = &enabled
				st := errorLogTestStore(t)
				st.SetLatestFindings([]alert.Finding{{Check: c.finding, Severity: alert.High, Message: "prior"}})
				ctx, gaps := WithCoverageGaps(context.Background())
				fn := c.fn
				findings, purge := runParallelWithContext(ctx, cfg, nil, []namedCheck{{name: c.runner,
					fn: func(ctx context.Context, cfg *config.Config, _ *state.Store) []alert.Finding { return fn(ctx, cfg, st) }}}, "test", true)
				st.PurgeAndMergeFindingsDerivedWithCoverage(purge, findings, gaps.Snapshot(), nil, nil)
				if containsFindingCheck(st.LatestFindings(), c.finding) == c.clears {
					t.Fatalf("%s kept=%t under an unreadable root pattern: purge=%v", c.finding, c.clears, purge)
				}
			})
		}
	}
}

// A root read completely stays open while a root nested below it was not:
// its old findings may name files the nested root now owns.
func TestRecordCompletedWebRootsWaitsForNestedRoots(t *testing.T) {
	ctx, collector := withCoveragePathCollector(context.Background())
	roots := []docrootScanRoot{{path: "/srv/a"}, {path: "/srv/a/b"}, {path: "/srv/c"}}
	recordCompletedWebRoots(ctx, "perf_wp_config", roots, map[string]bool{"/srv/a": true, "/srv/c": true})
	got := collector.completedScopes("perf_wp_config")
	// The empty scope covers findings stored before findings named a root.
	want := map[string]bool{webRootCoverageScope("/srv/c"): true, "": true}
	if !maps.Equal(got, want) {
		t.Fatalf("completed scopes %v, want %v", got, want)
	}
	recordCompletedWebRoots(ctx, "perf_wp_config", roots, map[string]bool{"/srv/a": true})
	if got := collector.completedScopes("perf_wp_config"); len(got) != 0 {
		t.Fatalf("no root completed, but scopes %v did", got)
	}
}
