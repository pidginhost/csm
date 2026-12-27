package checks

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/mysqlclient"
)

func TestOversizedSupplyChainLockReported(t *testing.T) {
	const path = "/home/alice/composer.lock"
	withMockOS(t, &mockOS{
		glob: func(pattern string) ([]string, error) {
			if filepath.Base(pattern) == "composer.lock" {
				return []string{path}, nil
			}
			return nil, nil
		},
		readFile: func(name string) ([]byte, error) {
			if name == path {
				return nil, &os.PathError{Op: "read", Path: name, Err: errAccountFileTooLarge}
			}
			return []byte(`{"advisories":[{"ecosystem":"composer","package":"vendor/lib"}]}`), nil
		},
	})
	got := CheckSupplyChain(t.Context(), &config.Config{StatePath: "/state"}, nil)
	if len(got) != 1 || got[0].FilePath != path || !strings.HasPrefix(got[0].Message, "File is too large to check") {
		t.Fatalf("oversized lockfile findings: %+v", got)
	}
}

func TestSieveRepeatedTextIsBounded(t *testing.T) {
	script := "fileinto \"" + strings.Repeat("a", 128<<10) + "\";" + strings.Repeat("if x {keep;}", 200)
	if rules, err := parseSieveFilter(script); !errors.Is(err, errAccountFileTooLarge) || rules != nil {
		t.Errorf("repeated argument produced %d rules, err = %v", len(rules), err)
	}
}

func TestCommandOutputDeadlineIncludesInheritedPipes(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := realCmd{}.RunContextStdout(ctx, "sh", "-c", "sleep 3 & wait")
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 2*time.Second {
		t.Errorf("command returned %v after %v", err, time.Since(start))
	}
}

func TestServiceReplyRejectsOversizedSuffix(t *testing.T) {
	newClient := func(prefix string) *http.Client {
		body := io.NopCloser(strings.NewReader(prefix + strings.Repeat(" ", maxServiceReplyBytes)))
		return &http.Client{Transport: bodyTransport{body}}
	}
	if _, _, err := queryAbuseIPDB(newClient(`{"data":{}}`), "192.0.2.1", "", nil); err == nil {
		t.Error("accepted a partial reputation response")
	}
	previous := wpOrgHTTPClient
	wpOrgHTTPClient = newClient(`{"version":"1.0"}`)
	t.Cleanup(func() { wpOrgHTTPClient = previous })
	if _, err := fetchWPOrgPluginInfo(t.Context(), "kit"); err == nil {
		t.Error("accepted a partial plugin response")
	}
}

func TestFoldedHeaderLimitMarksEmailIncomplete(t *testing.T) {
	const id = "1aBcDe-000009-99"
	header := eximHeader(id, "X-Mailer: normal\n"+strings.Repeat(" continuation\n", 100_000)+" mass mailer")
	mockEximSpool(t, id, header, "")
	ctx, c := withIncompleteCheckCollector(t.Context())
	scanEximMessage(ctx, id, "shop@site.example")
	if !c.contains("email_content") {
		t.Error("overlong folded header counted as a complete check")
	}
}

func TestEximRepeatedTextIsBounded(t *testing.T) {
	withTestStore(t)
	const path = "/home/alice/etc/site.example/bob/filter"
	withMockOS(t, &mockOS{
		glob: func(pattern string) ([]string, error) {
			if pattern == "/home/*/etc/*/*/filter" {
				return []string{path}, nil
			}
			return nil, nil
		},
		stat: mtimesByPath(map[string]time.Time{path: time.Now()}),
		readFile: func(name string) ([]byte, error) {
			if name == path {
				return []byte("# Exim filter\nsave \"" + strings.Repeat("a", 128<<10) + "\"\n" + strings.Repeat("if x then save inbox endif\n", 200)), nil
			}
			return nil, os.ErrNotExist
		},
	})
	got := CheckMailFilters(t.Context(), &config.Config{}, nil)
	if len(got) != 1 || got[0].FilePath != path || !strings.HasPrefix(got[0].Message, "File is too large to check") {
		t.Fatalf("repeated argument findings: %+v", got)
	}
}

func TestPluginInventoryLimitMarksChecksIncomplete(t *testing.T) {
	db := setupPluginStore(t)
	const path = "/home/alice/public_html/wp-config.php"
	withMockOS(t, &mockOS{
		glob: func(pattern string) ([]string, error) {
			if pattern == "/home/*/public_html/wp-config.php" {
				return []string{path}, nil
			}
			return nil, nil
		},
		lstat: func(name string) (os.FileInfo, error) { return mockPathInfo(name, []string{path}) },
	})
	called := false
	withMockCmd(t, &mockCmd{runContextStdout: func(context.Context, string, ...string) ([]byte, error) {
		called = true
		return nil, errCommandOutputTooLarge
	}})
	ctx, c := withIncompleteCheckCollector(t.Context())
	refreshPluginCache(ctx, db)
	if !called || !c.contains("outdated_plugins") || !c.contains("vulnerable_plugins") {
		t.Errorf("called = %v, outdated incomplete = %v, vulnerable incomplete = %v", called, c.contains("outdated_plugins"), c.contains("vulnerable_plugins"))
	}
}

func TestValiasBudgetIncludesInheritedDomain(t *testing.T) {
	entries, err := ParseValiasEntries(strings.NewReader("a:"+strings.Repeat("x,", 60000)), strings.Repeat("a", 200))
	if !errors.Is(err, errAccountFileTooLarge) || entries != nil {
		t.Errorf("got %d entries, err = %v", len(entries), err)
	}
}

func TestPasswordRangeRejectsOversize(t *testing.T) {
	previous := hibpClient
	hibpClient = &http.Client{Transport: bodyTransport{io.NopCloser(strings.NewReader(strings.Repeat("a", maxServiceReplyBytes+1)))}}
	t.Cleanup(func() { hibpClient = previous })
	ctx, c := withIncompleteCheckCollector(t.Context())
	if got := checkHIBPWithContext(ctx, "anything"); got != 0 || !c.contains("email_weak_password") {
		t.Errorf("count %d, incomplete %v", got, c.contains("email_weak_password"))
	}
}

func TestTransientResultLimitMarksIncomplete(t *testing.T) {
	ctx, c := withIncompleteCheckCollector(t.Context())
	markUnansweredServer(ctx, "perf_wp_transients", mysqlclient.ErrResultTooLarge)
	if !c.contains("perf_wp_transients") {
		t.Fatal("result limit treated as an absent site")
	}
}

func TestPluginInfoLimitKeepsVulnerabilityCheckActive(t *testing.T) {
	db := setupPluginStore(t)
	const path = "/home/alice/public_html/wp-config.php"
	withMockOS(t, &mockOS{
		glob: func(pattern string) ([]string, error) {
			if pattern == "/home/*/public_html/wp-config.php" {
				return []string{path}, nil
			}
			return nil, nil
		},
		lstat: func(name string) (os.FileInfo, error) { return mockPathInfo(name, []string{path}) },
	})
	withMockCmd(t, &mockCmd{runContextStdout: func(context.Context, string, ...string) ([]byte, error) {
		return []byte(`[{"name":"kit","version":"1.0","status":"active"}]`), nil
	}})
	previous := wpOrgHTTPClient
	wpOrgHTTPClient = &http.Client{Transport: bodyTransport{io.NopCloser(strings.NewReader(strings.Repeat(" ", maxServiceReplyBytes+1)))}}
	t.Cleanup(func() { wpOrgHTTPClient = previous })
	ctx, c := withIncompleteCheckCollector(t.Context())
	fresh := ensurePluginCacheFresh(ctx, &config.Config{}, db)
	if !c.contains("outdated_plugins") || (!fresh && !c.contains("vulnerable_plugins")) {
		t.Errorf("inventory fresh %v, outdated incomplete %v, vulnerable incomplete %v", fresh, c.contains("outdated_plugins"), c.contains("vulnerable_plugins"))
	}
}

func TestFilterConditionWorkLimited(t *testing.T) {
	sieve := "if " + strings.Repeat("not ", 200) + "anyof(" + strings.Repeat("x,", 4000) + "x) {keep;}"
	if _, err := parseSieveFilter(sieve); !errors.Is(err, errAccountFileTooLarge) {
		t.Errorf("repeated condition scans: %v", err)
	}
	exim := "if " + strings.Repeat("(", 1200) + "x" + strings.Repeat(")", 1200) + " then finish endif"
	if _, err := parseEximFilter(exim); !errors.Is(err, errAccountFileTooLarge) {
		t.Errorf("nested Exim condition: %v", err)
	}
}

func TestCageFSOutputLimitReported(t *testing.T) {
	for _, limit := range []error{errCommandOutputTooLarge, exec.ErrWaitDelay} {
		withMockCmd(t, &mockCmd{runContextStdout: func(context.Context, string, ...string) ([]byte, error) { return nil, limit }})
		if _, err := getCageFSDisabledUsers(t.Context(), "unknown"); !errors.Is(err, limit) {
			t.Errorf("lost output limit %v: %v", limit, err)
		}
	}
}

func TestReputationCachePreservesReplyLimit(t *testing.T) {
	cfg, _ := reputationQueueFixture(t, 1)
	var calls atomic.Int32
	withReputationQueueTransport(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		body := io.NopCloser(strings.NewReader(strings.Repeat(" ", maxServiceReplyBytes+1)))
		return reputationQueueResponse(r, http.StatusOK, body), nil
	}))
	for i := range 2 {
		ctx, c := withIncompleteCheckCollector(t.Context())
		CheckIPReputation(ctx, cfg, nil)
		if !c.contains("ip_reputation") {
			t.Errorf("scan %d treated oversized reply as complete", i+1)
		}
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("got %d requests during error backoff, want 1", got)
	}
}
