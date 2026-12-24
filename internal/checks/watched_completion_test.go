package checks

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/state"
)

func TestSSHDDirectoryCannotReplaceBaseline(t *testing.T) {
	path, st := testSSHDConfigStore(t, "PermitRootLogin no\n")
	ctx, collector := withIncompleteCheckCollector(context.Background())
	CheckSSHDConfig(ctx, nil, st)
	before, ok := st.GetRaw("_sshd_config_hash")
	if !ok {
		t.Fatal("missing initial reference")
	}
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if got := CheckSSHDConfig(ctx, nil, st); len(got) != 0 || !collector.hasFailed("sshd_config") {
		t.Errorf("directory gave %d findings, failed = %t", len(got), collector.hasFailed("sshd_config"))
	}
	if after, _ := st.GetRaw("_sshd_config_hash"); before != after {
		t.Error("directory replaced the reference")
	}
	if err := os.Rename(path, filepath.Join(filepath.Dir(path), "dir")); err != nil {
		t.Fatal(err)
	}
	writeSSHDConfig(t, path, "PermitRootLogin yes\n")
	f := requireOne(t, CheckSSHDConfig(context.Background(), nil, st), "sshd_config_change")
	if f.Severity != alert.Critical {
		t.Errorf("change after recovery = %v", f.Severity)
	}
}

func TestParkedChangeMailsOnceAcrossRestart(t *testing.T) {
	for _, tc := range twiceJudgedFiles() {
		t.Run(tc.name, func(t *testing.T) {
			h := newTrackedHost(t)
			disableSensitiveProvenanceForTest(t)
			dir := t.TempDir()
			open := func() *state.Store {
				st, err := state.Open(dir)
				if err != nil {
					t.Fatal(err)
				}
				return st
			}
			h.st = open()
			if tc.name == "sshd drop-in" {
				h.write(sshdConfigPath, "Include sshd_config.d/*.conf\n")
			}
			h.write(tc.path, tc.first)
			baseline := h.st.BeginBaseline()
			checks := []namedCheck{{tc.runner, tc.check}, {"sensitive_file_modified", CheckSensitiveFiles}}
			initial, _ := runParallelWithContext(context.Background(), h.cfg, baseline, checks, "test", true)
			if err := baseline.CommitBaseline(initial); err != nil {
				t.Fatal(err)
			}
			h.write(tc.path, tc.second)
			ctx, claims := withCheckClaims(context.Background())
			first := requireOne(t, tc.check(ctx, h.cfg, h.st), tc.finding)
			parkWithheld(h.st, claims)
			if err := h.st.Close(); err != nil {
				t.Fatal(err)
			}
			h.st = open()
			defer func() { _ = h.st.Close() }()
			pending, err := h.st.TakePendingFindings()
			if err != nil {
				t.Fatal(err)
			}
			send, finish := h.st.BeginDelivery(pending)
			finish(send)
			if requireOne(t, send, tc.finding).Key() != first.Key() {
				t.Fatal("restart changed the identity of the parked alert")
			}
			repeat, finish := h.st.BeginDelivery(append(pending, h.poll()...))
			finish(repeat)
			if len(repeat) != 0 {
				t.Errorf("same change offered for mail again as %s", repeat[0].Check)
			}
			h.write(tc.path, tc.first)
			next, finish := h.st.BeginDelivery(append(h.poll(), h.runScan(tc)...))
			finish(next)
			requireOne(t, next, tc.finding)
		})
	}
}

func TestFailedParkingLeavesChangeToPoller(t *testing.T) {
	tc := twiceJudgedFiles()[0]
	h := newTrackedHost(t)
	disableSensitiveProvenanceForTest(t)
	dir := t.TempDir()
	st, err := state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	h.st = st
	defer func() { _ = st.Close() }()
	h.write(tc.path, tc.first)
	h.runScan(tc)
	h.poll()
	h.write(tc.path, tc.second)
	ctx, claims := withCheckClaims(context.Background())
	requireOne(t, tc.check(ctx, h.cfg, h.st), tc.finding)
	if err := os.Mkdir(filepath.Join(dir, "pending_findings.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	parkWithheld(st, claims)
	requireOne(t, h.poll(), "sensitive_file_modified")
}
