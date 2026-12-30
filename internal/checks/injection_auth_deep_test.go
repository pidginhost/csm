package checks

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

// --- isInfraShadowChange (auth.go:387, 22.7%) ----------------------------

func TestIsInfraShadowChange_InfraIP(t *testing.T) {
	logData := "[2026-04-12 10:00:00] info [whostmgr] 10.0.0.1 PURGE admin:token password_change\n"
	withMockOS(t, &mockOS{
		open: func(name string) (*os.File, error) {
			if strings.Contains(name, "session_log") {
				tmp := t.TempDir() + "/session_log"
				_ = os.WriteFile(tmp, []byte(logData), 0644)
				return os.Open(tmp)
			}
			return nil, os.ErrNotExist
		},
	})

	cfg := &config.Config{InfraIPs: []string{"10.0.0.0/8"}}
	if !isInfraShadowChange(cfg, time.Time{}) {
		t.Error("expected true for infra IP")
	}
}

func TestIsInfraShadowChange_ExternalIP(t *testing.T) {
	logData := "[2026-04-12 10:00:00] info [xml-api] 203.0.113.5 PURGE admin:token password_change\n"
	withMockOS(t, &mockOS{
		open: func(name string) (*os.File, error) {
			if strings.Contains(name, "session_log") {
				tmp := t.TempDir() + "/session_log"
				_ = os.WriteFile(tmp, []byte(logData), 0644)
				return os.Open(tmp)
			}
			return nil, os.ErrNotExist
		},
	})

	cfg := &config.Config{InfraIPs: []string{"10.0.0.0/8"}}
	if isInfraShadowChange(cfg, time.Time{}) {
		t.Error("expected false for external IP")
	}
}

func TestIsInfraShadowChange_NoPurge(t *testing.T) {
	logData := "[2026-04-12 10:00:00] info [whostmgr] 10.0.0.1 LOGIN admin:token\n"
	withMockOS(t, &mockOS{
		open: func(name string) (*os.File, error) {
			if strings.Contains(name, "session_log") {
				tmp := t.TempDir() + "/session_log"
				_ = os.WriteFile(tmp, []byte(logData), 0644)
				return os.Open(tmp)
			}
			return nil, os.ErrNotExist
		},
	})

	cfg := &config.Config{}
	if isInfraShadowChange(cfg, time.Time{}) {
		t.Error("expected false when no PURGE events")
	}
}

func TestIsInfraShadowChange_NoFile(t *testing.T) {
	withMockOS(t, &mockOS{
		open: func(string) (*os.File, error) { return nil, os.ErrNotExist },
	})

	cfg := &config.Config{}
	if isInfraShadowChange(cfg, time.Time{}) {
		t.Error("expected false when no session_log")
	}
}

func TestIsInfraShadowChange_InternalEvent(t *testing.T) {
	logData := "[2026-04-12 10:00:00] info [security] internal PURGE admin:token password_change\n"
	withMockOS(t, &mockOS{
		open: func(name string) (*os.File, error) {
			if strings.Contains(name, "session_log") {
				tmp := t.TempDir() + "/session_log"
				_ = os.WriteFile(tmp, []byte(logData), 0644)
				return os.Open(tmp)
			}
			return nil, os.ErrNotExist
		},
	})

	cfg := &config.Config{}
	// "internal" events are counted as found (foundAny=true) and are not
	// checked against isInfraIP (continue before the check), so allInfra
	// stays true. Result: foundAny && allInfra == true.
	if !isInfraShadowChange(cfg, time.Time{}) {
		t.Error("expected true when only internal events (they are safe)")
	}
}

// --- AutoQuarantineFiles (autoresponse.go:98, 3.5%) -----------------------

func TestAutoQuarantineFiles_SkipsNonCritical(t *testing.T) {
	withMockOS(t, &mockOS{
		lstat: func(string) (os.FileInfo, error) {
			return fakeFileInfo{name: "wso.php", size: 500}, nil
		},
	})

	cfg := &config.Config{}
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.QuarantineFiles = true
	cfg.AutoResponse.DryRun = new(false)

	findings := []alert.Finding{
		{Severity: alert.Warning, Check: "webshell", FilePath: "/home/alice/public_html/wso.php"},
	}
	actions := AutoQuarantineFiles(cfg, findings)
	if len(actions) != 0 {
		t.Errorf("expected 0 for non-critical, got %d", len(actions))
	}
}

func TestAutoQuarantineFiles_SkipsUnknownCheck(t *testing.T) {
	cfg := &config.Config{}
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.QuarantineFiles = true
	cfg.AutoResponse.DryRun = new(false)

	findings := []alert.Finding{
		{Severity: alert.Critical, Check: "unknown_check", FilePath: "/home/alice/public_html/wso.php"},
	}
	actions := AutoQuarantineFiles(cfg, findings)
	if len(actions) != 0 {
		t.Errorf("expected 0 for unknown check, got %d", len(actions))
	}
}

func TestAutoQuarantineFiles_SkipsMissingFile(t *testing.T) {
	withMockOS(t, &mockOS{
		lstat: func(string) (os.FileInfo, error) {
			return nil, os.ErrNotExist
		},
	})

	cfg := &config.Config{}
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.QuarantineFiles = true
	cfg.AutoResponse.DryRun = new(false)

	findings := []alert.Finding{
		{Severity: alert.Critical, Check: "webshell", FilePath: "/home/alice/public_html/wso.php"},
	}
	actions := AutoQuarantineFiles(cfg, findings)
	if len(actions) != 0 {
		t.Errorf("expected 0 for missing file, got %d", len(actions))
	}
}

func TestAutoQuarantineFiles_SkipsNoPath(t *testing.T) {
	cfg := &config.Config{}
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.QuarantineFiles = true
	cfg.AutoResponse.DryRun = new(false)

	findings := []alert.Finding{
		{Severity: alert.Critical, Check: "webshell", Message: "no path here"},
	}
	actions := AutoQuarantineFiles(cfg, findings)
	if len(actions) != 0 {
		t.Errorf("expected 0 for no path, got %d", len(actions))
	}
}

// --- parseTimeMin (auth.go) -----------------------------------------------

func TestParseTimeMin(t *testing.T) {
	tests := []struct {
		in    string
		want  int
		valid bool
	}{
		{"10:30", 630, true},
		{"0:05", 5, true},
		{"23:59", 1439, true},
		{"00:00", 0, true},
		{"invalid", 0, false},
		{"", 0, false},
	}
	for _, tc := range tests {
		if got, ok := parseTimeMin(tc.in); got != tc.want || ok != tc.valid {
			t.Errorf("parseTimeMin(%q) = %d, %t, want %d, %t", tc.in, got, ok, tc.want, tc.valid)
		}
	}
}

func TestInUPCPWindow(t *testing.T) {
	for _, tc := range []struct {
		start, end, now string
		want            bool
	}{
		{"23:30", "02:00", "23:29", false},
		{"23:30", "02:00", "23:30", true},
		{"23:30", "02:00", "00:30", true},
		{"23:30", "02:00", "02:00", true},
		{"23:30", "02:00", "12:00", false},
		{"23:30", "00:00", "23:45", true},
		{"00:30", "02:00", "01:00", true},
		{"00:30", "02:00", "03:00", false},
		{"", "", "00:00", false},
		// A window without a usable end must not cover the whole day.
		{"00:30", "", "12:00", false},
		{"00:30", "2am", "12:00", false},
	} {
		now, err := time.Parse("15:04", tc.now)
		if err != nil {
			t.Fatal(err)
		}
		if got := inUPCPWindow(tc.start, tc.end, now); got != tc.want {
			t.Errorf("%s in %q-%q = %v, want %v", tc.now, tc.start, tc.end, got, tc.want)
		}
	}
}
