package checks

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
	"github.com/pidginhost/csm/internal/mysqlclient"
	"github.com/pidginhost/csm/internal/state"
)

func TestDBResponseUsesScannedDatabaseScope(t *testing.T) {
	const root = "/home/alice/public_html"
	withDatabaseCoverageInstalls(t, map[string]string{
		root + "/wp-config.php":      sharedDatabaseConfig("wp_", "current", "define('DB_HOST', '192.0.2.20');\ndefine('MULTISITE', true);\n"),
		root + "/shop/wp-config.php": sharedDatabaseConfig("wp_2_", "current", "define('DB_HOST', '192.0.2.21');\n"),
		root + "/old/wp-config.php":  sharedDatabaseConfig("wp_2_", "current", "define('DB_HOST', '192.0.2.20');\n"),
	}, nil)
	creds := wpDBCreds{dbName: "alice_db", dbHost: "192.0.2.20"}
	f := alert.Finding{
		Message:       "WordPress siteurl contains malicious code (account: alice)",
		Details:       dbContentFindingDetails(creds, "wp_2_", "siteurl = "+sharedDatabaseScript),
		CoverageScope: state.UnitScope(dbContentDedupKey("alice", creds, "wp_"), root),
	}
	sites := dbFindingSites(f, creds.dbName)
	if len(sites) != 1 || sites[0].dbHost != creds.dbHost || sites[0].usersPrefix != "wp_" || sites[0].tablePrefix != "wp_2_" {
		t.Errorf("expected only the scanned network blog, got %d sites", len(sites))
	}
}

func TestDBDropChecksRestoreSettingsBeforeDrop(t *testing.T) {
	db := withDBObjectsTempStore(t)
	withMockOS(t, &mockOSWPConfig{schema: "alice_wp"})
	withMockCmd(t, &mockCmd{run: func(_ string, args ...string) ([]byte, error) {
		stmt := args[len(args)-1]
		if strings.HasPrefix(stmt, "SHOW CREATE") {
			return []byte("o\tANSI_QUOTES\tbad zone\tCREATE EVENT o ON SCHEDULE EVERY 1 DAY DO SELECT 1\n"), nil
		}
		if strings.HasPrefix(stmt, "DROP ") {
			t.Error("dropped an object with an unusable backup")
		}
		return []byte("OK\n"), nil
	}})
	for _, preview := range []bool{true, false} {
		if result := DBDropObject("alice", "alice_wp", "event", "o", preview); result.Success || !strings.Contains(result.Message, "time zone") {
			t.Errorf("preview %t: %+v", preview, result)
		}
	}
	if _, keys, err := db.ListDBObjectBackupsAll(); err != nil || len(keys) != 0 {
		t.Errorf("unusable backups = %d, err %v", len(keys), err)
	}
}

func TestDBResponseRequiresConfirmedHijack(t *testing.T) {
	withDatabaseCoverageInstalls(t, map[string]string{
		"/home/alice/public_html/wp-config.php": sharedDatabaseConfig("wp_", "current", ""),
	}, nil)
	withOptionExec(t, func(string, []any) (int64, error) {
		t.Error("unconfirmed site had its sessions revoked")
		return 1, nil
	})
	t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
	for _, readErr := range []error{nil, errors.New("unavailable")} {
		mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, _ mysqlclient.Creds, query string, _ ...any) ([]string, error) {
			if strings.HasPrefix(query, "SELECT option_value") {
				return nil, readErr
			}
			t.Error("read unrelated sessions")
			return []string{"1\t" + sharedDatabaseSession}, nil
		})
		actions := handleSiteurlHijack(&config.Config{}, alert.Finding{
			Check: "db_siteurl_hijack", Message: "WordPress siteurl contains malicious code (account: alice)",
			Details: "Database: alice_db\nTable prefix: wp_\nsiteurl = " + sharedDatabaseScript,
		}, true)
		if readErr == nil && len(actions) != 0 || readErr != nil && (len(actions) != 1 || !strings.Contains(actions[0].Message, "could not read")) {
			t.Errorf("read error %v, unexpected actions %v", readErr, actions)
		}
	}
}

func TestDBResponseRefusesSerializedScriptEdits(t *testing.T) {
	withOptionExec(t, func(string, []any) (int64, error) {
		t.Error("attempted to write a serialized option")
		return 1, nil
	})
	for _, value := range []string{
		fmt.Sprintf(`a:1:{s:3:"key";s:%d:"%s";}`, len(sharedDatabaseScript), sharedDatabaseScript),
		fmt.Sprintf(`s:%d:"%s";`, len(sharedDatabaseScript), sharedDatabaseScript),
	} {
		if err := backupAndCleanOption(wpDBCreds{}, "wp_", "widget_text", value, extractMaliciousScriptURL(value), nil); err == nil {
			t.Error("editing the serialized string invalidates its length")
		}
	}
}

func TestOptionHostLimitDoesNotAcknowledgeUnreadHosts(t *testing.T) {
	withFreshStore(t)
	server := &wpRowsServer{}
	server.serve(t)
	scanWPRows(t, wpDBCreds{})
	var value strings.Builder
	for i := 0; i < maxOptionScriptFindings+5; i++ {
		fmt.Fprintf(&value, `<script src="https://cdn%d.example.com/a.js"></script>`, i)
	}
	server.options = []string{value.String()}
	for _, want := range []int{maxOptionScriptFindings, 5, 0} {
		_, options, incomplete := scanWPRows(t, wpDBCreds{})
		if len(options) != want || incomplete != (want == maxOptionScriptFindings) {
			t.Errorf("got %d reports, incomplete=%t, want %d", len(options), incomplete, want)
		}
	}
}

func TestOptionPagingWaitsForSVGInventory(t *testing.T) {
	withFreshStore(t)
	server := &wpRowsServer{}
	server.serve(t)
	for i := 0; i <= wpMalwarePageSize; i++ {
		server.options = append(server.options, fmt.Sprintf(`<svg><script href="https://cdn%d.example.com/a.js"/></svg>`, i))
	}
	t.Run("short scan", func(t *testing.T) {
		setRowPageBudget(t, 0)
		if _, _, incomplete := scanWPRows(t, wpDBCreds{}); !incomplete {
			t.Fatal("incomplete SVG inventory marked complete")
		}
	})
	if _, options, incomplete := scanWPRows(t, wpDBCreds{}); len(options) != 0 || incomplete {
		t.Errorf("old SVG hosts reported as new: %q, incomplete=%t", options, incomplete)
	}
}

func TestOldSVGHostsDoNotConsumeReportingBudget(t *testing.T) {
	useEarlierScriptInventory(t, dbContentDedupKey("alice", wpDBCreds{dbName: "alice_wp"}, "wp_"))
	server := &wpRowsServer{}
	server.serve(t)
	var value strings.Builder
	for i := 0; i <= maxOptionScriptFindings; i++ {
		fmt.Fprintf(&value, `<svg><script href="https://cdn%d.example.com/a.js"/></svg>`, i)
	}
	server.options = []string{value.String()}
	for range 2 {
		if _, options, incomplete := scanWPRows(t, wpDBCreds{}); len(options) != 0 || incomplete {
			t.Errorf("existing hosts resulted in %d findings, incomplete=%t", len(options), incomplete)
		}
	}
}
