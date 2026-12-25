package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/forensic"
	"github.com/pidginhost/csm/internal/mysqlclient"
)

func TestForensicSiteLoginMatchesTarget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wp-config.php")
	body := "<?php define('DB_NAME','alice_wp'); define('DB_USER','site'); define('DB_HOST','192.0.2.7'); $table_prefix='shop_';"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	mysqlclient.SetRootQueryForTest(func(context.Context, string, string, ...any) ([]string, error) {
		t.Fatal("administrator read a site table")
		return nil, nil
	})
	t.Cleanup(func() { mysqlclient.SetRootQueryForTest(nil) })
	mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, c mysqlclient.Creds, query string, _ ...any) ([]string, error) {
		if c.User != "site" || c.Host != "" || c.DBName != "alice_wp" || !strings.Contains(query, "`shop_usermeta`") {
			t.Error("query used the wrong site or server")
		}
		return []string{"1"}, nil
	})
	t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
	for _, list := range []func(forensic.SchemaTarget) ([]byte, error){listForensicAdmins, listForensicSessions} {
		target := forensic.SchemaTarget{Schema: "alice_wp", TablePrefix: "shop_", ConfigPath: path}
		if data, err := list(target); err != nil || string(data) != "1\n" {
			t.Errorf("site read failed: %v", err)
		}
		target.TablePrefix = "old_"
		if _, err := list(target); err == nil {
			t.Error("capture used a stale table prefix")
		}
		target.Schema, target.TablePrefix = "old_db", "shop_"
		if _, err := list(target); err == nil {
			t.Error("capture used a stale schema")
		}
	}
}
