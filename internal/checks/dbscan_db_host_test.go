package checks

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeDBHostConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.php")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// WordPress finds no host in a bare path and falls back to its default socket.
func TestWordPressBarePathHostIsLocalhost(t *testing.T) {
	for host, want := range map[string]string{
		"/home/alice/other.sock":         "localhost",
		"/home/alice/other.sock:3307":    "localhost",
		"/x:/run/mysqld/mysqld.sock":     "localhost:/run/mysqld/mysqld.sock",
		"localhost:/run/mysqld/my.sock":  "localhost:/run/mysqld/my.sock",
		"127.0.0.1:/home/alice/any.sock": "127.0.0.1:/home/alice/any.sock",
	} {
		creds, err := readWPConfigCreds(writeDBHostConfig(t, databaseCoverageConfig("alice_wp")+"define('DB_HOST', '"+host+"');\n"))
		if err != nil || creds.dbHost != want {
			t.Errorf("DB_HOST %q = %q, %v; want %q", host, creds.dbHost, err, want)
		}
	}
}

// OpenCart and Drupal give PHP the host unparsed, and a port inside it moves
// localhost from the socket to TCP.
func TestUnparsedLocalhostPortStaysOnTCP(t *testing.T) {
	openCart := func(host, port string) (string, error) {
		body := strings.ReplaceAll(canonicalOpenCartConfig(), "define('DB_HOSTNAME'", "define('OLD_HOSTNAME'")
		body = strings.ReplaceAll(body, "define('DB_PORT'", "define('OLD_PORT'")
		creds, err := parseOpenCartConfig(context.Background(), writeDBHostConfig(t,
			body+"\ndefine('DB_HOSTNAME', '"+host+"');\ndefine('DB_PORT', '"+port+"');\n"))
		return creds.dbHost, err
	}
	drupal := func(host, port string) (string, error) {
		creds, err := parseDrupalSettings(context.Background(), writeDBHostConfig(t,
			"<?php\n$databases['default']['default'] = ['database' => 'd', 'username' => 'u', 'password' => 'p', 'host' => '"+host+"', 'port' => '"+port+"'];\n"))
		return creds.dbHost, err
	}
	for name, parse := range map[string]func(string, string) (string, error){"opencart": openCart, "drupal": drupal} {
		for _, tc := range []struct{ host, port, want string }{
			{"localhost:3307", "", "[localhost]:3307"},
			{"localhost:3307", "3306", "[localhost]:3307"},
			{"LOCALHOST", "3306", "LOCALHOST"},
			{"localhost", "3307", "localhost"},
			{"192.0.2.8", "3307", "192.0.2.8:3307"},
		} {
			if got, err := parse(tc.host, tc.port); err != nil || got != tc.want {
				t.Errorf("%s host %q port %q = %q, %v; want %q", name, tc.host, tc.port, got, err, tc.want)
			}
		}
		if got, err := parse("localhost:3307x", ""); err == nil {
			t.Errorf("%s accepted a port PHP reads another way: %q", name, got)
		}
	}
}

// ext/mysql splits the host itself, so OpenCart's oldest driver reaches a
// socket that the other drivers cannot, and keeps localhost:port off TCP.
func TestOpenCartMySQLDriverHost(t *testing.T) {
	for _, tc := range []struct{ driver, host, want string }{
		{"mysql", "localhost:/run/mysqld/mysqld.sock", "localhost:/run/mysqld/mysqld.sock"},
		{"mysql", "localhost:3307", "localhost:3307"},
		{"MySQL", "localhost:", "localhost:"},
		{"mysql", "192.0.2.8:3307", "192.0.2.8:3307"},
		{"mysqli", "localhost:3307", "[localhost]:3307"},
		{"mpdo", "localhost:3307", "[localhost]:3307"},
		{"mysqli", "localhost:/run/mysqld/mysqld.sock", ""},
	} {
		creds, err := parseOpenCartConfig(context.Background(), writeDBHostConfig(t, "<?php\ndefine('DB_DRIVER', '"+tc.driver+"');\ndefine('DB_HOSTNAME', '"+tc.host+
			"');\ndefine('DB_USERNAME', 'u');\ndefine('DB_PASSWORD', 'p');\ndefine('DB_DATABASE', 'd');\n"))
		if creds.dbHost != tc.want || (err != nil) != (tc.want == "") {
			t.Errorf("driver %s host %q = %q, %v; want %q", tc.driver, tc.host, creds.dbHost, err, tc.want)
		}
	}
}

// Drupal connects through unix_socket when it is set and then ignores the host.
func TestDrupalUnixSocketReplacesTheHost(t *testing.T) {
	for _, tc := range []struct{ socket, want string }{
		{"'/run/mysqld/mysqld.sock'", "localhost:/run/mysqld/mysqld.sock"},
		{"NULL", "127.0.0.1:3307"},
		{"''", ""},
		{"'mysqld.sock'", ""},
		{"'/run/mysqld/mysqld.sock;host=127.0.0.1;port=3308'", ""},
		{"getenv('DB_SOCKET')", ""},
	} {
		creds, err := parseDrupalSettings(context.Background(), writeDBHostConfig(t,
			"<?php\n$databases['default']['default'] = ['database' => 'd', 'username' => 'u', 'password' => 'p', 'host' => '127.0.0.1', 'port' => '3307', 'unix_socket' => "+tc.socket+"];\n"))
		if creds.dbHost != tc.want || (err != nil) != (tc.want == "") {
			t.Errorf("unix_socket %s = %q, %v; want %q", tc.socket, creds.dbHost, err, tc.want)
		}
	}
}

// PrestaShop opens the socket it is given whatever host comes before it.
func TestPrestaShopSocketIgnoresItsHost(t *testing.T) {
	want := "localhost:/run/mysql/shop.sock"
	creds, err := parsePSParamsBody(t, psParamsBody(map[string]string{"database_host": "'192.0.2.8:/run/mysql/shop.sock'"}))
	if err != nil || creds.dbHost != want {
		t.Errorf("parameters.php host = %q, %v; want %q", creds.dbHost, err, want)
	}
	path := psTestRoot + "/config/settings.inc.php"
	withCMSConfigOS(t, &twoOwnerCMSOS{files: map[string]string{path: "<?php\ndefine('_DB_SERVER_', '192.0.2.8:/run/mysql/shop.sock');\ndefine('_DB_NAME_', 'd');\ndefine('_DB_USER_', 'u');\ndefine('_DB_PASSWD_', 'p');\ndefine('_DB_PREFIX_', 'ps_');\n"}})
	creds, err = parsePrestaShopSettingsInc(context.Background(), path)
	if err != nil || creds.dbHost != want {
		t.Errorf("settings.inc.php host = %q, %v; want %q", creds.dbHost, err, want)
	}
}

func TestDrupalSocketIgnoresUnusedConnectionFields(t *testing.T) {
	for _, fields := range []string{
		"'host' => getenv('DB_HOST')",
		"'host' => 'localhost:/ignored.sock'",
		"'host' => 'db.example.com', 'port' => getenv('DB_PORT')",
	} {
		path := writeDBHostConfig(t, "<?php $databases['default']['default'] = ['database'=>'d', 'username'=>'u', 'unix_socket'=>'/run/mysql/site.sock', "+fields+"];")
		creds, err := parseDrupalSettings(t.Context(), path)
		if err != nil || creds.dbHost != "localhost:/run/mysql/site.sock" {
			t.Errorf("%s: host %q, err %v", fields, creds.dbHost, err)
		}
	}
}

func TestOpenCartLegacyHostWithSeparatePort(t *testing.T) {
	for _, host := range []string{"localhost:3307", "localhost:/run/mysql/site.sock", "db.example.com:3307"} {
		path := writeDBHostConfig(t, "<?php define('DB_DRIVER','mysql'); define('DB_HOSTNAME','"+host+"'); define('DB_PORT','3306');")
		creds, err := parseOpenCartConfig(t.Context(), path)
		if err != nil || creds.dbHost != host {
			t.Errorf("host %q, err %v, want %q", creds.dbHost, err, host)
		}
	}
}

func TestOpenCartLegacyIPv6KeepsSeparatePort(t *testing.T) {
	for _, host := range []string{"2001:db8::1", "[2001:db8::1]"} {
		path := writeDBHostConfig(t, "<?php define('DB_DRIVER','mysql'); define('DB_HOSTNAME','"+host+"'); define('DB_PORT','3307');")
		creds, err := parseOpenCartConfig(t.Context(), path)
		if err != nil || creds.dbHost != "[2001:db8::1]:3307" {
			t.Errorf("IPv6 host %q, err %v", creds.dbHost, err)
		}
	}
}
