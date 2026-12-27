package checks

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/mysqlclient"
)

// wpVerifyOS stubs osFS so the WordPress DB re-checks can re-discover an
// account's wp-config.php (DB name + table prefix) without a real filesystem.
type wpVerifyOS struct {
	mockOS
	t         *testing.T
	account   string
	dbName    string
	prefix    string
	multisite bool
}

func (m *wpVerifyOS) Glob(pattern string) ([]string, error) {
	if strings.Contains(pattern, "/home/"+m.account+"/") {
		return []string{"/home/" + m.account + "/public_html/wp-config.php"}, nil
	}
	return nil, nil
}

func (m *wpVerifyOS) Lstat(name string) (os.FileInfo, error) {
	return mockPathInfo(name, []string{"/home/" + m.account + "/public_html/wp-config.php"})
}

func (m *wpVerifyOS) Open(name string) (*os.File, error) {
	if name != "/home/"+m.account+"/public_html/wp-config.php" {
		return nil, os.ErrNotExist
	}
	prefix := m.prefix
	if prefix == "" {
		prefix = "wp_"
	}
	body := fmt.Sprintf(
		"<?php\ndefine('DB_NAME','%s');\ndefine('DB_USER','u');\ndefine('DB_PASSWORD','p');\n$table_prefix = '%s';\n",
		m.dbName, prefix)
	if m.multisite {
		body += "define('MULTISITE', true);\n"
	}
	tmp, err := os.CreateTemp(m.t.TempDir(), "wpcfg*.php")
	if err != nil {
		return nil, err
	}
	if _, err := tmp.WriteString(body); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if _, err := tmp.Seek(0, 0); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	return tmp, nil
}

type wpVerifySite struct {
	account   string
	path      string
	dbName    string
	prefix    string
	multisite bool
}

type multiWPVerifyOS struct {
	mockOS
	t     *testing.T
	sites []wpVerifySite
}

func (m *multiWPVerifyOS) Glob(pattern string) ([]string, error) {
	var out []string
	for _, site := range m.sites {
		if strings.Contains(pattern, "/home/"+site.account+"/") {
			out = append(out, site.path)
		}
	}
	return out, nil
}

func (m *multiWPVerifyOS) Lstat(name string) (os.FileInfo, error) {
	paths := make([]string, 0, len(m.sites))
	for _, site := range m.sites {
		paths = append(paths, site.path)
	}
	return mockPathInfo(name, paths)
}

func (m *multiWPVerifyOS) Open(name string) (*os.File, error) {
	for _, site := range m.sites {
		if name != site.path {
			continue
		}
		prefix := site.prefix
		if prefix == "" {
			prefix = "wp_"
		}
		body := fmt.Sprintf(
			"<?php\ndefine('DB_NAME','%s');\ndefine('DB_USER','u');\ndefine('DB_PASSWORD','p');\n$table_prefix = '%s';\n",
			site.dbName, prefix)
		if site.multisite {
			body += "define('MULTISITE', true);\n"
		}
		tmp, err := os.CreateTemp(m.t.TempDir(), "wpcfg*.php")
		if err != nil {
			return nil, err
		}
		if _, err := tmp.WriteString(body); err != nil {
			_ = tmp.Close()
			return nil, err
		}
		if _, err := tmp.Seek(0, 0); err != nil {
			_ = tmp.Close()
			return nil, err
		}
		return tmp, nil
	}
	return nil, os.ErrNotExist
}

// withWPVerifyDiscovery points osFS at a wpVerifyOS for one account/db/prefix.
func withWPVerifyDiscovery(t *testing.T, account, dbName, prefix string) {
	t.Helper()
	old := osFS
	osFS = &wpVerifyOS{t: t, account: account, dbName: dbName, prefix: prefix}
	t.Cleanup(func() { osFS = old })
}

func withWPVerifyMultisiteDiscovery(t *testing.T, account, dbName, prefix string) {
	t.Helper()
	old := osFS
	osFS = &wpVerifyOS{t: t, account: account, dbName: dbName, prefix: prefix, multisite: true}
	t.Cleanup(func() { osFS = old })
}

func withMultiWPVerifyDiscovery(t *testing.T, sites []wpVerifySite) {
	t.Helper()
	old := osFS
	osFS = &multiWPVerifyOS{t: t, sites: sites}
	t.Cleanup(func() { osFS = old })
}

// withRootQuery installs a root-MySQL stub returning the supplied rows/err for
// every query and clears it on cleanup.
func withRootQuery(t *testing.T, fn func(schema, query string, args ...any) ([]string, error)) {
	t.Helper()
	mysqlclient.SetRootQueryForTest(func(_ context.Context, schema, query string, args ...any) ([]string, error) {
		return fn(schema, query, args...)
	})
	t.Cleanup(func() { mysqlclient.SetRootQueryForTest(nil) })
}

// withSiteQuery stubs the queries CSM runs with a site's own login. Reading a
// site as administrator fails the test.
func withSiteQuery(t *testing.T, fn func(schema, query string, args ...any) ([]string, error)) {
	t.Helper()
	mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, c mysqlclient.Creds, query string, args ...any) ([]string, error) {
		return fn(c.DBName, query, args...)
	})
	t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
	withRootQuery(t, func(_, query string, _ ...any) ([]string, error) {
		t.Errorf("read a site as administrator: %s", query)
		return nil, nil
	})
}

func TestDetailField(t *testing.T) {
	details := "Database: alice_wp\nOption: siteurl\nContent preview: x"
	if got := detailField(details, "Database"); got != "alice_wp" {
		t.Errorf("Database = %q, want alice_wp", got)
	}
	if got := detailField(details, "Option"); got != "siteurl" {
		t.Errorf("Option = %q, want siteurl", got)
	}
	if got := detailField(details, "Missing"); got != "" {
		t.Errorf("Missing = %q, want empty", got)
	}
}

func TestDBFindingAccount(t *testing.T) {
	// CMS findings carry Account in details.
	if got := dbFindingAccount("anything", "Account: bob\nConfig name: x"); got != "bob" {
		t.Errorf("account from details = %q, want bob", got)
	}
	// WP content findings carry it only in the message.
	if got := dbFindingAccount("Malicious script injection in wp_options 'x' (account: alice)", ""); got != "alice" {
		t.Errorf("account from message = %q, want alice", got)
	}
	if got := dbFindingAccount("WordPress posts contain base64_decode (account: alice, 2 posts)", ""); got != "alice" {
		t.Errorf("account before message count = %q, want alice", got)
	}
	if got := dbFindingAccount("WordPress posts contain cloaked spam keyword 'viagra' (3 posts, account: alice)", ""); got != "alice" {
		t.Errorf("account after message count = %q, want alice", got)
	}
	if got := dbFindingAccount("WordPress admin 'x (account: mallory)' has disposable email (account: alice)", ""); got != "alice" {
		t.Errorf("account from trailing message token = %q, want alice", got)
	}
	if got := dbFindingAccount("WordPress admin 'evil account: hijack' has disposable email (account: alice)", ""); got != "alice" {
		t.Errorf("account after forged message token = %q, want alice", got)
	}
	if got := dbFindingAccount("anything", "Account: ../alice\nConfig name: x"); got != "" {
		t.Errorf("invalid account from details = %q, want empty", got)
	}
	if got := dbFindingAccount("Malicious script injection in wp_options 'x' (account: alice)", "Account: ../alice\nConfig name: x"); got != "" {
		t.Errorf("invalid detail account must not fall back to message account, got %q", got)
	}
	if got := dbFindingAccount("Malicious script injection in wp_options 'x' (account: alice)", "Account: \nConfig name: x"); got != "" {
		t.Errorf("empty detail account must not fall back to message account, got %q", got)
	}
}

func TestVerifyDBSiteurlHijack(t *testing.T) {
	details := "Database: alice_wp\nsiteurl = http://evil/<script>"
	msg := "WordPress siteurl contains malicious code (account: alice)"

	t.Run("resolved when option cleaned", func(t *testing.T) {
		withWPVerifyDiscovery(t, "alice", "alice_wp", "wp_")
		withSiteQuery(t, func(schema, query string, args ...any) ([]string, error) {
			if schema != "alice_wp" {
				t.Errorf("schema = %q, want alice_wp", schema)
			}
			return []string{"http://legit.example/"}, nil
		})
		res := verifyDBSiteurlHijack(msg, details)
		if !res.Checked || !res.Resolved {
			t.Errorf("want checked+resolved, got %+v", res)
		}
	})

	t.Run("resolved when option gone", func(t *testing.T) {
		withWPVerifyDiscovery(t, "alice", "alice_wp", "wp_")
		withSiteQuery(t, func(_, _ string, _ ...any) ([]string, error) { return nil, nil })
		res := verifyDBSiteurlHijack(msg, details)
		if !res.Checked || !res.Resolved {
			t.Errorf("want checked+resolved, got %+v", res)
		}
	})

	t.Run("unresolved when still malicious", func(t *testing.T) {
		withWPVerifyDiscovery(t, "alice", "alice_wp", "wp_")
		withSiteQuery(t, func(_, _ string, _ ...any) ([]string, error) {
			return []string{"http://evil/<script>x</script>"}, nil
		})
		res := verifyDBSiteurlHijack(msg, details)
		if !res.Checked || res.Resolved {
			t.Errorf("want checked+unresolved, got %+v", res)
		}
	})

	t.Run("unresolved when any matching row is still malicious", func(t *testing.T) {
		withWPVerifyDiscovery(t, "alice", "alice_wp", "wp_")
		withSiteQuery(t, func(_, _ string, _ ...any) ([]string, error) {
			return []string{"http://legit.example/", "http://evil/<script>x</script>"}, nil
		})
		res := verifyDBSiteurlHijack(msg, details)
		if !res.Checked || res.Resolved {
			t.Errorf("want checked+unresolved, got %+v", res)
		}
	})

	t.Run("not checked when query fails", func(t *testing.T) {
		withWPVerifyDiscovery(t, "alice", "alice_wp", "wp_")
		withSiteQuery(t, func(_, _ string, _ ...any) ([]string, error) {
			return nil, fmt.Errorf("connection refused")
		})
		res := verifyDBSiteurlHijack(msg, details)
		if res.Checked {
			t.Errorf("query failure must not be checked, got %+v", res)
		}
	})

	t.Run("not checked when site not discoverable", func(t *testing.T) {
		withWPVerifyDiscovery(t, "alice", "other_db", "wp_") // dbName mismatch
		withSiteQuery(t, func(_, _ string, _ ...any) ([]string, error) {
			t.Fatal("query must not run without discovery")
			return nil, nil
		})
		res := verifyDBSiteurlHijack(msg, details)
		if res.Checked {
			t.Errorf("missing discovery must not be checked, got %+v", res)
		}
	})
}

func TestVerifyDBOptionsInjection(t *testing.T) {
	t.Run("resolved when script url gone", func(t *testing.T) {
		withWPVerifyDiscovery(t, "alice", "alice_wp", "wp_")
		withSiteQuery(t, func(_, _ string, _ ...any) ([]string, error) {
			return []string{"a:1:{s:4:\"safe\";}"}, nil
		})
		res := verifyDBOptionsInjection(
			"Malicious script injection in wp_options 'widget_x' (account: alice)",
			"Database: alice_wp\nOption: widget_x\nMalicious URL: http://evil")
		if !res.Checked || !res.Resolved {
			t.Errorf("want checked+resolved, got %+v", res)
		}
	})

	t.Run("unresolved when external script url remains", func(t *testing.T) {
		withWPVerifyDiscovery(t, "alice", "alice_wp", "wp_")
		withSiteQuery(t, func(_, _ string, _ ...any) ([]string, error) {
			return []string{"<script src=http://evil.example/x.js></script>"}, nil
		})
		res := verifyDBOptionsInjection(
			"Malicious script injection in wp_options 'widget_x' (account: alice)",
			"Database: alice_wp\nOption: widget_x")
		if !res.Checked || res.Resolved {
			t.Errorf("want checked+unresolved, got %+v", res)
		}
	})

	t.Run("unresolved when core option holds script", func(t *testing.T) {
		withWPVerifyDiscovery(t, "alice", "alice_wp", "wp_")
		withSiteQuery(t, func(_, _ string, _ ...any) ([]string, error) {
			return []string{"My Blog <script>x</script>"}, nil
		})
		res := verifyDBOptionsInjection(
			"Malicious content in core wp_option 'blogname' (account: alice)",
			"Database: alice_wp\nOption: blogname")
		if !res.Checked || res.Resolved {
			t.Errorf("want checked+unresolved, got %+v", res)
		}
	})

	t.Run("unresolved when any matching row still has external script", func(t *testing.T) {
		withWPVerifyDiscovery(t, "alice", "alice_wp", "wp_")
		withSiteQuery(t, func(_, _ string, _ ...any) ([]string, error) {
			return []string{"safe", `<script src="http://evil.top/x.js"></script>`}, nil
		})
		res := verifyDBOptionsInjection(
			"Malicious script injection in wp_options 'widget_x' (account: alice)",
			"Database: alice_wp\nOption: widget_x")
		if !res.Checked || res.Resolved {
			t.Errorf("want checked+unresolved, got %+v", res)
		}
	})

	t.Run("uses table prefix detail", func(t *testing.T) {
		withWPVerifyMultisiteDiscovery(t, "alice", "alice_wp", "wp_")
		queriedExactPrefix := false
		withSiteQuery(t, func(_, query string, _ ...any) ([]string, error) {
			if strings.Contains(query, "`wp_blogs`") {
				t.Fatal("exact table prefix should not require multisite enumeration")
			}
			if strings.Contains(query, "`wp_2_options`") {
				queriedExactPrefix = true
				return []string{`<script src="http://evil.top/x.js"></script>`}, nil
			}
			if strings.Contains(query, "`wp_options`") {
				t.Fatalf("queried base prefix instead of exact prefix: %s", query)
			}
			return nil, nil
		})
		res := verifyDBOptionsInjection(
			"Malicious script injection in wp_options 'widget_x' (account: alice)",
			"Database: alice_wp\nTable prefix: wp_2_\nOption: widget_x")
		if !queriedExactPrefix {
			t.Fatal("exact table prefix was not queried")
		}
		if !res.Checked || res.Resolved {
			t.Errorf("want checked+unresolved, got %+v", res)
		}
	})

	t.Run("rejects invalid account before filesystem and query", func(t *testing.T) {
		withWPVerifyDiscovery(t, "..", "alice_wp", "wp_")
		withSiteQuery(t, func(_, _ string, _ ...any) ([]string, error) {
			t.Fatal("query must not run for invalid account")
			return nil, nil
		})
		res := verifyDBOptionsInjection(
			"Malicious script injection in wp_options 'widget_x' (account: ..)",
			"Database: alice_wp\nOption: widget_x")
		if res.Checked {
			t.Errorf("invalid account must not be checked, got %+v", res)
		}
	})
}

func TestVerifyDBPostInjection(t *testing.T) {
	details := "Database: alice_wp\nAffected post IDs: 12, 34\nPattern: base64_decode"
	msg := "WordPress posts contain base64_decode in database content (account: alice, 2 posts)"

	t.Run("resolved when posts cleaned", func(t *testing.T) {
		withWPVerifyDiscovery(t, "alice", "alice_wp", "wp_")
		withSiteQuery(t, func(_, _ string, _ ...any) ([]string, error) {
			return []string{"12\tclean body\t", "34\talso clean\t"}, nil
		})
		res := verifyDBPostInjection(msg, details)
		if !res.Checked || !res.Resolved {
			t.Errorf("want checked+resolved, got %+v", res)
		}
	})

	t.Run("unresolved when a post still injected", func(t *testing.T) {
		withWPVerifyDiscovery(t, "alice", "alice_wp", "wp_")
		withSiteQuery(t, func(_, query string, _ ...any) ([]string, error) {
			if !strings.Contains(query, "post_status='publish'") || !strings.Contains(query, "post_type NOT IN") {
				t.Fatalf("post verifier query does not mirror detector filters: %s", query)
			}
			return []string{"12\tclean\t", "34\tbad base64_decode($x)\t"}, nil
		})
		res := verifyDBPostInjection(msg, details)
		if !res.Checked || res.Resolved {
			t.Errorf("want checked+unresolved, got %+v", res)
		}
	})

	t.Run("not checked when pattern unknown", func(t *testing.T) {
		withWPVerifyDiscovery(t, "alice", "alice_wp", "wp_")
		res := verifyDBPostInjection(msg, "Database: alice_wp\nAffected post IDs: 12\nPattern: not_a_real_pattern")
		if res.Checked {
			t.Errorf("unknown pattern must not be checked, got %+v", res)
		}
	})

	t.Run("fallback checks multisite secondary prefixes", func(t *testing.T) {
		withWPVerifyMultisiteDiscovery(t, "alice", "alice_wp", "wp_")
		queriedSecondary := false
		withSiteQuery(t, func(_, query string, _ ...any) ([]string, error) {
			switch {
			case strings.Contains(query, "`wp_blogs`"):
				return []string{"2"}, nil
			case strings.Contains(query, "`wp_2_posts`"):
				queriedSecondary = true
				return []string{"34\tbad base64_decode($x)\t"}, nil
			case strings.Contains(query, "`wp_posts`"):
				return nil, nil
			default:
				return nil, nil
			}
		})
		res := verifyDBPostInjection(msg, details)
		if !queriedSecondary {
			t.Fatal("secondary multisite prefix was not queried")
		}
		if !res.Checked || res.Resolved {
			t.Errorf("want checked+unresolved, got %+v", res)
		}
	})
}

func TestVerifyDBSpamInjection(t *testing.T) {
	details := "Database: alice_wp"
	msg := "WordPress posts contain cloaked spam keyword 'viagra' (3 posts, account: alice)"

	t.Run("resolved when no spam remains", func(t *testing.T) {
		withWPVerifyDiscovery(t, "alice", "alice_wp", "wp_")
		withSiteQuery(t, func(_, _ string, _ ...any) ([]string, error) { return nil, nil })
		res := verifyDBSpamInjection(msg, details)
		if !res.Checked || !res.Resolved {
			t.Errorf("want checked+resolved, got %+v", res)
		}
	})

	t.Run("unresolved when spam still present", func(t *testing.T) {
		withWPVerifyDiscovery(t, "alice", "alice_wp", "wp_")
		withSiteQuery(t, func(_, _ string, _ ...any) ([]string, error) {
			return []string{"5\t<div style=\"position:absolute;left:-9999px\"><a href=http://x/buy-viagra>viagra</a></div>"}, nil
		})
		res := verifyDBSpamInjection(msg, details)
		if !res.Checked || res.Resolved {
			t.Errorf("want checked+unresolved, got %+v", res)
		}
	})
}

func TestVerifyDBOptionsInjectionUnescapesName(t *testing.T) {
	for _, stored := range []string{`Vendor\Plugin\Settings`, "tab\tname", "line\nname", " lead", "trail\u00a0"} {
		t.Run(fmt.Sprintf("%q", stored), func(t *testing.T) {
			withMockOS(t, &wpVerifyOS{t: t, account: "alice", dbName: "alice_wp"})
			payload := `<script src="https://loader.example.tk/a.js"></script>`
			esc := strings.NewReplacer(`\`, `\\`, "\n", `\n`, "\t", `\t`)
			mysqlclient.SetPerAccountQueryForTest(func(_ context.Context, _ mysqlclient.Creds, q string, args ...any) ([]string, error) {
				if len(args) == 0 && strings.Contains(q, "option_id LIMIT") && !strings.Contains(q, "<svg") {
					return []string{esc.Replace(stored) + "\t" + payload + "\t9"}, nil
				}
				if len(args) > 0 && args[0] == strings.Trim(stored, " \u00a0") {
					// Outer spaces are gone from the finding. A clean row of
					// the plain name must not answer for the flagged one.
					rows := []string{"a clean row"}
					if args[0] == stored || strings.Contains(q, "LOCATE(?, CAST(CONVERT(option_name ") && len(args) == 2 && args[1] == args[0] {
						rows = append(rows, payload)
					}
					return rows, nil
				}
				return nil, nil
			})
			t.Cleanup(func() { mysqlclient.SetPerAccountQueryForTest(nil) })
			fs := checkWPOptions("alice", wpDBCreds{dbName: "alice_wp", dbHost: "localhost", dbUser: "u"}, "wp_")
			if len(fs) != 1 || fs[0].Check != "db_options_injection" {
				t.Fatalf("scan: %+v", fs)
			}
			if res := verifyDBOptionsInjection(fs[0].Message, fs[0].Details); !res.Checked || res.Resolved {
				t.Fatalf("live injection re-check: %+v", res)
			}
		})
	}
}
