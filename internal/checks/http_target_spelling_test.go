package checks

import (
	"fmt"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/config"
)

// The web server decodes and cleans a path before it picks the script, so
// every spelling that reaches the script counts.
func TestDomlogCountsEveryTargetSpelling(t *testing.T) {
	long := "/" + strings.Repeat("./", accessLogURILimit)
	for _, tc := range []struct {
		method, uri, check string
		want               int
	}{
		{"POST", "/wp-login.php", "wp_login_bruteforce", 1},
		{"POST", "/wp-login%2Ephp", "wp_login_bruteforce", 1},
		{"POST", "/blog/%77p-login.php?x=1", "wp_login_bruteforce", 1},
		{"POST", "/wp-login.php/x", "wp_login_bruteforce", 1},
		{"POST", "/wp-login.php#/../x", "wp_login_bruteforce", 1},
		{"POST", "http://example.com/wp-login%2ephp", "wp_login_bruteforce", 1},
		{"POST", long + "wp-login.php", "wp_login_bruteforce", 1},
		{"POST", "/%zz/wp-login%2Ephp", "wp_login_bruteforce", 1},
		{"POST", "/xmlrpc%2ephp", "xmlrpc_abuse", 1},
		{"POST", "/xmlrpc.ph%70", "xmlrpc_abuse", 1},
		{"POST", "/wp-comments-post.php#x", "wp_comment_flood", 1},
		{"GET", "/?author=1", "wp_user_enumeration", 1},
		{"GET", "/?a&author=1", "wp_user_enumeration", 1},
		{"GET", "/?%61uthor=1", "wp_user_enumeration", 1},
		{"GET", "/?a&+author%00x=n1", "wp_user_enumeration", 1},
		{"GET", "/wp-json/wp/v2/user%73", "wp_user_enumeration", 1},
		{"GET", "/wp-json//wp/v2/Users/", "wp_user_enumeration", 1},
		{"GET", "/wp-json/wp/v2/users?x=/users/me", "wp_user_enumeration", 1},
		{"GET", "/?rest_route=/wp/v2/users", "wp_user_enumeration", 1},
		{"GET", "/?rest_route=%2Fwp%2Fv2%2Fusers", "wp_user_enumeration", 1},
		{"GET", "/index.php?x=1&rest.route=/wp/v2/users/", "wp_user_enumeration", 1},
		// Decoding once: this text names another file.
		{"POST", "/wp-login%252Ephp", "wp_login_bruteforce", 0},
		{"GET", "/?%2561uthor=1", "wp_user_enumeration", 0},
		{"GET", "/%3Fauthor=1", "wp_user_enumeration", 0},
		// Ordinary use that a wider match must not start counting.
		{"POST", "/submit?next=/wp-login.php", "wp_login_bruteforce", 0},
		{"POST", "/my-wp-login.php", "wp_login_bruteforce", 0},
		{"GET", "/wp-admin/edit.php?post_type=post&author=1", "wp_user_enumeration", 0},
		{"GET", "/search.php?keywords=x&author=bob7&start=10", "wp_user_enumeration", 0},
		{"GET", "/?q=x&author=smith", "wp_user_enumeration", 0},
		{"GET", "/wp-json/wp/v2/users/me?context=edit", "wp_user_enumeration", 0},
		{"GET", "/?rest_route=/wp/v2/users/me", "wp_user_enumeration", 0},
		{"GET", "/?rest_route=/wp/v2/users/7", "wp_user_enumeration", 0},
	} {
		var lines []string
		for i := range 60 {
			lines = append(lines, domlogTestLine("203.0.113.60", i, tc.method, tc.uri, 200, "Mozilla/5.0"))
		}
		cfg := &config.Config{}
		cfg.Thresholds.XMLRPCThreshold = 30
		_, findings := scanDomlogFile(t, cfg, nopBotClassifier{}, lines)
		n := 0
		for _, f := range findings {
			if f.Check == tc.check {
				n++
			}
		}
		if n != tc.want {
			t.Errorf("60 %s %.60s: %d %s findings, want %d", tc.method, tc.uri, n, tc.check, tc.want)
		}
	}
}

// Asking for one user after another names them all, wherever the id stands.
func TestDomlogCountsDistinctUsersInEverySpelling(t *testing.T) {
	for uri, status := range map[string]int{
		"/blog/?x&author=%d":            200,
		"/?rest_route=/wp/v2/users/%d":  200,
		"/x/wp-admin/a.php?x&author=%d": 301, // no such file: the site's front page redirects to the author
	} {
		var lines []string
		for i := range 5 {
			lines = append(lines, domlogTestLine("203.0.113.61", i, "GET", fmt.Sprintf(uri, i+1), status, "Mozilla/5.0"))
		}
		_, findings := scanDomlogFile(t, &config.Config{}, nopBotClassifier{}, lines)
		if len(findings) != 1 || findings[0].Check != "wp_user_enumeration" {
			t.Errorf("%s: %+v, want one wp_user_enumeration", uri, findings)
		}
	}
}

// PHP keeps the last of a repeated parameter, and WordPress puts rest_route
// and id from the query before the path, so a fixed first id is a decoy.
func TestDomlogCountsLookupsBehindADecoyID(t *testing.T) {
	for _, uri := range []string{
		"/blog/?author=1&author=%d",
		"/blog/?author=%d&author=1",
		"/index.php/?author=1&author=%d",
		"/blog/?author=1&rest_route=/wp/v2/users/%d",
		"/?rest_route=/wp/v2/users/1&rest_route=/wp/v2/users/%d",
		"/wp-json/wp/v2/users/1?rest_route=/wp/v2/users/%d",
		"/wp-json/wp/v2/users/1?id=%d",
		"/?rest_route=/wp/v2/users/1&id=%d",
		"/wp-json/wp/v2/users/1/../%d",
	} {
		var lines []string
		for i := range 5 {
			lines = append(lines, domlogTestLine("203.0.113.63", i, "GET", fmt.Sprintf(uri, i+2), 301, "Mozilla/5.0"))
		}
		_, findings := scanDomlogFile(t, &config.Config{}, nopBotClassifier{}, lines)
		if len(findings) != 1 || findings[0].Check != "wp_user_enumeration" {
			t.Errorf("%s: %+v, want one wp_user_enumeration", uri, findings)
		}
	}
}

// Only the post and media lists link an author filter. WordPress's front page
// answers for any other script name that does not exist, and names the author.
func TestDomlogAdminAuthorFilterIsNarrow(t *testing.T) {
	for _, tc := range []struct {
		uri            string
		known, unknown int // status for the site's four authors, and for other ids
		want           int
	}{
		{"/wp-admin/edit.php?author=%d", 200, 200, 0},
		{"/blog/wp-admin/edit.php?author=%d", 302, 302, 0},
		{"/wp-admin/upload.php?author=%d", 200, 200, 0},
		{"/wp-admin/x.php?author=%d", 200, 404, 1},
		{"/wp-admin/x.php?author=%d", 301, 404, 1},
		{"/wp-admin/x.php?author=%d", 200, 200, 1},
		{"/x/wp-admin/edit.php?author=%d", 200, 404, 1},
		{"/index.php/wp-admin/edit.php?author=%d", 200, 200, 1},
		{"/index.php/wp-admin/edit.php?author=%d", 301, 301, 1},
	} {
		var lines []string
		for i := range 20 {
			status := tc.known
			if i >= 4 {
				status = tc.unknown
			}
			lines = append(lines, domlogTestLine("203.0.113.64", i, "GET", fmt.Sprintf(tc.uri, i+1), status, "Mozilla/5.0"))
		}
		_, findings := scanDomlogFile(t, &config.Config{}, nopBotClassifier{}, lines)
		n := 0
		for _, f := range findings {
			if f.Check == "wp_user_enumeration" {
				n++
			}
		}
		if n != tc.want {
			t.Errorf("%s (%d, %d): %d findings, want %d", tc.uri, tc.known, tc.unknown, n, tc.want)
		}
	}
}
