package signatures

import "testing"

// The realtime selector must let the shared parser decide the action.
func TestCrawlerRedirectActionFlags(t *testing.T) {
	scanner := loadRepoScanner(t)
	const rule = "RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule ^ https://other.example/ "
	for flags, want := range map[string]bool{
		"[R=404,R]":           true,
		"[F,R=temp]":          true,
		"[P,R=permanent]":     true,
		"[G,R=seeother]":      true,
		"[P,redirect=302]":    true,
		"[R=302,F]":           false,
		"[R=302,P]":           false,
		`[F,E="A:x,R=302,y"]`: false,
	} {
		if got := hasRule(scanner.ScanContent([]byte(rule+flags+"\n"), ".htaccess"), "spam_htaccess_redirect"); got != want {
			t.Errorf("%s matched = %v, want %v", flags, got, want)
		}
	}
}
