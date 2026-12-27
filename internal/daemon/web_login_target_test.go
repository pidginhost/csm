package daemon

import (
	"testing"

	"github.com/pidginhost/csm/internal/config"
)

func postsFinding(uri string, n int) map[string]int {
	resetAccessLogTrackerState()
	cfg := &config.Config{}
	cfg.Thresholds.XMLRPCThreshold = 30
	got := map[string]int{}
	for range n {
		for _, f := range parseAccessLogBruteForce(makeAccessLogLine("203.0.113.5", "POST", uri), cfg) {
			got[f.Check]++
		}
	}
	return got
}

func TestLiveLoginCountsEveryTargetSpelling(t *testing.T) {
	defer resetAccessLogTrackerState()
	for uri, check := range map[string]string{
		"/wp-login.php": "wp_login_bruteforce", "/wp-login%2Ephp": "wp_login_bruteforce",
		"/x#22/../wp-login.php": "wp_login_bruteforce", // haproxy writes a quote as #22
		"/xmlrpc.php":           "xmlrpc_abuse", "/xmlrpc%2ephp": "xmlrpc_abuse", "/xmlrpc.ph%70": "xmlrpc_abuse",
		"/phpmyadmin/%69ndex.php": "admin_panel_bruteforce", "/phpmyadmin//index.php": "admin_panel_bruteforce",
		"/administrator/x/../index.php": "admin_panel_bruteforce", "/x#22/../pma/index.php": "admin_panel_bruteforce",
		"/wp-login%252Ephp": "", "/submit?next=/wp-login.php": "",
	} {
		got := postsFinding(uri, 400)
		if check == "" && len(got) != 0 || check != "" && got[check] != 1 {
			t.Errorf("400 POST %s: %v, want one %q", uri, got, check)
		}
	}
}

// A directory request runs the directory's index.php.
func TestAdminPanelDirectoryIsItsIndex(t *testing.T) {
	defer resetAccessLogTrackerState()
	for _, uri := range []string{"/administrator/index.php", "/administrator/", "/administrator/?x=1", "/site/administrator/index%2Ephp",
		"/administrator/.", "/%61dministrator//", "/administrator/#x", "/phpmyadmin/", "/pma/", "/phpMyAdmin/"} {
		if got := postsFinding(uri, 400); got["admin_panel_bruteforce"] != 1 {
			t.Errorf("400 POST %s: %v, want one admin_panel_bruteforce", uri, got)
		}
	}
	for _, uri := range []string{"/administrator", "/administrator/components/com_x/upload.php", "/administrator/components/", "/my-pma/", "/?next=/administrator/"} {
		if got := postsFinding(uri, 400); len(got) != 0 {
			t.Errorf("400 POST %s: %v, want none", uri, got)
		}
	}
}

func TestAdminPanelIndexMustBeTheScript(t *testing.T) {
	defer resetAccessLogTrackerState()
	for _, path := range []string{"/submit?next=/administrator/index.php", "/phpmyadmin/index.php.bak", "/pma/index.php5", "/administrator/index%2ephp.txt"} {
		if got := postsFinding(path, accessLogAdminPanelThreshold); len(got) != 0 {
			t.Errorf("ordinary POST %q raised %v", path, got)
		}
	}
	if got := postsFinding("/site/administrator/index.php/path", accessLogAdminPanelThreshold); got["admin_panel_bruteforce"] != 1 {
		t.Errorf("lost index.php with path info: %v", got)
	}
}
