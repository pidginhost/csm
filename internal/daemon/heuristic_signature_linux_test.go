//go:build linux

package daemon

import (
	"crypto/sha256"
	"fmt"
	"maps"
	"os"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/checks"
	"github.com/pidginhost/csm/internal/config"
)

// packedShell matches a Critical web shell signature and is dense enough for
// the inline quarantine checks.
var packedShell = "$c99sh_ver='1'; $k=$argv; call_user_func($k[0],$k[1]);\n/* " +
	strings.Repeat("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-", 32) + " */\n"

// countResponses counts the files handed to each inline quarantine.
func countResponses(t *testing.T) (signature, confirmed *int) {
	t.Helper()
	signature, confirmed = new(int), new(int)
	oldSignature, oldConfirmed := inlineQuarantineSignature, inlineQuarantineConfirmedPHP
	t.Cleanup(func() { inlineQuarantineSignature, inlineQuarantineConfirmedPHP = oldSignature, oldConfirmed })
	inlineQuarantineSignature = func(*config.Config, *alert.Finding, string, []byte, os.FileInfo) (string, bool, *alert.Finding) {
		*signature++
		return "", false, nil
	}
	inlineQuarantineConfirmedPHP = func(*config.Config, *alert.Finding, string, []byte, os.FileInfo, int) (string, bool, *alert.Finding) {
		*confirmed++
		return "", false, nil
	}
	return signature, confirmed
}

func TestHeuristicHitDoesNotSkipSignatures(t *testing.T) {
	useShippedRules(t)
	signature, confirmed := countResponses(t)
	filler := strings.Repeat("// filler line\n", 2400)
	for _, tc := range []struct{ name, body, heuristic string }{
		{"site/x.php", packedShell, ""},
		{"site/x.php", "// pastebin.com/raw\n" + packedShell, "php_dropper_realtime"},
		{"site/x.php", "// raw.githubusercontent.com fwrite(\n" + packedShell, "php_dropper_realtime"},
		{"site/x.php", "// system($_GET['a'])\n" + packedShell, "webshell_content_realtime"},
		{"site/x.php", "// exec('a' . $_GET['a'])\n" + packedShell, "webshell_content_realtime"},
		{"site/x.php", "if (0) system ('a' . $_GET['a']);\n" + packedShell, "webshell_content_realtime"},
		{"site/x.php", "if (0) eval(base64_decode($a));\n" + packedShell, "obfuscated_php_realtime"},
		{"site/x.php", "/* 'base' 64_dec eval( */\n" + packedShell, "obfuscated_php_realtime"},
		{"site/x.php", "/* eval( " + strings.Repeat(".= \"", 51) + " */\n" + packedShell, "obfuscated_php_realtime"},
		{"site/x.php", packedShell + filler + "// eval(base64_decode(\n", "obfuscated_php_realtime"},
		{"site/x.php", packedShell + filler + "/* 'base' 64_dec eval( */\n", "obfuscated_php_realtime"},
		{"site/x.php", packedShell + filler + "/* eval( " + strings.Repeat(".= \"", 51) + " */\n", "obfuscated_php_realtime"},
		{"site/c99.php", "// system($_GET['a'])\n" + packedShell, "webshell_realtime"},
		{"wp-content/uploads/x.php", "// system($_GET['a'])\n" + packedShell, "php_in_uploads_realtime"},
		{".ssh/x.php", packedShell, "php_in_sensitive_dir_realtime"},
	} {
		*signature = 0
		got := analyzedChecks(t, tc.name, "<?php\n"+tc.body)
		want := map[string]alert.Severity{"signature_match_realtime": alert.Critical}
		if tc.heuristic != "" {
			want[tc.heuristic] = alert.Critical
		}
		if *signature != 1 || !maps.Equal(got, want) {
			t.Errorf("%s %.40q: quarantine asked %d times, findings %v, want %v", tc.name, tc.body, *signature, got, want)
		}
	}
	if *confirmed != 0 {
		t.Errorf("decoys were confirmed %d times", *confirmed)
	}
}

// A decoy must not stand in front of a confirmed payload either, and a
// confirmed payload has had its one file response.
func TestHeuristicHitDoesNotSkipConfirmedPayload(t *testing.T) {
	useShippedRules(t)
	signature, confirmed := countResponses(t)
	const packed = "eval(base64_decode('c3lzdGVtKCRfR0VUWzBdKTs='));\n"
	for _, tc := range []struct{ name, body string }{
		{"site/x.php", packed + packedShell},
		{"site/x.php", "// pastebin.com/raw\n" + packed + packedShell},
		{"site/x.php", "// pastebin.com/raw\nsystem($_GET['a']);\n" + packedShell},
		{".ssh/x.php", "system($_GET['a']);\n" + packedShell},
	} {
		*signature, *confirmed = 0, 0
		got := analyzedChecks(t, tc.name, "<?php\n"+tc.body)
		if *confirmed != 1 || *signature != 0 {
			t.Errorf("%s %.40q: confirmed response asked %d times, signature response %d times, findings %v", tc.name, tc.body, *confirmed, *signature, got)
		}
	}
}

// A stock file that trips a heuristic keeps its alert, but must never reach
// the rules that can quarantine it.
func TestHeuristicHitOnVerifiedCoreFileSkipsSignatures(t *testing.T) {
	useShippedRules(t)
	signature, confirmed := countResponses(t)
	t.Cleanup(checks.GlobalCMSCache().Clear)
	for name, heuristic := range map[string]string{
		"site/x.php":               "webshell_content_realtime",
		"site/c99.php":             "webshell_realtime",
		"wp-content/uploads/x.php": "php_in_uploads_realtime",
	} {
		body := "<?php\n// system($_GET['a'])\n" + packedShell
		checks.GlobalCMSCache().Add(fmt.Sprintf("%x", sha256.Sum256([]byte(body))), int64(len(body)))
		got := analyzedChecks(t, name, body)
		if want := map[string]alert.Severity{heuristic: alert.Critical}; !maps.Equal(got, want) || *signature+*confirmed != 0 {
			t.Errorf("%s: findings %v, want %v; %d file responses", name, got, want, *signature+*confirmed)
		}
	}
}
