//go:build linux

package daemon

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

func realtimePHPChecks(t *testing.T, body string) map[string]alert.Severity {
	t.Helper()
	path := filepath.Join(t.TempDir(), "x.php")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	ch := make(chan alert.Finding, 8)
	fm := &FileMonitor{cfg: &config.Config{}, alertCh: ch}
	fm.checkPHPContent(openRawFd(t, path), path, "")
	return drainChecks(ch)
}

func TestRealtimeShellCallToleratesSpaceAndComments(t *testing.T) {
	for _, body := range []string{
		`<?php system ("sh -c ".$_POST['c']);`,
		"<?php system\t(\"sh -c \".$_POST['c']);",
		`<?php system/**/($_POST['c']);`,
		"<?php system//x\n($_POST['c']);",
		`<?php exec (implode(' ', $_GET['c']), $o); echo $o[0];`,
		`<?php echo "{${system ("sh -c ".$_POST['c'])}}";`,
		"<?php echo <<<X\n{${system/**/(\"sh -c \".$_POST['c'])}}\nX;",
		`<?php echo "{${eval/**/($_POST['c'])}}";`,
		`<?php echo "{${eval/**/(file_get_contents('php://input'))}}";`,
		"<?php system(\n\"sh -c \".$_POST['c']);",
		// Invalid UTF-8 must not shift one view of the source against the other.
		"<?php $a = '\xff\xff\xff\xff'; system (\"sh -c \".$_POST['c']);",
	} {
		if realtimePHPChecks(t, body)["webshell_content_realtime"] != alert.Critical {
			t.Errorf("no Critical finding for %q", body)
		}
	}
	for _, body := range []string{
		`<?php echo 'Your operating system (' . $_SERVER['HTTP_USER_AGENT'] . ')';`,
		"<?php\n// operating system (from $_SERVER['HTTP_USER_AGENT'])\necho 1;",
		"<?php exec (\n'php ' . $_SERVER['DOCUMENT_ROOT'] . '/cron.php');",
	} {
		if got := realtimePHPChecks(t, body); len(got) != 0 {
			t.Errorf("findings %v for %q", got, body)
		}
	}
}

// A comment between the name and its argument proves the same flow, so the
// file must reach the same automatic response.
func TestRealtimeCommentedShellCallIsConfirmed(t *testing.T) {
	_, asked := countResponses(t)
	for i, body := range []string{
		`<?php system($_POST['c']);`,
		`<?php system/**/($_POST['c']);`,
		"<?php system(#x\n$_POST['c']);",
	} {
		realtimePHPChecks(t, body)
		if *asked != i+1 {
			t.Fatalf("quarantine asked %d times after %q, want %d", *asked, body, i+1)
		}
	}
	realtimePHPChecks(t, `<?php namespace a; system/**/($_POST['c']);`)
	if *asked != 3 {
		t.Fatal("a call that may reach a namespaced function was confirmed")
	}
}

// Harmless code must not lose its file to a comment before an argument, and a
// server value must not cover for request input.
func TestConfirmedFlowNeedsACallWithRequestInput(t *testing.T) {
	_, confirmed := countResponses(t)
	for _, tc := range []struct {
		body string
		want map[string]alert.Severity
		asks int
	}{
		{"<?php $cmd = $_SERVER['DOCUMENT_ROOT'] . '/bin/export.sh';\nexec(\n // nightly export\n $cmd, $out);", nil, 0},
		{"<?php exec(/* cron */ $_SERVER['DOCUMENT_ROOT'] . '/x.sh', $out);\n$q = $_POST['q'];", map[string]alert.Severity{"webshell_content_realtime": alert.Critical}, 0},
		{"<?php $sql = $_POST['q'];\nclass A { public function exec(/* string */ $sql) {} }", nil, 0},
		{"<?php $sql = $_POST['q'];\nclass A { function &exec(/* string */ $sql) {} }", nil, 0},
		{"<?php $q = $_POST['q'];\n$o->exec(/* sql */ $q); A::exec(/* sql */ $q); new system(/**/ $q);", nil, 0},
		{"<?php $cmd = $_SERVER['DOCUMENT_ROOT'] . '/bin/export.sh'; exec($cmd, $out);", map[string]alert.Severity{"webshell_content_realtime": alert.Critical}, 0},
		{"<?php $sql = $_POST['q'];\nclass A { public function exec($sql) {} }", map[string]alert.Severity{"webshell_content_realtime": alert.Critical}, 0},
		{"<?php $c = $_SERVER['DOCUMENT_ROOT'] . ' ' . $_POST['c'];\nsystem(/**/$c);", map[string]alert.Severity{"webshell_content_realtime": alert.Critical}, 1},
		{"<?php $c = $_SERVER['DOCUMENT_ROOT'] . \"; $_FILES[c]\";\nsystem(/**/$c);", map[string]alert.Severity{"webshell_content_realtime": alert.Critical}, 1},
		// Request text can reach a server value in too many ways to prove, so
		// this alerts and leaves the file.
		{"<?php $_SERVER['DOCUMENT_ROOT'] = $_POST['c'];\nsystem(/**/$_SERVER['DOCUMENT_ROOT']);", map[string]alert.Severity{"webshell_content_realtime": alert.Critical}, 0},
		{"<?php $function & eval/**/($_POST['c']);", map[string]alert.Severity{"webshell_content_realtime": alert.Critical}, 1},
		{"<?php $a = ['x' => eval/**/($_POST['c'])];", map[string]alert.Severity{"webshell_content_realtime": alert.Critical}, 1},
		{"<?php $a = $b ? 1:eval/**/($_POST['c']);", map[string]alert.Severity{"webshell_content_realtime": alert.Critical}, 1},
	} {
		*confirmed = 0
		if got := realtimePHPChecks(t, tc.body); !maps.Equal(got, tc.want) || *confirmed != tc.asks {
			t.Errorf("%q: findings %v, want %v; quarantine asked %d times, want %d", tc.body, got, tc.want, *confirmed, tc.asks)
		}
	}
}

// A call that a namespaced function may answer only alerts, with or without a
// comment in it.
func TestRealtimeCommentedCallInNamespaceAlerts(t *testing.T) {
	_, confirmed := countResponses(t)
	for _, body := range []string{
		"<?php namespace a;\n$c = $_POST['c'];\nsystem/**/($c);",
		"<?php namespace a; assert/**/($_POST['c']);",
		"<?php use function b\\system;\n$c = $_POST['c'];\nsystem/**/($c);",
	} {
		if realtimePHPChecks(t, body)["webshell_content_realtime"] != alert.Critical {
			t.Errorf("no Critical finding for %q", body)
		}
	}
	if *confirmed != 0 {
		t.Errorf("quarantine asked %d times", *confirmed)
	}
}

func TestRealtimePackedPayloadToleratesSpaceAndComments(t *testing.T) {
	_, confirmed := countResponses(t)
	long := strings.Repeat("c3lzdGVt", 9)
	for _, body := range []string{
		"<?php eval(base64_decode('c3lzdGVtKCRfR0VUWzBdKTs='));",
		"<?php eval/**/(base64_decode('c3lzdGVtKCRfR0VUWzBdKTs='));",
		"<?php eval/**/(base64_decode('" + long + "'));",
		"<?php eval (base64_decode/**/('" + long + "'));",
		"<?php eval#\n(gzinflate(base64_decode('" + long + "')));",
		"<?php $a = ['x' => eval/**/(base64_decode('" + long + "'))];",
		"<?php echo \"{${eval/**/(base64_decode('" + long + "'))}}\";",
		"<?php $a = '\xff\xff\xff\u212a'; eval/**/(base64_decode('" + long + "'));",
	} {
		*confirmed = 0
		if got := realtimePHPChecks(t, body); len(got) != 1 || *confirmed != 1 {
			t.Errorf("%q: findings %v, quarantine asked %d times", body, got, *confirmed)
		}
	}
	*confirmed = 0
	for _, body := range []string{
		"<?php eval (base64_decode($x));",
		"<?php eval/**/(trim(base64_decode($x)));",
		"<?php eval(//x\ntrim(gzinflate($x)));",
		"<?php assert/**/(base64_decode($x));",
		"<?php namespace a; assert/**/(base64_decode('" + long + "'));",
	} {
		if realtimePHPChecks(t, body)["obfuscated_php_realtime"] != alert.Critical {
			t.Errorf("no Critical finding for %q", body)
		}
	}
	for _, body := range []string{
		"<?php assert(\n  strlen(base64_decode($key)) === 32\n);",
		"<?php $o->eval (base64_decode($x)); function eval/**/(base64_decode $x) {}",
		"<?php eval ($template);\n$x = base64_decode($y);",
		"<?php echo 'eval (base64_decode($x))'; // eval (base64_decode($x))",
	} {
		if got := realtimePHPChecks(t, body); len(got) != 0 {
			t.Errorf("%q: findings %v", body, got)
		}
	}
	if *confirmed != 0 {
		t.Errorf("quarantine asked %d times", *confirmed)
	}
}

// Uploads and known web shell names are read further than other PHP files.
func TestCommentedShellPastTheHeadIsConfirmed(t *testing.T) {
	_, confirmed := countResponses(t)
	filler := "<?php\n" + strings.Repeat("$a[] = 'some filler text';\n", 1500)
	for name, check := range map[string]string{
		"wp-content/uploads/x.php": "php_in_uploads_realtime",
		"site/c99.php":             "webshell_realtime",
	} {
		for _, call := range []string{
			"system($_POST['c']);",
			"system/**/($_POST['c']);",
			"eval/**/(base64_decode('c3lzdGVtKCRfR0VUWzBdKTs='));",
		} {
			*confirmed = 0
			got := analyzedChecks(t, name, filler+call)
			if want := map[string]alert.Severity{check: alert.Critical}; !maps.Equal(got, want) || *confirmed != 1 {
				t.Errorf("%s %s: findings %v, want %v; quarantine asked %d times", name, call, got, want, *confirmed)
			}
		}
		if got := analyzedChecks(t, name, filler+"namespace a; system/**/($_POST['c']);"); got[check] != alert.Critical {
			t.Errorf("%s: no Critical finding for a namespaced call: %v", name, got)
		}
	}
}

// An encoded payload that checkPHPContent reads keeps the name of its own check
// where the location also has one.
func TestPackedPayloadInUploadsKeepsItsCheck(t *testing.T) {
	_, confirmed := countResponses(t)
	for _, name := range []string{"wp-content/uploads/x.php", "site/c99.php"} {
		*confirmed = 0
		got := analyzedChecks(t, name, "<?php eval(gzinflate(base64_decode('c3lzdGVtKCRfR0VUWzBdKTs=')));")
		if want := map[string]alert.Severity{"obfuscated_php_realtime": alert.Critical}; !maps.Equal(got, want) || *confirmed != 1 {
			t.Errorf("%s: findings %v, want %v; quarantine asked %d times", name, got, want, *confirmed)
		}
	}
}
