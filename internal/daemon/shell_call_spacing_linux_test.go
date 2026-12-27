//go:build linux

package daemon

import (
	"os"
	"path/filepath"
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
	asked := 0
	old := inlineQuarantineConfirmedPHP
	t.Cleanup(func() { inlineQuarantineConfirmedPHP = old })
	inlineQuarantineConfirmedPHP = func(*config.Config, *alert.Finding, string, []byte, os.FileInfo, int) (string, bool, *alert.Finding) {
		asked++
		return "", false, nil
	}
	for i, body := range []string{
		`<?php system($_POST['c']);`,
		`<?php system/**/($_POST['c']);`,
		"<?php system(#x\n$_POST['c']);",
	} {
		realtimePHPChecks(t, body)
		if asked != i+1 {
			t.Fatalf("quarantine asked %d times after %q, want %d", asked, body, i+1)
		}
	}
	realtimePHPChecks(t, `<?php namespace a; system/**/($_POST['c']);`)
	if asked != 3 {
		t.Fatal("a call that may reach a namespaced function was confirmed")
	}
}
