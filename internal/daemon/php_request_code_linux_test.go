//go:build linux

package daemon

import (
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
)

// The request picks the code to run here, so the file gets the response of
// every other confirmed web shell. No signature or YARA rule is loaded.
func TestRealtimeRequestCodeIsConfirmed(t *testing.T) {
	_, confirmed := countResponses(t)
	filler := strings.Repeat("$a[] = 'some filler text';\n", 4500)
	for _, body := range []string{
		"$_GET['a']($_GET['b']);",
		"$f = $_GET['a'];\n$f($_GET['b']);",
		"call_user_func($_GET['a'], $_GET['b']);",
		"$c = $_GET['c'];\necho `$c`;",
		"echo `{$_GET['c']}`;",
	} {
		*confirmed = 0
		if got := realtimePHPChecks(t, "<?php\n"+body); got["webshell_content_realtime"] != alert.Critical || *confirmed != 1 {
			t.Errorf("%q: findings %v, quarantine asked %d times", body, got, *confirmed)
		}
		// Only the start of a file has a known context.
		*confirmed = 0
		if got := realtimePHPChecks(t, "<?php\n"+filler+body+"\n"); got["webshell_content_realtime"] != alert.Critical || *confirmed != 0 {
			t.Errorf("%q at the end: findings %v, quarantine asked %d times", body, got, *confirmed)
		}
	}
}

func TestRealtimeRequestCodeNeedsReview(t *testing.T) {
	_, confirmed := countResponses(t)
	for _, body := range []string{
		"$_GET[$key] = 'trim'; $_GET['filter']($_POST['text']);",
		"$_GET['text'] = 'label'; $_GET['filter']($_GET['text']);",
		"check($_GET); foreach ($_GET as $f => $v) $f($v);",
	} {
		*confirmed = 0
		got := realtimePHPChecks(t, "<?php\n"+body)
		if got["webshell_content_realtime"] != alert.Critical || *confirmed != 0 {
			t.Errorf("%q: findings %v, quarantine asked %d times", body, got, *confirmed)
		}
	}
}

func TestRealtimeRequestDispatchStaysQuiet(t *testing.T) {
	filler := strings.Repeat("$a[] = 'some filler text';\n", 4500)
	for _, body := range []string{
		"$f = $_GET['a'];\nif (in_array($f, ['show', 'hide'], true)) $f($_GET['b']);",
		"$m = $_GET['a'];\n$this->$m($_GET['b']);",
		"$q = $_GET['q'];\necho `uptime`;",
		"$q = \"SELECT `id` FROM `t` WHERE a = '$_GET[a]'\";",
	} {
		for _, src := range []string{"<?php\n" + body, "<?php\n" + filler + body + "\n"} {
			if got := realtimePHPChecks(t, src); len(got) != 0 {
				t.Errorf("%q: findings %v", body, got)
			}
		}
	}
}

// The end of a large file is read from a fixed distance, so it can start inside
// a string, a comment or page text.
func TestRealtimeTailIsJudgedWhereverItStarts(t *testing.T) {
	countResponses(t)
	for name, start := range map[string][3]string{
		"single quotes": {"$s = '", "say \"hi /* <?php\n", "';\n"},
		"double quotes": {"$s = \"", "it's /* <?php\n", "\";\n"},
		"heredoc":       {"$s = <<<TXT\n", "it's \" /* '\n", "TXT;\n"},
		"nowdoc":        {"$s = <<<'TXT'\n", "it's \" /* '\n", "TXT;\n"},
		"block comment": {"/* ", "it's \" // <?php\n", "*/\n"},
		"line comment":  {"// ", "it's \" /* <?php ", "\n"},
		"inline HTML":   {"?>\n", "<p>it's \" /*</p>\n", "<?php\n"},
		"code":          {"", "$a[] = 'say \" /*';\n", ""},
	} {
		src := "<?php\n" + start[0] + strings.Repeat(start[1], 1+2*phpRealtimeHeadBytes/len(start[1])) + start[2]
		for _, body := range []string{"$_GET['a']($_GET['b']);\n", "$f = $_GET['a'];\n$f($_GET['b']);\n"} {
			if got := realtimePHPChecks(t, src+body); got["webshell_content_realtime"] != alert.Critical {
				t.Errorf("%s, %q: findings %v", name, body, got)
			}
		}
	}
}
