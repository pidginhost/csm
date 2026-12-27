package checks

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
)

func TestPHPProcessArgumentBoundaries(t *testing.T) {
	h := newPHPHost(t)
	for _, tc := range []struct {
		name, args string
		want       int
	}{
		// lsphp reads only the letter, so the next argument is the settings file.
		{"text behind the settings option", "-cX\x00/srv/site.php\x00/tmp/run.php", int(alert.Critical)},
		{"settings file in a temporary directory", "-cX\x00/tmp/php.ini\x00/srv/site.php", -1},
		{"text behind the quiet option", "-qX\x00/tmp/run.php", int(alert.Critical)},
		{"source option", "-sX\x00/tmp/run.php", int(alert.Critical)},
		{"lint option", "-l\x00-cX\x00/tmp/php.ini\x00/tmp/run.php", int(alert.Critical)},
		{"site script with source option", "-s\x00/srv/site.php\x00/tmp/data", -1},
		{"bind mode", "-bX\x00/tmp/socket\x00/tmp/data", -1},
		{"bind letter in settings value", "-c\x00-b\x00/tmp/run.php", int(alert.Critical)},
		{"unknown option with value", "-d\x00memory_limit=64M\x00/tmp/run.php", int(alert.High)},
		{"unknown option with attached value", "-f/tmp/run.php", int(alert.High)},
		{"unstructured title", " /tmp/run.php", int(alert.High)},
		{"empty argument", "\x00/tmp/run.php", int(alert.High)},
		{"long path with visible directory", "/srv/" + strings.Repeat("x/", maxScriptPathParts) + "tmp/run.php", int(alert.High)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmdline := "lsphp\x00" + tc.args + "\x00"
			if strings.HasPrefix(tc.args, " ") {
				cmdline = "lsphp" + tc.args + "\x00"
			}
			got, stop := phpOutcome(t, h, phpWorker{cwd: "/", cmdline: cmdline})
			if got != tc.want || stop != (tc.want == int(alert.Critical)) {
				t.Errorf("severity %d, stopped %v, want %d", got, stop, tc.want)
			}
		})
	}
}

func TestPHPProcessResolvesLinksInWorkerRoot(t *testing.T) {
	h := newPHPHost(t)
	cage := t.TempDir()
	name := filepath.Join(h.site, "page.php")
	if err := os.MkdirAll(cage+h.site, 0755); err != nil {
		t.Fatal(err)
	}
	worker := phpWorker{cmdline: "lsphp\x00" + name + "\x00", root: cage, cwd: cage + h.site}
	for _, inCage := range []bool{false, true} {
		link := name
		want := -1
		if inCage {
			link = cage + name
			want = int(alert.Critical)
		}
		if err := os.Symlink("/tmp/task.php", link); err != nil {
			t.Fatal(err)
		}
		if got, stop := phpOutcome(t, h, worker); got != want || stop != inCage {
			t.Errorf("link in cage %v, severity %d, stopped %v", inCage, got, stop)
		}
		if err := os.Remove(link); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPHPProcessRechecksCachedTempMatch(t *testing.T) {
	h := newPHPHost(t)
	script := filepath.Join(h.tmp, strings.Repeat("d", 60), "run.php")
	if err := errors.Join(os.WriteFile(script, nil, 0600), os.Chown(script, phpWorkerUID(), -1)); err != nil {
		t.Fatal(err)
	}
	title := []byte(lsphpTitleOf(script))
	withMockOS(t, phpWorker{cwd: "/", cmdline: string(title)})
	scripts := newPHPScripts(t.Context(), h.cfg)
	if risk := scripts.judge("700", title); risk == nil || risk.severity != alert.Critical {
		t.Fatalf("initial risk = %+v", risk)
	}
	if err := os.Remove(script); err != nil {
		t.Fatal(err)
	}
	if risk := scripts.judge("700", title); risk != nil && risk.severity == alert.Critical {
		t.Errorf("cached file still qualifies for termination: %+v", risk)
	}
}

type unreadablePHPDir struct{ phpWorker }

func (w unreadablePHPDir) Open(name string) (*os.File, error) {
	if strings.HasSuffix(name, "/unreadable/") {
		return nil, os.ErrPermission
	}
	return w.phpWorker.Open(name)
}

func TestPHPProcessUnreadableTempOwner(t *testing.T) {
	h := newPHPHost(t)
	sub := filepath.Join(h.tmp, "unreadable")
	if err := os.Mkdir(sub, 0700); err != nil {
		t.Fatal(err)
	}
	uid := phpWorkerUID()
	for _, own := range []bool{false, true} {
		parent, child := uid, uid+1
		if own {
			parent, child = child, parent
		}
		w := unreadablePHPDir{phpWorker{cwd: "/", cmdline: "lsphp:lib/index.php\x00", owners: map[string]int{h.tmp: parent, sub: child}}}
		withMockOS(t, w)
		ctx, collector := withIncompleteCheckCollector(t.Context())
		risk := newPHPScripts(ctx, h.cfg).judge("700", []byte(w.cmdline))
		if !collector.hasFailed("php_processes") || own != (risk != nil) || risk != nil && risk.severity != alert.High {
			t.Errorf("worker owns unreadable directory %v, risk %+v, incomplete %v", own, risk, collector.hasFailed("php_processes"))
		}
	}
}
