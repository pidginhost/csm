package checks

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

func TestCheckShellStartupFilesReportsLoaderWithNUL(t *testing.T) {
	resetScanAccount(t)
	home := shellTestDir(t)
	withAccountHomeRoots(t, home)
	withJailMountRoots(t)
	withShellCleanRoots(t, home, t.TempDir())
	loader := testLoaderLine()
	for user, body := range map[string]string{
		"plain":  "#\n" + loader + "\n",
		"before": "#\x00\n" + loader + "\n",
		"inside": strings.Replace(loader, "base64", "base\x0064", 1) + "\n",
		"marker": "\x00" + testLoaderMarker + "\n",
	} {
		t.Run(user, func(t *testing.T) {
			path := filepath.Join(home, user, ".bashrc")
			writeShellTestFile(t, path, body, 0644)
			findings := CheckShellStartupFiles(context.Background(), &config.Config{}, nil)
			if !hasFindingPath(findings, "shell_startup_backdoor", path) {
				t.Error("loader not reported")
			}
			if user == "plain" {
				return
			}
			findings = slices.DeleteFunc(findings, func(f alert.Finding) bool { return f.FilePath != path })
			// The reported lines are those of a copy without the NUL bytes, so
			// nothing may be cut out of the file by them.
			if actions := AutoCleanShellLoaders(shellCleanConfig(t), findings); len(actions) != 0 {
				t.Errorf("actions = %+v, want none", actions)
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != body {
				t.Errorf("file = %q, %v, want it unchanged", got, err)
			}
		})
	}
}

func TestShellStartupNULWithoutLoaderIsSilent(t *testing.T) {
	loader := testLoaderLine()
	for _, body := range []string{
		"\x00\x00\x00\x00",
		"alias ll='ls -l'\x00\nexport EDITOR=vi\n",
		"#\x00 " + loader + "\n",
	} {
		if hits := loaderLines([]byte(body), startupInspection); len(hits) != 0 {
			t.Errorf("%q: hits = %+v, want none", body, hits)
		}
	}
}

func TestWatchedShellFileWithNULStaysCritical(t *testing.T) {
	blob := base64.StdEncoding.EncodeToString([]byte("nohup /var/lib/.cache/worker --quiet &"))
	for _, content := range []string{
		"echo " + blob + "|base64 -d|bash",
		"echo " + blob + "|base\x0064 -d|bash",
		"echo " + blob + "|openssl base64 -d|sh",
		"#\x00\necho " + blob + "|openssl base64 -d|sh",
	} {
		if got := sensitiveContentSeverity("/root/.bashrc", []byte(content+"\n")); got != alert.Critical {
			t.Errorf("%q: severity = %v, want Critical", content, got)
		}
	}
	if got := sensitiveContentSeverity("/root/.bashrc", []byte("export EDITOR=vi\x00\n")); got != alert.High {
		t.Errorf("ordinary content: severity = %v, want High", got)
	}
}
