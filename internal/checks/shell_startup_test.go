package checks

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/config"
)

const testLoaderMarker = "# DO NOT REMOVE THIS LINE. SEED PRNG. #defunct-kernel"

// testLoaderLine builds a startup-file line that decodes a relaunch command
// into a shell, the shape a persistence installer appends.
func testLoaderLine() string {
	payload := "/bin/pkill -0 -U1000 demo 2>/dev/null || exec -a '[kworker]' /home/alice/.config/htop/demo"
	blob := base64.StdEncoding.EncodeToString([]byte(payload))
	return "{ echo " + blob + "|base64 -d|bash;} 2>/dev/null #1b5b324a >/dev/random # seed prng"
}

func withShellCleanRoots(t *testing.T, homeRoot, cronRoot string) string {
	t.Helper()
	oldHome, oldCron, oldBackup := fixHtaccessAllowedRoots, fixCrontabAllowedRoots, htaccessBackupDirRoot
	backup := filepath.Join(t.TempDir(), "pre_clean")
	fixHtaccessAllowedRoots, fixCrontabAllowedRoots, htaccessBackupDirRoot = []string{homeRoot}, []string{cronRoot}, backup
	t.Cleanup(func() {
		fixHtaccessAllowedRoots, fixCrontabAllowedRoots, htaccessBackupDirRoot = oldHome, oldCron, oldBackup
	})
	return backup
}

func shellTestDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func writeShellTestFile(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
}

func TestShellLoaderLines(t *testing.T) {
	loader := testLoaderLine()
	long := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("plain text payload ", 4)))
	binary := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x00, 0xff, 0x13, 0x80}, 12))
	cases := []struct {
		name string
		line string
		want bool
	}{
		{"installer marker", testLoaderMarker, true},
		{"decode into bash", loader, true},
		{"decode into eval", `eval "$(echo ` + long + ` | base64 --decode)"`, true},
		{"decode into sh -c", `sh -c "$(printf %s ` + long + ` | base64 -d)"`, true},
		{"continued decode", "echo " + long + " \\\n | base64 -d \\\n | /bin/sh", true},
		{"path export", `export PATH="$HOME/bin:$PATH"`, false},
		{"agent eval", `eval "$(ssh-agent -s)"`, false},
		{"conda hook", `eval "$(/home/alice/miniconda3/bin/conda shell.bash hook 2> /dev/null)"`, false},
		{"nvm source", `[ -s "$NVM_DIR/nvm.sh" ] && \. "$NVM_DIR/nvm.sh"`, false},
		{"short decode", "echo aGVsbG8gd29ybGQ= | base64 -d", false},
		{"decode to a file", "echo " + long + " | base64 -d > ~/notes.txt", false},
		{"binary decode into shell", "echo " + binary + " | base64 -d | bash", false},
		{"commented loader", "# " + loader, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			content := []byte("alias ll='ls -l'\n" + tc.line + "\nexport EDITOR=vi\n")
			hits := shellLoaderLines(content)
			if got := len(hits) == 1; got != tc.want {
				t.Fatalf("hits = %+v, want match=%v", hits, tc.want)
			}
			if !tc.want {
				return
			}
			cleaned := string(applyRangeRemoval(content, shellLoaderRanges(hits)))
			if cleaned != "alias ll='ls -l'\nexport EDITOR=vi\n" {
				t.Fatalf("cleaned content = %q, want only the loader gone", cleaned)
			}
		})
	}
}

func TestShellLoaderLinesCommentDoesNotContinue(t *testing.T) {
	// A trailing backslash on a comment does not join the next line, so it
	// cannot hide a loader behind a comment.
	content := []byte("# note \\\n" + testLoaderLine() + "\n")
	hits := shellLoaderLines(content)
	if len(hits) != 1 || hits[0].Line != 2 {
		t.Fatalf("hits = %+v, want the loader on line 2", hits)
	}
	if got := string(applyRangeRemoval(content, shellLoaderRanges(hits))); got != "# note \\\n" {
		t.Fatalf("cleaned content = %q", got)
	}
}

func TestShellLoaderLinesExcerptShowsDecodedCommand(t *testing.T) {
	hits := shellLoaderLines([]byte(testLoaderLine() + "\n"))
	if len(hits) != 1 || !strings.Contains(hits[0].Decoded, "exec -a '[kworker]'") {
		t.Fatalf("hits = %+v, want the decoded command", hits)
	}
}

func TestCheckShellStartupFilesFlagsLoader(t *testing.T) {
	resetScanAccount(t)
	home := shellTestDir(t)
	withAccountHomeRoots(t, home)
	withJailMountRoots(t)
	infected := filepath.Join(home, "alice", ".bashrc")
	writeShellTestFile(t, infected, "# .bashrc\n"+testLoaderMarker+"\n"+testLoaderLine()+"\nalias ll='ls -l'\n", 0644)
	writeShellTestFile(t, filepath.Join(home, "bob", ".bashrc"), "# .bashrc\nalias ll='ls -l'\n", 0644)
	// A link is never followed: the content it names belongs to another path.
	writeShellTestFile(t, filepath.Join(home, "carol", "notes"), testLoaderLine()+"\n", 0644)
	if err := os.Symlink(filepath.Join(home, "carol", "notes"), filepath.Join(home, "carol", ".zshrc")); err != nil {
		t.Fatal(err)
	}

	got := CheckShellStartupFiles(context.Background(), &config.Config{}, nil)
	if len(got) != 1 {
		t.Fatalf("findings = %+v, want one", got)
	}
	f := got[0]
	if f.Check != "shell_startup_backdoor" || f.Severity != alert.Critical || f.FilePath != infected {
		t.Fatalf("finding = %+v", f)
	}
	if !strings.Contains(f.Details, "line 2") || !strings.Contains(f.Details, "line 3") || !strings.Contains(f.Details, "exec -a '[kworker]'") {
		t.Fatalf("details = %q, want both lines and the decoded command", f.Details)
	}
}

func TestShellStartupFindingsAttributeByPath(t *testing.T) {
	home := shellTestDir(t)
	withAccountHomeRoots(t, home)
	withJailMountRoots(t)
	writeShellTestFile(t, filepath.Join(home, "alice", ".bash_profile"), testLoaderLine()+"\n", 0644)
	findings := CheckShellStartupFiles(context.Background(), &config.Config{}, nil)
	requireChecks(t, expectAttributed(t, findings, "alice"), "shell_startup_backdoor")
}

func TestCheckShellStartupFilesHonoursAccountScope(t *testing.T) {
	home := shellTestDir(t)
	withAccountHomeRoots(t, home)
	withJailMountRoots(t)
	for _, user := range []string{"alice", "bob"} {
		writeShellTestFile(t, filepath.Join(home, user, ".profile"), testLoaderLine()+"\n", 0644)
	}
	ctx := ContextWithAccountScope(context.Background(), "bob")
	got := CheckShellStartupFiles(ctx, &config.Config{}, nil)
	if len(got) != 1 || got[0].FilePath != filepath.Join(home, "bob", ".profile") {
		t.Fatalf("findings = %+v, want only bob", got)
	}
}

func shellCleanConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := &config.Config{StatePath: t.TempDir()}
	cfg.AutoResponse.Enabled = true
	cfg.AutoResponse.QuarantineFiles = true
	return cfg
}

func TestAutoCleanShellLoadersRemovesOnlyLoaderLines(t *testing.T) {
	home := shellTestDir(t)
	backup := withShellCleanRoots(t, home, t.TempDir())
	path := filepath.Join(home, "alice", ".bashrc")
	original := "# .bashrc\n" + testLoaderMarker + "\n" + testLoaderLine() + "\nalias ll='ls -l'\n"
	writeShellTestFile(t, path, original, 0640)
	finding := alert.Finding{Check: "shell_startup_backdoor", Severity: alert.Critical, FilePath: path}

	cfg := shellCleanConfig(t)
	cfg.AutoResponse.QuarantineFiles = false
	if got := AutoCleanShellLoaders(cfg, []alert.Finding{finding}); len(got) != 0 {
		t.Fatalf("cleaner ran with file responses off: %+v", got)
	}
	if data, _ := os.ReadFile(path); string(data) != original {
		t.Fatalf("file changed with file responses off: %q", data)
	}

	cfg.AutoResponse.QuarantineFiles = true
	findings := []alert.Finding{finding}
	got := AutoCleanShellLoaders(cfg, findings)
	if len(got) != 1 || got[0].Check != "auto_response" || !strings.Contains(got[0].Message, path) {
		t.Fatalf("actions = %+v, want one auto_response for the file", got)
	}
	if !findings[0].AutoFileResponseEvaluated {
		t.Fatal("finding not marked as handled")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "# .bashrc\nalias ll='ls -l'\n" {
		t.Fatalf("cleaned file = %q", data)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0640 {
		t.Fatalf("mode = %v, err = %v; want 0640 kept", info.Mode(), err)
	}
	entries, err := os.ReadDir(backup)
	if err != nil {
		t.Fatal(err)
	}
	var kept []byte
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".meta") {
			kept, _ = os.ReadFile(filepath.Join(backup, e.Name()))
		}
	}
	if string(kept) != original {
		t.Fatalf("backup = %q, want the original bytes", kept)
	}
}

func TestAutoCleanShellLoadersCrontabKeepsJobs(t *testing.T) {
	spool := shellTestDir(t)
	withShellCleanRoots(t, t.TempDir(), spool)
	path := filepath.Join(spool, "alice")
	writeShellTestFile(t, path, "MAILTO=\"\"\n"+testLoaderMarker+"\n*/15 * * * * /usr/bin/php /home/alice/public_html/wp-cron.php\n", 0600)
	findings := []alert.Finding{{Check: "suspicious_crontab", Severity: alert.Critical, FilePath: path}}

	got := AutoCleanShellLoaders(shellCleanConfig(t), findings)
	if len(got) != 1 || got[0].Check != "auto_response" {
		t.Fatalf("actions = %+v, want one auto_response", got)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "MAILTO=\"\"\n*/15 * * * * /usr/bin/php /home/alice/public_html/wp-cron.php\n" {
		t.Fatalf("crontab = %q, want only the marker gone", data)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0600 {
		t.Fatalf("crontab mode = %v, want 0600", info.Mode())
	}
}

func TestAutoCleanShellLoadersLeavesOtherCrontabFindings(t *testing.T) {
	spool := shellTestDir(t)
	backup := withShellCleanRoots(t, t.TempDir(), spool)
	path := filepath.Join(spool, "alice")
	body := "* * * * * python -c 'import os'\n"
	writeShellTestFile(t, path, body, 0600)
	findings := []alert.Finding{{Check: "suspicious_crontab", Severity: alert.Critical, FilePath: path}}

	if got := AutoCleanShellLoaders(shellCleanConfig(t), findings); len(got) != 0 {
		t.Fatalf("actions = %+v, want none without a loader line", got)
	}
	if data, _ := os.ReadFile(path); string(data) != body {
		t.Fatalf("crontab changed: %q", data)
	}
	if entries, _ := os.ReadDir(backup); len(entries) != 0 {
		t.Fatalf("backup dir holds %d entries, want none", len(entries))
	}
}

func TestAutoCleanShellLoadersRefusesOtherFiles(t *testing.T) {
	home := shellTestDir(t)
	withShellCleanRoots(t, home, t.TempDir())
	path := filepath.Join(home, "alice", "public_html", "deploy.sh")
	body := testLoaderLine() + "\n"
	writeShellTestFile(t, path, body, 0755)
	findings := []alert.Finding{{Check: "shell_startup_backdoor", Severity: alert.Critical, FilePath: path}}

	for _, a := range AutoCleanShellLoaders(shellCleanConfig(t), findings) {
		if a.Check == "auto_response" {
			t.Fatalf("cleaned a file that is not a startup file: %+v", a)
		}
	}
	if data, _ := os.ReadFile(path); string(data) != body {
		t.Fatalf("file changed: %q", data)
	}
}

func TestShellStartupBackdoorHasManualFix(t *testing.T) {
	home := shellTestDir(t)
	withShellCleanRoots(t, home, t.TempDir())
	path := filepath.Join(home, "alice", ".zshrc")
	writeShellTestFile(t, path, "setopt autocd\n"+testLoaderLine()+"\n", 0644)
	if !HasFix("shell_startup_backdoor") {
		t.Fatal("no fix offered")
	}
	if desc := FixDescription("shell_startup_backdoor", "", path); !strings.Contains(desc, path) {
		t.Fatalf("description = %q", desc)
	}
	res := ApplyFix(context.Background(), "shell_startup_backdoor", "", "", path)
	if !res.Success {
		t.Fatalf("fix failed: %+v", res)
	}
	if data, _ := os.ReadFile(path); string(data) != "setopt autocd\n" {
		t.Fatalf("file = %q", data)
	}
}

func FuzzShellLoaderLines(f *testing.F) {
	f.Add([]byte(testLoaderMarker + "\n" + testLoaderLine() + "\n"))
	f.Add([]byte("echo x \\\n\\\n"))
	f.Add([]byte("#\\\n\\"))
	f.Fuzz(func(t *testing.T, content []byte) {
		hits := shellLoaderLines(content)
		cleaned := applyRangeRemoval(content, shellLoaderRanges(hits))
		if len(cleaned) > len(content) {
			t.Fatalf("cleaning grew the content")
		}
		if len(hits) == 0 && !bytes.Equal(cleaned, content) {
			t.Fatalf("content changed without a hit")
		}
		if len(shellLoaderLines(cleaned)) > len(hits) {
			t.Fatalf("cleaning created new hits")
		}
	})
}
