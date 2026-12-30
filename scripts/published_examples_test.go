package scripts

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// sharedScriptPath matches a fixed name below a world-writable directory that
// a command writes a download to, hands to a shell or runs. Another user can
// create that name first.
var sharedScriptPath = regexp.MustCompile(`(?:\s-[A-Za-z]*[oO]\s*|\s--output(?:-document)?[=\s]\s*|>\s*|\b(?:ba|da|z)?sh\s+(?:-\w+\s+)*|\b(?:source|less|sudo|install)\s+|(?:^|[;&|(])\s*(?:\.\s+)?)["']?(?:/var/tmp|/tmp|/dev/shm)/[^\s"']`)

// shellExamples returns the commands a file publishes: fenced blocks of a
// Markdown page, or the comments of a script.
func shellExamples(path, body string) string {
	var out strings.Builder
	fenced := false
	for _, line := range strings.Split(body, "\n") {
		if strings.HasSuffix(path, ".md") {
			if strings.HasPrefix(strings.TrimSpace(line), "```") {
				fenced = !fenced
				continue
			}
			if fenced {
				out.WriteString(line + "\n")
			}
			continue
		}
		if comment, ok := strings.CutPrefix(line, "#"); ok {
			out.WriteString(strings.TrimPrefix(comment, "   ") + "\n")
		}
	}
	return out.String()
}

func publishedFiles(t *testing.T) []string {
	t.Helper()
	root := repoRoot(t)
	files, err := filepath.Glob(filepath.Join(root, "*.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"docs/src", "scripts", "build"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if ext := filepath.Ext(path); !entry.IsDir() && (ext == ".md" || ext == ".sh") {
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return files
}

func TestPublishedExamplesAvoidSharedScriptPaths(t *testing.T) {
	seen := map[string]bool{}
	for _, path := range publishedFiles(t) {
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		seen[filepath.Base(path)] = true
		for _, line := range strings.Split(shellExamples(path, string(body)), "\n") {
			if sharedScriptPath.MatchString(line) {
				t.Errorf("%s: %q uses a predictable shared path; use a fresh mktemp -d", path, line)
			}
		}
	}
	for _, name := range []string{"README.md", "installation.md", "release-signing.md", "install.sh", "deploy.sh", "postinstall.sh"} {
		if !seen[name] {
			t.Errorf("%s was not checked", name)
		}
	}
}

func TestSharedScriptPathPattern(t *testing.T) {
	for line, want := range map[string]bool{
		"curl -fsSLo /tmp/x.sh https://example.com/x.sh":   true,
		"curl -fsSL -o /tmp/x.sh https://example.com/x.sh": true,
		"curl --output /var/tmp/x https://example.com/x":   true,
		"curl https://example.com/x > /dev/shm/x":          true,
		"wget -O '/tmp/x' https://example.com/x":           true,
		"sudo env A=1 bash /tmp/x.sh":                      true,
		"sudo bash -x \"/tmp/x.sh\"":                       true,
		"less /tmp/x.sh":                                   true,
		"/tmp/tool run":                                    true,
		"true && /tmp/tool run":                            true,
		"curl -fsSL -o \"$work/x.sh\" https://example.com": false,
		"work=$(mktemp -d)":                                false,
		"TMPDIR=/var/tmp/cache go test ./...":              false,
		"curl -o out.gz https://example.com/tmp/x":         false,
		"ls -ld /tmp":                                      false,
	} {
		if got := sharedScriptPath.MatchString(line); got != want {
			t.Errorf("%q: matched = %v, want %v", line, got, want)
		}
	}
}

// installExamples matches the subshell blocks that download and run a script.
var installExamples = regexp.MustCompile(`(?ms)^\(\n.*?^\)$`)

const exampleStubs = `
curl)
	while [ "$#" -gt 1 ]; do
		[ "$1" != -o ] || out="$2"
		shift
	done
	ls -ld "${out%/*}" | cut -c1-10 > "$LOGS/mode"
	printf 'echo "$0" > "$LOGS/ran"\n' > "$out"
	exit "$CURL_EXIT"
	;;
less) echo "$1" > "$LOGS/reviewed" ;;
sudo) exec "$@" ;;
mktemp)
	[ "$MKTEMP_EXIT" = 0 ] || exit "$MKTEMP_EXIT"
	mkdir -m 700 "$PRIVATE" && echo "$PRIVATE"
	;;
`

// The published blocks run as written, with only the download, the pager,
// sudo and mktemp replaced. The downloaded script records its own path.
func TestInstallExamplesRunOnlyACompleteReviewedCopy(t *testing.T) {
	root := repoRoot(t)
	// sha256sum of the script the curl stub writes.
	sum, err := exec.Command("sh", "-c", `printf 'echo "$0" > "$LOGS/ran"\n' | sha256sum`).Output()
	if err != nil {
		t.Skipf("sha256sum is not available: %v", err)
	}
	goodSum := strings.Fields(string(sum))[0]

	for rel, want := range map[string]int{
		"docs/src/installation.md":    3,
		"docs/src/release-signing.md": 1,
		"scripts/install.sh":          1,
	} {
		body, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		blocks := installExamples.FindAllString(shellExamples(rel, string(body)), -1)
		if len(blocks) != want {
			t.Errorf("%s has %d install examples, want %d", rel, len(blocks), want)
		}
		for _, block := range blocks {
			for _, tc := range []struct {
				name, answer, sum, curlExit, mktempExit string
				runs                                    bool
			}{
				{"accepted", "y\n", goodSum, "0", "0", true},
				{"rejected", "n\n", strings.Repeat("0", 64), "0", "0", false},
				{"partial download", "y\n", goodSum, "18", "0", false},
				{"no private directory", "y\n", goodSum, "0", "1", false},
			} {
				t.Run(rel+"/"+tc.name, func(t *testing.T) {
					checkInstallExample(t, strings.ReplaceAll(block, "=REVIEWED_SHA256", "="+tc.sum),
						tc.answer, tc.curlExit, tc.mktempExit, tc.runs)
				})
			}
		}
	}
}

func checkInstallExample(t *testing.T, block, answer, curlExit, mktempExit string, runs bool) {
	t.Helper()
	bin, logs := t.TempDir(), t.TempDir()
	private := filepath.Join(t.TempDir(), "private work")
	for _, name := range []string{"curl", "less", "sudo", "mktemp"} {
		stub := "#!/bin/sh\ncase \"${0##*/}\" in" + exampleStubs + "esac\n"
		if err := os.WriteFile(filepath.Join(bin, name), []byte(stub), 0o700); err != nil { // #nosec G306 -- test stub must be executable.
			t.Fatal(err)
		}
	}
	cmd := exec.Command("bash", "-c", block)
	cmd.Dir = t.TempDir()
	cmd.Stdin = strings.NewReader(answer)
	cmd.Env = []string{
		"PATH=" + bin + ":" + os.Getenv("PATH"), "LOGS=" + logs, "PRIVATE=" + private,
		"CURL_EXIT=" + curlExit, "MKTEMP_EXIT=" + mktempExit,
	}
	out, err := cmd.CombinedOutput()
	if (err == nil) != runs {
		t.Errorf("example error = %v, want success %v:\n%s", err, runs, out)
	}

	ran, err := os.ReadFile(filepath.Join(logs, "ran"))
	if (err == nil) != runs {
		t.Errorf("downloaded script ran = %v, want %v:\n%s", err == nil, runs, out)
	}
	if _, err := os.Lstat(private); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("private directory left behind: %v", err)
	}
	if !runs {
		return
	}
	if mode, err := os.ReadFile(filepath.Join(logs, "mode")); err != nil || strings.TrimSpace(string(mode)) != "drwx------" {
		t.Errorf("download directory mode = %q (%v), want drwx------", mode, err)
	}
	if !strings.HasPrefix(string(ran), private+"/") {
		t.Errorf("ran %q outside the private directory", ran)
	}
	if strings.Contains(block, "less ") {
		reviewed, err := os.ReadFile(filepath.Join(logs, "reviewed"))
		if err != nil || string(reviewed) != string(ran) {
			t.Errorf("reviewed %q (%v), ran %q", reviewed, err, ran)
		}
	}
}
