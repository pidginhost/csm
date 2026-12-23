package scripts

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func systemdHarnessSection(t *testing.T, start, end string) string {
	t.Helper()
	data, err := os.ReadFile("systemd-account-roots-test.sh")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, found := strings.Cut(string(data), start+"\n")
	if !found {
		t.Fatalf("missing harness section %q", start)
	}
	body, _, found := strings.Cut(rest, "\n"+end+"\n")
	if !found {
		t.Fatalf("missing harness section end %q", end)
	}
	return body
}

func TestKernelServiceGoEnvironmentWithoutHome(t *testing.T) {
	unit := systemdHarnessSection(t, "  cat > /etc/systemd/system/csm-production-kernel.service <<UNIT", "UNIT")
	goBinary, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(goBinary, "env", "-json", "GOPATH", "GOCACHE", "GOMODCACHE")
	// EL8 system services do not inherit the launcher's HOME. Keep the
	// generated service environment as the only source of Go cache paths.
	cmd.Env = []string{"GOTOOLCHAIN=local"}
	for line := range strings.SplitSeq(unit, "\n") {
		if value, ok := strings.CutPrefix(line, "Environment="); ok {
			cmd.Env = append(cmd.Env, value)
		}
	}
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Go environment: %v\n%s", err, output)
	}
	var got struct{ GOPATH, GOCACHE, GOMODCACHE string }
	if err := json.Unmarshal(output, &got); err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(got.GOPATH) || got.GOCACHE != "/gocache" || got.GOMODCACHE != "/gomodcache" {
		t.Fatalf("service cannot resolve its workspace and shared caches without HOME: %+v", got)
	}
}

func TestSystemdHarnessCollectsResultsBeforeImmediateExit(t *testing.T) {
	body := systemdHarnessSection(t, "cat > \"$artifacts/finish.sh\" <<'FINISH'", "FINISH")
	body = strings.ReplaceAll(body, "artifacts=/src/.cache/systemd-account-roots", `artifacts="$CSM_TEST_ARTIFACTS"`)
	body = strings.ReplaceAll(body, "/etc/systemd/system/csm-production-kernel.service", `"$CSM_TEST_KERNEL_UNIT"`)
	body = strings.ReplaceAll(body, "/src/scripts/systemd-found-sites-test.sh", `"$CSM_TEST_ARTIFACTS/sites.sh"`)
	for _, tc := range []struct {
		name, serviceResult, serviceStatus, kernelResult, kernelStatus, want string
		kernel, passLog, sitesFail                                           bool
	}{
		{"service pass", "success", "0", "success", "0", "0", false, true, false},
		{"both pass", "success", "0", "success", "0", "0", true, true, false},
		{"service failed", "exit-code", "1", "success", "0", "1", true, true, false},
		{"service status failed", "success", "1", "success", "0", "1", true, true, false},
		{"missing pass record", "success", "0", "success", "0", "1", true, false, false},
		{"kernel failed", "success", "0", "exit-code", "1", "1", true, true, false},
		{"kernel status failed", "success", "0", "success", "1", "1", true, true, false},
		{"found sites failed", "success", "0", "success", "0", "1", false, true, true},
		{"found sites failed after the kernel tests", "success", "0", "success", "0", "1", true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			write := func(name, contents string, mode os.FileMode) string {
				t.Helper()
				path := filepath.Join(dir, name)
				if err := os.WriteFile(path, []byte(contents), mode); err != nil {
					t.Fatal(err)
				}
				return path
			}
			write("systemctl", `#!/bin/bash
set -eu
if [[ "$1" == show ]]; then
  result=$CSM_TEST_SERVICE_RESULT
  status=$CSM_TEST_SERVICE_STATUS
  if [[ "$2" == csm-production-kernel.service ]]; then
    result=$CSM_TEST_KERNEL_RESULT
    status=$CSM_TEST_KERNEL_STATUS
  fi
  case "$*" in
    *--property=Result\ --value) printf '%s\n' "$result" ;;
    *--property=ExecMainStatus\ --value) printf '%s\n' "$status" ;;
    *) printf 'Result=%s\nExecMainStatus=%s\n' "$result" "$status" ;;
  esac
else
  test -s "$CSM_TEST_ARTIFACTS/result"
  test -s "$CSM_TEST_ARTIFACTS/properties"
  test -s "$CSM_TEST_ARTIFACTS/journal.log"
  test -s "$CSM_TEST_ARTIFACTS/found-sites.log"
  if test -f "$CSM_TEST_KERNEL_UNIT"; then
    test -s "$CSM_TEST_ARTIFACTS/kernel-properties"
    test -s "$CSM_TEST_ARTIFACTS/kernel-journal.log"
  fi
  printf '%s\n' "$@" > "$CSM_TEST_ARTIFACTS/exit-args"
fi
`, 0o700)
			write("journalctl", "#!/bin/sh\nprintf 'test journal\\n'\n", 0o700)
			if tc.kernel {
				write("kernel.service", "present", 0o600)
			}
			// The found-site scenario restarts csm.service, so the result of
			// the first service must be on disk before it starts.
			sites := "test -s \"$CSM_TEST_ARTIFACTS/properties\" || exit 1\nprintf 'mode=%s\\n' \"${1:-}\"\n"
			if tc.sitesFail {
				sites += "exit 1\n"
			}
			write("sites.sh", sites, 0o600)
			passLog := ""
			if tc.passLog {
				passLog = "--- PASS: TestCustomAccountRootsInSystemdService (1.00s)\n"
			}
			write("service.log", passLog, 0o600)
			cmd := exec.Command("bash", write("finish.sh", body, 0o700))
			cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "CSM_TEST_ARTIFACTS="+dir,
				"CSM_TEST_KERNEL_UNIT="+filepath.Join(dir, "kernel.service"),
				"CSM_TEST_SERVICE_RESULT="+tc.serviceResult, "CSM_TEST_SERVICE_STATUS="+tc.serviceStatus,
				"CSM_TEST_KERNEL_RESULT="+tc.kernelResult, "CSM_TEST_KERNEL_STATUS="+tc.kernelStatus)
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("finish harness: %v\n%s", err, output)
			}
			args, err := os.ReadFile(filepath.Join(dir, "exit-args"))
			if err != nil {
				t.Fatal(err)
			}
			if want := "--force\nexit\n" + tc.want + "\n"; string(args) != want {
				t.Errorf("exit arguments = %q, want %q; EL8 orderly exit can loop in exit.target", args, want)
			}
			result, err := os.ReadFile(filepath.Join(dir, "result"))
			if err != nil {
				t.Fatal(err)
			}
			wantResult := "PASS\n"
			if tc.want != "0" {
				wantResult = "FAIL\n"
			}
			if string(result) != wantResult {
				t.Errorf("result = %q, want %q", result, wantResult)
			}
			// Only the production run may demand the real-time file monitor.
			mode, err := os.ReadFile(filepath.Join(dir, "found-sites.log"))
			if err != nil {
				t.Fatal(err)
			}
			wantMode := "mode=\n"
			if tc.kernel {
				wantMode = "mode=production\n"
			}
			if string(mode) != wantMode {
				t.Errorf("found-site scenario started with %q, want %q", mode, wantMode)
			}
		})
	}
}

// The CI runner checks the repository out as its own user while this harness
// runs as root in a container, and units started by the manager do not inherit
// the container's environment. Go stamps builds from VCS metadata, so the
// checkout must be trusted system-wide before anything builds.
func TestHarnessTrustsTheCheckoutForEveryUnit(t *testing.T) {
	script, err := os.ReadFile(filepath.Join(repoRoot(t), "scripts", "systemd-account-roots-test.sh"))
	if err != nil {
		t.Fatal(err)
	}
	body := string(script)
	trust := strings.Index(body, "git config --system --add safe.directory /src")
	if trust < 0 {
		t.Fatal("the harness does not trust the bind-mounted checkout for units it starts")
	}
	// Trusting after the first build would leave that build unstamped.
	if build := strings.Index(body, "go build -tags"); build < 0 || trust > build {
		t.Fatalf("checkout trusted at %d, after the first build at %d", trust, build)
	}
}

// The harness runs as root against a bind-mounted checkout owned by the CI
// user. Output left owned by root cannot be collected or cleaned by the runner,
// which fails every job after the first, so results must match the checkout.
func TestHarnessLeavesResultsOwnedByTheCheckout(t *testing.T) {
	for _, script := range []string{"systemd-account-roots-test.sh", "production-tests.sh"} {
		t.Run(script, func(t *testing.T) {
			body, err := os.ReadFile(filepath.Join(repoRoot(t), "scripts", script))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(body), "chown -R --reference=") {
				t.Fatalf("%s leaves its output owned by root", script)
			}
		})
	}
}

// The scenario installs the grants with the commands an operator copies from
// the guide. Each block must be found once and be complete, or the test would
// prove other commands than the documented ones.
func TestFoundSiteScenarioRunsTheDocumentedBlocks(t *testing.T) {
	for dropIn, command := range map[string]string{
		"60-found-sites.conf":   "csm systemd-roots --found-sites > ",
		"50-account-roots.conf": "csm systemd-roots > ",
	} {
		t.Run(dropIn, func(t *testing.T) {
			cmd := exec.Command("bash", "-c", `set -euo pipefail
eval "$(sed -n '/^doc_block() {$/,/^}$/p' systemd-found-sites-test.sh)"
doc_block "$1" ../docs/src/custom-account-roots.md`, "bash", dropIn)
			block, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("no single documented block installs %s: %v\n%s", dropIn, err, block)
			}
			for _, want := range []string{"(\nset -e\n", command, "csm.service.d/" + dropIn + "\n", "systemctl daemon-reload\nsystemctl restart csm.service\ncsm doctor\n)\n"} {
				if !strings.Contains(string(block), want) {
					t.Errorf("documented block lacks %q:\n%s", want, block)
				}
			}
			script, err := os.ReadFile("systemd-found-sites-test.sh")
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(script), "run_doc_block "+dropIn) {
				t.Errorf("the scenario never runs the documented block for %s", dropIn)
			}
		})
	}
}

// Site discovery reads the configuration of a running web server, so both
// images the harness boots need a real one.
func TestSystemdHarnessImagesHaveAWebServer(t *testing.T) {
	for _, name := range []string{"Dockerfile.systemd-test", "Dockerfile.production-test"} {
		data, err := os.ReadFile(filepath.Join(repoRoot(t), "build", name))
		if err != nil {
			t.Fatal(err)
		}
		if !regexp.MustCompile(`(?m)^[^#\n]* install .*\bnginx\b`).Match(data) {
			t.Errorf("%s installs no web server", name)
		}
	}
}
