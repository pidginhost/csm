package daemon

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Bash normally clears errexit inside the command substitution used to stage
// assets. A transfer failure must still stop before the next request or check.
func TestDeployStopsAfterAssetTransferFailure(t *testing.T) {
	for _, rel := range deployScriptPaths {
		data, err := os.ReadFile(filepath.Join(repoRootFromDaemonTest(), rel))
		if err != nil {
			t.Fatal(err)
		}
		definitions, _, found := strings.Cut(string(data), "\n# --- Main ---\n")
		if !found {
			t.Fatal("missing main section")
		}
		for _, suffix := range []string{"tar.gz", "sha256", "sig"} {
			t.Run(rel+"/"+suffix, func(t *testing.T) {
				dir := t.TempDir()
				body := definitions + `
ARTIFACT_NAME=csm
printf '#!/bin/bash\necho csm 9.9.9\n' > "$TEST_DIR/csm"
chmod 700 "$TEST_DIR/csm"
curl() {
    if [[ -f "$TEST_DIR/failed" ]]; then echo continued >&2; fi
    printf 200
    if [[ "${!#}" = *."$FAIL_ON" ]]; then
        touch "$TEST_DIR/failed"
        return 18
    fi
}
verify_checksum() { if [[ -f "$TEST_DIR/failed" ]]; then die continued; fi; }
openssl_verifies_ed25519() { die continued; }
stage=$(download_and_stage_assets v9.9.9 "$TEST_DIR")
`
				cmd := exec.Command("/bin/bash", "-c", body)
				cmd.Env = withEnv(os.Environ(), "TEST_DIR="+dir, "FAIL_ON="+suffix)
				out, runErr := cmd.CombinedOutput()
				if runErr == nil || !strings.Contains(string(out), "ERROR: Download from") || strings.Contains(string(out), "continued") {
					t.Errorf("expected staging to stop at the transfer error, got %v, %s", runErr, out)
				}
			})
		}
	}
}
