package main

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/phpshield"
)

// A block must hold when the server lacks a function used to log or answer it.
func TestShieldBlocksWithDisabledFunctions(t *testing.T) {
	php, err := exec.LookPath("php")
	if err != nil {
		t.Fatal("php interpreter not available; behavioral shield check requires it")
	}
	major, err := exec.Command(php, "-r", "echo PHP_MAJOR_VERSION;").Output()
	if err != nil {
		t.Fatal(err)
	}
	warnsOnDisabled := string(major) == "5" || string(major) == "7"
	reference, err := os.ReadFile(filepath.Join("..", "..", "configs", "php_shield.php"))
	if err != nil {
		t.Fatal(err)
	}
	// Both PHP processes change directory, and TMPDIR can be relative.
	base, err := filepath.Abs(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// Keep the site's checks independent of the host config, socket and /tmp policy.
	conf := filepath.Join(base, "shield.conf.php")
	// A warning before the block must not send the HTTP headers.
	const config = `<?php
class TestAddress {
    function __toString() { trigger_error('address check warning', E_USER_WARNING); return '192.0.2.1'; }
}
return array('blocked_paths' => array('/wp-content/uploads/'), 'allowed_ips' => array(new TestAddress));`
	if err := os.WriteFile(conf, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	const socket = "events.sock"
	phpPath := strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace
	paths := strings.NewReplacer(
		phpshield.ConfPath, phpPath(conf),
		phpshield.EventSocketPath, socket,
		phpshield.ExemptListPath, phpPath(filepath.Join(base, "exempt")),
	)
	site := filepath.Join(base, "site")
	if err := os.MkdirAll(filepath.Join(site, "wp-content", "uploads"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"index.php":                   `<?php echo 'SAFE';`,
		"wp-content/call.php":         `<?php echo 'UNSAFE'; $f = $_GET['format']; $f('x');`,
		"wp-content/exec.php":         `<?php echo 'UNSAFE'; function run() { system('id'); }`,
		"wp-content/uploads/file.php": `<?php echo 'UNSAFE';`,
	} {
		if err := os.WriteFile(filepath.Join(site, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	writeShield := func(t *testing.T, name, content string) string {
		t.Helper()
		shield := filepath.Join(base, name+".php")
		if err := os.WriteFile(shield, []byte(paths.Replace(content)), 0o644); err != nil {
			t.Fatal(err)
		}
		return shield
	}
	for name, content := range map[string]string{"deployed": shieldContent, "reference": string(reference)} {
		t.Run(name+"/socket", func(t *testing.T) {
			shield := writeShield(t, name+"-socket", phpShieldForWeb(t, content))
			checkShieldEventSocket(t, php, shield, filepath.Join(site, "wp-content", "uploads", "file.php"), socket)
		})
		shield := writeShield(t, name, content)
		for _, tc := range []struct {
			disabled string
			status   int
		}{
			{"", http.StatusForbidden},
			{"http_response_code", http.StatusForbidden},
			{"header", http.StatusForbidden},
			// Nothing is left to set the status with. The script still must not run.
			{"http_response_code,header", http.StatusOK},
			{"stream_socket_client", http.StatusForbidden},
			{"error_log", http.StatusForbidden},
			{"stream_socket_client,error_log,http_response_code", http.StatusForbidden},
			{"stream_set_blocking,fwrite,fclose,date,sprintf", http.StatusForbidden},
			{"date", http.StatusForbidden},
			{"sprintf,http_response_code", http.StatusForbidden},
			{"define", http.StatusForbidden},
			{"dirname", http.StatusForbidden},
			{"preg_match", http.StatusForbidden},
			{"error_reporting", http.StatusForbidden},
			{"error_reporting,ini_set", http.StatusForbidden},
			{"error_reporting,function_exists", http.StatusForbidden},
			{"function_exists", http.StatusForbidden},
			{"function_exists,header", http.StatusForbidden},
			{"function_exists,http_response_code", http.StatusForbidden},
			{"function_exists,http_response_code,header", http.StatusOK},
		} {
			t.Run(name+"/"+tc.disabled, func(t *testing.T) {
				url := servePHP(t, php, site, "-d", "auto_prepend_file="+shield, "-d", "disable_functions="+tc.disabled,
					"-d", "display_errors=1", "-d", "output_buffering=0", "-d", "error_reporting=-1", "-d", "date.timezone=UTC")
				blocked := []string{"/wp-content/uploads/file.php"}
				if !strings.Contains(tc.disabled, "function_exists") {
					blocked = append(blocked, "/wp-content/call.php?format=strtoupper", "/wp-content/exec.php?cmd=id")
				} else if warnsOnDisabled {
					// Before PHP 8 the tokenizer probe warns and the text check
					// still finds the exec sink. On PHP 8 the probe throws first.
					blocked = append(blocked, "/wp-content/exec.php?cmd=id")
				}
				for _, path := range blocked {
					status, body, err := fetchPHP(url + path)
					if err != nil {
						t.Fatal(err)
					}
					if status != tc.status || !strings.HasPrefix(body, "<!DOCTYPE html>") || !strings.Contains(body, "403 Forbidden") || strings.Contains(body, "UNSAFE") {
						t.Errorf("%s: status %d, want %d (body: %q)", path, status, tc.status, body)
					}
				}
				status, body, err := fetchPHP(url + "/index.php?cmd=id")
				if err != nil {
					t.Fatal(err)
				}
				if status != http.StatusOK || body != "SAFE" {
					t.Errorf("safe script: status %d (body: %q)", status, body)
				}
			})
		}
	}
}

// A connected socket must never receive a malformed event or a blocking write.
func checkShieldEventSocket(t *testing.T, php, shield, script, socket string) {
	t.Helper()
	// A full path under TMPDIR can exceed the Unix socket path limit.
	t.Chdir(t.TempDir())
	conn, err := net.ListenPacket("unixgram", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	for _, disabled := range []string{"", "date", "sprintf", "str_replace", "stream_set_blocking", "fwrite", "fclose"} {
		cmd := exec.Command(php, "-d", "auto_prepend_file="+shield, "-d", "disable_functions="+disabled,
			"-d", "date.timezone=UTC", script)
		out, err := cmd.Output()
		if err != nil || !strings.Contains(string(out), "403 Forbidden") || strings.Contains(string(out), "UNSAFE") {
			t.Fatalf("disabled %q: %v, output %q", disabled, err, out)
		}
		// The PHP process has exited. Mark the end of its datagrams without a timed wait.
		if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.WriteTo([]byte("end"), conn.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		var events []string
		for {
			var buf [2048]byte
			n, _, err := conn.ReadFrom(buf[:])
			if err != nil {
				t.Fatal(err)
			}
			if string(buf[:n]) == "end" {
				break
			}
			events = append(events, string(buf[:n]))
		}
		if disabled == "" || disabled == "fclose" {
			if len(events) != 1 || !strings.Contains(events[0], "] BLOCK_PATH ") {
				t.Errorf("disabled %q: want one path block event, got %q", disabled, events)
			}
		} else if len(events) != 0 {
			t.Errorf("disabled %q: unexpected events %q", disabled, events)
		}
	}
}

// PHP 5 and 7 cannot bind port zero. Another process can take the port
// between Close and Start, so verify a file unique to this site over HTTP.
func servePHP(t *testing.T, php, root string, args ...string) string {
	t.Helper()
	ready := rand.Text()
	if err := os.WriteFile(filepath.Join(root, "ready.txt"), []byte(ready), 0o600); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	for try := 0; try < 5; try++ {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := listener.Addr().String()
		_ = listener.Close()
		cmd := exec.Command(php, append(args, "-S", addr, "-t", root)...) // #nosec G204 -- test-only php binary from PATH.
		cmd.Dir = root
		// Keep the test responsible for a single server process.
		cmd.Env = slices.DeleteFunc(os.Environ(), func(v string) bool { return strings.HasPrefix(v, "PHP_CLI_SERVER_WORKERS=") })
		cmd.Stderr = &stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		stop := func() { _ = cmd.Process.Kill(); <-done }
		url := "http://" + addr
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			status, body, err := fetchPHP(url + "/ready.txt")
			if err == nil {
				if status == http.StatusOK && body == ready {
					t.Cleanup(stop)
					return url
				}
				break
			}
			select {
			case <-done: // Another process took the port first.
			default:
				continue
			}
			break
		}
		stop()
	}
	t.Fatalf("PHP web server did not start: %s", stderr.String())
	return ""
}

func fetchPHP(url string) (int, string, error) {
	client := http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Get(url)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), err
}
