package main

import (
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A block must hold when the server lacks a function used to log or answer it.
func TestShieldBlocksWithDisabledFunctions(t *testing.T) {
	php, err := exec.LookPath("php")
	if err != nil {
		t.Fatal("php interpreter not available; behavioral shield check requires it")
	}
	reference, err := os.ReadFile(filepath.Join("..", "..", "configs", "php_shield.php"))
	if err != nil {
		t.Fatal(err)
	}
	// The Shield blocks everything below /tmp, so the site must live elsewhere.
	base, err := os.MkdirTemp(".", "shieldtest")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	if base, err = filepath.Abs(base); err != nil {
		t.Fatal(err)
	}
	site := filepath.Join(base, "site")
	if err := os.MkdirAll(filepath.Join(site, "wp-content"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"index.php":           `<?php echo 'SAFE';`,
		"wp-content/call.php": `<?php echo 'UNSAFE'; $f = $_GET['format']; $f('x');`,
		"wp-content/exec.php": `<?php echo 'UNSAFE'; function run() { system('id'); }`,
	} {
		if err := os.WriteFile(filepath.Join(site, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	for name, content := range map[string]string{"deployed": shieldContent, "reference": string(reference)} {
		shield := filepath.Join(base, name+".php")
		if err := os.WriteFile(shield, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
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
		} {
			t.Run(name+"/"+tc.disabled, func(t *testing.T) {
				url := servePHP(t, php, site, "-d", "auto_prepend_file="+shield, "-d", "disable_functions="+tc.disabled,
					"-d", "display_errors=0")
				for _, path := range []string{"/wp-content/call.php?format=strtoupper", "/wp-content/exec.php?cmd=id"} {
					status, body := fetch(t, url+path)
					if status != tc.status || !strings.Contains(body, "403 Forbidden") || strings.Contains(body, "UNSAFE") {
						t.Errorf("%s: status %d, want %d (body: %q)", path, status, tc.status, body)
					}
				}
				if status, body := fetch(t, url+"/index.php?cmd=id"); status != http.StatusOK || body != "SAFE" {
					t.Errorf("safe script: status %d (body: %q)", status, body)
				}
			})
		}
	}
}

// servePHP runs PHP's web server on a free port and returns its address.
func servePHP(t *testing.T, php, root string, args ...string) string {
	t.Helper()
	for try := 0; try < 5; try++ {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := listener.Addr().String()
		_ = listener.Close()
		cmd := exec.Command(php, append(args, "-S", addr, "-t", root)...) // #nosec G204 -- test-only php binary from PATH.
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		t.Cleanup(func() { _ = cmd.Process.Kill(); <-done })
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			conn, err := net.DialTimeout("tcp", addr, time.Second)
			if err == nil {
				_ = conn.Close()
				return "http://" + addr
			}
			select {
			case <-done: // Another process took the port first.
			default:
				continue
			}
			break
		}
	}
	t.Fatal("PHP web server did not start")
	return ""
}

func fetch(t *testing.T, url string) (int, string) {
	t.Helper()
	client := http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(body)
}
