package checks

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// endlessBody repeats fill after start and counts what the caller read.
type endlessBody struct {
	start string
	fill  byte
	read  int64
}

func (b *endlessBody) Read(p []byte) (int, error) {
	const limit = 64 << 20
	if b.read >= limit {
		return 0, io.EOF
	}
	n := 0
	if b.read < int64(len(b.start)) {
		n = copy(p, b.start[b.read:])
	}
	for i := n; i < len(p); i++ {
		p[i] = b.fill
	}
	b.read += int64(len(p))
	return len(p), nil
}

func (b *endlessBody) Close() error { return nil }

type bodyTransport struct{ body io.ReadCloser }

func (t bodyTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: t.body, Request: r}, nil
}

func TestServiceRepliesAreBounded(t *testing.T) {
	for name, tc := range map[string]struct {
		body *endlessBody
		call func(t *testing.T, client *http.Client)
	}{
		"password range": {&endlessBody{fill: 'A'}, func(t *testing.T, client *http.Client) {
			previous := hibpClient
			hibpClient = client
			t.Cleanup(func() { hibpClient = previous })
			if got := checkHIBP("anything"); got != 0 {
				t.Errorf("count = %d", got)
			}
		}},
		"address reputation": {&endlessBody{start: `{"data":{"isp":"`, fill: 'a'}, func(t *testing.T, client *http.Client) {
			if _, _, err := queryAbuseIPDB(client, "192.0.2.1", "test", nil); err == nil {
				t.Error("an endless reply was accepted")
			}
		}},
		"plugin information": {&endlessBody{start: `{"version":"`, fill: '1'}, func(t *testing.T, client *http.Client) {
			previous := wpOrgHTTPClient
			wpOrgHTTPClient = client
			t.Cleanup(func() { wpOrgHTTPClient = previous })
			if _, err := fetchWPOrgPluginInfo(t.Context(), "kit"); err == nil {
				t.Error("an endless reply was accepted")
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			tc.call(t, &http.Client{Transport: bodyTransport{tc.body}})
			if tc.body.read > 20<<20 {
				t.Errorf("read %d bytes", tc.body.read)
			}
		})
	}
}

// A partial list would replace the complete one until the next refresh.
func TestDownloadFeedRefusesPartialLists(t *testing.T) {
	const entry = "192.0.2.1\n"
	for name, body := range map[string]io.Reader{
		"connection cut": io.MultiReader(strings.NewReader(entry), failingReader{}),
		"line too long":  strings.NewReader(entry + strings.Repeat("a", 70<<10) + "\n" + entry),
		"over the limit": io.MultiReader(strings.NewReader(entry), strings.NewReader(strings.Repeat("# comment\n", 2<<20))),
	} {
		t.Run(name, func(t *testing.T) {
			client := &http.Client{Transport: bodyTransport{io.NopCloser(body)}}
			if ips, _, err := downloadFeed(client, localHTTPTestURL); err == nil {
				t.Errorf("accepted %d addresses of a partial list", len(ips))
			}
		})
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("connection reset") }

// WP-CLI runs as the account and loads its code, so the account chooses what
// it prints.
func TestCommandOutputIsBounded(t *testing.T) {
	for name, script := range map[string]string{
		"stdout": "head -c 100000000 /dev/zero",
		"stderr": "head -c 100000000 /dev/zero >&2",
	} {
		t.Run(name, func(t *testing.T) {
			out, err := realCmd{}.RunContextStdout(t.Context(), "sh", "-c", script)
			if !errors.Is(err, errCommandOutputTooLarge) || len(out) != 0 {
				t.Errorf("%d bytes, err = %v", len(out), err)
			}
		})
	}
	out, err := realCmd{}.RunContextStdout(t.Context(), "sh", "-c", "echo listing; echo refused >&2; exit 3")
	var exit *exec.ExitError
	if string(out) != "listing\n" || !errors.As(err, &exit) || exit.ExitCode() != 3 || string(exit.Stderr) != "refused\n" {
		t.Errorf("out = %q, err = %v", out, err)
	}
}

// finishes fails the test when work needs time out of proportion to its input.
func finishes(t *testing.T, work func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); work() }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("still parsing after 20 seconds")
	}
}

func TestSieveParserIsBounded(t *testing.T) {
	for name, script := range map[string]string{
		"nested blocks":              strings.Repeat("if x{keep;", 20000),
		"actions before many blocks": strings.Repeat("keep;", 20000) + strings.Repeat("if x{keep;}", 20000),
		"nesting around one action":  strings.Repeat("if x{", 100000) + strings.Repeat("keep;}", 100000),
	} {
		t.Run(name, func(t *testing.T) {
			finishes(t, func() {
				if rules, err := parseSieveFilter(script); !errors.Is(err, errAccountFileTooLarge) {
					t.Errorf("%d rules, err = %v", len(rules), err)
				}
			})
		})
	}
	t.Run("script size", func(t *testing.T) {
		if _, err := parseSieveFilter(strings.Repeat("#\n", maxFilterScriptBytes)); !errors.Is(err, errAccountFileTooLarge) {
			t.Errorf("err = %v", err)
		}
	})
	t.Run("ordinary nesting", func(t *testing.T) {
		rules, err := parseSieveFilter(strings.Repeat("if x{keep;", 30) + strings.Repeat("}", 30))
		if err != nil || len(rules) != 30 {
			t.Errorf("%d rules, err = %v", len(rules), err)
		}
	})
	t.Run("encoded characters", func(t *testing.T) {
		text := strings.Repeat("${", 1<<20) + "}${hex: 41}"
		finishes(t, func() {
			if got := decodeSieveEncodedCharacters(text); got != strings.TrimSuffix(text, "${hex: 41}")+"A" {
				t.Errorf("decoded to %d bytes", len(got))
			}
		})
	})
}

func TestPHPHandlerContextsAreBounded(t *testing.T) {
	var content strings.Builder
	for i := range 40000 {
		fmt.Fprintf(&content, "<files %x>\n", i)
	}
	content.WriteString(strings.Repeat("sethandler php\n", 40000))
	finishes(t, func() {
		if got := parsePHPHandlerDirectives([]byte(content.String())); len(got.names) != 40000 || got.scanAll {
			t.Errorf("%d names, scan all %v", len(got.names), got.scanAll)
		}
	})
}

// Contexts merged once still count after an inner one opens and closes.
func TestPHPHandlerContextsMergeAfterClose(t *testing.T) {
	got := parsePHPHandlerDirectives([]byte("<Files a.jpg>\nSetHandler application/x-httpd-php\n<Files b.jpg>\nSetHandler application/x-httpd-php\n</Files>\n<Files c.jpg>\nSetHandler application/x-httpd-php\n</Files>\n</Files>\n"))
	if len(got.names) != 3 || got.scanAll {
		t.Errorf("names %v, scan all %v", got.names, got.scanAll)
	}
	got = parsePHPHandlerDirectives([]byte("<Files a.jpg>\nSetHandler application/x-httpd-php\n</Files>\nSetHandler application/x-httpd-php\n"))
	if !got.scanAll {
		t.Error("a handler outside every container has to cover the directory")
	}
}

func TestValiasEntriesAreBounded(t *testing.T) {
	for name, text := range map[string]string{
		"long alias":        strings.Repeat("a", 1<<20) + ":" + strings.Repeat("|,", 1000),
		"many destinations": "a:" + strings.Repeat("|,", 1<<20),
	} {
		t.Run(name, func(t *testing.T) {
			if entries, err := ParseValiasEntries(strings.NewReader(text), "site.example"); !errors.Is(err, errAccountFileTooLarge) {
				t.Errorf("%d entries, err = %v", len(entries), err)
			}
		})
	}
}
