package checks

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type haproxyProc struct {
	pid, uid int
	exe      string
	cgroup   string
	args     []string
}

const haproxyServiceCgroup = "0::/system.slice/haproxy.service\n"

// haproxyProcs points detection at a /proc holding procs.
func haproxyProcs(t *testing.T, procs ...haproxyProc) {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "uptime"), []byte("60.00 0.00\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range procs {
		dir := filepath.Join(root, fmt.Sprint(p.pid))
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(p.exe, filepath.Join(dir, "exe")); err != nil {
			t.Fatal(err)
		}
		for name, body := range map[string]string{
			"stat":    fmt.Sprintf("%d (haproxy) S %s6200\n", p.pid, strings.Repeat("0 ", 18)),
			"status":  fmt.Sprintf("Name:\thaproxy\nUid:\t%d\t%d\t%d\t%d\n", p.uid, p.uid, p.uid, p.uid),
			"cgroup":  p.cgroup,
			"cmdline": strings.Join(p.args, "\x00") + "\x00",
		} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	previous := haproxyProcPath
	haproxyProcPath = root
	t.Cleanup(func() { haproxyProcPath = previous })
}

// haproxyConfig runs the packaged service on one config file.
func haproxyConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "haproxy.cfg")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	haproxyProcs(t, haproxyProc{10, 0, "/usr/sbin/haproxy", haproxyServiceCgroup,
		[]string{"/usr/sbin/haproxy", "-sf", "12", "-x", "sockpair@5", "-Ws", "-f", path, "-p", "/run/haproxy.pid"}})
	return path
}

func TestDetectHAProxyAddressDirect(t *testing.T) {
	for name, body := range map[string]string{
		"packaged": `
global
	log /dev/log	local0
	chroot /var/lib/haproxy
	user haproxy
defaults
	log	global
	option	httplog
frontend web
	bind :443 ssl crt /etc/ssl/site.pem alpn h2,http/1.1
	# bind :80 accept-proxy
	http-request set-header X-Real-IP %[src]
	http-request deny if { path_reg "^/x$" } # set-src
	use_backend app
`,
		"peer first formats": `
frontend a
	log-format "%ci:%cp [%tr] %ft %b/%s %{+Q}r %[capture.req.hdr(0)]"
	error-log-format %ci:%cp\ [%tr]\ %ft
frontend b
	log-format '%{+Q}o %{-Q}ci - - [%trg] %r %ST'
frontend c
	log-format "${HAPROXY_HTTP_LOG_FMT} %hrl"
`,
		"environment address": "frontend a\n\tbind \"${ADDR}:443\" ssl crt /etc/x.pem\n",
		"empty":               "",
	} {
		t.Run(name, func(t *testing.T) {
			path := haproxyConfig(t, body)
			got := DetectHAProxy()
			if !got.Running || got.Outside || got.Rewrite != "" || len(got.Configs) != 1 || got.Configs[0] != path {
				t.Fatalf("DetectHAProxy = %+v", got)
			}
		})
	}
}

func TestDetectHAProxyAddressRewritten(t *testing.T) {
	for name, tc := range map[string]struct{ line, want string }{
		"accept-proxy":       {"bind :80 accept-proxy", "accept-proxy"},
		"expect-proxy":       {"tcp-request connection expect-proxy layer4 if { src 192.0.2.1 }", "expect-proxy"},
		"netscaler bind":     {"bind :80 accept-netscaler-cip 1234", "accept-netscaler-cip"},
		"netscaler rule":     {"tcp-request connection expect-netscaler-cip layer4", "expect-netscaler-cip"},
		"http set-src":       {"http-request set-src hdr(x-forwarded-for)", "set-src"},
		"tcp set-src":        {"tcp-request connection set-src src,ipmask(24)", "set-src"},
		"quoted keyword":     {`bind :80 "accept-proxy"`, "accept-proxy"},
		"header first":       {`log-format "%[capture.req.hdr(0)]:%cp [%tr] %ft %{+Q}r"`, "log-format"},
		"variable first":     {`log-format "%[var(txn.ip)] - - [%trg] %{+Q}r"`, "log-format"},
		"error format":       {`error-log-format "%[req.hdr(x)]:%cp [%tr]"`, "error-log-format"},
		"format without one": {`log-format`, "log-format"},
		"log profile":        {"log-profile custom", "log-profile"},
		"keyword variable":   {`bind :80 "${BIND_OPTIONS}"`, "environment variable"},
		"address list":       {`bind "${BIND[*]}"`, "environment variable"},
		"rule variable":      {`http-request "$ACTION" hdr(x)`, "environment variable"},
		"open quote":         {`bind ":80`, "quote"},
	} {
		t.Run(name, func(t *testing.T) {
			path := haproxyConfig(t, "global\n\tuser haproxy\nfrontend web\n\t"+tc.line+"\n")
			got := DetectHAProxy()
			if !strings.Contains(got.Rewrite, tc.want) || !strings.Contains(got.Rewrite, path+":4") {
				t.Fatalf("Rewrite = %q, want %q at %s:4", got.Rewrite, tc.want, path)
			}
		})
	}
}

func TestDetectHAProxyConfigFiles(t *testing.T) {
	dir := t.TempDir()
	main, confd := filepath.Join(dir, "haproxy.cfg"), filepath.Join(dir, "conf.d")
	if err := os.Mkdir(confd, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(main, "global\n")
	write(filepath.Join(confd, "20-b.cfg"), "frontend b\n")
	write(filepath.Join(confd, "10-a.cfg"), "frontend a\n")
	// haproxy loads neither of these from a directory.
	write(filepath.Join(confd, ".hidden.cfg"), "bind :80 accept-proxy\n")
	write(filepath.Join(confd, "old.cfg.bak"), "bind :80 accept-proxy\n")
	run := func(args ...string) HAProxyHost {
		haproxyProcs(t, haproxyProc{10, 0, "/usr/sbin/haproxy", haproxyServiceCgroup, append([]string{"/usr/sbin/haproxy", "-Ws"}, args...)})
		return DetectHAProxy()
	}

	got := run("-f", main, "-f", confd, "-p", "/run/haproxy.pid")
	want := []string{main, filepath.Join(confd, "10-a.cfg"), filepath.Join(confd, "20-b.cfg")}
	if got.Rewrite != "" || strings.Join(got.Configs, " ") != strings.Join(want, " ") {
		t.Fatalf("got %+v, want files %v", got, want)
	}
	if got = run("-p", "/run/haproxy.pid", "--", main); got.Rewrite != "" || len(got.Configs) != 1 {
		t.Fatalf("files after --: %+v", got)
	}
	for name, args := range map[string][]string{
		"no file named": {"-p", "/run/haproxy.pid"},
		"missing file":  {"-f", filepath.Join(dir, "gone.cfg")},
		"relative path": {"-f", "haproxy.cfg"},
		"no value":      {"-f"},
	} {
		if got = run(args...); !got.Running || got.Rewrite == "" {
			t.Errorf("%s: %+v, want an unknown address state", name, got)
		}
	}
	write(filepath.Join(confd, "20-b.cfg"), "frontend b\n\tbind :80 accept-proxy\n")
	if got = run("-f", main, "-f", confd); !strings.Contains(got.Rewrite, "20-b.cfg:2") {
		t.Fatalf("rewrite in a later file: %+v", got)
	}
}

func TestDetectHAProxyProcesses(t *testing.T) {
	config := filepath.Join(t.TempDir(), "haproxy.cfg")
	if err := os.WriteFile(config, []byte("global\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"haproxy", "-Ws", "-f", config}
	master := haproxyProc{10, 0, "/usr/sbin/haproxy", haproxyServiceCgroup, args}
	worker := haproxyProc{11, 188, "/usr/sbin/haproxy (deleted)", haproxyServiceCgroup, args}
	container := haproxyProc{12, 99, "/usr/local/sbin/haproxy", "0::/system.slice/docker-0123.scope\n", args}

	haproxyProcs(t, haproxyProc{9, 0, "/usr/sbin/nginx", "0::/system.slice/nginx.service\n", []string{"nginx"}})
	if got := DetectHAProxy(); got.Running || got.Outside {
		t.Fatalf("without haproxy: %+v", got)
	}
	haproxyProcs(t, master, worker)
	if got := DetectHAProxy(); !got.Running || got.Outside || got.Rewrite != "" {
		t.Fatalf("packaged: %+v", got)
	}
	haproxyProcs(t, container)
	if got := DetectHAProxy(); got.Running || !got.Outside {
		t.Fatalf("container: %+v", got)
	}
	haproxyProcs(t, master, worker, container)
	if got := DetectHAProxy(); !got.Running || !got.Outside || got.Rewrite != "" {
		t.Fatalf("both: %+v", got)
	}
	// Only root's command line names the configuration: the worker's user
	// could rewrite its own.
	haproxyProcs(t, worker)
	if got := DetectHAProxy(); !got.Running || got.Rewrite == "" {
		t.Fatalf("no root process: %+v", got)
	}
}
