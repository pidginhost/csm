//go:build linux

package checks

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/config"
)

const nginxServiceCgroup = "0::/system.slice/nginx.service\n"

// nginxProxy runs the packaged nginx on a modelled host: a root master and
// one worker as uid 33.
func nginxProxy(t *testing.T, body string) (*siteDiscovery, *time.Time) {
	t.Helper()
	d := newSiteDiscovery(t)
	d.conf(t, "etc/nginx/nginx.conf", body)
	d.age(t, -time.Hour)
	d.nginx(t, 33, 11)
	now := time.Now()
	stubHAProxyBackends(t, func() (config.ProxyPorts, bool) { return config.ProxyPorts{}, true }, func() time.Time { return now })
	// Judge ownership as in production, on the modelled tree.
	siteConfigInput = func() webConfigInput { return countedWebConfigInput{newTrustedWebConfigInput(), d} }
	return d, &now
}

func (d *siteDiscovery) nginx(t *testing.T, uid int, workers ...int) {
	t.Helper()
	procs := []haproxyProc{{10, 0, "/usr/sbin/nginx", nginxServiceCgroup,
		[]string{"nginx: master process /usr/sbin/nginx -c " + d.p("etc/nginx/nginx.conf")}}}
	for _, pid := range workers {
		procs = append(procs, haproxyProc{pid, uid, "/usr/sbin/nginx", nginxServiceCgroup, []string{"nginx: worker process"}})
	}
	haproxyProcs(t, procs...)
}

// age moves every configuration file and directory in time.
func (d *siteDiscovery) age(t *testing.T, by time.Duration) {
	t.Helper()
	at := time.Now().Add(by)
	if err := filepath.WalkDir(d.p("etc"), func(path string, _ os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return os.Chtimes(path, at, at)
	}); err != nil {
		t.Fatal(err)
	}
}

func nginxReported(uid uint32, user, dst string, port uint16) bool {
	_, report := EvaluateConnection(&config.Config{}, uid, net.ParseIP(dst), port, 0, "tcp", user)
	return report
}

func TestEvaluateConnectionNginxBackends(t *testing.T) {
	d, _ := nginxProxy(t, `
user www-data;
include @/etc/nginx/modules/*.conf;
events {}
http {
  upstream app { server 203.0.113.20:8080 weight=2; server app.example:8081; server 203.0.113.29:8080 down; }
  include conf.d/*.conf;
}
stream {
  upstream db { server [2001:db8::20]:5432; }
  server { listen 5432; proxy_pass db; }
  server { listen 6379; proxy_pass 203.0.113.22:6379; }
}
`)
	d.conf(t, "etc/nginx/conf.d/site.conf", "server {\n location / { proxy_pass http://app; }\n location /api { proxy_pass http://203.0.113.21:9000/v1; }\n}\n")
	d.age(t, -time.Hour)
	stubProxyLookup(t, map[string][]string{"ip app.example": {"203.0.113.23"}})
	for _, tc := range []struct {
		name string
		uid  uint32
		user string
		dst  string
		port uint16
		want bool
	}{
		{"upstream server", 33, "www-data", "203.0.113.20", 8080, false},
		{"upstream server by name", 33, "www-data", "203.0.113.23", 8081, false},
		{"proxy_pass in an include", 33, "www-data", "203.0.113.21", 9000, false},
		{"stream upstream", 33, "www-data", "2001:db8::20", 5432, false},
		{"stream proxy_pass", 33, "www-data", "203.0.113.22", 6379, false},
		{"server marked down", 33, "www-data", "203.0.113.29", 8080, true},
		{"other port on a backend", 33, "www-data", "203.0.113.20", 9000, true},
		{"address outside the configuration", 33, "www-data", "203.0.113.24", 8080, true},
		{"another system account", 34, "backup", "203.0.113.20", 8080, true},
		{"hosting account", 1001, "alice", "203.0.113.20", 8080, true},
		{"hosting account named like the proxy", 1001, "www-data", "203.0.113.20", 8080, true},
	} {
		if got := nginxReported(tc.uid, tc.user, tc.dst, tc.port); got != tc.want {
			t.Errorf("%s: reported = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestNginxConfigBackends(t *testing.T) {
	for _, tc := range []struct {
		conf string
		want []string
	}{
		{"http { server { location / { proxy_pass HTTPS://192.0.2.1:8443; } } }", []string{"192.0.2.1 8443"}},
		{"http { server { location / { proxy_pass http://[2001:db8::1]:8080/x; } } }", []string{"2001:db8::1 8080"}},
		{"http { server { location / { if ($a) { proxy_pass http://App.Example:8080?x; } } } }", []string{"app.example 8080"}},
		{"http { server { location / { proxy_pass http://192.0.2.1:8080$request_uri; } } }", []string{"192.0.2.1 8080"}},
		{"http { server { location / { proxy_pass http://192.0.2.1:8080/$1; } } }", []string{"192.0.2.1 8080"}},
		// The rest of the port, or the whole address, is known per request.
		{"http { server { location / { proxy_pass http://192.0.2.1:80$port; } } }", nil},
		{"http { server { location / { proxy_pass http://$pool:8080; } } }", nil},
		{"http { server { location / { proxy_pass $scheme://192.0.2.1:8080; } } }", nil},
		{"stream { server { proxy_pass $pool; } }", nil},
		{"http { server { location / { proxy_pass http://unix:/run/app.sock:/x; } } }", nil},
		{"http { server { location / { proxy_pass http://192.0.2.1:8080@192.0.2.9:8081; } } }", nil},
		{"http { upstream a { server unix:/run/app.sock; server 192.0.2.1; server 192.0.2.2:0; server 192.0.2.3:99999; } }", nil},
		{"http { upstream a { server app.example service=http resolve; } }", nil},
		{"http { upstream a { server 192.0.2.1:8080 backup; keepalive 8; } }", []string{"192.0.2.1 8080"}},
		// Only an upstream block's server is an address.
		{"http { map $a $b { server 192.0.2.1:8080; } server { server_name 192.0.2.2:8080; } }", nil},
		{"mail { server { proxy_pass 192.0.2.1:8080; } }", nil},
	} {
		directives, ok := parseNginxDirectives(tc.conf, "nginx.conf")
		if !ok {
			t.Errorf("%s: malformed", tc.conf)
		}
		var got []string
		for _, b := range nginxConfigBackends(directives) {
			got = append(got, fmt.Sprintf("%s %d", b.Host, b.Port))
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: got %q, want %q", tc.conf, got, tc.want)
		}
	}
}

// Only configuration that root controls counts: one file a tenant can write
// withholds every exemption instead of adding its own.
func TestNginxBackendTenantConfiguration(t *testing.T) {
	const conf = "http {\n upstream a { server 203.0.113.20:8080; }\n include @/home/alice/*.conf;\n}\n"
	const tenant = "upstream b { server 198.51.100.66:4444; }\n"
	for name, plant := range map[string]func(*testing.T, *siteDiscovery){
		"tenant's file": func(t *testing.T, d *siteDiscovery) {
			trustWebConfigTree(t, d.root, d.p("home/alice/nginx.conf"))
		},
		"tenant's directory": func(t *testing.T, d *siteDiscovery) {
			trustWebConfigTree(t, d.root, d.p("home/alice"))
		},
		"writable file": func(t *testing.T, d *siteDiscovery) { mustChmod(t, d.p("home/alice/nginx.conf"), 0o666) },
		"tenant's link": func(t *testing.T, d *siteDiscovery) {
			mustSymlink(t, d.p("etc/nginx/nginx.conf"), d.p("home/alice/x.conf"))
			trustWebConfigTree(t, d.root, d.p("home/alice/x.conf"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			d, _ := nginxProxy(t, conf)
			d.conf(t, "home/alice/nginx.conf", tenant)
			at := time.Now().Add(-time.Hour)
			plant(t, d)
			for _, path := range []string{"home/alice/nginx.conf", "home/alice"} {
				if err := os.Chtimes(d.p(path), at, at); err != nil {
					t.Fatal(err)
				}
			}
			if !nginxReported(33, "www-data", "198.51.100.66", 4444) {
				t.Error("address from a tenant's file exempt")
			}
			if !nginxReported(33, "www-data", "203.0.113.20", 8080) {
				t.Error("incomplete configuration excused a connection")
			}
		})
	}
	// The same tree under root's control is exempt, so the refusals above
	// come from the ownership alone.
	d, _ := nginxProxy(t, conf)
	d.conf(t, "home/alice/nginx.conf", tenant)
	at := time.Now().Add(-time.Hour)
	for _, path := range []string{"home/alice/nginx.conf", "home/alice"} {
		if err := os.Chtimes(d.p(path), at, at); err != nil {
			t.Fatal(err)
		}
	}
	if nginxReported(33, "www-data", "198.51.100.66", 4444) || nginxReported(33, "www-data", "203.0.113.20", 8080) {
		t.Error("root-owned configuration not used")
	}
}

func TestNginxBackendFollowsReloads(t *testing.T) {
	d, now := nginxProxy(t, "http { include sites/*.conf; }\n")
	d.conf(t, "etc/nginx/sites/a.conf", "upstream a { server 203.0.113.20:8080; }\n")
	d.conf(t, "etc/nginx/sites/b.conf", "upstream b { server 203.0.113.21:8080; }\n")
	d.age(t, -time.Hour)
	if nginxReported(33, "www-data", "203.0.113.20", 8080) || nginxReported(33, "www-data", "203.0.113.21", 8080) {
		t.Fatal("running configuration not used")
	}
	d.takeReads()

	// An edit that waits for a reload changes nothing, and unchanged
	// workers cost no configuration read.
	d.conf(t, "etc/nginx/sites/a.conf", "upstream a { server 203.0.113.30:8080; }\n")
	d.age(t, time.Hour) // newer than every worker
	*now = now.Add(2 * time.Minute)
	if nginxReported(33, "www-data", "203.0.113.20", 8080) || !nginxReported(33, "www-data", "203.0.113.30", 8080) {
		t.Error("edit counted before the reload")
	}
	if reads := d.takeReads(); len(reads) != 0 {
		t.Errorf("configuration read again for the same workers: %v", reads)
	}

	// Neither does a changed set of workers that all predate the edit.
	d.nginx(t, 33, 11, 12)
	*now = now.Add(2 * time.Minute)
	if nginxReported(33, "www-data", "203.0.113.20", 8080) || !nginxReported(33, "www-data", "203.0.113.30", 8080) {
		t.Error("edit counted without a worker newer than it")
	}

	d.age(t, -time.Hour) // the reload: workers newer than every file
	d.nginx(t, 33, 13)
	*now = now.Add(5 * time.Second)
	if nginxReported(33, "www-data", "203.0.113.30", 8080) || !nginxReported(33, "www-data", "203.0.113.20", 8080) {
		t.Error("reloaded configuration not used")
	}

	// A removed file shows only in its directory.
	if err := os.Remove(d.p("etc/nginx/sites/b.conf")); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(d.p("etc/nginx/sites"), later, later); err != nil {
		t.Fatal(err)
	}
	d.nginx(t, 33, 13, 14)
	*now = now.Add(2 * time.Minute)
	if nginxReported(33, "www-data", "203.0.113.21", 8080) {
		t.Error("backend dropped before the reload")
	}

	haproxyProcs(t)
	*now = now.Add(2 * time.Minute)
	if !nginxReported(33, "www-data", "203.0.113.30", 8080) {
		t.Error("stopped nginx excused a connection")
	}
}

func TestNginxBackendRefusedProcesses(t *testing.T) {
	const user = "0::/user.slice/user-1001.slice/user@1001.service/app.slice/nginx.service\n"
	for name, change := range map[string]func(main string, procs []haproxyProc) []haproxyProc{
		"container": func(_ string, p []haproxyProc) []haproxyProc {
			p[0].cgroup, p[1].cgroup = "0::/docker/x\n", "0::/docker/x\n"
			return p
		},
		"tenant's user unit": func(_ string, p []haproxyProc) []haproxyProc { p[0].cgroup, p[1].cgroup = user, user; return p },
		"no root master":     func(_ string, p []haproxyProc) []haproxyProc { return p[1:] },
		"another binary":     func(_ string, p []haproxyProc) []haproxyProc { p[1].exe = "/tmp/x"; return p },
		"other configuration": func(_ string, p []haproxyProc) []haproxyProc {
			p[0].args = []string{"nginx: master process nginx -c /srv/n.conf"}
			return p
		},
		"attached option": func(_ string, p []haproxyProc) []haproxyProc {
			p[0].args = []string{"nginx: master process nginx -c/srv/n.conf"}
			return p
		},
		"hosting account": func(_ string, p []haproxyProc) []haproxyProc { p[1].uid = 1001; return p },
	} {
		t.Run(name, func(t *testing.T) {
			d, _ := nginxProxy(t, "http { upstream a { server 203.0.113.20:8080; } }\n")
			main := d.p("etc/nginx/nginx.conf")
			procs := []haproxyProc{
				{10, 0, "/usr/sbin/nginx", nginxServiceCgroup, []string{"nginx: master process /usr/sbin/nginx"}},
				{11, 33, "/usr/sbin/nginx", nginxServiceCgroup, []string{"nginx: worker process"}},
			}
			haproxyProcs(t, procs...)
			if nginxReported(33, "www-data", "203.0.113.20", 8080) {
				t.Fatal("packaged nginx not recognized")
			}
			resetProxyBackends(t)
			haproxyProcs(t, change(main, procs)...)
			if !nginxReported(33, "www-data", "203.0.113.20", 8080) || !nginxReported(1001, "alice", "203.0.113.20", 8080) {
				t.Error("connection not reported")
			}
		})
	}
}

// Includes can fan out, so one read stops at a fixed amount of work.
func TestNginxBackendReadLimits(t *testing.T) {
	for name, fill := range map[string]func(*testing.T, *siteDiscovery){
		"size": func(t *testing.T, d *siteDiscovery) {
			d.conf(t, "etc/nginx/big.conf", "#"+strings.Repeat("x", nginxConfigMaxBytes)+"\n")
		},
		"fan-out": func(t *testing.T, d *siteDiscovery) {
			d.conf(t, "etc/nginx/big.conf", strings.Repeat("include @/etc/nginx/b;\n", 100))
			d.conf(t, "etc/nginx/b", strings.Repeat("include @/etc/nginx/c;\n", 100))
			d.conf(t, "etc/nginx/c", "")
		},
	} {
		t.Run(name, func(t *testing.T) {
			d, now := nginxProxy(t, "http { upstream a { server 203.0.113.20:8080; } include big.conf; }\n")
			fill(t, d)
			d.age(t, -time.Hour)
			d.takeReads()
			if !nginxReported(33, "www-data", "203.0.113.20", 8080) {
				t.Error("cut configuration excused a connection")
			}
			total := 0
			for _, n := range d.takeReads() {
				total += n
			}
			if total > nginxConfigMaxLookups {
				t.Errorf("%d files read", total)
			}
			// A refused configuration is not read again on every miss.
			*now = now.Add(10 * time.Second)
			nginxReported(33, "www-data", "203.0.113.20", 8080)
			if reads := d.takeReads(); len(reads) != 0 {
				t.Errorf("read again after 10 seconds: %d files", len(reads))
			}
			d.conf(t, "etc/nginx/big.conf", "")
			d.age(t, -time.Hour)
			*now = now.Add(time.Minute)
			if nginxReported(33, "www-data", "203.0.113.20", 8080) {
				t.Error("repaired configuration not read")
			}
		})
	}
}

// An account that can write haproxy's configuration must not be able to
// exempt an address.
func TestHAProxyBackendTenantConfiguration(t *testing.T) {
	d := newSiteDiscovery(t)
	d.conf(t, "etc/haproxy/haproxy.cfg", "backend app\n server a 203.0.113.20:30080\n")
	path := d.p("etc/haproxy/haproxy.cfg")
	d.age(t, -time.Hour)
	haproxyProcs(t, haproxyProc{10, 0, "/usr/sbin/haproxy", haproxyServiceCgroup, []string{"haproxy", "-f", path}})
	for _, tenant := range []bool{false, true} {
		stubHAProxyBackends(t, haproxyPortsRead, time.Now)
		siteConfigInput = newTrustedWebConfigInput
		if tenant {
			trustWebConfigTree(t, d.root, path)
		}
		if got := haproxyBackend(109, "haproxy", net.ParseIP("203.0.113.20"), 30080); got == tenant {
			t.Errorf("tenant's file %v: exempt = %v", tenant, got)
		}
	}
}
