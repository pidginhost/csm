package checks

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNginxBackendContext(t *testing.T) {
	d, ok := parseNginxDirectives(`http {
 map $a $b { proxy_pass http://192.0.2.1:8080; }
 server { location / { proxy_pass http://192.0.2.2:8080; } }
}
stream { map $a $b { proxy_pass 192.0.2.3:8080; } }`, "nginx.conf")
	if !ok {
		t.Fatal("failed to parse map")
	}
	got := nginxConfigBackends(d)
	if len(got) != 1 || got[0].Host != "192.0.2.2" {
		t.Fatalf("got %v", got)
	}
}

func TestNginxBackendWorkerIdentity(t *testing.T) {
	for _, change := range []string{"mixed accounts", "helper", "different master config", "replaced worker pending edit", "untrusted edit"} {
		t.Run(change, func(t *testing.T) {
			d, now := nginxProxy(t, "http { upstream a { server 192.0.2.1:8080; } }")
			if nginxReported(33, "www-data", "192.0.2.1", 8080) {
				t.Fatal("configured destination reported")
			}
			master := haproxyProc{10, 0, "/usr/sbin/nginx", nginxServiceCgroup, []string{"nginx: master process /usr/sbin/nginx -c " + d.p("etc/nginx/nginx.conf")}}
			worker := haproxyProc{11, 33, "/usr/sbin/nginx", nginxServiceCgroup, []string{"nginx: worker process"}}
			second := haproxyProc{12, 34, worker.exe, worker.cgroup, worker.args}
			uid := uint32(33)
			switch change {
			case "mixed accounts":
				haproxyProcs(t, master, worker, second)
				uid = 34
			case "helper":
				second.args = []string{"nginx: cache manager process"}
				haproxyProcs(t, master, worker, second)
				uid = 34
			case "different master config":
				master.args = []string{"nginx: master process nginx -c /srv/other.conf"}
				haproxyProcs(t, master, worker)
			case "replaced worker pending edit":
				d.age(t, time.Hour)
				haproxyProcs(t, master, second)
			case "untrusted edit":
				d.age(t, time.Hour)
				d.conf(t, "etc/nginx/nginx.conf", "http { include sites/*.conf; }")
				d.conf(t, "etc/nginx/sites/site.conf", "upstream a { server 192.0.2.1:8080; }")
				mustChmod(t, d.p("etc/nginx/sites"), 0777)
				d.age(t, time.Hour)
				d.nginx(t, 33, 11, 12)
			}
			*now = now.Add(2 * time.Minute)
			if !nginxReported(uid, "proxy", "192.0.2.1", 8080) {
				t.Fatal("unverified account or configuration exempt")
			}
		})
	}
}

func TestNginxBackendAmbiguousMain(t *testing.T) {
	for _, args := range []string{"", "nginx -c /etc/nginx/link/../nginx.conf", "nginx -c /etc/nginx/nginx.conf -c /other.conf", "nginx -qc/other.conf", "nginx -g 'include /other.conf;'"} {
		if nginxLoads(args, "/etc/nginx/nginx.conf") {
			t.Errorf("accepted %q", args)
		}
	}
}

func TestHAProxyBackendUntrustedDirectory(t *testing.T) {
	d := newSiteDiscovery(t)
	d.conf(t, "etc/ha/main.cfg", "backend app\n server a 192.0.2.1:8080\n")
	empty := d.p("etc/ha/conf.d")
	if err := os.Mkdir(empty, 0755); err != nil {
		t.Fatal(err)
	}
	mustChmod(t, empty, 0777)
	haproxyProcs(t, haproxyProc{10, 0, "/usr/sbin/haproxy", haproxyServiceCgroup, []string{"haproxy", "-f", d.p("etc/ha/main.cfg"), "-f", empty}})
	stubHAProxyBackends(t, haproxyPortsRead, time.Now)
	siteConfigInput = newTrustedWebConfigInput
	if haproxyBackend(109, "haproxy", net.ParseIP("192.0.2.1"), 8080) {
		t.Error("writable empty directory accepted")
	}
}

func TestNginxBackendGlobBudget(t *testing.T) {
	d, _ := nginxProxy(t, "events {}")
	dir := d.p("etc/nginx")
	for _, file := range []string{"a", "b", "c", "d"} {
		d.conf(t, "etc/nginx/"+file, "")
	}
	in := &nginxBackendInput{webConfigInput: siteConfigInput(), lookups: 3, bytes: 1024}
	if _, err := in.Glob(filepath.Join(dir, "*.missing"), nginxIncludeGlob); err == nil {
		t.Error("directory entries not charged to budget")
	}
}

func TestNginxBackendDenseConfiguration(t *testing.T) {
	d, _ := nginxProxy(t, "http { upstream a { server 192.0.2.1:8080; } include big.conf; }")
	d.conf(t, "etc/nginx/big.conf", strings.Repeat("x;", 300000))
	if !nginxReported(33, "www-data", "192.0.2.1", 8080) {
		t.Error("unbounded directive expansion accepted")
	}
}

func TestHAProxyBackendMalformedFragment(t *testing.T) {
	haproxyConfig(t, "backend app\n server a 192.0.2.1:8080\n default-server \"broken\n")
	stubHAProxyBackends(t, haproxyPortsRead, time.Now)
	if haproxyBackend(109, "haproxy", net.ParseIP("192.0.2.1"), 8080) {
		t.Error("malformed file excused a connection")
	}
}

func TestNginxBackendChangedWorkerGeneration(t *testing.T) {
	d, now := nginxProxy(t, "http { upstream a { server app.example:8080; } }")
	dns := stubProxyLookup(t, map[string][]string{"ip app.example": {"192.0.2.1"}})
	if nginxReported(33, "www-data", "192.0.2.1", 8080) {
		t.Fatal("configured destination reported")
	}
	d.nginx(t, 33, 12)
	*now = now.Add(2 * time.Minute)
	dns.set("ip app.example", "192.0.2.2")
	if !nginxReported(33, "www-data", "192.0.2.1", 8080) || nginxReported(33, "www-data", "192.0.2.2", 8080) {
		t.Error("a new worker inherited the old worker's DNS answers")
	}
}

func TestNginxBackendWritableLinkAncestor(t *testing.T) {
	d, _ := nginxProxy(t, "http { upstream a { server 192.0.2.1:8080; } include linked.conf; }")
	d.conf(t, "etc/sites/config", "upstream b { server 192.0.2.2:8080; }")
	mustSymlink(t, "../sites/config", d.p("etc/nginx/linked.conf"))
	mustChmod(t, d.p("etc/sites"), 0775)
	d.age(t, -time.Hour)
	if !nginxReported(33, "www-data", "192.0.2.1", 8080) || !nginxReported(33, "www-data", "192.0.2.2", 8080) {
		t.Error("writable link target parent allowed an exemption")
	}
}

func TestNginxBackendStaggeredWorkerStart(t *testing.T) {
	d, _ := nginxProxy(t, "http { upstream a { server 192.0.2.1:8080; } }")
	d.nginx(t, 33, 11, 12)
	if err := os.WriteFile(filepath.Join(haproxyProcPath, "11", "stat"), []byte("11 (nginx) S "+strings.Repeat("0 ", 18)+"100\n"), 0600); err != nil {
		t.Fatal(err)
	}
	d.age(t, -30*time.Second)
	if !nginxReported(33, "www-data", "192.0.2.1", 8080) {
		t.Fatal("one replacement worker counted as a reload")
	}
}

// An incomplete file cannot suppress a finding. Its recognized ports
// should still inform the firewall audit.
func TestHAProxyBackendPartialAudit(t *testing.T) {
	haproxyConfig(t, "frontend web\n bind :8080\nbackend app\n server a 192.0.2.1:8081\n default-server \"broken\n")
	got := HAProxyPorts()
	if len(got.Listen) != 1 || got.Listen[0].Port != 8080 || len(got.Backends) != 1 || got.Backends[0].Port != 8081 {
		t.Fatalf("lost firewall warnings for recognized ports: %+v", got)
	}
}

func TestNginxBackendCachedConfigLosesRootControl(t *testing.T) {
	for _, path := range []string{"nginx.conf", "sites/app.conf", "sites", "empty"} {
		t.Run(path, func(t *testing.T) {
			d, now := nginxProxy(t, "http { include sites/*.conf; include empty/*.conf; }")
			d.conf(t, "etc/nginx/sites/app.conf", "upstream app { server app.example:8080; }")
			if err := os.Mkdir(d.p("etc/nginx/empty"), 0755); err != nil {
				t.Fatal(err)
			}
			d.age(t, -time.Hour)
			dns := stubProxyLookup(t, map[string][]string{"ip app.example": {"192.0.2.1"}})
			if nginxReported(33, "www-data", "192.0.2.1", 8080) {
				t.Fatal("configured destination reported")
			}
			mustChmod(t, d.p("etc/nginx/"+path), 0775)
			*now = now.Add(2 * time.Minute)
			dns.set("ip app.example", "192.0.2.2")
			for _, ip := range []string{"192.0.2.1", "192.0.2.2"} {
				if !nginxReported(33, "www-data", ip, 8080) {
					t.Errorf("writable configuration exempted %s", ip)
				}
			}
		})
	}
}
