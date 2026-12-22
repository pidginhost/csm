package platform

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeSystemctl puts a systemctl on PATH that answers is-active for each
// unit with the given state name, exiting as systemd does: 0 for active,
// reloading and refreshing, 3 otherwise. "error" prints nothing and exits 1.
// "absent:<word>" prints <word> (nothing when empty) and exits 4, as older
// systemd does for a unit that does not exist.
// Units not listed print inactive and exit 4 (no such unit). The PATH holds
// only the fake directory, so binary lookups see only what the test adds.
func fakeSystemctl(t *testing.T, states map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	var script strings.Builder
	script.WriteString("#!/bin/sh\nfor a; do unit=$a; done\ncase \"$unit\" in\n")
	for unit, state := range states {
		code := 3
		switch state {
		case "active", "reloading", "refreshing":
			code = 0
		case "error":
			script.WriteString(unit + ") exit 1;;\n")
			continue
		}
		if word, ok := strings.CutPrefix(state, "absent:"); ok {
			script.WriteString(unit + ") printf '%s' '" + word + "'; exit 4;;\n")
			continue
		}
		script.WriteString(unit + ") echo " + state + "; exit " + strconv.Itoa(code) + ";;\n")
	}
	script.WriteString("esac\necho inactive\nexit 4\n")
	writeExecutable(t, filepath.Join(dir, "systemctl"), script.String())
	t.Setenv("PATH", dir)
	return dir
}

func writeExecutable(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestDetectWebServerServiceStates(t *testing.T) {
	cases := []struct {
		name   string
		units  map[string]string
		apache ServiceState
		nginx  ServiceState
	}{
		{"absent units", nil, ServiceInactive, ServiceInactive},
		{"inactive units", map[string]string{"nginx": "inactive", "apache2": "inactive", "httpd": "inactive"}, ServiceInactive, ServiceInactive},
		{"failed units", map[string]string{"nginx": "failed", "httpd": "failed"}, ServiceFailed, ServiceFailed},
		{"active alias wins over failed", map[string]string{"apache2": "failed", "httpd": "active"}, ServiceActive, ServiceInactive},
		{"unknown alias wins over failed", map[string]string{"apache2": "error", "httpd": "failed"}, ServiceUnknown, ServiceInactive},
		{"activating alias wins over failed", map[string]string{"apache2": "failed", "httpd": "activating"}, ServiceUnknown, ServiceInactive},
		{"failed alias wins over inactive", map[string]string{"apache2": "failed", "httpd": "inactive"}, ServiceFailed, ServiceInactive},
		{"probe failures", map[string]string{"nginx": "error", "apache2": "error", "httpd": "error"}, ServiceUnknown, ServiceUnknown},
		{"active apache2 wins over failed probe", map[string]string{"apache2": "active", "httpd": "error"}, ServiceActive, ServiceInactive},
		{"active httpd wins over failed probe", map[string]string{"apache2": "error", "httpd": "active"}, ServiceActive, ServiceInactive},
		{"active httpd wins over activating apache2", map[string]string{"apache2": "activating", "httpd": "active"}, ServiceActive, ServiceInactive},
		{"failed probe without active alias", map[string]string{"httpd": "error"}, ServiceUnknown, ServiceInactive},
		{"inactive and absent aliases", map[string]string{"apache2": "inactive"}, ServiceInactive, ServiceInactive},
		{"active nginx", map[string]string{"nginx": "active"}, ServiceInactive, ServiceActive},
		{"reloading nginx", map[string]string{"nginx": "reloading"}, ServiceInactive, ServiceActive},
		{"activating nginx", map[string]string{"nginx": "activating"}, ServiceInactive, ServiceUnknown},
		{"deactivating nginx", map[string]string{"nginx": "deactivating"}, ServiceInactive, ServiceUnknown},
		{"activating httpd with absent apache2", map[string]string{"httpd": "activating"}, ServiceUnknown, ServiceInactive},
		{"deactivating apache2 with inactive httpd", map[string]string{"apache2": "deactivating", "httpd": "inactive"}, ServiceUnknown, ServiceInactive},
		{"absent unit reported as unknown", map[string]string{"nginx": "absent:unknown", "apache2": "absent:unknown", "httpd": "absent:unknown"}, ServiceInactive, ServiceInactive},
		{"absent unit with no output", map[string]string{"nginx": "absent:", "apache2": "absent:", "httpd": "absent:"}, ServiceInactive, ServiceInactive},
		{"unrecognized inactive answer", map[string]string{"nginx": "maintenance"}, ServiceInactive, ServiceUnknown},
		{"unrecognized active answer", map[string]string{"nginx": "refreshing"}, ServiceInactive, ServiceUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fakeSystemctl(t, tc.units)
			var i Info
			detectWebServer(&i)
			if i.ApacheState != tc.apache || i.NginxState != tc.nginx {
				t.Fatalf("states apache=%v nginx=%v, want apache=%v nginx=%v", i.ApacheState, i.NginxState, tc.apache, tc.nginx)
			}
		})
	}
}

// A service manager that does not answer must not hold up detection, and
// proves nothing about the server.
func TestDetectWebServerBoundsHungProbe(t *testing.T) {
	prev := unitProbeTimeout
	unitProbeTimeout = 50 * time.Millisecond
	t.Cleanup(func() { unitProbeTimeout = prev })
	dir := t.TempDir()
	writeExecutable(t, filepath.Join(dir, "systemctl"), "#!/bin/sh\n/bin/sleep 30\n")
	t.Setenv("PATH", dir)
	start := time.Now()
	var i Info
	detectWebServer(&i)
	if took := time.Since(start); took > 15*time.Second {
		t.Fatalf("detection took %s", took)
	}
	if i.ApacheState != ServiceUnknown || i.NginxState != ServiceUnknown {
		t.Fatalf("states apache=%v nginx=%v, want unknown when the probe times out", i.ApacheState, i.NginxState)
	}
}

func TestDetectWebServerStatesWithoutSystemctl(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	var i Info
	detectWebServer(&i)
	if i.ApacheState != ServiceUnknown || i.NginxState != ServiceUnknown {
		t.Fatalf("states apache=%v nginx=%v, want unknown when the probe cannot run", i.ApacheState, i.NginxState)
	}
}

func TestDetectWebServerFactsKeepPrimarySelection(t *testing.T) {
	t.Run("both servers", func(t *testing.T) {
		fakeSystemctl(t, map[string]string{"nginx": "active", "apache2": "active"})
		i := Info{Panel: PanelNone}
		detectWebServer(&i)
		if i.ApacheState != ServiceActive || i.NginxState != ServiceActive {
			t.Fatalf("states apache=%v nginx=%v, want both active", i.ApacheState, i.NginxState)
		}
		if i.WebServer != WSNginx || i.FrontProxied {
			t.Fatalf("primary %q front=%v, want nginx without front proxy", i.WebServer, i.FrontProxied)
		}
	})
	t.Run("both servers on cpanel", func(t *testing.T) {
		fakeSystemctl(t, map[string]string{"nginx": "active", "httpd": "active"})
		i := Info{Panel: PanelCPanel}
		detectWebServer(&i)
		if i.ApacheState != ServiceActive || i.NginxState != ServiceActive {
			t.Fatalf("states apache=%v nginx=%v, want both active", i.ApacheState, i.NginxState)
		}
		if i.WebServer != WSApache || !i.FrontProxied {
			t.Fatalf("primary %q front=%v, want apache behind nginx", i.WebServer, i.FrontProxied)
		}
	})
	t.Run("transitional units keep primary selection", func(t *testing.T) {
		// Only the tri-state facts read the state name; primary selection
		// still follows the exit code alone.
		fakeSystemctl(t, map[string]string{"nginx": "activating", "apache2": "active"})
		var i Info
		detectWebServer(&i)
		if i.WebServer != WSApache || i.NginxState != ServiceUnknown {
			t.Fatalf("primary %q nginx=%v, want apache primary with nginx unknown", i.WebServer, i.NginxState)
		}
		fakeSystemctl(t, map[string]string{"nginx": "refreshing", "apache2": "active"})
		i = Info{}
		detectWebServer(&i)
		if i.WebServer != WSNginx || i.NginxState != ServiceUnknown {
			t.Fatalf("primary %q nginx=%v, want exit 0 to keep nginx primary while its state stays unknown", i.WebServer, i.NginxState)
		}
	})
	t.Run("binaries alone", func(t *testing.T) {
		dir := fakeSystemctl(t, map[string]string{"nginx": "inactive", "apache2": "inactive", "httpd": "inactive"})
		writeExecutable(t, filepath.Join(dir, "nginx"), "#!/bin/sh\n")
		writeExecutable(t, filepath.Join(dir, "apache2"), "#!/bin/sh\n")
		var i Info
		detectWebServer(&i)
		if i.ApacheBinary == "" || i.NginxBinary == "" {
			t.Fatalf("binaries apache=%q nginx=%q, want both recorded", i.ApacheBinary, i.NginxBinary)
		}
		if i.ApacheState != ServiceInactive || i.NginxState != ServiceInactive {
			t.Fatalf("states apache=%v nginx=%v, a binary on disk must not prove activity", i.ApacheState, i.NginxState)
		}
	})
	t.Run("litespeed alone", func(t *testing.T) {
		fakeSystemctl(t, map[string]string{"lsws": "active"})
		var i Info
		detectWebServer(&i)
		if i.WebServer != WSLiteSpeed {
			t.Fatalf("primary %q, want litespeed", i.WebServer)
		}
		if i.ApacheState != ServiceInactive || i.NginxState != ServiceInactive {
			t.Fatalf("states apache=%v nginx=%v, want inactive", i.ApacheState, i.NginxState)
		}
	})
}

func TestApplyOverridesKeepsServiceStates(t *testing.T) {
	for _, ws := range []WebServer{WSApache, WSNginx, WSNone} {
		base := Info{OS: OSDebian, WebServer: WSLiteSpeed, ApacheState: ServiceInactive, NginxState: ServiceUnknown}
		got := applyOverrides(base, Overrides{WebServer: &ws})
		if got.ApacheState != ServiceInactive || got.NginxState != ServiceUnknown {
			t.Fatalf("pin %q changed states to apache=%v nginx=%v", ws, got.ApacheState, got.NginxState)
		}
	}
}

func writeConfigFile(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
}

func sourceFor(t *testing.T, i Info, ws WebServer) SiteConfigSource {
	t.Helper()
	srcs := i.SiteConfigSources()
	if len(srcs) != 2 || srcs[0].Family != WSApache || srcs[1].Family != WSNginx {
		t.Fatalf("SiteConfigSources() = %+v, want one apache then one nginx source", srcs)
	}
	if ws == WSApache {
		return srcs[0]
	}
	return srcs[1]
}

func TestSiteConfigSourcesDistroLayouts(t *testing.T) {
	apacheRoot, nginxRoot := t.TempDir(), t.TempDir()
	writeConfigFile(t, filepath.Join(apacheRoot, "apache2.conf"))
	writeConfigFile(t, filepath.Join(apacheRoot, "conf", "httpd.conf"))
	writeConfigFile(t, filepath.Join(nginxRoot, "nginx.conf"))

	for _, tc := range []struct {
		os   OSFamily
		main string
	}{
		{OSDebian, filepath.Join(apacheRoot, "apache2.conf")},
		{OSUbuntu, filepath.Join(apacheRoot, "apache2.conf")},
		{OSAlma, filepath.Join(apacheRoot, "conf", "httpd.conf")},
		{OSRocky, filepath.Join(apacheRoot, "conf", "httpd.conf")},
	} {
		i := Info{OS: tc.os, WebServer: WSApache, ApacheConfigDir: apacheRoot, NginxConfigDir: nginxRoot,
			ApacheState: ServiceActive, NginxState: ServiceInactive}
		a, n := sourceFor(t, i, WSApache), sourceFor(t, i, WSNginx)
		if a.MainFile != tc.main || a.Err != nil || a.State != ServiceActive {
			t.Fatalf("%s apache source %+v, want %s active without error", tc.os, a, tc.main)
		}
		if n.MainFile != filepath.Join(nginxRoot, "nginx.conf") || n.Err != nil || n.State != ServiceInactive {
			t.Fatalf("%s nginx source %+v, want nginx.conf under the nginx root", tc.os, n)
		}
	}
}

func TestSiteConfigSourcesCPanel(t *testing.T) {
	root := t.TempDir()
	main := filepath.Join(root, "conf", "httpd.conf")
	writeConfigFile(t, main)
	for _, tc := range []struct {
		os  OSFamily
		dir string
	}{
		{OSUbuntu, root},
		{OSAlma, filepath.Dir(main)},
	} {
		i := Info{OS: tc.os, Panel: PanelCPanel, ApacheConfigDir: tc.dir, ApacheState: ServiceActive}
		if a := sourceFor(t, i, WSApache); a.MainFile != main || a.Err != nil {
			t.Fatalf("cPanel %s apache source %+v, want %s", tc.os, a, main)
		}
	}
}

func TestSiteConfigSourcesConfigDirOverride(t *testing.T) {
	apacheRoot, nginxRoot, custom := t.TempDir(), t.TempDir(), t.TempDir()
	writeConfigFile(t, filepath.Join(apacheRoot, "apache2.conf"))
	writeConfigFile(t, filepath.Join(nginxRoot, "nginx.conf"))
	writeConfigFile(t, filepath.Join(custom, "apache2.conf"))
	writeConfigFile(t, filepath.Join(custom, "nginx.conf"))
	// The daemon maps web_server.config_dir onto both family overrides.
	dirOnly := Overrides{ApacheConfigDir: custom, NginxConfigDir: custom}
	detected := func(primary WebServer) Info {
		return Info{OS: OSDebian, WebServer: primary, ApacheConfigDir: apacheRoot, NginxConfigDir: nginxRoot,
			ApacheState: ServiceActive, NginxState: ServiceActive}
	}

	t.Run("detected primary takes the override", func(t *testing.T) {
		got := applyOverrides(detected(WSNginx), dirOnly)
		if n := sourceFor(t, got, WSNginx); n.MainFile != filepath.Join(custom, "nginx.conf") || n.Err != nil {
			t.Fatalf("nginx source %+v, want the configured root", n)
		}
		if a := sourceFor(t, got, WSApache); a.MainFile != filepath.Join(apacheRoot, "apache2.conf") || a.Err != nil {
			t.Fatalf("apache source %+v, want the platform default", a)
		}
		// Consumers outside discovery still see the operator's directories.
		if got.ApacheConfigDir != custom || got.NginxConfigDir != custom {
			t.Fatalf("config dirs apache=%q nginx=%q, want both overridden", got.ApacheConfigDir, got.NginxConfigDir)
		}
	})

	t.Run("type pin selects the family", func(t *testing.T) {
		pin := WSApache
		o := dirOnly
		o.WebServer = &pin
		got := applyOverrides(detected(WSNginx), o)
		if a := sourceFor(t, got, WSApache); a.MainFile != filepath.Join(custom, "apache2.conf") || a.Err != nil {
			t.Fatalf("apache source %+v, want the configured root", a)
		}
		n := sourceFor(t, got, WSNginx)
		if n.MainFile != filepath.Join(nginxRoot, "nginx.conf") || n.Err != nil {
			t.Fatalf("nginx source %+v lost its detected root", n)
		}
		// The pin neither starts Apache nor hides the active Nginx.
		if n.State != ServiceActive || sourceFor(t, got, WSApache).State != ServiceActive {
			t.Fatalf("pin changed states: %+v", got.SiteConfigSources())
		}
	})

	t.Run("pin preserves detected cPanel root", func(t *testing.T) {
		base := detected(WSApache)
		base.Panel = PanelCPanel
		main := filepath.Join(apacheRoot, "conf", "httpd.conf")
		writeConfigFile(t, main)
		o := dirOnly
		o.WebServer = wsPtr(WSNginx)
		got := applyOverrides(base, o)
		if a := sourceFor(t, got, WSApache); a.MainFile != main || a.Err != nil {
			t.Fatalf("apache source %+v lost its detected root", a)
		}
	})

	t.Run("litespeed primary applies the override to neither family", func(t *testing.T) {
		got := applyOverrides(detected(WSLiteSpeed), dirOnly)
		if a := sourceFor(t, got, WSApache); a.MainFile != filepath.Join(apacheRoot, "apache2.conf") {
			t.Fatalf("apache source %+v, want the platform default", a)
		}
		if n := sourceFor(t, got, WSNginx); n.MainFile != filepath.Join(nginxRoot, "nginx.conf") {
			t.Fatalf("nginx source %+v, want the platform default", n)
		}
	})
}

func TestSiteConfigSourcesGaps(t *testing.T) {
	t.Run("ambiguous root", func(t *testing.T) {
		dir := t.TempDir()
		t.Chdir(dir)
		writeConfigFile(t, filepath.Join(dir, "nginx.conf"))
		writeConfigFile(t, filepath.Join(dir, "apache2.conf"))
		for _, root := range []string{".", dir + "/missing/.."} {
			i := Info{OS: OSDebian, ApacheConfigDir: root, NginxConfigDir: root}
			for _, src := range i.SiteConfigSources() {
				if src.Err == nil || src.MainFile != "" {
					t.Errorf("selected %+v from ambiguous root %q", src, root)
				}
			}
		}
	})
	t.Run("unknown path", func(t *testing.T) {
		i := Info{OS: OSUnknown, WebServer: WSApache, ApacheConfigDir: t.TempDir(), ApacheState: ServiceActive, NginxState: ServiceActive}
		if a := sourceFor(t, i, WSApache); a.Err == nil || a.MainFile != "" {
			t.Fatalf("apache source %+v, want an unknown-path gap for an unknown layout", a)
		}
		if n := sourceFor(t, i, WSNginx); n.Err == nil || n.MainFile != "" {
			t.Fatalf("nginx source %+v, want an unknown-path gap with no config root", n)
		}
	})
	t.Run("missing selected file", func(t *testing.T) {
		custom := t.TempDir()
		// An unrelated tree that has the file must not stand in for it.
		other := t.TempDir()
		writeConfigFile(t, filepath.Join(other, "apache2.conf"))
		i := applyOverrides(Info{OS: OSDebian, WebServer: WSApache, ApacheConfigDir: other, ApacheState: ServiceActive},
			Overrides{ApacheConfigDir: custom, NginxConfigDir: custom})
		a := sourceFor(t, i, WSApache)
		if a.MainFile != filepath.Join(custom, "apache2.conf") || !errors.Is(a.Err, fs.ErrNotExist) {
			t.Fatalf("apache source %+v, want the selected file reported missing", a)
		}
	})
	t.Run("selected path is a directory", func(t *testing.T) {
		root := t.TempDir()
		if err := os.Mkdir(filepath.Join(root, "nginx.conf"), 0o755); err != nil {
			t.Fatal(err)
		}
		i := Info{OS: OSDebian, WebServer: WSNginx, NginxConfigDir: root, NginxState: ServiceActive}
		if n := sourceFor(t, i, WSNginx); n.Err == nil {
			t.Fatalf("nginx source %+v, want a gap for a non-file main config", n)
		}
	})
}
