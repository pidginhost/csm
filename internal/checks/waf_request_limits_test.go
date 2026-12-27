package checks

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/platform"
)

func setUserConfPlatform(t *testing.T, ws platform.WebServer) {
	t.Helper()
	old := userConfPlatform
	userConfPlatform = func() platform.Info { return platform.Info{Panel: platform.PanelCPanel, WebServer: ws} }
	t.Cleanup(func() { userConfPlatform = old })
}

func shippedModSecRules(t *testing.T) []byte {
	t.Helper()
	src, err := os.ReadFile("../../configs/csm_modsec_custom.conf")
	if err != nil {
		t.Fatal(err)
	}
	return src
}

// LiteSpeed and Apache read the same cPanel file, and a host can move from one
// to the other. The limits are proven only on Apache.
func TestRequestLimitsFollowTheWebServer(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "modsec2.user.conf")
	src := shippedModSecRules(t)
	for _, step := range []struct {
		ws      platform.WebServer
		limited bool
	}{{platform.WSApache, true}, {platform.WSLiteSpeed, false}, {platform.WSApache, true}, {platform.WSNginx, false}, {platform.WSNone, false}} {
		setUserConfPlatform(t, step.ws)
		DeployModSecUserConf([]string{dest}, src)
		got := readString(t, dest)
		for _, id := range []string{"9900006", "9900007", "9900113", "9900114", "9900123", "9900124"} {
			if strings.Contains(got, "id:"+id+",") != step.limited {
				t.Errorf("%q: rule %s installed = %v, want %v", step.ws, id, !step.limited, step.limited)
			}
		}
		if strings.Contains(got, "initcol:") != step.limited || !strings.Contains(got, "id:9900115,") {
			t.Errorf("%q: wrong rules installed", step.ws)
		}
	}
}

func TestRequestLimitRulesNameTheWholeBlock(t *testing.T) {
	_, block, _ := strings.Cut(string(shippedModSecRules(t)), "# BEGIN cPanel only")
	block, _, _ = strings.Cut(block, "# END cPanel only")
	var got []int
	for _, m := range regexp.MustCompile(`"id:(\d+),`).FindAllStringSubmatch(block, -1) {
		id, _ := strconv.Atoi(m[1])
		got = append(got, id)
	}
	slices.Sort(got)
	if !slices.Equal(got, requestLimitRules) {
		t.Errorf("limit rules = %v, want %v", requestLimitRules, got)
	}
}

func TestCheckModSecRequestLimits(t *testing.T) {
	root := t.TempDir()
	conf := func(name string) string { return filepath.Join(root, name) }
	dataDir := conf("data")
	if err := os.Mkdir(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dest := conf("conf.d/modsec/modsec2.user.conf")
	old := vpDestPaths
	vpDestPaths = []string{dest}
	t.Cleanup(func() { vpDestPaths = old })
	info := platform.Info{Panel: platform.PanelCPanel, WebServer: platform.WSApache, ApacheConfigDir: root}
	section := string(buildVPSection(shippedModSecRules(t)))
	const crs = "SecAction \"id:901321,phase:1,pass,nolog,initcol:global=global,initcol:ip=%{remote_addr}_%{tx.ua_hash}\"\n"

	if _, found := CheckModSecRequestLimits(info); found {
		t.Fatal("reported limits without a CSM section")
	}
	for _, tc := range []struct {
		name            string
		main, user, end string // httpd.conf, before and after the CSM section
		engine          string
		mode            os.FileMode
		want            string
	}{
		{name: "vendor behind CSM", end: crs, mode: 0o733 | os.ModeSticky},
		// One record for everything the vendor and CSM count can be put back by a
		// request held open.
		{name: "address key first", user: "SecAction phase:1,nolog,pass,id:5000134,initcol:ip=%{REMOTE_ADDR}\n", mode: 0o733, want: dest + ":1 opens the ip collection first"},
		{name: "commented vendor first", user: "# " + crs, mode: 0o733},
		{name: "later phase first", user: strings.Replace(crs, "phase:1", "phase:2", 1), mode: 0o733},
		{name: "other key first", user: crs, mode: 0o733, want: dest + ":1 opens the ip collection first"},
		{name: "no data directory", mode: 0o733, want: "SecDataDir is not set"},
		{name: "missing data directory", mode: 0o733, want: "missing is not a directory"},
		{name: "directory closed to the web server", mode: 0o700, want: "the web server can write"},
		{name: "sites run as accounts", main: "LoadModule mpm_itk_module modules/mod_mpm_itk.so\n", mode: 0o700, want: "every account"},
		{name: "engine only detects", engine: "DetectionOnly", mode: 0o733, want: "SecRuleEngine is detectiononly"},
		{name: "rules not included", main: "skip", mode: 0o733, want: "does not include the rules"},
		{name: "engine not set", engine: "none", mode: 0o733, want: "no host-wide SecRuleEngine setting"},
		{name: "engine set only for one site", engine: "none", end: "<VirtualHost *:80>\nSecRuleEngine On\n</VirtualHost>\n", mode: 0o733, want: "no host-wide SecRuleEngine setting"},
		{name: "module not loaded", mode: 0o733, want: "does not load ModSecurity"},
		{name: "rules removed later", end: "SecRuleRemoveById 9900000-9900200\n", mode: 0o733, want: "modsec2.cpanel.conf:3 removes rule 9900006"},
		{name: "one rule removed later", end: "SecRuleRemoveById 942100 \"9900124\"\n", mode: 0o733, want: "removes rule 9900124"},
		{name: "other rules removed", end: "SecRuleRemoveById 942100 9900003 900114\n# SecRuleRemoveById 9900114\n", mode: 0o733},
		{name: "removed for one site", end: "<VirtualHost *:80>\nSecRuleRemoveById 9900114\n</VirtualHost>\nSecRuleRemoveById 942100\n", mode: 0o733},
		{name: "removed before the rules", user: "SecRuleRemoveById 9900114\n", mode: 0o733},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.Chmod(dataDir, tc.mode); err != nil {
				t.Fatal(err)
			}
			dir := "SecDataDir \"" + dataDir + "\"\n"
			switch tc.name {
			case "no data directory":
				dir = ""
			case "missing data directory":
				dir = "SecDataDir " + conf("missing") + "\n"
			}
			engine := tc.engine
			if engine == "" {
				engine = "On"
			}
			setEngine := "SecRuleEngine " + engine + "\n"
			if engine == "none" {
				setEngine = "#" + setEngine
			}
			main := tc.main + "Include conf.d/modsec2.conf\n"
			if tc.name != "module not loaded" {
				main = "LoadModule security2_module modules/mod_security2.so\n" + main
			}
			if tc.main == "skip" {
				main = "\n"
			}
			for name, body := range map[string]string{
				"conf/httpd.conf":                   "ServerRoot " + root + "\n" + main,
				"conf.d/modsec2.conf":               "<IfModule security2_module>\nInclude conf.d/modsec/modsec2.user.conf\nInclude conf.d/modsec/modsec2.cpanel.conf\n</IfModule>\n",
				"conf.d/modsec/modsec2.cpanel.conf": setEngine + dir + tc.end,
				"conf.d/modsec/modsec2.user.conf":   tc.user + section,
			} {
				if err := os.MkdirAll(filepath.Dir(conf(name)), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(conf(name), []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			got, found := CheckModSecRequestLimits(info)
			if !found || !got.Installed || (tc.want == "") != (got.Problem == "") || !strings.Contains(got.Problem, tc.want) || (got.Problem == "") != (got.Fix == "") {
				t.Fatalf("got %+v, %v, want problem %q", got, found, tc.want)
			}
		})
	}

	// An operator who turns a limit off in CSM knows it is off.
	if err := os.WriteFile(conf("conf.d/modsec/modsec2.cpanel.conf"), []byte("SecRuleEngine On\nSecDataDir "+dataDir+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(conf("conf.d/modsec/modsec2.csm-overrides.conf"), []byte("SecRuleRemoveById 9900003\nSecRuleRemoveById 9900114\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeUserConf := func(body string) {
		t.Helper()
		if err := os.WriteFile(dest, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{
		"overrides file": section + "\nInclude " + conf("conf.d/modsec/modsec2.csm-overrides.conf") + "\n",
		"inline":         strings.Replace(section, vpEndMarker, "SecRuleRemoveById 9900114\n"+vpEndMarker, 1),
	} {
		writeUserConf(body)
		if got, _ := CheckModSecRequestLimits(info); got.Problem != "" || !slices.Equal(got.Disabled, []int{9900114}) {
			t.Errorf("%s: rule turned off in CSM = %+v", name, got)
		}
	}
	writeUserConf(section)

	lite := info
	lite.WebServer = platform.WSLiteSpeed
	if got, found := CheckModSecRequestLimits(lite); !found || !strings.Contains(got.Problem, "without Apache") {
		t.Errorf("limits left on LiteSpeed = %+v, %v", got, found)
	}
	setUserConfPlatform(t, platform.WSLiteSpeed)
	DeployModSecUserConf(vpDestPaths, shippedModSecRules(t))
	if got, found := CheckModSecRequestLimits(lite); !found || got.Installed || got.Problem != "" {
		t.Errorf("LiteSpeed without limits = %+v, %v", got, found)
	}
	if got, _ := CheckModSecRequestLimits(info); !strings.Contains(got.Problem, "no working request limits") {
		t.Errorf("Apache without limits = %+v", got)
	}
}
