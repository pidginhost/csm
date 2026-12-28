package platform

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestOSReleaseProfiles(t *testing.T) {
	for _, tc := range []struct {
		id, like, tools string
		format          PackageFormat
		manager         PackageManager
		httpd, debian   bool
	}{
		{"fedora", "", "rpm dnf", FormatRPM, ManagerDNF, true, false},
		{"ol", "fedora", "rpm dnf", FormatRPM, ManagerDNF, true, false},
		{"amzn", "fedora", "rpm dnf", FormatRPM, ManagerDNF, true, false},
		{"ubuntu", "fedora", "", FormatDeb, ManagerAPT, false, true},
		{"rocky", "debian", "", FormatRPM, ManagerDNF, true, false},
		{"linuxmint", "ubuntu debian", "dpkg apt-cache", FormatDeb, ManagerAPT, false, true},
		{"custom", "rhel fedora", "rpm", FormatRPM, "", true, false},
		{"custom", "other fedora", "dpkg apt-cache", "", "", true, false},
		{"custom", "ubuntu", "dpkg", FormatDeb, "", false, true},
		{"custom", "notdebian", "dpkg apt-cache", "", "", false, false},
		{"custom", "", "rpm dnf dpkg apt-cache", "", "", false, false},
	} {
		t.Run(tc.id+"-"+tc.like, func(t *testing.T) {
			var i Info
			readOSRelease(&i, strings.NewReader("ID_LIKE=\""+tc.like+"\"\nID='"+tc.id+"'\nVERSION_ID=\"44\"\nSUPPORT_END=2027-05-19\n"), func(name string) (string, error) {
				if slices.Contains(strings.Fields(tc.tools), name) {
					return filepath.Join("testdata", name), nil
				}
				return "", os.ErrNotExist
			})
			if string(i.OS) != tc.id || i.OSVersion != "44" || i.SupportEnd != "2027-05-19" || i.PackageFormat() != tc.format || i.PackageManager() != tc.manager || i.IsRHELFamily() != tc.httpd || i.IsDebianFamily() != tc.debian {
				t.Fatalf("got %+v (%s, %s)", i, i.PackageFormat(), i.PackageManager())
			}
		})
	}
}

func TestFedoraDNF5AndWebPaths(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "dnf5"), nil, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("dnf5", filepath.Join(root, "dnf")); err != nil {
		t.Fatal(err)
	}
	i := Info{WebServer: WSApache}
	readOSRelease(&i, strings.NewReader("ID=fedora\nVERSION_ID=44\n"), func(name string) (string, error) { return filepath.Join(root, name), nil })
	populatePaths(&i)
	if i.PackageManager() != ManagerDNF5 || !slices.Contains(i.DomlogGlobs, "/var/log/httpd/*-access_log") || i.AuthLogPath() != "/var/log/secure" {
		t.Fatalf("unexpected Fedora profile: %+v", i)
	}
	i.ApacheConfigDir = "/etc/httpd"
	if got := i.SiteConfigSources()[0].MainFile; got != "/etc/httpd/conf/httpd.conf" {
		t.Errorf("main file = %q", got)
	}
}

func FuzzOSRelease(f *testing.F) {
	f.Add("ID=fedora\nVERSION_ID=44\nSUPPORT_END=2027-05-19")
	f.Add("ID=derivative\nID_LIKE=\"ubuntu debian\"")
	f.Fuzz(func(t *testing.T, data string) {
		var info Info
		readOSRelease(&info, strings.NewReader(data), func(string) (string, error) { return "", os.ErrNotExist })
		if info.IsDebianFamily() && info.IsRHELFamily() {
			t.Fatal("conflicting layouts")
		}
		if info.layout != OSUnknown && (info.PackageFormat() != "" || info.PackageManager() != "") {
			t.Fatal("selected missing tools on a derivative")
		}
	})
}
