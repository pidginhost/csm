package checks

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/pidginhost/csm/internal/platform"
)

type wpOwnerInfo struct {
	os.FileInfo
	uid uint32
}

func (i wpOwnerInfo) Sys() any { return &syscall.Stat_t{Uid: i.uid} }

// wpOwnerOS reports owners a test cannot create without root.
type wpOwnerOS struct {
	OS
	uids map[string]uint32
}

func (o wpOwnerOS) Lstat(name string) (os.FileInfo, error) {
	info, err := o.OS.Lstat(name)
	if uid, ok := o.uids[name]; ok && err == nil {
		return wpOwnerInfo{info, uid}, nil
	}
	return info, err
}

func (o wpOwnerOS) Stat(name string) (os.FileInfo, error) {
	info, err := o.OS.Stat(name)
	if uid, ok := o.uids[name]; ok && err == nil {
		return wpOwnerInfo{info, uid}, nil
	}
	return info, err
}

func TestWPCommandUserIsTheAccountOwner(t *testing.T) {
	const alice, bob = 10001, 10002
	for _, tc := range []struct {
		name, base, install string
		panel               platform.Panel
		homeUID, configUID  uint32
		want                string
	}{
		{"home layout keeps the account name", "home", "home/alice/public_html", platform.PanelNone, 0, 0, "alice"},
		{"root login", "home", "home/root/public_html", platform.PanelNone, 0, 0, ""},
		{"missing login", "home", "home/gone/public_html", platform.PanelNone, alice, alice, ""},
		{"uid zero", "home", "home/admin/public_html", platform.PanelNone, 0, 0, ""},
		{"different home owner", "home", "home/alice/public_html", platform.PanelNone, bob, bob, ""},
		{"DirectAdmin", "home", "home/alice/domains/example.test/public_html", platform.PanelDA, alice, alice, "alice"},
		{"home layout with another account's name below", "home", "home/alice/public_html/home/bob", platform.PanelNone, alice, alice, "alice"},
		{"vhost layout", "vhosts", "vhosts/alice.example.test/httpdocs", platform.PanelPlesk, alice, alice, "alice"},
		{"vhost layout with another account's name below", "vhosts", "vhosts/alice.example.test/home/bob", platform.PanelPlesk, alice, alice, "alice"},
		{"numbered home below a vhost", "vhosts", "vhosts/alice.example.test/home2/bob", platform.PanelPlesk, alice, alice, "alice"},
		{"config of another account", "vhosts", "vhosts/alice.example.test/httpdocs", platform.PanelPlesk, alice, bob, ""},
		{"account directory of root", "vhosts", "vhosts/default/httpdocs", platform.PanelPlesk, 0, 0, ""},
		{"owner without a name", "vhosts", "vhosts/alice.example.test/httpdocs", platform.PanelPlesk, 10009, 10009, ""},
		{"vhost owner with a second login", "vhosts", "vhosts/example.test/httpdocs", platform.PanelPlesk, 10003, 10003, "eve"},
		{"home whose UID has a second login", "home", "home/tom/public_html", platform.PanelNone, 10003, 10003, "tom"},
		{"ambiguous login", "home", "home/sam/public_html", platform.PanelNone, 10004, 10004, ""},
		{"registered home on another volume", "data", "data/alice/public_html/home/bob", platform.PanelCPanel, alice, bob, "alice"},
		{"registered home outside every base", "home", "data/alice/public_html", platform.PanelCPanel, alice, bob, "alice"},
		{"mapped root with a nested home", "home", "data/alice/home/bob/public_html", platform.PanelCPanel, alice, bob, "alice"},
		{"unregistered path", "home", "sites/project/home/bob/public_html", platform.PanelNone, bob, bob, ""},
		{"mapped root outside every base", "home", "data/alice/home/bob/home/alice", platform.PanelCPanel, alice, alice, "alice"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withInventoryPanel(t, tc.panel)
			root := t.TempDir()
			withMockPasswd(t, "root:x:0:0::/root:/bin/sh\n"+
				"admin:x:0:0::/admin:/bin/sh\n"+
				"eve:x:10003:10003::/eve:/bin/sh\n"+
				"tom:x:10003:10003::/tom:/bin/sh\n"+
				"sam:x:10004:10004::/sam:/bin/sh\n"+
				"sam:x:10005:10005::/sam:/bin/sh\n"+
				"alice:x:10001:10001::"+root+"/data/alice:/bin/sh\n"+
				"bob:x:10002:10002::/b:/bin/sh\n")
			withAccountHomeRoots(t, filepath.Join(root, tc.base))

			install := filepath.Join(root, tc.install)
			wpDiscoveryConfig(t, install)
			config := filepath.Join(install, "wp-config.php")
			parts := strings.Split(tc.install, "/")
			home := filepath.Join(root, parts[0], parts[1])
			withMockOS(t, wpOwnerOS{osFS, map[string]uint32{
				home:                            tc.homeUID,
				config:                          tc.configUID,
				filepath.Join(home, "home/bob"): bob,
			}})
			var users []string
			withMockCmd(t, &mockCmd{runContextStdout: func(_ context.Context, name string, args ...string) ([]byte, error) {
				users = append(users, args[len(args)-1])
				return []byte("[]"), nil
			}})

			site, err := inventoryWPSite(context.Background(), config)
			if tc.want == "" {
				if err == nil || len(users) != 0 {
					t.Fatalf("want refusal without a command, got users %v, err %v", users, err)
				}
				return
			}
			if err != nil || site.Account != tc.want || strings.Join(users, " ") != tc.want+" "+tc.want {
				t.Fatalf("account %q, users %v, err %v; want %q", site.Account, users, err, tc.want)
			}
		})
	}
}

func TestWPCommandUserRegisteredPartition(t *testing.T) {
	withInventoryPanel(t, platform.PanelCPanel)
	base := partitionedHost(t)
	dir := filepath.Join(base, "home2/carol/public_html/home/alice")
	wpDiscoveryConfig(t, dir)
	config := filepath.Join(dir, "wp-config.php")
	withMockOS(t, wpOwnerOS{osFS, map[string]uint32{filepath.Join(base, "home2/carol"): 1002, config: 0}})
	if got, err := wpCommandUser(config); err != nil || got != "carol" {
		t.Fatalf("got %q, %v, want carol", got, err)
	}
}

func TestWPCommandUserFollowsLinksAboveTheAccount(t *testing.T) {
	for _, tc := range []struct {
		name, base, account string
		panel               platform.Panel
		linkBase            bool
	}{
		{"account in a home layout", "home", "alice", platform.PanelCPanel, false},
		{"home layout", "home", "alice", platform.PanelCPanel, true},
		{"subscription", "vhosts", "example.test", platform.PanelPlesk, false},
		{"subscriptions", "vhosts", "example.test", platform.PanelPlesk, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withInventoryPanel(t, tc.panel)
			root := t.TempDir()
			base, disk := filepath.Join(root, tc.base), filepath.Join(root, "disk")
			withAccountHomeRoots(t, base)
			home := filepath.Join(base, tc.account)
			wpDiscoveryConfig(t, filepath.Join(disk, tc.account, "site"))
			if tc.linkBase {
				wpDiscoverySymlink(t, disk, base)
			} else {
				if err := os.Mkdir(base, 0755); err != nil {
					t.Fatal(err)
				}
				wpDiscoverySymlink(t, filepath.Join(disk, tc.account), home)
			}
			withMockPasswd(t, "alice:x:10001:10001::"+home+":/bin/sh\nbob:x:10002:10002::/b:/bin/sh\n")
			config := filepath.Join(home, "site", "wp-config.php")
			uids := map[string]uint32{home: 10001, config: 10001}
			withMockOS(t, wpOwnerOS{osFS, uids})
			if got, err := wpCommandUser(config); err != nil || got != "alice" {
				t.Fatalf("got %q, %v, want alice", got, err)
			}
			uids[home] = 10002
			if got, err := wpCommandUser(config); err == nil {
				t.Fatalf("accepted another owner of the directory for %q", got)
			}
		})
	}
}

func TestWPCommandUserCurrentVhostOwner(t *testing.T) {
	base := t.TempDir()
	withAccountHomeRoots(t, base)
	home := filepath.Join(base, "example.test")
	dir := filepath.Join(home, "httpdocs")
	wpDiscoveryConfig(t, dir)
	config := filepath.Join(dir, "wp-config.php")
	withMockOS(t, wpOwnerOS{osFS, map[string]uint32{home: 10001, config: 10001}})
	withMockPasswd(t, "alice:x:10001:10001::/data/alice:/bin/sh\n")
	if got, err := wpCommandUser(config); err != nil || got != "alice" {
		t.Fatalf("got %q, %v, want alice", got, err)
	}
	if err := os.WriteFile(defaultUIDCache.path, []byte("alice:x:10002:10002::/data/alice:/bin/sh\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := wpCommandUser(config); err == nil {
		t.Fatalf("accepted old mapping to %q", got)
	}
}

func TestWPCommandUserRegisteredHomeAncestors(t *testing.T) {
	for _, path := range []string{"data/alice", "data/sites/alice"} {
		t.Run(path, func(t *testing.T) {
			base := t.TempDir()
			withAccountHomeRoots(t, filepath.Join(base, "home"))
			wpDiscoverySymlink(t, t.TempDir(), filepath.Join(base, "data"))
			home := filepath.Join(base, path)
			dir := filepath.Join(home, "public_html")
			wpDiscoveryConfig(t, dir)
			config := filepath.Join(dir, "wp-config.php")
			withMockPasswd(t, "alice:x:10001:10001::"+home+":/bin/sh\n")
			withMockOS(t, wpOwnerOS{osFS, map[string]uint32{home: 10001, config: 10001}})
			if got, err := wpCommandUser(config); err == nil {
				t.Fatalf("accepted linked ancestor of registered home for %q", got)
			}
		})
	}
}

func TestWPCommandUserPleskSubscription(t *testing.T) {
	withInventoryPanel(t, platform.PanelPlesk)
	base := filepath.Join(t.TempDir(), "vhosts")
	withAccountHomeRoots(t, base)
	home := filepath.Join(base, "example.test")
	dir := filepath.Join(home, "httpdocs")
	wpDiscoveryConfig(t, dir)
	config := filepath.Join(dir, "wp-config.php")
	withMockPasswd(t, "example.test:x:10001:10001::"+home+":/bin/sh\n"+
		"alice:x:10002:10002::"+home+":/bin/sh\n")
	uids := map[string]uint32{home: 10002, config: 10002}
	withMockOS(t, wpOwnerOS{osFS, uids})
	if got, err := wpCommandUser(config); err != nil || got != "alice" {
		t.Fatalf("got %q, %v, want alice", got, err)
	}
	uids[config] = 10001
	if got, err := wpCommandUser(config); err == nil {
		t.Fatalf("accepted conflicting subscription owners for %q", got)
	}
}

func TestInventoryWPSiteStopsWhenAccountChanges(t *testing.T) {
	withInventoryPanel(t, platform.PanelPlesk)
	base := filepath.Join(t.TempDir(), "vhosts")
	withAccountHomeRoots(t, base)
	home := filepath.Join(base, "example.test")
	dir := filepath.Join(home, "httpdocs")
	wpDiscoveryConfig(t, dir)
	config := filepath.Join(dir, "wp-config.php")
	withMockPasswd(t, "alice:x:10001:10001::"+home+":/bin/sh\n"+
		"bob:x:10002:10002::"+home+":/bin/sh\n")
	uids := map[string]uint32{home: 10001, config: 10001}
	withMockOS(t, wpOwnerOS{osFS, uids})
	var calls int
	withMockCmd(t, &mockCmd{runContextStdout: func(_ context.Context, _ string, args ...string) ([]byte, error) {
		calls++
		if !strings.Contains(args[4], "option get siteurl") || args[len(args)-1] != "alice" {
			t.Fatalf("unexpected command %v", args)
		}
		uids[home], uids[config] = 10002, 10002
		return []byte("https://example.test"), nil
	}})
	if _, err := inventoryWPSite(context.Background(), config); err == nil || calls != 1 {
		t.Fatalf("want refusal after site URL lookup, got %d calls, error %v", calls, err)
	}
}
