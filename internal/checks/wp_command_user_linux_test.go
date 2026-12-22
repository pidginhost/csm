package checks

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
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

func TestWPCommandUserIsTheAccountOwner(t *testing.T) {
	const alice, bob = 10001, 10002
	for _, tc := range []struct {
		name, base, install string
		homeUID, configUID  uint32
		want                string
	}{
		{"home layout keeps the account name", "home", "home/alice/public_html", 0, 0, "alice"},
		{"home layout with another account's name below", "home", "home/alice/public_html/home/bob", alice, alice, "alice"},
		{"vhost layout", "vhosts", "vhosts/alice.example.test/httpdocs", alice, alice, "alice"},
		{"vhost layout with another account's name below", "vhosts", "vhosts/alice.example.test/home/bob", alice, alice, "alice"},
		{"numbered home below a vhost", "vhosts", "vhosts/alice.example.test/home2/bob", alice, alice, "alice"},
		{"config of another account", "vhosts", "vhosts/alice.example.test/httpdocs", alice, bob, ""},
		{"account directory of root", "vhosts", "vhosts/default/httpdocs", 0, 0, ""},
		{"owner without a name", "vhosts", "vhosts/alice.example.test/httpdocs", 10009, 10009, ""},
		{"registered home on another volume", "data", "data/alice/public_html/home/bob", alice, bob, "alice"},
		{"mapped root outside every base", "home", "data/alice/home/bob/home/alice", alice, alice, "alice"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			passwd := filepath.Join(root, "passwd")
			if err := os.WriteFile(passwd, []byte("root:x:0:0::/root:/bin/sh\nalice:x:10001:10001::"+root+"/data/alice:/bin/sh\nbob:x:10002:10002::/b:/bin/sh\n"), 0600); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(swapDefaultUIDCacheForTest(passwd))
			previous := accountHomeRoots
			accountHomeRoots = func() []string { return []string{filepath.Join(root, tc.base)} }
			t.Cleanup(func() { accountHomeRoots = previous })

			install := filepath.Join(root, tc.install)
			if err := os.MkdirAll(install, 0755); err != nil {
				t.Fatal(err)
			}
			config := filepath.Join(install, "wp-config.php")
			if err := os.WriteFile(config, []byte("<?php\n"), 0600); err != nil {
				t.Fatal(err)
			}
			withMockOS(t, wpOwnerOS{osFS, map[string]uint32{
				wpInstallAccountRoot(config): tc.homeUID,
				config:                       tc.configUID,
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
