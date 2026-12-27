package checks

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/store"
)

const (
	wpCLIPHP74  = "/opt/cpanel/ea-php74/root/usr/bin/php"
	wpCLIPHP73  = "/opt/cpanel/ea-php73/root/usr/bin/php"
	wpCLIAlt56  = "/opt/alt/php56/usr/bin/php"
	vhostRowEnd = "==192.0.2.10:80==192.0.2.10:443====0=="
)

// wpCLISite stages one site of alice and returns its wp-config.php.
func wpCLISite(t *testing.T, install string, rows ...string) (*inheritFixture, string) {
	t.Helper()
	f := newInheritFixture(t, "alice")
	f.domainMap(rows...)
	config := filepath.Join(f.dir(install), "wp-config.php")
	if err := os.WriteFile(config, []byte("<?php"), 0o600); err != nil {
		t.Fatal(err)
	}
	withAccountHomeRoots(t, filepath.Join(f.root, "home"))
	withWPTestLogin(t, "alice")
	return f, config
}

// wpCLICommands runs an inventory and returns the commands it gave the shell.
func wpCLICommands(t *testing.T, config string, answer func(command string) ([]byte, error)) (site store.SitePlugins, commands []string, err error) {
	t.Helper()
	withMockCmd(t, &mockCmd{runContextStdout: func(_ context.Context, _ string, args ...string) ([]byte, error) {
		command := args[len(args)-1]
		commands = append(commands, command)
		return answer(command)
	}})
	site, err = inventoryWPSite(context.Background(), config)
	return site, commands, err
}

func answerPlugins(command string) ([]byte, error) {
	if strings.Contains(command, "plugin list") {
		return []byte(`[{"name":"a","status":"active","version":"1.0"}]`), nil
	}
	return []byte("https://example.com"), nil
}

// A site that cannot start on the server's default PHP has to be read with the
// version the panel has set for it.
func TestWPCLIRunsOnThePanelPHPVersion(t *testing.T) {
	installed := []string{wpCLIPHP74, wpCLIPHP73, wpCLIAlt56}
	for _, tc := range []struct {
		name, install, want string
		rows                []string
	}{
		{"version of the site", "public_html", wpCLIPHP74, []string{
			"example.com: alice==root==main==example.com==%HOME%/public_html" + vhostRowEnd + "ea-php74"}},
		{"CloudLinux version", "public_html", wpCLIAlt56, []string{
			"example.com: alice==root==main==example.com==%HOME%/public_html" + vhostRowEnd + "alt-php56"}},
		{"install below its document root", "public_html/blog", wpCLIPHP74, []string{
			"example.com: alice==root==main==example.com==%HOME%/public_html" + vhostRowEnd + "ea-php74"}},
		{"nested site with its own version", "public_html/shop", wpCLIPHP73, []string{
			"example.com: alice==root==main==example.com==%HOME%/public_html" + vhostRowEnd + "ea-php74",
			"shop.example.com: alice==root==sub==example.com==%HOME%/public_html/shop" + vhostRowEnd + "ea-php73"}},
		{"document root behind a link", "sites/shop", wpCLIPHP73, []string{
			"example.com: alice==root==main==example.com==%HOME%/public_html" + vhostRowEnd + "ea-php74",
			"shop.example.com: alice==root==sub==example.com==%HOME%/linked" + vhostRowEnd + "ea-php73"}},
		{"no version of its own", "public_html", "", []string{
			"example.com: alice==root==main==example.com==%HOME%/public_html" + vhostRowEnd + "inherit"}},
		{"version that is not installed", "public_html", "", []string{
			"example.com: alice==root==main==example.com==%HOME%/public_html" + vhostRowEnd + "ea-php99"}},
		{"not a version", "public_html", "", []string{
			"example.com: alice==root==main==example.com==%HOME%/public_html" + vhostRowEnd + "../../bin/sh"}},
		{"another account's site", "public_html", "", []string{
			"example.com: bob==root==main==example.com==%HOME%/public_html" + vhostRowEnd + "ea-php74"}},
		{"site the panel does not list", "public_html", "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, config := wpCLISite(t, tc.install, tc.rows...)
			if err := os.Symlink("sites/shop", filepath.Join(f.home, "linked")); err != nil {
				t.Fatal(err)
			}
			// The account writes this file. It must not choose the program.
			f.htaccess(filepath.Dir(config), cpanelHandlerBlock("ea-php73", ""))
			withInstalledPHPBins(t, installed...)
			site, commands, err := wpCLICommands(t, config, answerPlugins)
			if err != nil || len(site.Plugins) != 1 || len(commands) != 2 {
				t.Fatalf("site %+v, %d commands, err %v", site, len(commands), err)
			}
			for _, command := range commands {
				if tc.want == "" {
					if strings.Contains(command, "/php") {
						t.Errorf("does not run on the default PHP: %s", command)
					}
					continue
				}
				if want := "PATH=" + filepath.Dir(tc.want) + ":$PATH WP_CLI_PHP=" + tc.want + " "; !strings.HasPrefix(command, want) {
					t.Errorf("command %q does not start with %q", command, want)
				}
			}
		})
	}
}

// WP-CLI itself no longer starts on some versions a site can still have. The
// default PHP read such a site before, so it still gets its turn.
func TestWPCLIFallsBackToTheDefaultPHP(t *testing.T) {
	row := "example.com: alice==root==main==example.com==%HOME%/public_html" + vhostRowEnd + "ea-php74"
	refusal := func(stderr string) error {
		err := exitStatus(255)
		err.(*exec.ExitError).Stderr = []byte(stderr)
		return err
	}
	tooOld := refusal("Error: WP-CLI requires PHP 7.2.24 or newer. You are running version 7.1.0.\n")
	for _, tc := range []struct {
		name             string
		pinned, fallback error
		reason           string
		calls            int
	}{
		{"default answers", tooOld, nil, "", 4},
		{"neither answers", tooOld, refusal("PHP Fatal error: x"), "wp-cli does not support the PHP version of the site", 4},
		{"timeout is not repeated", context.DeadlineExceeded, nil, "wp-cli timed out", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, config := wpCLISite(t, "public_html", row)
			withInstalledPHPBins(t, wpCLIPHP74)
			site, commands, err := wpCLICommands(t, config, func(command string) ([]byte, error) {
				answer := tc.fallback
				if strings.Contains(command, wpCLIPHP74) {
					answer = tc.pinned
				}
				if answer != nil {
					return []byte{}, answer
				}
				return answerPlugins(command)
			})
			if len(commands) != tc.calls {
				t.Errorf("%d commands, want %d: %q", len(commands), tc.calls, commands)
			}
			if tc.reason == "" {
				if err != nil || len(site.Plugins) != 1 || site.Domain != "example.com" {
					t.Fatalf("site %+v, err %v", site, err)
				}
				return
			}
			if err == nil {
				t.Fatal("an unread site was taken for a read one")
			}
			if got := wpVerificationFailure(err, nil); got.State != "unverified" || got.Reason != tc.reason {
				t.Errorf("failure %+v, want %q", got, tc.reason)
			}
		})
	}
}

// The command runs in the login environment of the account, but none of the
// account's own startup files may decide what it starts.
func TestWPCLIIgnoresTheAccountsStartupFiles(t *testing.T) {
	home := t.TempDir()
	system := filepath.Join(home, "system")
	planted := filepath.Join(home, "planted")
	for dir, says := range map[string]string{system: "real", planted: "planted"} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "wp"), []byte("#!/bin/sh\necho "+says+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{".bash_profile", ".bash_login", ".profile", ".bashrc"} {
		content := "PATH=" + planted + ":$PATH\nwp() { echo function; }\necho noise\n"
		if err := os.WriteFile(filepath.Join(home, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	withMockCmd(t, &mockCmd{runContextStdout: func(ctx context.Context, name string, args ...string) ([]byte, error) {
		// runuser -l starts its shell as "-bash", in a clean environment.
		boundary := len(args)
		for i, arg := range args {
			if arg == "--" {
				boundary = i
			}
		}
		shell := append([]string{"-bash"}, args[min(boundary+2, len(args)):]...)
		for i, arg := range args[:boundary] {
			if arg == "-c" {
				shell = append(shell, "-c", args[i+1])
			}
		}
		cmd := exec.CommandContext(ctx, "/bin/bash")
		cmd.Args, cmd.Env = shell, []string{"HOME=" + home, "PATH=" + system + ":/usr/bin:/bin"}
		return cmd.Output()
	}})
	withMockOS(t, &mockOS{})
	out, err := runSiteWPCLI(context.Background(), "alice", "/home/alice/public_html", "plugin list")
	if err != nil || string(out) != "real\n" {
		t.Errorf("ran %q, %v", out, err)
	}
}
