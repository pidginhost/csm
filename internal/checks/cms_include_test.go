package checks

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/pidginhost/csm/internal/cmsconfig"
)

func TestCMSIncludeAccountBoundary(t *testing.T) {
	root := writeConfigTree(t, map[string]string{"site/config.php": "<?php"})
	dir := filepath.Join(root, "site")
	config := filepath.Join(dir, "config.php")
	for _, change := range []string{"parent disappeared", "foreign folder", "folder changed on miss"} {
		t.Run(change, func(t *testing.T) {
			target := filepath.Join(dir, "local.php")
			withMockOS(t, &mockOS{lstat: func(path string) (os.FileInfo, error) {
				info, err := os.Lstat(path)
				switch change {
				case "parent disappeared":
					if path == root {
						return nil, fs.ErrNotExist
					}
					if path == dir || path == config {
						return mockOwnerInfo{info, 1}, nil
					}
				case "foreign folder":
					if path == dir {
						return mockOwnerInfo{info, info.Sys().(*syscall.Stat_t).Uid ^ 1}, nil
					}
				case "folder changed on miss":
					if path == root {
						return mockOwnerInfo{info, info.Sys().(*syscall.Stat_t).Uid ^ 1}, nil
					}
					if path == target {
						if changeErr := os.Chmod(dir, 0o700); changeErr != nil {
							t.Fatal(changeErr)
						}
					}
				}
				return info, err
			}})
			data, err := readCMSInclude(context.Background(), config, target)
			if data != nil || err == nil || errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("unverified account returned %d bytes, %v", len(data), err)
			}
		})
	}
}

func TestWPConfigDependsOnOneFileVersion(t *testing.T) {
	for _, change := range []string{"remove bootstrap", "create bootstrap", "rewrite previous include"} {
		t.Run(change, func(t *testing.T) {
			root := writeConfigTree(t, map[string]string{
				"wp-config.php":   "<?php include __DIR__.'/first.php'; include __DIR__.'/last.php'; require ABSPATH.'wp-settings.php';",
				"first.php":       "<?php " + realLogin,
				"last.php":        "<?php",
				"wp-settings.php": "<?php",
			})
			bootstrap := filepath.Join(root, "wp-settings.php")
			o := &changingConfigOS{target: bootstrap}
			switch change {
			case "remove bootstrap":
				o.change = func() {
					if err := os.Remove(bootstrap); err != nil {
						t.Fatal(err)
					}
				}
			case "create bootstrap":
				if err := os.Remove(bootstrap); err != nil {
					t.Fatal(err)
				}
				o.change = func() {
					if err := os.WriteFile(bootstrap, []byte("<?php"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			case "rewrite previous include":
				o.target = filepath.Join(root, "last.php")
				o.change = func() {
					if err := os.Truncate(filepath.Join(root, "first.php"), 0); err != nil {
						t.Fatal(err)
					}
				}
			}
			withMockOS(t, o)
			got, err := readWPConfigCreds(filepath.Join(root, "wp-config.php"))
			if o.change != nil || got != (wpDBCreds{}) || !errors.Is(err, errFileChanged) {
				t.Fatalf("changed site returned database %q, %v", got.dbName, err)
			}
		})
	}
}

func TestWPConfigAmbiguousBootstrap(t *testing.T) {
	root := writeConfigTree(t, map[string]string{
		"wp-config.php":   "<?php $table_prefix='early_'; @include ABSPATH.'wp-settings.php';" + realLogin,
		"wp-settings.php": "<?php",
	})
	if err := os.Chmod(filepath.Join(root, "wp-settings.php"), 0o200); err != nil {
		t.Fatal(err)
	}
	if got, err := readWPConfigCreds(filepath.Join(root, "wp-config.php")); !errors.Is(err, cmsconfig.ErrUndecidable) {
		t.Fatalf("unreadable bootstrap returned prefix %q, %v", got.tablePrefix, err)
	}
}

func TestCMSIncludeMagentoConnection(t *testing.T) {
	root := writeConfigTree(t, map[string]string{
		"app/etc/env.php":      "<?php return ['db'=>['connection'=>['default'=>require __DIR__.'/local/db.php']]];",
		"app/etc/local/db.php": "<?php return ['dbname'=>'shop'];",
	})
	got, err := parseMagentoM2(context.Background(), filepath.Join(root, "app/etc/env.php"))
	if err != nil || got.dbName != "shop" {
		t.Fatalf("database %q, %v", got.dbName, err)
	}
}

func TestWPConfigExplicitBootstrapBelowConfig(t *testing.T) {
	root := writeConfigTree(t, map[string]string{
		"wp-config.php":      "<?php " + realLogin + "require __DIR__.'/wp/wp-settings.php'; $table_prefix='late_';",
		"wp/wp-settings.php": "<?php",
	})
	got, err := readWPConfigCreds(filepath.Join(root, "wp-config.php"))
	if !errors.Is(err, cmsconfig.ErrUndecidable) {
		t.Fatalf("unknown WordPress directory returned prefix %q, %v", got.tablePrefix, err)
	}
}

// ownedByOther reports another owner for one path and keeps the rest.
type ownedByOther struct {
	realOS
	path string
}

type otherOwnerInfo struct{ os.FileInfo }

func (i otherOwnerInfo) Sys() any {
	st := *i.FileInfo.Sys().(*syscall.Stat_t)
	st.Uid ^= 1
	return &st
}

func (o ownedByOther) Lstat(path string) (os.FileInfo, error) {
	info, err := os.Lstat(path)
	if err == nil && path == o.path {
		return otherOwnerInfo{info}, nil
	}
	return info, err
}

// An administrator may own the configuration, the folder or WordPress itself.
func TestWPConfigMixedOwners(t *testing.T) {
	for _, other := range []string{"wp-config.php", "wp-settings.php", "."} {
		for mode, want := range map[os.FileMode]string{0o644: "real_", 0o640: ""} {
			t.Run(other+" "+mode.String(), func(t *testing.T) {
				root := writeConfigTree(t, map[string]string{
					"wp-config.php":   "<?php " + realLogin + "if (!defined('ABSPATH')) define('ABSPATH', __DIR__.'/'); require_once ABSPATH.'wp-settings.php'; $table_prefix='late_';",
					"wp-settings.php": "<?php",
				})
				if err := os.Chmod(filepath.Join(root, "wp-settings.php"), mode); err != nil {
					t.Fatal(err)
				}
				withMockOS(t, ownedByOther{path: filepath.Join(root, other)})
				got, err := readWPConfigCreds(filepath.Join(root, "wp-config.php"))
				if got.tablePrefix != want || (err == nil) != (want != "") {
					t.Fatalf("prefix %q, %v", got.tablePrefix, err)
				}
			})
		}
	}
}

type changeOnConfigOpen struct {
	realOS
	change func()
}

func (o *changeOnConfigOpen) Open(name string) (*os.File, error) {
	if o.change != nil {
		o.change()
		o.change = nil
	}
	return o.realOS.Open(name)
}

func TestWPConfigBootstrapDirectoryChanges(t *testing.T) {
	for _, change := range []string{"permissions", "link target"} {
		t.Run(change, func(t *testing.T) {
			root := writeConfigTree(t, map[string]string{
				"site/wp-config.php":   "<?php " + realLogin + "require_once ABSPATH.'wp-settings.php';",
				"site/wp-settings.php": "<?php",
			})
			site := filepath.Join(root, "site")
			config := filepath.Join(site, "wp-config.php")
			o := &changeOnConfigOpen{}
			switch change {
			case "permissions":
				o.change = func() {
					if err := os.Chmod(site, 0o700); err != nil {
						t.Fatal(err)
					}
				}
			case "link target":
				// A release switch can preserve both file identities while
				// changing the folder PHP uses for ABSPATH and __DIR__.
				next := filepath.Join(root, "next")
				if err := os.Mkdir(next, 0o700); err != nil {
					t.Fatal(err)
				}
				for _, name := range []string{"wp-config.php", "wp-settings.php"} {
					if err := os.Link(filepath.Join(site, name), filepath.Join(next, name)); err != nil {
						t.Fatal(err)
					}
				}
				link := filepath.Join(root, "current")
				if err := os.Symlink(site, link); err != nil {
					t.Fatal(err)
				}
				config = filepath.Join(link, "wp-config.php")
				if got, err := readWPConfigCreds(config); err != nil || got.tablePrefix != "real_" {
					t.Fatalf("stable link returned prefix %q, %v", got.tablePrefix, err)
				}
				o.change = func() {
					if err := os.Remove(link); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink(next, link); err != nil {
						t.Fatal(err)
					}
				}
			}
			withMockOS(t, o)
			got, err := readWPConfigCreds(config)
			if o.change != nil || got != (wpDBCreds{}) || !errors.Is(err, errFileChanged) {
				t.Fatalf("changed WordPress folder returned prefix %q, %v", got.tablePrefix, err)
			}
		})
	}
}

// Injected code often opens a configuration with an include of a hidden file,
// its absolute path written in escapes. The site still uses its own settings
// when that file is gone. When it exists, it can define others first.
func TestWPConfigInjectedInclude(t *testing.T) {
	for name, tc := range map[string]struct {
		body *string
		want string
		err  error
	}{
		"removed":        {want: "real_"},
		"harmless":       {body: new("GIF89a"), want: "real_"},
		"runs code":      {body: new("<?php eval($_POST['x']);"), err: cmsconfig.ErrUndecidable},
		"other database": {body: new("<?php define('DB_NAME','first');"), want: "real_"},
	} {
		t.Run(name, func(t *testing.T) {
			root := writeConfigTree(t, map[string]string{"wp-settings.php": "<?php"})
			hidden := filepath.Join(root, ".e6a1f3c2.ico")
			body := "<?php\n@include \"" + strings.ReplaceAll(hidden, "/", `\057`) + "\";\n" + realLogin + "require_once ABSPATH.'wp-settings.php';"
			for file, data := range map[string]*string{filepath.Join(root, "wp-config.php"): &body, hidden: tc.body} {
				if data == nil {
					continue
				}
				if err := os.WriteFile(file, []byte(*data), 0o644); err != nil { // #nosec G306 -- a site file PHP can read.
					t.Fatal(err)
				}
			}
			got, err := readWPConfigCreds(filepath.Join(root, "wp-config.php"))
			if got.tablePrefix != tc.want || !errors.Is(err, tc.err) {
				t.Fatalf("prefix %q, %v", got.tablePrefix, err)
			}
			if name == "other database" && got.dbName != "first" {
				t.Fatalf("database %q, PHP uses first", got.dbName)
			}
		})
	}
}
