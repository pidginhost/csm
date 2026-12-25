package checks

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/pidginhost/csm/internal/cmsconfig"
	"golang.org/x/sys/unix"
)

func denyCMSGroupAccess(t *testing.T, path string) {
	t.Helper()
	// A zero group entry denies the owning group access even though
	// stat shows the ACL mask as the group bits (0755).
	acl := binary.LittleEndian.AppendUint32(nil, 2)
	for _, e := range [][2]uint16{{1, 7}, {4, 0}, {16, 5}, {32, 5}} {
		acl = binary.LittleEndian.AppendUint16(acl, e[0])
		acl = binary.LittleEndian.AppendUint16(acl, e[1])
		acl = binary.LittleEndian.AppendUint32(acl, 0xffffffff)
	}
	if err := unix.Setxattr(path, "system.posix_acl_access", acl, 0); err != nil {
		t.Fatal(err)
	}
}

func TestCMSIncludeAccessACL(t *testing.T) {
	for _, target := range []string{"local", "local/db.php", "wp-settings.php"} {
		t.Run(target, func(t *testing.T) {
			root := writeConfigTree(t, map[string]string{
				"wp-config.php":   "<?php " + realLogin + "require ABSPATH.'wp-settings.php';",
				"wp-settings.php": "<?php",
				"local/db.php":    "<?php",
			})
			denyCMSGroupAccess(t, filepath.Join(root, target))
			config := filepath.Join(root, "wp-config.php")
			if target == "wp-settings.php" {
				if got, err := readWPConfigCreds(config); !errors.Is(err, cmsconfig.ErrUndecidable) {
					t.Fatalf("uncertain access returned database %q, %v", got.dbName, err)
				}
			} else if data, err := readCMSInclude(context.Background(), config, filepath.Join(root, "local/db.php")); data != nil || !errors.Is(err, cmsconfig.ErrUndecidable) {
				t.Fatalf("uncertain access returned %d bytes, %v", len(data), err)
			}
		})
	}
}

func TestCMSIncludeFolderACLChangesDuringRead(t *testing.T) {
	root := writeConfigTree(t, map[string]string{
		"wp-config.php": "<?php @include __DIR__.'/local/db.php'; define('DB_NAME','fallback');",
		"local/db.php":  "<?php define('DB_NAME','included');",
	})
	config := filepath.Join(root, "wp-config.php")
	dir := filepath.Join(root, "local")
	if got, err := readWPConfigCreds(config); err != nil || got.dbName != "included" {
		t.Fatalf("readable include returned database %q, %v", got.dbName, err)
	}
	before, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	// A PHP worker in the owning group can still read wp-config.php,
	// but now skips the optional include and uses the fallback database.
	o := &changingConfigOS{target: filepath.Join(dir, "db.php"), change: func() {
		denyCMSGroupAccess(t, dir)
	}}
	withMockOS(t, o)
	got, err := readWPConfigCreds(config)
	after, statErr := os.Stat(dir)
	if o.change != nil || statErr != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() {
		t.Fatal("expected only the folder ACL to change")
	}
	if !errors.Is(err, errFileChanged) || got != (wpDBCreds{}) {
		t.Fatalf("changed folder access returned database %q, %v", got.dbName, err)
	}

	// With a private configuration only the owner's permissions matter.
	if err := os.Chmod(config, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readWPConfigCreds(config); err != nil || got.dbName != "included" {
		t.Fatalf("owner-readable include returned database %q, %v", got.dbName, err)
	}
}
