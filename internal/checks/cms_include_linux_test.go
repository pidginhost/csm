package checks

import (
	"context"
	"encoding/binary"
	"errors"
	"path/filepath"
	"testing"

	"github.com/pidginhost/csm/internal/cmsconfig"
	"golang.org/x/sys/unix"
)

func TestCMSIncludeAccessACL(t *testing.T) {
	for _, target := range []string{"local", "local/db.php", "wp-settings.php"} {
		t.Run(target, func(t *testing.T) {
			root := writeConfigTree(t, map[string]string{
				"wp-config.php":   "<?php " + realLogin + "require ABSPATH.'wp-settings.php';",
				"wp-settings.php": "<?php",
				"local/db.php":    "<?php",
			})
			// A zero group entry denies the owning group access even though
			// stat shows the ACL mask as the group bits (0755).
			acl := binary.LittleEndian.AppendUint32(nil, 2)
			for _, e := range [][2]uint16{{1, 7}, {4, 0}, {16, 5}, {32, 5}} {
				acl = binary.LittleEndian.AppendUint16(acl, e[0])
				acl = binary.LittleEndian.AppendUint16(acl, e[1])
				acl = binary.LittleEndian.AppendUint32(acl, 0xffffffff)
			}
			if err := unix.Setxattr(filepath.Join(root, target), "system.posix_acl_access", acl, 0); err != nil {
				t.Fatal(err)
			}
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
