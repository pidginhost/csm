package phpshield

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"slices"
)

// IniName is the scan-directory ini file that loads the Shield.
const IniName = "zzz_csm_shield.ini"

// IniDirGlobs are the PHP ini scan directories the Shield is installed into.
var IniDirGlobs = []string{
	"/opt/cpanel/ea-php*/root/etc/php.d",
	"/opt/alt/php*/etc/php.d",
	"/usr/local/lsws/lsphp*/etc/php.d",
}

// IniDirsWithoutShield returns the installed PHP versions' scan directories
// whose Shield ini is missing, not a regular file, or does not name script.
func IniDirsWithoutShield(globs []string, script string) []string {
	var out []string
	for _, pattern := range globs {
		matches, _ := filepath.Glob(pattern)
		for _, dir := range matches {
			if info, err := os.Stat(dir); err != nil || !info.IsDir() {
				continue
			}
			if !iniLoadsShield(filepath.Join(dir, IniName), script) {
				out = append(out, dir)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func iniLoadsShield(path, script string) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	f, err := os.Open(path) // #nosec G304 -- fixed name in a root-owned PHP scan directory.
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, 64<<10))
	return err == nil && bytes.Contains(data, []byte(script))
}
