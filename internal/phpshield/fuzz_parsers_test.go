package phpshield

import (
	"bytes"
	"strings"
	"testing"
)

func FuzzINIBlocks(f *testing.F) {
	f.Add("")
	f.Add("[PHP] auto_prepend_file=none\x00a=1\r\nmemory_limit=128M")
	f.Add("a=\"\\\\\" \rauto_prepend_file=none\r; \"\nother=1\n")
	f.Add("a=\"\\\\\" \"\rauto_prepend_file=none\r; \"\nother=1\n")
	f.Fuzz(func(t *testing.T, input string) {
		data := []byte(input)
		ends := make([]byte, len(data)+1)
		for _, old := range []bool{false, true} {
			pos := 0
			for raw := range INIStatements(data, old) {
				pos += len(raw)
				if pos == len(data) || data[pos-1] == '\r' || data[pos-1] == '\n' {
					ends[pos]++
				}
			}
		}
		start := 0
		for block := range INIBlocks(data) {
			end := start + len(block)
			if len(block) == 0 || ends[end] != 2 || !bytes.Equal(block, data[start:end]) ||
				bytes.IndexByte(ends[start+1:end], 2) >= 0 {
				t.Fatalf("invalid block at %d..%d", start, end)
			}
			start = end
		}
		if start != len(data) {
			t.Fatalf("split stopped at %d of %d bytes", start, len(data))
		}
	})
}

func FuzzShieldFPMUnit(f *testing.F) {
	f.Add("0::/system.slice/ea-php84-php-fpm.service\n")
	f.Add("1:name=systemd:/user.slice/php-fpm.service\n")
	f.Fuzz(func(t *testing.T, data string) {
		unit := procUnit([]byte(data))
		if unit == "" {
			return
		}
		if strings.HasPrefix(unit, "-") || !strings.HasSuffix(unit, "-fpm.service") ||
			!strings.Contains(data, ":/system.slice/"+unit) {
			t.Fatalf("unsafe PHP-FPM unit %q", unit)
		}
		for _, c := range unit {
			if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz0123456789.-", c) {
				t.Fatalf("invalid service character %q", c)
			}
		}
	})
}

// A section may reuse the setting only of the same pool. In particular,
// whitespace and brackets within a name are significant.
func FuzzFPMPoolSections(f *testing.F) {
	for _, name := range []string{"www", "WWW", "www ", "[www", "global", "global ", "${POOL}", "w\"w\"w"} {
		f.Add(name)
	}
	f.Fuzz(func(t *testing.T, name string) {
		line := []byte("[" + name + "]")
		for _, old := range []bool{false, true} {
			cfg := poolConfig{old: old, pools: map[string]bool{"www": true}}
			for raw, malformed := range INIStatements(line, old) {
				if malformed || len(raw) != len(line) || !cfg.statement(raw, 1) {
					break
				}
				loaded, recorded := cfg.pools[cfg.pool]
				if !strings.EqualFold(cfg.pool, name) || recorded == strings.EqualFold(name, "global") ||
					loaded != strings.EqualFold(name, "www") {
					t.Fatalf("section %q selected %q with pools %v", name, cfg.pool, cfg.pools)
				}
			}
		}
	})
}

func FuzzINIQuotedFragments(f *testing.F) {
	f.Add("first\rauto_prepend_file=/other.php\r\nlast")
	f.Add("\"; \\\n[PATH=/other]\r")
	f.Add("")
	f.Add("${")
	f.Add("\"\n[")
	// PHP closes the string at a quote before a line break, escaped or not.
	escape := strings.NewReplacer("\"\n", "'\n", "\"\r", "'\r", "\\", "\\\\", "\"", "\\\"", "$", "\\$")
	f.Fuzz(func(t *testing.T, text string) {
		prefix := "error_log=prefix\"" + escape.Replace(text) + "\" ; comment\r"
		body := prefix + "auto_prepend_file=/s.php\r\n"
		// Older versions read some of these quotes differently.
		settings := iniScanner{data: []byte(body)}.prependSettings()
		if len(settings) != 1 || settings[0].Start != len(prefix) || settings[0].End != len(body) ||
			settings[0].Scoped || settings[0].Value != "/s.php" {
			t.Fatalf("quoted text changed prepend settings: %+v", settings)
		}
	})
}
