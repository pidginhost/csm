package phpshield

import (
	"strings"
	"testing"
)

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
