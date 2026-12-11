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
