package daemon

import (
	"os"
	"path/filepath"
	"testing"
)

func withLoadavg(t *testing.T, content string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "loadavg")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	orig := rootTableLoadavg
	rootTableLoadavg = path
	t.Cleanup(func() { rootTableLoadavg = orig })
}

func TestRootTableSize(t *testing.T) {
	for _, tc := range []struct {
		name    string
		loadavg string
		want    uint32
	}{
		{"few threads take the floor", "0.00 0.01 0.05 1/312 4242\n", 32768},
		{"exactly the floor", "0.00 0.01 0.05 3/8192 4242\n", 32768},
		{"rounds up to a power of two", "1.20 0.80 0.50 2/8193 4242\n", 65536},
		{"exact power of two", "1.20 0.80 0.50 2/16384 4242\n", 65536},
		{"busy host", "9.00 8.00 7.00 12/40000 4242\n", 262144},
		{"ceiling", "9.00 8.00 7.00 12/4000000 4242\n", 262144},
		{"largest u32 thread count", "9.00 8.00 7.00 1/4294967295 4242\n", 262144},
		{"no total", "0.00 0.01 0.05 312 4242\n", 65536},
		{"missing field", "0.00 0.01 0.05\n", 65536},
		{"not a number", "0.00 0.01 0.05 1/many 4242\n", 65536},
		{"empty", "", 65536},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withLoadavg(t, tc.loadavg)
			if got := rootTableSize(); got != tc.want {
				t.Fatalf("rootTableSize(%q) = %d, want %d", tc.loadavg, got, tc.want)
			}
		})
	}
}

func TestRootTableSizeReadError(t *testing.T) {
	orig := rootTableLoadavg
	rootTableLoadavg = filepath.Join(t.TempDir(), "missing")
	t.Cleanup(func() { rootTableLoadavg = orig })
	if got := rootTableSize(); got != 65536 {
		t.Fatalf("rootTableSize without loadavg = %d, want 65536", got)
	}
}
