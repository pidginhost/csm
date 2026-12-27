package state

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Findings stay visible when the rules cannot be read. The daemon log says so
// once per outage, not once per page load.
func TestUnreadableSuppressionsAreLoggedOnce(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	file := filepath.Join(dir, "suppressions.json")

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr := os.Stderr
	os.Stderr = w
	defer func() { os.Stderr = stderr }()
	for range 2 {
		if err = os.WriteFile(file, []byte("{broken"), 0o600); err != nil {
			t.Fatal(err)
		}
		for range 3 {
			if rules := st.LoadSuppressions(); len(rules) != 0 {
				t.Errorf("rules = %v, want none", rules)
			}
		}
		if err = os.WriteFile(file, []byte("[]"), 0o600); err != nil {
			t.Fatal(err)
		}
		st.LoadSuppressions()
	}
	os.Stderr = stderr
	_ = w.Close()
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(out), "suppressions.json"); n != 2 {
		t.Errorf("logged %d times, want once for each of the 2 outages:\n%s", n, out)
	}
}
