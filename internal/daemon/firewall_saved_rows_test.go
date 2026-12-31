package daemon

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"github.com/pidginhost/csm/internal/firewall"
)

// requireSavedRows compares the rows of a state file, not its bytes.
func requireSavedRows(t *testing.T, path, want string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got, expected firewall.FirewallState
	if err = json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal([]byte(want), &expected); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, expected) {
		t.Fatalf("saved rows = %s, want %s", raw, want)
	}
}
