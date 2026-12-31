//go:build linux

package firewall_test

import (
	"testing"

	"github.com/pidginhost/csm/internal/firewall"
	"github.com/pidginhost/csm/internal/firewall/statetest"
)

// The engine tests are only worth something if their store behaves like the
// database, which runs the same cases.
func TestStateFileStoreContract(t *testing.T) {
	statetest.Run(t, func(t *testing.T) (firewall.StateStore, func() firewall.StateStore) {
		dir := t.TempDir()
		open := func() firewall.StateStore { return firewall.NewStateFileStore(dir) }
		return open(), open
	})
}
