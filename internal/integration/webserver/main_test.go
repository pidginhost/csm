package webserver

import (
	"os"
	"testing"

	"github.com/pidginhost/csm/internal/modsec"
)

func TestMain(m *testing.M) {
	os.Exit(modsec.RunTestsWithLockDir(m.Run))
}
