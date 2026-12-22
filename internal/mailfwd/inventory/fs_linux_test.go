package inventory

import (
	"os"
	"testing"
)

func TestValiasReaderRefusesDevices(t *testing.T) {
	if _, err := (osFS{}).ReadFile(os.DevNull); err == nil {
		t.Error("accepted a device as a forwarder file")
	}
}
