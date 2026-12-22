package webui

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestQuarantineSidecarsRefuseDevices(t *testing.T) {
	old := quarantineDir
	quarantineDir = t.TempDir()
	t.Cleanup(func() { quarantineDir = old })
	base := filepath.Join(quarantineDir, "example")
	for _, suffix := range []string{".meta", ".restore"} {
		if err := os.Symlink(os.DevNull, base+suffix); err != nil {
			t.Fatal(err)
		}
	}
	var pathErr *os.PathError
	if _, err := readQuarantineMeta(base + ".meta"); !errors.As(err, &pathErr) {
		t.Errorf("metadata reached parser: %v", err)
	}
	if _, err := readSpoolRestoreState(base); !errors.As(err, &pathErr) {
		t.Errorf("spool restore record reached parser: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"id":"example"}`))
	rec := httptest.NewRecorder()
	(&Server{}).apiQuarantineRestore(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Errorf("restore returned %d for unreadable metadata", rec.Code)
	}
}

func TestQuarantineLiveHashRefusesDevices(t *testing.T) {
	if _, err := hashLiveStateFile(os.DevNull); err == nil {
		t.Error("accepted a device as an account file")
	}
}
