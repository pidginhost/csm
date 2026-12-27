package checks

import (
	"errors"
	"os"
	"testing"
)

func TestEmailCacheUnlockedDuringOpen(t *testing.T) {
	resetWeakPasswords(t)
	withMockOS(t, &mockOS{open: func(string) (*os.File, error) {
		if !weakPasswordMu.TryLock() {
			t.Error("cache locked during file open")
		} else {
			weakPasswordMu.Unlock()
		}
		return nil, os.ErrNotExist
	}})
	if _, err := loadWeakPasswords(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("open error: %v", err)
	}
}
