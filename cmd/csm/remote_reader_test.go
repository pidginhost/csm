package main

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/remotedata"
)

func init() { remotedata.SetReader(remotedata.InProcess{}) }

// A command that cannot start workers must not leave a reader behind that
// parses in this process.
func TestInstallRemoteReaderNeedsARunnableBinary(t *testing.T) {
	remotedata.SetReader(nil)
	t.Cleanup(func() { remotedata.SetReader(remotedata.InProcess{}) })
	if stop, err := installRemoteReader(filepath.Join(t.TempDir(), "missing")); err == nil || stop != nil {
		t.Fatalf("installed without a binary, err = %v", err)
	}
	if _, err := remotedata.CloudflareRanges(context.Background(), strings.NewReader("")); !errors.Is(err, remotedata.ErrNoReader) {
		t.Errorf("err = %v, want ErrNoReader", err)
	}
}
