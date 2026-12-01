//go:build !(linux && bpf)

package kmitigation_test

import (
	"errors"
	"testing"

	"github.com/pidginhost/csm/internal/bpf"
	"github.com/pidginhost/csm/internal/kmitigation"
	"github.com/pidginhost/csm/internal/kmitigation/catalog/afalgblock"
)

func TestStartWithoutBPFRuntime(t *testing.T) {
	h, err := kmitigation.Start(kmitigation.ModeDetect, afalgblock.Entry.Spec)
	if h != nil || !errors.Is(err, bpf.ErrNotBuilt) {
		t.Fatalf("Start = %v, %v; want no handle and ErrNotBuilt", h, err)
	}
}
