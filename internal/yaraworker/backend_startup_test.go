//go:build linux

package yaraworker

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/workerproc"
	"github.com/pidginhost/csm/internal/yara"
)

// The compile supervisor stops its child after accepting and copying the
// compiled rules. Cancel there to exercise the gap before Reload installs them.
type cancelOnCompilerStop struct {
	workerproc.Process
	cancel context.CancelFunc
}

func (p *cancelOnCompilerStop) Kill() error {
	p.cancel()
	return p.Process.Kill()
}

func TestReloadCanceledAfterCompilePreservesScanState(t *testing.T) {
	for _, loaded := range []bool{false, true} {
		name := "fresh"
		if loaded {
			name = "loaded"
		}
		t.Run(name, func(t *testing.T) {
			fx := &backendFixture{}
			b := newBackend(t, fx)
			if loaded {
				if err := b.Reload(); err != nil {
					t.Fatal(err)
				}
			}
			previous := b.current()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			b.cfg.CompileLaunch = func(ctx context.Context) (workerproc.Process, error) {
				p, err := fx.compile.launch(ctx)
				if err != nil {
					return nil, err
				}
				return &cancelOnCompilerStop{Process: p, cancel: cancel}, nil
			}
			writeRule(t, fx.dir, "rules.yar", "marker:replacement\n")
			if err := b.ReloadContext(ctx); !errors.Is(err, context.Canceled) {
				t.Fatalf("reload = %v, want context.Canceled", err)
			}
			if b.current() != previous {
				t.Fatal("canceled reload installed its compiled rules")
			}
			if loaded {
				if got := ruleNames(t, b, "evil replacement"); len(got) != 1 || got[0] != "evil" {
					t.Fatalf("canceled reload did not retain the old detection: %v", got)
				}
				if got := b.CompileError(); got != "" {
					t.Fatalf("canceled reload marked usable rules unavailable: %q", got)
				}
			} else {
				if m, err := b.ScanBytesChecked([]byte("replacement")); err == nil {
					t.Fatalf("canceled first compile allowed a clean scan: %+v", m)
				}
				if b.CompileError() == "" {
					t.Fatal("canceled first compile cleared the unavailable status")
				}
			}
			b.cfg.CompileLaunch = fx.compile.launch
			if err := b.Reload(); err != nil {
				t.Fatal(err)
			}
			if got := ruleNames(t, b, "evil replacement"); len(got) != 1 || got[0] != "replacement" {
				t.Fatalf("retry did not install the new detection: %v", got)
			}
		})
	}
}

// Closing the previous descriptor can block. As soon as RuleCount can
// see the new rules, verdicts from the previous rules must be stale.
func TestReloadPublishesGenerationWithRules(t *testing.T) {
	b := newBackend(t, &backendFixture{})
	// A pollable descriptor lets us hold Close until the assertion.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	old := &compiledRules{file: r, count: 1, gen: b.gen.Add(1)}
	b.rules = old
	raw, err := old.file.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	generation := yara.CacheGeneration()
	done := make(chan error, 1)
	err = raw.Control(func(uintptr) {
		go func() { done <- b.Reload() }()
		deadline := time.After(10 * time.Second)
		for b.current() == old {
			select {
			case <-deadline:
				t.Error("replacement rules were not published")
				return
			case <-time.After(time.Millisecond):
			}
		}
		if yara.CacheGeneration() == generation {
			t.Error("new rules visible with the old generation")
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
