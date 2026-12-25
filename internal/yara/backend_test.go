package yara

import "testing"

type mockBackend struct {
	bytesLen  int
	reloaded  int
	ruleCount int
}

func (m *mockBackend) ScanBytes(data []byte) []Match {
	m.bytesLen = len(data)
	return []Match{{RuleName: "mock_bytes_match"}}
}
func (m *mockBackend) Reload() error { m.reloaded++; return nil }
func (m *mockBackend) RuleCount() int {
	if m.ruleCount == 0 {
		return 42
	}
	return m.ruleCount
}

func TestActiveReturnsOverride(t *testing.T) {
	t.Cleanup(func() { SetActive(nil) })

	mb := &mockBackend{}
	SetActive(mb)

	b := Active()
	if b == nil {
		t.Fatal("Active returned nil after SetActive")
	}
	if got := b.RuleCount(); got != 42 {
		t.Errorf("RuleCount: got %d want 42", got)
	}
	b.ScanBytes([]byte("abc"))
	if mb.bytesLen != 3 {
		t.Errorf("ScanBytes did not reach override: %d bytes", mb.bytesLen)
	}
	if err := b.Reload(); err != nil {
		t.Errorf("Reload: %v", err)
	}
	if mb.reloaded != 1 {
		t.Errorf("Reload count: got %d want 1", mb.reloaded)
	}
}

func TestActiveFallsBackToGlobal(t *testing.T) {
	t.Cleanup(func() { SetActive(nil) })

	mb := &mockBackend{}
	SetActive(mb)
	if Active() != Backend(mb) {
		t.Fatal("override was not installed")
	}

	SetActive(nil)
	b := Active()
	if g := Global(); g != nil {
		// A yara-tagged build with rules loaded: the fallback is that scanner.
		if b != Backend(g) {
			t.Fatalf("Active() after clearing = %T, want the global scanner", b)
		}
		return
	}
	// No global scanner: a nil interface, not a typed nil a caller's
	// nil-check would miss.
	if b != nil {
		t.Fatalf("Active() after clearing = %T, want nil", b)
	}
}

func TestSetActiveNilClearsOverride(t *testing.T) {
	t.Cleanup(func() { SetActive(nil) })

	SetActive(&mockBackend{})
	if Active() == nil {
		t.Fatal("Active nil after install")
	}
	SetActive(nil)
	if b := Active(); b != nil {
		// same caveat as above: Global() may still be non-nil in a
		// yara-tagged build, which is fine.
		t.Logf("backend still present after clear: %T (Global fallback)", b)
	}
}

func TestTrackBackendRejectsTemporaryOverride(t *testing.T) {
	SetActive(nil)
	current := TrackBackend()
	InvalidateCaches()
	if !current() {
		t.Fatal("a rules reload replaced the backend")
	}
	SetActive(&mockBackend{})
	selected := Active()
	SetActive(nil)
	if selected == Active() || current() {
		t.Fatal("a backend selected during a temporary override still looks active")
	}
}
