package webmfa

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

type memStore struct {
	mu      sync.Mutex
	m       map[string]Enrollment
	loadErr error
	putErr  error
}

func newMemStore() *memStore { return &memStore{m: map[string]Enrollment{}} }

func (s *memStore) LoadWebUIMFA() (map[string]Enrollment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return nil, s.loadErr
	}
	out := make(map[string]Enrollment, len(s.m))
	for k, v := range s.m {
		out[k] = v
	}
	return out, nil
}

func (s *memStore) PutWebUIMFA(name string, e Enrollment) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.putErr != nil {
		return s.putErr
	}
	s.m[name] = e
	return nil
}

func (s *memStore) DeleteWebUIMFA(name string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.m[name]
	delete(s.m, name)
	return ok, nil
}

func (s *memStore) get(name string) (Enrollment, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[name]
	return e, ok
}

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newTestManager(t *testing.T, st Store) (*Manager, *fakeClock) {
	t.Helper()
	clk := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	m, err := New(st, clk.now)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return m, clk
}

// enroll runs Begin and Confirm, then moves the clock two steps on so the
// confirming code's step is in the past.
func enroll(t *testing.T, m *Manager, clk *fakeClock, name string) []byte {
	t.Helper()
	p, err := m.Begin(name, false)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if _, err := m.Confirm(p.ID, Code(p.Secret, Step(clk.now()))); err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	clk.advance(2 * StepSeconds * time.Second)
	return p.Secret
}

// wrongCode returns a well-formed code that matches none of the accepted steps.
func wrongCode(secret []byte, now time.Time) string {
	for i := 0; ; i++ {
		c := fmt.Sprintf("%06d", i)
		if _, ok := MatchStep(secret, c, now); !ok {
			return c
		}
	}
}

func TestBeginConfirmActivates(t *testing.T) {
	st := newMemStore()
	m, clk := newTestManager(t, st)
	p, err := m.Begin("ops", false)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if len(p.ID) != 32 || len(p.Secret) != secretBytes {
		t.Fatalf("pending id len %d secret len %d", len(p.ID), len(p.Secret))
	}
	if m.Enrolled("ops") {
		t.Fatal("enrolled before Confirm")
	}
	if _, ok := st.get("ops"); ok {
		t.Fatal("persisted before Confirm")
	}
	code := Code(p.Secret, Step(clk.now()))
	name, err := m.Confirm(p.ID, code)
	if err != nil || name != "ops" {
		t.Fatalf("Confirm = %q, %v", name, err)
	}
	if !m.Enrolled("ops") {
		t.Fatal("not enrolled after Confirm")
	}
	e, ok := st.get("ops")
	if !ok || string(e.Secret) != string(p.Secret) || !e.EnrolledAt.Equal(clk.now()) {
		t.Fatalf("persisted %+v ok %v", e, ok)
	}
	if e.LastStep != Step(clk.now()) {
		t.Errorf("LastStep %d, want %d", e.LastStep, Step(clk.now()))
	}
	// The confirming code cannot then log in.
	if r := m.Check("ops", "h1", code); r.Outcome != Replay {
		t.Errorf("confirming code reused: %v", r.Outcome)
	}
	// The pending entry is gone.
	if _, err := m.Confirm(p.ID, code); !errors.Is(err, ErrPendingUnknown) {
		t.Errorf("second Confirm: %v", err)
	}
}

func TestConfirmWrongCodeKeepsPending(t *testing.T) {
	m, clk := newTestManager(t, newMemStore())
	p, err := m.Begin("ops", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Confirm(p.ID, wrongCode(p.Secret, clk.now())); !errors.Is(err, ErrBadCode) {
		t.Fatalf("wrong code: %v", err)
	}
	if _, err := m.Confirm(p.ID, "12ab56"); !errors.Is(err, ErrBadCode) {
		t.Fatalf("malformed code: %v", err)
	}
	if m.Enrolled("ops") {
		t.Fatal("enrolled after wrong code")
	}
	if _, err := m.Confirm(p.ID, " "+Code(p.Secret, Step(clk.now()))+"\n"); err != nil {
		t.Fatalf("right code after wrong one: %v", err)
	}
}

func TestPendingExpires(t *testing.T) {
	m, clk := newTestManager(t, newMemStore())
	p, err := m.Begin("ops", false)
	if err != nil {
		t.Fatal(err)
	}
	clk.advance(11 * time.Minute)
	if _, err := m.Confirm(p.ID, Code(p.Secret, Step(clk.now()))); !errors.Is(err, ErrPendingUnknown) {
		t.Fatalf("expired: %v", err)
	}
	if _, err := m.Confirm("nosuchid", "123456"); !errors.Is(err, ErrPendingUnknown) {
		t.Fatalf("unknown: %v", err)
	}
}

func TestPendingCapDropsOldest(t *testing.T) {
	m, clk := newTestManager(t, newMemStore())
	var ps []Pending
	for i := range maxPending + 1 {
		p, err := m.Begin(fmt.Sprintf("c%d", i), false)
		if err != nil {
			t.Fatal(err)
		}
		ps = append(ps, p)
		clk.advance(time.Second)
	}
	if _, err := m.Confirm(ps[0].ID, Code(ps[0].Secret, Step(clk.now()))); !errors.Is(err, ErrPendingUnknown) {
		t.Fatalf("oldest still pending: %v", err)
	}
	last := ps[maxPending]
	if _, err := m.Confirm(last.ID, Code(last.Secret, Step(clk.now()))); err != nil {
		t.Fatalf("newest: %v", err)
	}
}

func TestBeginRefusesEnrolledWithoutReplace(t *testing.T) {
	m, clk := newTestManager(t, newMemStore())
	old := enroll(t, m, clk, "ops")
	if _, err := m.Begin("ops", false); !errors.Is(err, ErrEnrolled) {
		t.Fatalf("Begin without replace: %v", err)
	}
	p, err := m.Begin("ops", true)
	if err != nil {
		t.Fatalf("Begin with replace: %v", err)
	}
	// The old enrollment works until the new one is confirmed.
	if r := m.Check("ops", "h1", Code(old, Step(clk.now()))); r.Outcome != OK {
		t.Fatalf("old secret before Confirm: %v", r.Outcome)
	}
	clk.advance(2 * StepSeconds * time.Second)
	if _, err := m.Confirm(p.ID, Code(p.Secret, Step(clk.now()))); err != nil {
		t.Fatalf("Confirm replace: %v", err)
	}
	clk.advance(2 * StepSeconds * time.Second)
	if r := m.Check("ops", "h1", Code(old, Step(clk.now()))); r.Outcome != Wrong {
		t.Errorf("old secret after replace: %v", r.Outcome)
	}
	if r := m.Check("ops", "h1", Code(p.Secret, Step(clk.now()))); r.Outcome != OK {
		t.Errorf("new secret after replace: %v", r.Outcome)
	}
}

func TestConfirmRefusesNameEnrolledMeanwhile(t *testing.T) {
	m, clk := newTestManager(t, newMemStore())
	p1, err := m.Begin("ops", false)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := m.Begin("ops", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Confirm(p1.ID, Code(p1.Secret, Step(clk.now()))); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Confirm(p2.ID, Code(p2.Secret, Step(clk.now()))); !errors.Is(err, ErrEnrolled) {
		t.Fatalf("second flow without replace: %v", err)
	}
}

func TestCheckReplayRefused(t *testing.T) {
	m, clk := newTestManager(t, newMemStore())
	secret := enroll(t, m, clk, "ops")
	cur := Step(clk.now())
	code := Code(secret, cur)
	if r := m.Check("ops", "h1", code); r.Outcome != OK {
		t.Fatalf("first use: %v", r.Outcome)
	}
	if r := m.Check("ops", "h1", code); r.Outcome != Replay {
		t.Fatalf("replay: %v", r.Outcome)
	}
	if r := m.Check("ops", "h1", Code(secret, cur-1)); r.Outcome != Replay {
		t.Fatalf("earlier step after later: %v", r.Outcome)
	}
	if r := m.Check("ops", "h1", wrongCode(secret, clk.now())); r.Outcome != Wrong {
		t.Fatalf("non-matching code after a login: %v", r.Outcome)
	}
}

func TestReplayCountsTowardLockout(t *testing.T) {
	m, clk := newTestManager(t, newMemStore())
	secret := enroll(t, m, clk, "ops")
	code := Code(secret, Step(clk.now()))
	if r := m.Check("ops", "h1", code); r.Outcome != OK {
		t.Fatalf("first use: %v", r.Outcome)
	}
	for i := 1; i < maxWrong; i++ {
		if r := m.Check("ops", "h1", code); r.Outcome != Replay || r.LockedNow {
			t.Fatalf("replay %d = %+v, want Replay without a lock", i, r)
		}
	}
	if r := m.Check("ops", "h1", code); r.Outcome != Replay || !r.LockedNow {
		t.Fatalf("replay %d = %+v, want Replay that locks", maxWrong, r)
	}
	if r := m.Check("ops", "h1", Code(secret, Step(clk.now())+1)); r.Outcome != Locked {
		t.Fatalf("after replay lock: %v, want Locked", r.Outcome)
	}
}

func TestReplayStateSurvivesReload(t *testing.T) {
	st := newMemStore()
	m, clk := newTestManager(t, st)
	secret := enroll(t, m, clk, "ops")
	code := Code(secret, Step(clk.now()))
	if r := m.Check("ops", "h1", code); r.Outcome != OK {
		t.Fatalf("first use: %v", r.Outcome)
	}
	m2, err := New(st, clk.now)
	if err != nil {
		t.Fatal(err)
	}
	if r := m2.Check("ops", "h1", code); r.Outcome != Replay {
		t.Fatalf("replay after reload: %v", r.Outcome)
	}
}

func TestCheckMissingCode(t *testing.T) {
	m, clk := newTestManager(t, newMemStore())
	secret := enroll(t, m, clk, "ops")
	for range 2 * maxWrong {
		for _, c := range []string{"", "  ", "\t\n"} {
			if r := m.Check("ops", "h1", c); r.Outcome != Missing || r.LockedNow {
				t.Fatalf("Check(%q) = %+v, want Missing", c, r)
			}
		}
	}
	if r := m.Check("ops", "h1", Code(secret, Step(clk.now()))); r.Outcome != OK {
		t.Fatalf("missing codes counted toward lockout: %v", r.Outcome)
	}
}

func TestCheckNotEnrolledIsOK(t *testing.T) {
	m, _ := newTestManager(t, newMemStore())
	if r := m.Check("nobody", "h1", ""); r.Outcome != OK {
		t.Fatalf("not enrolled: %v", r.Outcome)
	}
}

func TestCheckTrimsPastedCode(t *testing.T) {
	m, clk := newTestManager(t, newMemStore())
	secret := enroll(t, m, clk, "ops")
	c := Code(secret, Step(clk.now()))
	if r := m.Check("ops", "h1", "\t"+c[:3]+" "+c[3:]+"\r\n"); r.Outcome != OK {
		t.Fatalf("pasted code: %v", r.Outcome)
	}
}

func TestLockoutAfterFiveWrong(t *testing.T) {
	m, clk := newTestManager(t, newMemStore())
	secret := enroll(t, m, clk, "ops")
	bad := []string{"abc", "1234567", wrongCode(secret, clk.now()), wrongCode(secret, clk.now()), wrongCode(secret, clk.now())}
	for i, c := range bad {
		r := m.Check("ops", "h1", c)
		if r.Outcome != Wrong {
			t.Fatalf("wrong %d: %v", i+1, r.Outcome)
		}
		if r.LockedNow != (i == maxWrong-1) {
			t.Fatalf("wrong %d: LockedNow %v", i+1, r.LockedNow)
		}
	}
	if r := m.Check("ops", "h1", Code(secret, Step(clk.now()))); r.Outcome != Locked || r.LockedNow {
		t.Fatalf("right code while locked: %+v", r)
	}
	clk.advance(lockFor - time.Second)
	if r := m.Check("ops", "h1", Code(secret, Step(clk.now()))); r.Outcome != Locked {
		t.Fatalf("right code just before unlock: %v", r.Outcome)
	}
	clk.advance(time.Second)
	if r := m.Check("ops", "h1", Code(secret, Step(clk.now()))); r.Outcome != OK {
		t.Fatalf("right code after lock: %v", r.Outcome)
	}
}

func TestWrongCodesOutsideWindowDoNotLock(t *testing.T) {
	m, clk := newTestManager(t, newMemStore())
	secret := enroll(t, m, clk, "ops")
	for i := range 3 * maxWrong {
		r := m.Check("ops", "h1", wrongCode(secret, clk.now()))
		if r.Outcome != Wrong || r.LockedNow {
			t.Fatalf("wrong %d: %+v", i+1, r)
		}
		clk.advance(wrongWindow/(maxWrong-1) + time.Second)
	}
}

func TestLockoutScopedToCredential(t *testing.T) {
	m, clk := newTestManager(t, newMemStore())
	secret := enroll(t, m, clk, "ops")
	var last Result
	for range maxWrong {
		last = m.Check("ops", "hashA", wrongCode(secret, clk.now()))
	}
	if !last.LockedNow {
		t.Fatal("hashA not locked")
	}
	if r := m.Check("ops", "hashB", Code(secret, Step(clk.now()))); r.Outcome != OK {
		t.Fatalf("hashB locked by hashA: %v", r.Outcome)
	}
	if r := m.Check("ops", "hashA", "000000"); r.Outcome != Locked {
		t.Fatalf("hashA: %v", r.Outcome)
	}
}

func TestLockoutStatePruned(t *testing.T) {
	m, clk := newTestManager(t, newMemStore())
	secret := enroll(t, m, clk, "ops")
	for i := range 50 {
		m.Check("ops", fmt.Sprintf("h%d", i), wrongCode(secret, clk.now()))
	}
	clk.advance(lockFor + wrongWindow)
	m.Check("ops", "fresh", "")
	m.mu.Lock()
	n := len(m.fails)
	m.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d stale lockout entries kept", n)
	}
}

func TestCheckPersistFailureFailsClosed(t *testing.T) {
	st := newMemStore()
	m, clk := newTestManager(t, st)
	secret := enroll(t, m, clk, "ops")
	st.putErr = errors.New("disk full")
	code := Code(secret, Step(clk.now()))
	if r := m.Check("ops", "h1", code); r.Outcome != Failed {
		t.Fatalf("persist failure: %v", r.Outcome)
	}
	// The failed write did not advance the cached step.
	st.putErr = nil
	if r := m.Check("ops", "h1", code); r.Outcome != OK {
		t.Fatalf("same code after store recovered: %v", r.Outcome)
	}
}

func TestZeroResultIsNotOK(t *testing.T) {
	if (Result{}).Outcome == OK {
		t.Fatal("zero Result means OK")
	}
	if got := (Result{}).Outcome.String(); got != "failed" {
		t.Errorf("zero Outcome String = %q", got)
	}
	for o, want := range map[Outcome]string{OK: "ok", Missing: "missing", Wrong: "wrong", Locked: "locked", Failed: "failed", Replay: "replay"} {
		if o.String() != want {
			t.Errorf("%d String = %q, want %q", int(o), o.String(), want)
		}
	}
}

func TestLoadError(t *testing.T) {
	m, _ := newTestManager(t, newMemStore())
	if err := m.LoadError(); err != nil {
		t.Fatalf("healthy manager LoadError = %v", err)
	}
	st := newMemStore()
	cause := errors.New("bolt read failed")
	st.loadErr = cause
	m, err := New(st, time.Now)
	if got := m.LoadError(); got == nil || !errors.Is(got, cause) || got != err {
		t.Fatalf("LoadError = %v, New err = %v", got, err)
	}
}

func TestCheckConcurrentSameCodeOneWins(t *testing.T) {
	m, clk := newTestManager(t, newMemStore())
	secret := enroll(t, m, clk, "ops")
	code := Code(secret, Step(clk.now()))
	var wg sync.WaitGroup
	results := make([]Outcome, 20)
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = m.Check("ops", fmt.Sprintf("h%d", i), code).Outcome
		}()
	}
	wg.Wait()
	ok := 0
	for _, o := range results {
		switch o {
		case OK:
			ok++
		case Replay:
		default:
			t.Errorf("unexpected outcome %v", o)
		}
	}
	if ok != 1 {
		t.Fatalf("%d goroutines got OK, want 1", ok)
	}
}

func TestSecretNotInListedOrErrors(t *testing.T) {
	m, clk := newTestManager(t, newMemStore())
	secret := enroll(t, m, clk, "ops")
	var texts []string
	texts = append(texts, fmt.Sprintf("%+v %#v", m.List(), m.List()))
	_, err := m.Begin("ops", false)
	texts = append(texts, err.Error())
	p, err := m.Begin("ops", true)
	if err != nil {
		t.Fatal(err)
	}
	_, err = m.Confirm(p.ID, wrongCode(p.Secret, clk.now()))
	texts = append(texts, err.Error())
	_, err = m.Confirm("nosuchid", "123456")
	texts = append(texts, err.Error())
	all := strings.Join(texts, "\n")
	for _, s := range [][]byte{secret, p.Secret} {
		enc := EncodeSecret(s)
		for i := 0; i+8 <= len(enc); i++ {
			if strings.Contains(all, enc[i:i+8]) {
				t.Fatalf("secret fragment %d leaked", i)
			}
		}
		if strings.Contains(all, string(s)) || strings.Contains(all, hex.EncodeToString(s)) {
			t.Fatal("raw secret leaked")
		}
	}
}

func TestListSortedByName(t *testing.T) {
	m, clk := newTestManager(t, newMemStore())
	enroll(t, m, clk, "zed")
	t0 := clk.now()
	enroll(t, m, clk, "alpha")
	got := m.List()
	if len(got) != 2 || got[0].Name != "alpha" || got[1].Name != "zed" {
		t.Fatalf("List = %+v", got)
	}
	if !got[0].EnrolledAt.Equal(t0) {
		t.Errorf("alpha EnrolledAt %v, want %v", got[0].EnrolledAt, t0)
	}
}

func TestListMarksUnusable(t *testing.T) {
	st := newMemStore()
	st.m["broken"] = Enrollment{}
	m, clk := newTestManager(t, st)
	enroll(t, m, clk, "ops")
	got := m.List()
	if len(got) != 2 || got[0].Name != "broken" || !got[0].Unusable || got[1].Name != "ops" || got[1].Unusable {
		t.Fatalf("List = %+v", got)
	}
}

func TestRemoveDeletes(t *testing.T) {
	st := newMemStore()
	m, clk := newTestManager(t, st)
	enroll(t, m, clk, "ops")
	ok, err := m.Remove("ops")
	if err != nil || !ok {
		t.Fatalf("Remove = %v, %v", ok, err)
	}
	if m.Enrolled("ops") {
		t.Fatal("still enrolled")
	}
	if _, ok := st.get("ops"); ok {
		t.Fatal("still persisted")
	}
	if ok, err := m.Remove("ops"); err != nil || ok {
		t.Fatalf("second Remove = %v, %v", ok, err)
	}
}

func TestNewLoadErrorFailsClosed(t *testing.T) {
	st := newMemStore()
	st.loadErr = errors.New("bolt read failed")
	clk := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	m, err := New(st, clk.now)
	if err == nil {
		t.Fatal("load error not returned")
	}
	if m == nil {
		t.Fatal("nil manager on load error")
	}
	if !m.Enrolled("anyone") {
		t.Error("fail-closed manager reports not enrolled")
	}
	for _, c := range []string{"", "123456"} {
		if r := m.Check("anyone", "h1", c); r.Outcome != Failed || r.LockedNow {
			t.Errorf("Check(%q) = %+v, want Failed", c, r)
		}
	}
	if l := m.List(); len(l) != 0 {
		t.Errorf("List = %+v", l)
	}
	if _, err := m.Begin("anyone", true); err == nil {
		t.Error("Begin allowed on a fail-closed manager")
	}
}

func TestEmptySecretEnrollmentFailsClosed(t *testing.T) {
	st := newMemStore()
	st.m["broken"] = Enrollment{}
	m, clk := newTestManager(t, st)
	if !m.Enrolled("broken") {
		t.Fatal("undecodable enrollment not enrolled")
	}
	// An HMAC with an empty key is public, so its codes must never pass.
	for range 2 * maxWrong {
		for _, c := range []string{"", Code(nil, Step(clk.now())), "000000"} {
			if r := m.Check("broken", "h1", c); r.Outcome != Failed || r.LockedNow {
				t.Fatalf("Check(%q) = %+v, want Failed", c, r)
			}
		}
	}
	m.mu.Lock()
	n := len(m.fails)
	m.mu.Unlock()
	if n != 0 {
		t.Fatalf("empty-secret checks counted toward lockout: %d entries", n)
	}
}

func TestRemoveCancelsPendingReplacement(t *testing.T) {
	m, clk := newTestManager(t, newMemStore())
	enroll(t, m, clk, "ops")
	p, err := m.Begin("ops", true)
	if err != nil {
		t.Fatal(err)
	}
	if removed, err := m.Remove("ops"); err != nil || !removed {
		t.Fatalf("remove: %v, %v", removed, err)
	}
	if _, err := m.Confirm(p.ID, Code(p.Secret, Step(clk.now()))); !errors.Is(err, ErrPendingUnknown) {
		t.Fatalf("confirmation after removal: %v", err)
	}
}

func TestTruncatedEnrollmentFailsClosed(t *testing.T) {
	st := newMemStore()
	key, err := NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	st.m["broken"] = Enrollment{Secret: key[:1], EnrolledAt: time.Now(), LastStep: 7}
	m, clk := newTestManager(t, st)
	if !m.List()[0].Unusable {
		t.Error("truncated secret reported as usable")
	}
	if r := m.Check("broken", "credential", Code(key[:1], Step(clk.now()))); r.Outcome != Failed {
		t.Errorf("truncated secret: %v", r.Outcome)
	}
}

func TestReplaceCannotConfirmAnOlderPendingReplacement(t *testing.T) {
	m, clk := newTestManager(t, newMemStore())
	enroll(t, m, clk, "ops")
	old, err := m.Begin("ops", true)
	if err != nil {
		t.Fatal(err)
	}
	next, err := m.Begin("ops", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.Confirm(next.ID, Code(next.Secret, Step(clk.now()))); err != nil {
		t.Fatal(err)
	}
	if _, err = m.Confirm(old.ID, Code(old.Secret, Step(clk.now()))); !errors.Is(err, ErrPendingUnknown) {
		t.Fatalf("older replacement confirmation: %v", err)
	}
}
