package webmfa

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	pendingTTL  = 10 * time.Minute
	maxPending  = 8
	maxWrong    = 5
	wrongWindow = 15 * time.Minute
	lockFor     = 15 * time.Minute
)

var (
	ErrEnrolled       = errors.New("webmfa: credential already enrolled")
	ErrPendingUnknown = errors.New("webmfa: unknown or expired enrollment")
	ErrBadCode        = errors.New("webmfa: wrong code")
)

// Store persists enrollments. *store.DB satisfies it.
type Store interface {
	LoadWebUIMFA() (map[string]Enrollment, error)
	PutWebUIMFA(string, Enrollment) error
	DeleteWebUIMFA(string) (bool, error)
}

// Outcome is the result of a second-factor check. The zero value is Failed,
// so a Result nobody filled in never lets a login through.
type Outcome int

const (
	Failed Outcome = iota
	OK
	Missing
	Wrong
	Locked
	// Replay is a code for a step already used. It counts toward the lock
	// like Wrong, but the caller knows the code was genuine.
	Replay
)

func (o Outcome) String() string {
	switch o {
	case OK:
		return "ok"
	case Missing:
		return "missing"
	case Wrong:
		return "wrong"
	case Locked:
		return "locked"
	case Replay:
		return "replay"
	case Failed:
		return "failed"
	}
	return fmt.Sprintf("outcome(%d)", int(o))
}

// Result is what Check returns. LockedNow is set on the wrong code that
// started a lock.
type Result struct {
	Outcome   Outcome
	LockedNow bool
}

// Listed is one enrollment without its secret. Unusable marks a stored
// enrollment that cannot verify a code.
type Listed struct {
	Name       string
	EnrolledAt time.Time
	Unusable   bool
}

// Pending is an enrollment waiting for its first code.
type Pending struct {
	ID     string
	Secret []byte
}

type pendingEntry struct {
	name     string
	secret   []byte
	replace  bool
	revision uint64
	created  time.Time
}

type failKey struct{ name, credential string }

type failures struct {
	wrong       []time.Time // inside wrongWindow, oldest first
	lockedUntil time.Time
}

// expire drops wrong codes older than the window and reports whether
// nothing is left to remember.
func (f *failures) expire(now time.Time) bool {
	i := 0
	for i < len(f.wrong) && now.Sub(f.wrong[i]) >= wrongWindow {
		i++
	}
	f.wrong = f.wrong[i:]
	return len(f.wrong) == 0 && !now.Before(f.lockedUntil)
}

// Manager owns enrollments, pending enrollments and the in-memory lockout.
// One mutex covers the code check, the step compare, the persist and the
// cache update, so a code is accepted at most once.
type Manager struct {
	mu       sync.Mutex
	st       Store
	now      func() time.Time
	loadErr  error
	enr      map[string]Enrollment
	revision map[string]uint64 // session.New clears all sessions at daemon startup
	pending  map[string]pendingEntry
	fails    map[failKey]*failures
}

// New loads every enrollment. On a load error it returns the error and a
// manager that fails closed: every name is enrolled and every check fails.
func New(st Store, now func() time.Time) (*Manager, error) {
	m := &Manager{
		st:       st,
		now:      now,
		enr:      map[string]Enrollment{},
		revision: map[string]uint64{},
		pending:  map[string]pendingEntry{},
		fails:    map[failKey]*failures{},
	}
	enr, err := st.LoadWebUIMFA()
	if err != nil {
		m.loadErr = fmt.Errorf("webmfa: load enrollments: %w", err)
		return m, m.loadErr
	}
	for k, v := range enr {
		m.enr[k] = v
		m.revision[k] = 1
	}
	return m, nil
}

// LoadError returns the error New failed to load with, or nil. A manager
// with a load error fails closed.
func (m *Manager) LoadError() error {
	return m.loadErr
}

// Enrolled reports whether name has a confirmed enrollment.
func (m *Manager) Enrolled(name string) bool {
	enrolled, _ := m.State(name)
	return enrolled
}

// State returns the policy and its revision together. Each confirmed change
// invalidates sessions, even when replacing one enrollment with another.
func (m *Manager) State(name string) (enrolled bool, revision uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.enr[name]
	return ok || m.loadErr != nil, m.revision[name]
}

// List returns every enrollment sorted by name.
func (m *Manager) List() []Listed {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Listed, 0, len(m.enr))
	for name, e := range m.enr {
		out = append(out, Listed{Name: name, EnrolledAt: e.EnrolledAt, Unusable: len(e.Secret) != secretBytes})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Begin starts an enrollment. With replace, an existing enrollment stays
// active until Confirm succeeds.
func (m *Manager) Begin(name string, replace bool) (Pending, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loadErr != nil {
		return Pending{}, m.loadErr
	}
	if _, ok := m.enr[name]; ok && !replace {
		return Pending{}, ErrEnrolled
	}
	secret, err := NewSecret()
	if err != nil {
		return Pending{}, fmt.Errorf("webmfa: new secret: %w", err)
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return Pending{}, fmt.Errorf("webmfa: pending id: %w", err)
	}
	now := m.now()
	m.prunePending(now)
	for len(m.pending) >= maxPending {
		m.dropOldestPending()
	}
	p := Pending{ID: hex.EncodeToString(id[:]), Secret: secret}
	m.pending[p.ID] = pendingEntry{name: name, secret: bytes.Clone(secret), replace: replace, revision: m.revision[name], created: now}
	return p, nil
}

// Confirm activates a pending enrollment when code is right. The confirming
// code's step becomes LastStep, so that code cannot then log in.
func (m *Manager) Confirm(id, code string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	m.prunePending(now)
	p, ok := m.pending[id]
	if !ok {
		return "", ErrPendingUnknown
	}
	step, ok := MatchStep(p.secret, strings.TrimSpace(code), now)
	if !ok {
		return "", ErrBadCode
	}
	if _, enrolled := m.enr[p.name]; enrolled && !p.replace {
		delete(m.pending, id)
		return "", ErrEnrolled
	}
	if p.revision != m.revision[p.name] {
		delete(m.pending, id)
		return "", ErrPendingUnknown
	}
	e := Enrollment{Secret: p.secret, EnrolledAt: now, LastStep: step}
	if err := m.st.PutWebUIMFA(p.name, e); err != nil {
		return "", fmt.Errorf("webmfa: save enrollment: %w", err)
	}
	delete(m.pending, id)
	m.enr[p.name] = e
	m.revision[p.name]++
	return p.name, nil
}

// Remove deletes name's enrollment.
func (m *Manager) Remove(name string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ok, err := m.st.DeleteWebUIMFA(name)
	if err != nil {
		return false, fmt.Errorf("webmfa: delete enrollment: %w", err)
	}
	for id, p := range m.pending {
		if p.name == name {
			delete(m.pending, id)
		}
	}
	if ok {
		delete(m.enr, name)
		m.revision[name]++
	}
	return ok, nil
}

// Check verifies code for name. credential scopes the lockout and is the
// session hash of the token in use. A name that is not enrolled gives OK;
// the caller decides policy with Enrolled.
func (m *Manager) Check(name, credential, code string) Result {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	for k, f := range m.fails {
		if f.expire(now) {
			delete(m.fails, k)
		}
	}
	if m.loadErr != nil {
		return Result{Outcome: Failed}
	}
	e, ok := m.enr[name]
	if !ok {
		return Result{Outcome: OK}
	}
	if len(e.Secret) != secretBytes {
		return Result{Outcome: Failed}
	}
	key := failKey{name, credential}
	if f := m.fails[key]; f != nil && now.Before(f.lockedUntil) {
		return Result{Outcome: Locked}
	}
	code = strings.TrimSpace(code)
	if code == "" {
		return Result{Outcome: Missing}
	}
	step, ok := MatchStep(e.Secret, code, now)
	if !ok {
		return m.wrong(key, now, Wrong)
	}
	if step <= e.LastStep {
		return m.wrong(key, now, Replay)
	}
	e.LastStep = step
	if err := m.st.PutWebUIMFA(name, e); err != nil {
		return Result{Outcome: Failed}
	}
	m.enr[name] = e
	return Result{Outcome: OK}
}

func (m *Manager) wrong(key failKey, now time.Time, o Outcome) Result {
	f := m.fails[key]
	if f == nil {
		f = &failures{}
		m.fails[key] = f
	}
	f.wrong = append(f.wrong, now)
	if len(f.wrong) < maxWrong {
		return Result{Outcome: o}
	}
	f.wrong = nil
	f.lockedUntil = now.Add(lockFor)
	return Result{Outcome: o, LockedNow: true}
}

func (m *Manager) prunePending(now time.Time) {
	for id, p := range m.pending {
		if now.Sub(p.created) >= pendingTTL {
			delete(m.pending, id)
		}
	}
}

func (m *Manager) dropOldestPending() {
	var oldest string
	var at time.Time
	for id, p := range m.pending {
		if oldest == "" || p.created.Before(at) {
			oldest, at = id, p.created
		}
	}
	delete(m.pending, oldest)
}
