package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/pidginhost/csm/internal/control"
	csmlog "github.com/pidginhost/csm/internal/log"
	"github.com/pidginhost/csm/internal/store"
	"github.com/pidginhost/csm/internal/webmfa"
	"github.com/pidginhost/csm/internal/webui"
)

var (
	errNoStateDB       = errors.New("state database not open")
	errNoMFA           = errors.New("MFA is not available")
	errAlreadyEnrolled = errors.New("already enrolled; enroll again with --replace to change device")
)

// noStateDB stands in for a missing state db so the manager fails closed.
type noStateDB struct{}

func (noStateDB) LoadWebUIMFA() (map[string]webmfa.Enrollment, error) { return nil, errNoStateDB }
func (noStateDB) PutWebUIMFA(string, webmfa.Enrollment) error         { return errNoStateDB }
func (noStateDB) DeleteWebUIMFA(string) (bool, error)                 { return false, errNoStateDB }

// initWebMFA loads the Web UI MFA enrollments. A load failure never stops
// the daemon: the manager fails closed and every admin login is refused.
func (d *Daemon) initWebMFA() {
	var st webmfa.Store = noStateDB{}
	if db := store.Global(); db != nil {
		st = db
	}
	m, err := webmfa.New(st, time.Now)
	if err != nil {
		csmlog.Error("web UI MFA enrollments unreadable; admin logins refused until fixed", "err", err)
	}
	d.webMFA = m
}

// mfa returns the MFA manager, which a daemon that never ran has not built.
func (c *ControlListener) mfa() (*webmfa.Manager, error) {
	if c.d.webMFA == nil {
		return nil, errNoMFA
	}
	return c.d.webMFA, nil
}

// revokeMFASessions logs out name's browser sessions after its enrollment
// changed and audits the change. With no Web UI server running there are
// no sessions to revoke: session.New clears them when the UI next starts.
func (d *Daemon) revokeMFASessions(name, action string) (int, error) {
	if srv := d.mfaWebServer.Load(); srv != nil {
		return srv.RevokeCredentialSessions(name, action)
	}
	return 0, webui.AppendCLIAudit(d.currentCfg().StatePath, action, name)
}

func (c *ControlListener) handleWebUIMFABegin(argsRaw json.RawMessage) (any, error) {
	m, err := c.mfa()
	if err != nil {
		return nil, err
	}
	var args control.WebUIMFABeginArgs
	if len(argsRaw) > 0 {
		if err = json.Unmarshal(argsRaw, &args); err != nil {
			return nil, fmt.Errorf("parsing args: %w", err)
		}
	}
	cfg := c.d.currentCfg()
	found := false
	for _, tok := range cfg.WebUI.Tokens {
		if tok.Name != args.Name {
			continue
		}
		if tok.Scope != "admin" {
			return nil, fmt.Errorf("webui token %q has scope %q; only admin tokens can enroll", tok.Name, tok.Scope)
		}
		found = true
	}
	if !found {
		return nil, fmt.Errorf("no webui token named %q", args.Name)
	}
	p, err := m.Begin(args.Name, args.Replace)
	if errors.Is(err, webmfa.ErrEnrolled) {
		return nil, errAlreadyEnrolled
	}
	if err != nil {
		return nil, err
	}
	return control.WebUIMFABeginResult{
		ID:     p.ID,
		Secret: webmfa.EncodeSecret(p.Secret),
		URI:    webmfa.URI(p.Secret, args.Name+"@"+cfg.Hostname),
	}, nil
}

func (c *ControlListener) handleWebUIMFAConfirm(argsRaw json.RawMessage) (any, error) {
	m, err := c.mfa()
	if err != nil {
		return nil, err
	}
	var args control.WebUIMFAConfirmArgs
	if len(argsRaw) > 0 {
		if err = json.Unmarshal(argsRaw, &args); err != nil {
			return nil, fmt.Errorf("parsing args: %w", err)
		}
	}
	name, err := m.Confirm(args.ID, args.Code)
	switch {
	case errors.Is(err, webmfa.ErrPendingUnknown):
		return nil, errors.New("enrollment expired or unknown; run csm webui mfa enroll again")
	case errors.Is(err, webmfa.ErrBadCode):
		return nil, errors.New("code did not match; check the device clock and enter the current code")
	case errors.Is(err, webmfa.ErrEnrolled):
		// Another enrollment for the same token was confirmed first.
		return nil, errAlreadyEnrolled
	case err != nil:
		return nil, err
	}
	n, err := c.d.revokeMFASessions(name, "mfa_enroll")
	if err != nil {
		return nil, fmt.Errorf("enrolled %q, but logging out its browser sessions failed: %w", name, err)
	}
	return control.WebUIMFAConfirmResult{Name: name, SessionsRevoked: n}, nil
}

func (c *ControlListener) handleWebUIMFARemove(argsRaw json.RawMessage) (any, error) {
	m, err := c.mfa()
	if err != nil {
		return nil, err
	}
	var args control.WebUIMFARemoveArgs
	if len(argsRaw) > 0 {
		if err = json.Unmarshal(argsRaw, &args); err != nil {
			return nil, fmt.Errorf("parsing args: %w", err)
		}
	}
	if args.Name == "" {
		return nil, errors.New("token name required")
	}
	removed, err := m.Remove(args.Name)
	if err != nil || !removed {
		return control.WebUIMFARemoveResult{}, err
	}
	n, err := c.d.revokeMFASessions(args.Name, "mfa_remove")
	if err != nil {
		return nil, fmt.Errorf("removed %q, but logging out its browser sessions failed: %w", args.Name, err)
	}
	return control.WebUIMFARemoveResult{Removed: true, SessionsRevoked: n}, nil
}

func (c *ControlListener) handleWebUIMFAList(json.RawMessage) (any, error) {
	m, err := c.mfa()
	if err != nil {
		return nil, err
	}
	res := control.WebUIMFAListResult{Enrolled: []control.WebUIMFAListed{}}
	for _, e := range m.List() {
		res.Enrolled = append(res.Enrolled, control.WebUIMFAListed{Name: e.Name, EnrolledAt: e.EnrolledAt})
	}
	if err := m.LoadError(); err != nil {
		res.LoadError = err.Error()
	}
	return res, nil
}
