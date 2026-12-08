package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/control"
)

const (
	testMFASecret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	testMFAURI    = "otpauth://totp/CSM:ops@server.example.com?algorithm=SHA1&digits=6&issuer=CSM&period=30&secret=" + testMFASecret
)

type mfaCall struct {
	cmd  string
	args any
}

// fakeMFASend answers like sendControl: a daemon error arrives as
// "daemon: <text>". confirmErrs is consumed one entry per confirm call;
// an empty entry means the code was accepted.
type fakeMFASend struct {
	calls       []mfaCall
	beginErr    string
	confirmErrs []string
	list        control.WebUIMFAListResult
	remove      control.WebUIMFARemoveResult
}

func (f *fakeMFASend) send(cmd string, args any) (json.RawMessage, error) {
	f.calls = append(f.calls, mfaCall{cmd, args})
	var res any
	switch cmd {
	case control.CmdWebUIMFABegin:
		if f.beginErr != "" {
			return nil, fmt.Errorf("daemon: %s", f.beginErr)
		}
		res = control.WebUIMFABeginResult{ID: "pending-1", Secret: testMFASecret, URI: testMFAURI}
	case control.CmdWebUIMFAConfirm:
		if len(f.confirmErrs) > 0 {
			e := f.confirmErrs[0]
			f.confirmErrs = f.confirmErrs[1:]
			if e != "" {
				return nil, fmt.Errorf("daemon: %s", e)
			}
		}
		res = control.WebUIMFAConfirmResult{Name: "ops", SessionsRevoked: 2}
	case control.CmdWebUIMFAList:
		res = f.list
	case control.CmdWebUIMFARemove:
		res = f.remove
	default:
		return nil, fmt.Errorf("daemon: unknown command %q", cmd)
	}
	b, err := json.Marshal(res)
	return b, err
}

func (f *fakeMFASend) confirms() []control.WebUIMFAConfirmArgs {
	var out []control.WebUIMFAConfirmArgs
	for _, c := range f.calls {
		if c.cmd == control.CmdWebUIMFAConfirm {
			out = append(out, c.args.(control.WebUIMFAConfirmArgs))
		}
	}
	return out
}

func TestEnrollPrintsSecretOnceAndConfirms(t *testing.T) {
	f := &fakeMFASend{}
	var out bytes.Buffer
	code := runWebUIMFA([]string{"enroll", "ops", "--replace"}, strings.NewReader("123 456\n"), &out, f.send)
	got := out.String()
	if code != 0 {
		t.Fatalf("exit %d, want 0; output:\n%s", code, got)
	}
	if len(f.calls) == 0 || f.calls[0].cmd != control.CmdWebUIMFABegin {
		t.Fatalf("first call = %+v, want begin", f.calls)
	}
	if a := f.calls[0].args.(control.WebUIMFABeginArgs); a.Name != "ops" || !a.Replace {
		t.Errorf("begin args = %+v, want ops with replace", a)
	}
	grouped := "JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP"
	if n := strings.Count(got, grouped); n != 1 {
		t.Errorf("grouped secret printed %d times, want 1:\n%s", n, got)
	}
	// The URI carries the secret, so the bare secret appears only there.
	if n := strings.Count(got, testMFASecret); n != 1 {
		t.Errorf("bare secret printed %d times, want 1 (inside the URI):\n%s", n, got)
	}
	if n := strings.Count(got, testMFAURI); n != 1 {
		t.Errorf("URI printed %d times, want 1:\n%s", n, got)
	}
	if !strings.Contains(got, "qrencode -t ansiutf8") {
		t.Errorf("missing qrencode hint:\n%s", got)
	}
	if n := strings.Count(got, "Code from the app:"); n != 1 {
		t.Errorf("prompted %d times, want 1:\n%s", n, got)
	}
	if strings.Contains(got, "123") {
		t.Errorf("typed code echoed:\n%s", got)
	}
	cs := f.confirms()
	if len(cs) != 1 || cs[0].ID != "pending-1" || cs[0].Code != "123456" {
		t.Fatalf("confirm calls = %+v, want one for pending-1 with 123456", cs)
	}
	if !strings.Contains(got, `"ops"`) || !strings.Contains(got, "2 browser session") {
		t.Errorf("missing enrolled name or revoked count:\n%s", got)
	}
}

func TestEnrollRetriesThenFails(t *testing.T) {
	t.Run("three wrong codes", func(t *testing.T) {
		f := &fakeMFASend{confirmErrs: []string{control.WebUIMFAErrBadCode, control.WebUIMFAErrBadCode, control.WebUIMFAErrBadCode, ""}}
		var out bytes.Buffer
		code := runWebUIMFA([]string{"enroll", "ops"}, strings.NewReader("111111\n222222\n333333\n444444\n"), &out, f.send)
		got := out.String()
		if code == 0 {
			t.Fatalf("exit 0 after three wrong codes:\n%s", got)
		}
		if n := len(f.confirms()); n != 3 {
			t.Errorf("confirm called %d times, want 3", n)
		}
		if n := strings.Count(got, "Code from the app:"); n != 3 {
			t.Errorf("prompted %d times, want 3:\n%s", n, got)
		}
		if n := strings.Count(got, control.WebUIMFAErrBadCode); n != 3 {
			t.Errorf("bad-code message shown %d times, want 3:\n%s", n, got)
		}
		if !strings.Contains(got, "expire") {
			t.Errorf("final message does not say the pending enrollment expires:\n%s", got)
		}
	})
	t.Run("wrong then right", func(t *testing.T) {
		f := &fakeMFASend{confirmErrs: []string{control.WebUIMFAErrBadCode, ""}}
		var out bytes.Buffer
		if code := runWebUIMFA([]string{"enroll", "ops"}, strings.NewReader("111111\n222222\n"), &out, f.send); code != 0 {
			t.Fatalf("exit %d, want 0:\n%s", code, out.String())
		}
		if cs := f.confirms(); len(cs) != 2 || cs[1].Code != "222222" {
			t.Errorf("confirm calls = %+v, want second with 222222", cs)
		}
	})
	t.Run("expired stops at once", func(t *testing.T) {
		f := &fakeMFASend{confirmErrs: []string{control.WebUIMFAErrExpired, ""}}
		var out bytes.Buffer
		code := runWebUIMFA([]string{"enroll", "ops"}, strings.NewReader("111111\n222222\n"), &out, f.send)
		if code == 0 {
			t.Fatalf("exit 0 after an expired enrollment:\n%s", out.String())
		}
		if n := len(f.confirms()); n != 1 {
			t.Errorf("confirm called %d times, want 1", n)
		}
		if !strings.Contains(out.String(), control.WebUIMFAErrExpired) {
			t.Errorf("expired message not shown:\n%s", out.String())
		}
	})
	t.Run("other error stops at once", func(t *testing.T) {
		f := &fakeMFASend{confirmErrs: []string{control.WebUIMFAErrAlreadyEnrolled, ""}}
		var out bytes.Buffer
		if code := runWebUIMFA([]string{"enroll", "ops"}, strings.NewReader("111111\n222222\n"), &out, f.send); code == 0 {
			t.Fatalf("exit 0 after a confirm error:\n%s", out.String())
		}
		if n := len(f.confirms()); n != 1 {
			t.Errorf("confirm called %d times, want 1", n)
		}
	})
	t.Run("end of input", func(t *testing.T) {
		f := &fakeMFASend{}
		var out bytes.Buffer
		code := runWebUIMFA([]string{"enroll", "ops"}, strings.NewReader(""), &out, f.send)
		if code == 0 {
			t.Fatalf("exit 0 with no code entered:\n%s", out.String())
		}
		if n := len(f.confirms()); n != 0 {
			t.Errorf("confirm called %d times with no input, want 0", n)
		}
		if !strings.Contains(out.String(), "no code entered") {
			t.Errorf("missing end-of-input message:\n%s", out.String())
		}
	})
	t.Run("begin refused", func(t *testing.T) {
		f := &fakeMFASend{beginErr: control.WebUIMFAErrAlreadyEnrolled}
		var out bytes.Buffer
		code := runWebUIMFA([]string{"enroll", "ops"}, strings.NewReader("111111\n"), &out, f.send)
		if code == 0 {
			t.Fatalf("exit 0 after begin failed:\n%s", out.String())
		}
		if !strings.Contains(out.String(), "--replace") {
			t.Errorf("begin error not shown:\n%s", out.String())
		}
		if strings.Contains(out.String(), "Code from the app:") {
			t.Errorf("prompted for a code after begin failed:\n%s", out.String())
		}
	})
}

func TestListOutput(t *testing.T) {
	at := time.Date(2026, 12, 1, 9, 30, 0, 0, time.UTC)
	f := &fakeMFASend{list: control.WebUIMFAListResult{
		Enrolled: []control.WebUIMFAListed{{Name: "ops", EnrolledAt: at}, {Name: "backup-admin", EnrolledAt: at.Add(time.Hour)}},
	}}
	var out bytes.Buffer
	if code := runWebUIMFA([]string{"list"}, strings.NewReader(""), &out, f.send); code != 0 {
		t.Fatalf("exit %d, want 0:\n%s", code, out.String())
	}
	got := out.String()
	for _, want := range []string{"NAME", "ENROLLED", "ops", "2026-12-01T09:30:00Z", "backup-admin", "2026-12-01T10:30:00Z", "require_mfa: off"} {
		if !strings.Contains(got, want) {
			t.Errorf("list output missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "could not be loaded") {
		t.Errorf("load warning without a load error:\n%s", got)
	}

	f = &fakeMFASend{list: control.WebUIMFAListResult{RequireMFA: true, LoadError: "bolt read failed"}}
	out.Reset()
	if code := runWebUIMFA([]string{"list"}, strings.NewReader(""), &out, f.send); code != 0 {
		t.Fatalf("exit %d, want 0:\n%s", code, out.String())
	}
	got = out.String()
	for _, want := range []string{"require_mfa: on", "MFA state could not be loaded", "bolt read failed", "admin logins are refused until it is fixed"} {
		if !strings.Contains(got, want) {
			t.Errorf("list output missing %q:\n%s", want, got)
		}
	}
}

func TestRemoveOutput(t *testing.T) {
	f := &fakeMFASend{remove: control.WebUIMFARemoveResult{Removed: true, SessionsRevoked: 3}}
	var out bytes.Buffer
	if code := runWebUIMFA([]string{"remove", "ops"}, strings.NewReader(""), &out, f.send); code != 0 {
		t.Fatalf("exit %d, want 0:\n%s", code, out.String())
	}
	if len(f.calls) != 1 || f.calls[0].args.(control.WebUIMFARemoveArgs).Name != "ops" {
		t.Fatalf("calls = %+v, want one remove for ops", f.calls)
	}
	if got := out.String(); !strings.Contains(got, `Removed MFA for "ops"`) || !strings.Contains(got, "3 browser session") {
		t.Errorf("remove output = %q", got)
	}

	f = &fakeMFASend{}
	out.Reset()
	if code := runWebUIMFA([]string{"remove", "ops"}, strings.NewReader(""), &out, f.send); code != 0 {
		t.Fatalf("exit %d, want 0:\n%s", code, out.String())
	}
	if got := out.String(); !strings.Contains(got, `"ops" has no MFA enrollment`) {
		t.Errorf("remove output = %q", got)
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"frob"},
		{"enroll"},
		{"enroll", "ops", "extra"},
		{"enroll", "ops", "--force"},
		{"list", "extra"},
		{"remove"},
		{"remove", "ops", "extra"},
	} {
		f := &fakeMFASend{}
		var out bytes.Buffer
		if code := runWebUIMFA(args, strings.NewReader(""), &out, f.send); code != 2 {
			t.Errorf("args %q: exit %d, want 2", args, code)
		}
		if !strings.Contains(out.String(), "csm webui mfa enroll <name> [--replace]") {
			t.Errorf("args %q: usage not printed:\n%s", args, out.String())
		}
		if len(f.calls) != 0 {
			t.Errorf("args %q: sent %+v, want nothing", args, f.calls)
		}
	}
}
