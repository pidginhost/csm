package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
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
	var out, errOut bytes.Buffer
	code := runWebUIMFA([]string{"enroll", "ops", "--replace"}, strings.NewReader("123 456\n"), &out, &errOut, f.send)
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
	// Pasting on stdin keeps the secret out of shell history and argv.
	if !strings.Contains(got, "run qrencode -t ansiutf8, paste the URI and press Ctrl-D") || strings.Contains(got, "pass it to") {
		t.Errorf("qrencode hint must say to paste the URI, never pass it as an argument:\n%s", got)
	}
	if n := strings.Count(got, "Code from the app:"); n != 1 {
		t.Errorf("prompted %d times, want 1:\n%s", n, got)
	}
	if strings.Contains(got+errOut.String(), "123") {
		t.Errorf("typed code echoed:\n%s", got)
	}
	if errOut.Len() != 0 {
		t.Errorf("stderr = %q, want empty", errOut.String())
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
		var out, errOut bytes.Buffer
		code := runWebUIMFA([]string{"enroll", "ops"}, strings.NewReader("111111\n222222\n333333\n444444\n"), &out, &errOut, f.send)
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
		if n := strings.Count(errOut.String(), control.WebUIMFAErrBadCode); n != 3 {
			t.Errorf("bad-code message on stderr %d times, want 3:\n%s", n, errOut.String())
		}
		if !strings.Contains(errOut.String(), "expire") {
			t.Errorf("final message does not say the pending enrollment expires:\n%s", errOut.String())
		}
	})
	t.Run("wrong then right", func(t *testing.T) {
		f := &fakeMFASend{confirmErrs: []string{control.WebUIMFAErrBadCode, ""}}
		var out, errOut bytes.Buffer
		if code := runWebUIMFA([]string{"enroll", "ops"}, strings.NewReader("111111\n222222\n"), &out, &errOut, f.send); code != 0 {
			t.Fatalf("exit %d, want 0:\n%s", code, out.String())
		}
		if cs := f.confirms(); len(cs) != 2 || cs[1].Code != "222222" {
			t.Errorf("confirm calls = %+v, want second with 222222", cs)
		}
	})
	t.Run("expired stops at once", func(t *testing.T) {
		f := &fakeMFASend{confirmErrs: []string{control.WebUIMFAErrExpired, ""}}
		var out, errOut bytes.Buffer
		code := runWebUIMFA([]string{"enroll", "ops"}, strings.NewReader("111111\n222222\n"), &out, &errOut, f.send)
		if code == 0 {
			t.Fatalf("exit 0 after an expired enrollment:\n%s", out.String())
		}
		if n := len(f.confirms()); n != 1 {
			t.Errorf("confirm called %d times, want 1", n)
		}
		if !strings.Contains(errOut.String(), control.WebUIMFAErrExpired) {
			t.Errorf("expired message not on stderr:\n%s", errOut.String())
		}
	})
	t.Run("other error stops at once", func(t *testing.T) {
		f := &fakeMFASend{confirmErrs: []string{control.WebUIMFAErrAlreadyEnrolled, ""}}
		var out, errOut bytes.Buffer
		if code := runWebUIMFA([]string{"enroll", "ops"}, strings.NewReader("111111\n222222\n"), &out, &errOut, f.send); code == 0 {
			t.Fatalf("exit 0 after a confirm error:\n%s", out.String())
		}
		if n := len(f.confirms()); n != 1 {
			t.Errorf("confirm called %d times, want 1", n)
		}
	})
	t.Run("end of input", func(t *testing.T) {
		f := &fakeMFASend{}
		var out, errOut bytes.Buffer
		code := runWebUIMFA([]string{"enroll", "ops"}, strings.NewReader(""), &out, &errOut, f.send)
		if code == 0 {
			t.Fatalf("exit 0 with no code entered:\n%s", out.String())
		}
		if n := len(f.confirms()); n != 0 {
			t.Errorf("confirm called %d times with no input, want 0", n)
		}
		if !strings.Contains(errOut.String(), "no code entered") {
			t.Errorf("missing end-of-input message on stderr:\n%s", errOut.String())
		}
	})
	t.Run("begin refused", func(t *testing.T) {
		f := &fakeMFASend{beginErr: control.WebUIMFAErrAlreadyEnrolled}
		var out, errOut bytes.Buffer
		code := runWebUIMFA([]string{"enroll", "ops"}, strings.NewReader("111111\n"), &out, &errOut, f.send)
		if code == 0 {
			t.Fatalf("exit 0 after begin failed:\n%s", out.String())
		}
		if !strings.Contains(errOut.String(), "--replace") {
			t.Errorf("begin error not on stderr:\n%s", errOut.String())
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
	var out, errOut bytes.Buffer
	if code := runWebUIMFA([]string{"list"}, strings.NewReader(""), &out, &errOut, f.send); code != 0 {
		t.Fatalf("exit %d, want 0:\n%s", code, out.String())
	}
	got := out.String()
	for _, want := range []string{"NAME", "ENROLLED", "ops", "2026-12-01T09:30:00Z", "backup-admin", "2026-12-01T10:30:00Z", "require_mfa: off"} {
		if !strings.Contains(got, want) {
			t.Errorf("list output missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got+errOut.String(), "could not be loaded") {
		t.Errorf("load warning without a load error:\n%s", got)
	}

	f = &fakeMFASend{list: control.WebUIMFAListResult{RequireMFA: true, LoadError: "bolt read failed"}}
	out.Reset()
	errOut.Reset()
	if code := runWebUIMFA([]string{"list"}, strings.NewReader(""), &out, &errOut, f.send); code != 0 {
		t.Fatalf("exit %d, want 0:\n%s", code, out.String())
	}
	if got = out.String(); !strings.Contains(got, "require_mfa: on") {
		t.Errorf("list output missing require_mfa: on:\n%s", got)
	}
	// Unloaded state says nothing about who is enrolled.
	if strings.Contains(got, "No tokens enrolled") {
		t.Errorf("list claims no enrollments while state is unloaded:\n%s", got)
	}
	for _, want := range []string{"MFA state could not be loaded", "bolt read failed", "admin logins are refused until it is fixed"} {
		if !strings.Contains(errOut.String(), want) {
			t.Errorf("stderr missing %q:\n%s", want, errOut.String())
		}
	}
}

func TestListOutputMarksUnusable(t *testing.T) {
	at := time.Date(2026, 12, 1, 9, 30, 0, 0, time.UTC)
	f := &fakeMFASend{list: control.WebUIMFAListResult{
		Enrolled: []control.WebUIMFAListed{{Name: "broken", Unusable: true}, {Name: "ops", EnrolledAt: at}},
	}}
	var out, errOut bytes.Buffer
	if code := runWebUIMFA([]string{"list"}, strings.NewReader(""), &out, &errOut, f.send); code != 0 {
		t.Fatalf("exit %d, want 0:\n%s", code, out.String())
	}
	got := out.String()
	for _, line := range strings.Split(got, "\n") {
		if strings.HasPrefix(line, "broken") && !strings.Contains(line, "unusable: remove and enroll again") {
			t.Errorf("unusable enrollment not marked: %q", line)
		}
	}
	if !strings.Contains(got, "2026-12-01T09:30:00Z") {
		t.Errorf("usable enrollment lost its date:\n%s", got)
	}
	if strings.Contains(got, "0001-01-01") {
		t.Errorf("list prints a zero enrollment date:\n%s", got)
	}
}

func TestRemoveOutput(t *testing.T) {
	f := &fakeMFASend{remove: control.WebUIMFARemoveResult{Removed: true, SessionsRevoked: 3}}
	var out, errOut bytes.Buffer
	if code := runWebUIMFA([]string{"remove", "ops"}, strings.NewReader(""), &out, &errOut, f.send); code != 0 {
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
	errOut.Reset()
	if code := runWebUIMFA([]string{"remove", "ops"}, strings.NewReader(""), &out, &errOut, f.send); code != 0 {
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
		{"remove", "-x"},
		{"remove", "--replace"},
	} {
		f := &fakeMFASend{}
		var out, errOut bytes.Buffer
		if code := runWebUIMFA(args, strings.NewReader(""), &out, &errOut, f.send); code != 2 {
			t.Errorf("args %q: exit %d, want 2", args, code)
		}
		if !strings.Contains(errOut.String(), "csm webui mfa enroll <name> [--replace]") {
			t.Errorf("args %q: usage not on stderr:\n%s", args, errOut.String())
		}
		if out.Len() != 0 {
			t.Errorf("args %q: stdout = %q, want empty", args, out.String())
		}
		if len(f.calls) != 0 {
			t.Errorf("args %q: sent %+v, want nothing", args, f.calls)
		}
	}
}

// Pins the error shape the real client produces: the CLI must recognise a
// daemon OK:false reply with the bad-code text and ask again.
func TestEnrollRetriesOverRealSocket(t *testing.T) {
	var confirms atomic.Int32
	t.Cleanup(fakeDaemon(t, func(req control.Request) control.Response {
		switch req.Cmd {
		case control.CmdWebUIMFABegin:
			return control.Response{OK: true, Result: json.RawMessage(`{"id":"pending-1","secret":"` + testMFASecret + `","uri":"` + testMFAURI + `"}`)}
		case control.CmdWebUIMFAConfirm:
			if confirms.Add(1) == 1 {
				return control.Response{OK: false, Error: control.WebUIMFAErrBadCode}
			}
			return control.Response{OK: true, Result: json.RawMessage(`{"name":"ops","sessions_revoked":0}`)}
		}
		t.Errorf("unexpected command %q", req.Cmd)
		return control.Response{OK: false, Error: "unexpected"}
	}))
	var out, errOut bytes.Buffer
	code := runWebUIMFA([]string{"enroll", "ops"}, strings.NewReader("111111\n222222\n"), &out, &errOut, sendControl)
	if code != 0 {
		t.Fatalf("exit %d, want 0; stdout:\n%s\nstderr:\n%s", code, out.String(), errOut.String())
	}
	if n := strings.Count(out.String(), "Code from the app:"); n != 2 {
		t.Errorf("prompted %d times, want 2:\n%s", n, out.String())
	}
	if n := confirms.Load(); n != 2 {
		t.Errorf("daemon saw %d confirms, want 2", n)
	}
}

func TestMFACLIOptionLikeNames(t *testing.T) {
	for _, cmd := range []string{"enroll", "remove"} {
		sender := &fakeMFASend{}
		args := []string{cmd, "--", "--replace"}
		if rc := runWebUIMFA(args, strings.NewReader("123456\n"), io.Discard, io.Discard, sender.send); rc != 0 {
			t.Fatalf("%s exit %d", cmd, rc)
		}
		switch a := sender.calls[0].args.(type) {
		case control.WebUIMFABeginArgs:
			if a.Name != "--replace" || a.Replace {
				t.Fatal("wrong enrollment request")
			}
		case control.WebUIMFARemoveArgs:
			if a.Name != "--replace" {
				t.Fatal("wrong removal request")
			}
		default:
			t.Fatal("wrong command")
		}
	}
}
