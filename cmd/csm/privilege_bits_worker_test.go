package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/checks"
)

const privilegeBitsRequestBody = `{"files":[{"path":"/usr/bin/x","package":"sudo"}]}`

func TestPrivilegeBitsWorkerRefusesBeforeReading(t *testing.T) {
	for name, tc := range map[string]struct {
		euid int
		args []string
	}{
		"not root":       {1000, []string{"privilege-bits-worker"}},
		"no command":     {0, nil},
		"other command":  {0, []string{"hardening-apply-worker"}},
		"extra argument": {0, []string{"privilege-bits-worker", "--force"}},
	} {
		t.Run(name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			calls := 0
			code := privilegeBitsWorker(tc.euid, tc.args, strings.NewReader(privilegeBitsRequestBody), &out, &errOut,
				func([]checks.PrivilegeBitsFile) ([]checks.PrivilegeBitsResult, error) { calls++; return nil, nil })
			if code != 1 || calls != 0 || out.Len() != 0 || !strings.Contains(errOut.String(), "requires root") {
				t.Errorf("code=%d calls=%d out=%q err=%q", code, calls, out.String(), errOut.String())
			}
		})
	}
}

func TestPrivilegeBitsWorkerWritesResults(t *testing.T) {
	var out, errOut bytes.Buffer
	code := privilegeBitsWorker(0, []string{"privilege-bits-worker", "--config", "/etc/csm/csm.yaml"}, strings.NewReader(privilegeBitsRequestBody), &out, &errOut,
		func(files []checks.PrivilegeBitsFile) ([]checks.PrivilegeBitsResult, error) {
			return []checks.PrivilegeBitsResult{{Path: files[0].Path, Status: "applied"}}, nil
		})
	if code != 0 || strings.TrimSpace(out.String()) != `{"results":[{"path":"/usr/bin/x","status":"applied"}]}` || errOut.Len() != 0 {
		t.Errorf("code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
}

func TestPrivilegeBitsWorkerReportsFailure(t *testing.T) {
	var out, errOut bytes.Buffer
	code := privilegeBitsWorker(0, []string{"privilege-bits-worker"}, strings.NewReader(privilegeBitsRequestBody), &out, &errOut,
		func([]checks.PrivilegeBitsFile) ([]checks.PrivilegeBitsResult, error) {
			return nil, errors.New("loading config: missing")
		})
	if code != 1 || out.Len() != 0 || !strings.Contains(errOut.String(), "loading config") {
		t.Errorf("code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
}
