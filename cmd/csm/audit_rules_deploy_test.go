package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestAuditRulesDeployExitCodes(t *testing.T) {
	var errOut bytes.Buffer
	if code := runAuditRulesDeploy(func() error { return nil }, &errOut); code != 0 || errOut.Len() != 0 {
		t.Fatalf("code=%d stderr=%q", code, errOut.String())
	}
	if code := runAuditRulesDeploy(func() error { return errors.New("no augenrules") }, &errOut); code == 0 || !strings.Contains(errOut.String(), "no augenrules") {
		t.Fatalf("code=%d stderr=%q, want the failure reported", code, errOut.String())
	}
}
