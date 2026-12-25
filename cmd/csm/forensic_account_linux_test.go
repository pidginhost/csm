package main

import (
	"fmt"
	"os"
	"testing"

	"github.com/pidginhost/csm/internal/checks"
)

func TestForensicConfigRefusesPipe(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	_, err = w.WriteString("<?php define('DB_NAME','example');")
	w.Close()
	if err != nil {
		t.Fatal(err)
	}
	if schema, _, _ := checks.WPConfigDatabase(fmt.Sprintf("/proc/self/fd/%d", r.Fd())); schema != "" {
		t.Fatal("accepted a pipe as an account config")
	}
}
