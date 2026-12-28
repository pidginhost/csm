package checks

import (
	"strings"
	"testing"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/phptaint"
)

func TestPHPTaintCreateFunctionReport(t *testing.T) {
	withPHPTaintAnalyzer(t, phptaint.Analyze)
	var key string
	for _, args := range []string{
		"wp_remote_retrieve_body($response), ''",
		"'', wp_remote_retrieve_body($response)",
		"wp_remote_retrieve_body($first), wp_remote_retrieve_body($second)",
	} {
		src := []byte("<?php create_function(" + args + ");")
		gaps := newPHPTaintGapCollector()
		got := analyzePHPTaintSnapshot(t.Context(), "/sample.php", "", src, gaps, noYARA)
		if len(got) != 1 || !gaps.empty() {
			t.Fatalf("%s produced %d findings, want one with no gaps", args, len(got))
		}
		f := got[0]
		if f.Check != "php_remote_taint" || f.Severity != alert.High || strings.Count(f.Details, "wp_remote_retrieve_body -> create_function") != 1 {
			t.Errorf("unexpected finding %+v", f)
		}
		if key != "" && f.Key() != key {
			t.Error("the argument position changed the finding identity")
		}
		key = f.Key()
	}
}
