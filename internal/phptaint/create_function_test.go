package phptaint

import (
	"context"
	"testing"
)

func TestCreateFunctionReportsEitherArgument(t *testing.T) {
	for _, tc := range []struct {
		name, source, want string
	}{
		{"parameters", "create_function(wp_remote_retrieve_body($response), 'return 1;');", "wp_remote_retrieve_body"},
		{"body", "create_function('', wp_remote_retrieve_body($response));", "wp_remote_retrieve_body"},
		{"assigned parameters", "$params = wp_remote_retrieve_body($response); create_function($params, '');", "$params"},
		{"reordered", "create_function(code: '', args: wp_remote_retrieve_body($response));", "wp_remote_retrieve_body"},
		{"unpacked parameters", "create_function(...[wp_remote_retrieve_body($response)], code: '');", "wp_remote_retrieve_body"},
		{"unpacked call", "create_function(...[wp_remote_retrieve_body($response), '']);", "wp_remote_retrieve_body"},
		{"alias in a function", "use function create_function as build; function sample($response) { build(wp_remote_retrieve_body($response), ''); }", "wp_remote_retrieve_body"},
		{"qualified", "\\CREATE_FUNCTION(wp_remote_retrieve_body($response), '');", "wp_remote_retrieve_body"},
		{"both", "create_function(wp_remote_retrieve_body($first), wp_remote_retrieve_body($second));", "wp_remote_retrieve_body"},
		{"export in body", "create_function(wp_remote_retrieve_body($response), 'return ' . var_export('fixed', true) . ';');", "wp_remote_retrieve_body"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := Analyze(context.Background(), []byte("<?php "+tc.source))
			if report.Status != StatusAnalyzed || report.TotalResults != 1 || len(report.Results) != 1 || report.EvidenceTruncated {
				t.Fatalf("want one complete flow, got %+v", report)
			}
			got := report.Results[0]
			if got.Source != tc.want || got.Sink != "create_function" || got.Confidence != ConfidenceHigh || got.Basis != BasisAlwaysRemote {
				t.Errorf("unexpected flow %+v", got)
			}
		})
	}
}

func TestCreateFunctionKeepsDistinctSources(t *testing.T) {
	report := Analyze(context.Background(), []byte("<?php create_function(wp_remote_retrieve_body($response), curl_multi_getcontent($handle));"))
	if report.Status != StatusAnalyzed || report.TotalResults != 2 || len(report.Results) != 2 {
		t.Fatalf("want two flows, got %+v", report)
	}
	for i, source := range []string{"curl_multi_getcontent", "wp_remote_retrieve_body"} {
		got := report.Results[i]
		if got.Source != source || got.Sink != "create_function" || got.Confidence != ConfidenceHigh {
			t.Errorf("flow %d = %+v, want %s reaching create_function", i, got, source)
		}
	}
}

func TestCreateFunctionReadsEachSpreadOnce(t *testing.T) {
	for _, args := range []string{"$first, $second", "...$first, ...$second", "...$first, code: $second"} {
		f := mustParse(t, "<?php create_function("+args+");")
		if len(f.sinks) != 2 {
			t.Fatalf("%s produced %d expressions, want two", args, len(f.sinks))
		}
		counts := map[string]int{}
		for _, site := range f.sinks {
			for name := range collectScope(site.expr).vars {
				counts[name]++
			}
		}
		if counts["first"] != 1 || counts["second"] != 1 {
			t.Fatalf("%s read %v, want each argument once", args, counts)
		}
	}
}

func TestCreateFunctionKeepsUnrelatedDataQuiet(t *testing.T) {
	for _, source := range []string{
		"$label = wp_remote_retrieve_body($response); create_function('$value', 'return 1;');",
		"create_function(code: 'return ' . var_export(wp_remote_retrieve_body($response), true) . ';', args: '');",
		"create_function(Args: wp_remote_retrieve_body($response), code: '');",
		"use function Vendor\\create_function; create_function(wp_remote_retrieve_body($response), '');",
		"$factory->create_function(wp_remote_retrieve_body($response), '');",
	} {
		if got := analyzedResults(t, "<?php "+source); len(got) != 0 {
			t.Errorf("unexpected flows %+v for %s", got, source)
		}
	}
}
