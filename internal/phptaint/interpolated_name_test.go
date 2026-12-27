package phptaint

import (
	"context"
	"slices"
	"testing"
)

// PHP also spells a variable in a quoted string as ${name}.
func TestInterpolatedNameIsARead(t *testing.T) {
	for name, src := range map[string]string{
		"plain":     `$x = curl_exec($c); eval("${x}");`,
		"element":   `$x = curl_exec($c); eval("${x[0]}");`,
		"assigned":  `$x = curl_exec($c); $y = "?>${x}"; eval($y);`,
		"heredoc":   "$x = curl_exec($c); eval(<<<A\n${x}\nA);",
		"in helper": `function g() { $x = curl_exec($c); return "${x}"; } eval(g());`,
	} {
		t.Run(name, func(t *testing.T) {
			got := analyzedFlow(t, "<?php "+src)
			if got.Sink != "eval" || got.Confidence != ConfidenceHigh {
				t.Errorf("got %+v", got)
			}
			if name == "plain" && (got.Source != "$x" || !slices.Equal(got.Identifiers, []string{"$x"})) {
				t.Errorf("evidence names %q %q, want $x", got.Source, got.Identifiers)
			}
		})
	}
}

func TestInterpolatedNameLoss(t *testing.T) {
	for src, want := range map[string]string{
		`$x = curl_exec($c); $f = fn() => eval("${x}");`: "closure-capture",
		`eval("${curl_exec($c)}");`:                      "variable-variable",
	} {
		got := Analyze(context.Background(), []byte("<?php "+src))
		if got.Status != StatusAnalyzed || !slices.Contains(got.PrecisionLoss, want) {
			t.Errorf("%s: got %+v, want %s", src, got, want)
		}
	}
}

func TestInterpolatedNameStaysInItsScope(t *testing.T) {
	for name, src := range map[string]string{
		"other scope":  `$x = curl_exec($c); function g($x) { eval("${x}"); }`,
		"nested param": `$x = curl_exec($c); eval(implode(array_map(function ($x) { return "${x}"; }, $names)));`,
		"write index":  `$x = curl_exec($c); $m["${x}"] = 'a'; $y = 'a.php'; include $y;`,
	} {
		t.Run(name, func(t *testing.T) {
			if got := Analyze(context.Background(), []byte("<?php "+src)); got.Status != StatusAnalyzed || len(got.Results) != 0 {
				t.Errorf("got %+v", got)
			}
		})
	}
}
