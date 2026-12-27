package phptaint

import (
	"context"
	"slices"
	"testing"
)

func TestOutputParametersCarryContent(t *testing.T) {
	for name, src := range map[string]string{
		"preg_match":         `$d = curl_exec($c); preg_match('/x(.*)y/', $d, $m); eval($m[1]);`,
		"preg_match_all":     `$d = curl_exec($c); if (preg_match_all('/x(.*)y/', $d, $m)) { eval($m[1][0]); }`,
		"direct source":      `preg_match('/x(.*)y/', curl_exec($c), $m); eval($m[1]);`,
		"parse_str":          `$d = curl_exec($c); parse_str($d, $m); eval($m['a']);`,
		"mb_parse_str":       `$d = curl_exec($c); mb_parse_str($d, $m); eval($m['a']);`,
		"property":           `$d = curl_exec($c); preg_match('/x/', $d, $o->m); eval($o->m[0]);`,
		"named arguments":    `$d = curl_exec($c); preg_match(matches: $m, pattern: '/x/', subject: $d); eval($m[0]);`,
		"spread":             `$d = curl_exec($c); preg_match(...['/x/', $d], matches: $m); eval($m[0]);`,
		"import":             `use function preg_match as p; $d = curl_exec($c); p('/x/', $d, $m); eval($m[0]);`,
		"returned by helper": `function g($d) { preg_match('/x/', curl_exec($d), $m); return $m[0]; } eval(g($c));`,
		"chained":            `parse_str(curl_exec($c), $a); preg_match('/x/', $a['k'], $b); eval($b[0]);`,
	} {
		t.Run(name, func(t *testing.T) {
			if got := analyzedFlow(t, "<?php "+src); got.Sink != "eval" || got.Confidence != ConfidenceHigh || got.Basis != BasisAlwaysRemote {
				t.Errorf("got %+v", got)
			}
		})
	}
}

func TestOutputParametersKeepDecoders(t *testing.T) {
	src := `<?php $d = curl_exec($c); preg_match('/x/', base64_decode($d), $m); eval($m[0]);`
	if got := analyzedFlow(t, src); got.Confidence != ConfidenceCertain {
		t.Errorf("got %+v", got)
	}
}

func TestOutputParametersStayPrecise(t *testing.T) {
	for name, src := range map[string]string{
		"local subject":     `$r = curl_exec($c); preg_match('/x/', $file, $m); include $m[1];`,
		"remote pattern":    `$r = curl_exec($c); preg_match($r, $file, $m); include $m[1];`,
		"subject unchanged": `$r = curl_exec($c); preg_match('/x/', $file, $m); include $file;`,
		"overwritten value": `parse_str(curl_exec($c), $m); $ok = preg_match('/x/', $file, $m); include 'v' . $ok . '.php';`,
		"no output":         `$r = curl_exec($c); preg_match('/x/', $r); include $m;`,
		"other scope":       `function g() { preg_match('/x/', curl_exec($c), $m); } include $m[1];`,
		"method":            `$r = curl_exec($c); $o->preg_match('/x/', $r, $m); include $m[1];`,
	} {
		t.Run(name, func(t *testing.T) {
			if got := Analyze(context.Background(), []byte("<?php "+src)); got.Status != StatusAnalyzed || len(got.Results) != 0 {
				t.Errorf("got %+v", got)
			}
		})
	}
}

func TestOutputParameterRecordsUnnamedTarget(t *testing.T) {
	got := Analyze(context.Background(), []byte(`<?php class A { static $m; function r() { preg_match('/x/', curl_exec($c), self::$m); eval('1;'); } }`))
	if got.Status != StatusAnalyzed || !slices.Contains(got.PrecisionLoss, "unresolvable-assign-target") {
		t.Errorf("got %+v", got)
	}
}

func TestOutputParameterDoesNotTaintReturnValue(t *testing.T) {
	for _, src := range []string{
		`$ok=preg_match('/x/', curl_exec($c), $m); include 'v'.$ok.'.php';`,
		`include 'v'.preg_match_all('/x/', curl_exec($c)).'.php';`,
		`$ok=mb_parse_str(curl_exec($c), $m); include 'v'.$ok.'.php';`,
		`use function preg_match as p; $ok=p('/x/', curl_exec($c), $m); include 'v'.$ok.'.php';`,
	} {
		if got := Analyze(context.Background(), []byte("<?php "+src)); got.Status != StatusAnalyzed || len(got.Results) != 0 || len(got.PrecisionLoss) != 0 {
			t.Errorf("%s: got %+v", src, got)
		}
	}
}

// Without a result parameter the names come from the text itself.
func TestParseStrWithoutResultIsRecorded(t *testing.T) {
	for src, want := range map[string]bool{
		`parse_str(curl_exec($c)); eval($code);`:                         true,
		`mb_parse_str(curl_exec($c)); eval($code);`:                      true,
		`use function parse_str as p; p(curl_exec($c)); eval($code);`:    true,
		`function f($c) { parse_str(...[curl_exec($c)]); eval($code); }`: true,
		`parse_str(curl_exec($c), $m); eval('1;');`:                      false,
		`parse_str(result: $m, string: curl_exec($c)); eval('1;');`:      false,
		`$o->parse_str(curl_exec($c)); eval('1;');`:                      false,
	} {
		got := Analyze(context.Background(), []byte("<?php "+src+" fopen('/a', 'r');"))
		if got.Status != StatusAnalyzed || len(got.Results) != 0 || slices.Contains(got.PrecisionLoss, "parse_str") != want {
			t.Errorf("%s: got %+v, want loss %t", src, got, want)
		}
	}
}
