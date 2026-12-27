package phptaint

import (
	"context"
	"slices"
	"testing"
)

func TestCompoundAssignmentsCarryContent(t *testing.T) {
	for name, src := range map[string]string{
		"coalesce":            `$x ??= curl_exec($c); eval($x);`,
		"coalesce old value":  `$x = curl_exec($c); $y = ($x ??= 'a'); eval($y);`,
		"coalesce element":    `$x['a'] ??= curl_exec($c); eval($x['a']);`,
		"coalesce property":   `class A { private $b; function r() { $this->b ??= curl_exec($c); eval($this->b); } }`,
		"coalesce static":     `function g() { static $b; $b ??= curl_exec($c); return $b; } eval(g());`,
		"coalesce iterated":   `$o->b = curl_exec($c); foreach ($x ??= $o as $v) { eval($v); }`,
		"xor":                 `$x = curl_exec($c); $y = 'k'; $y ^= $x; eval($y);`,
		"or":                  `$y = ''; $y |= curl_exec($c); eval($y);`,
		"and":                 `$y = '~~~~'; $y &= curl_exec($c); eval($y);`,
		"array union":         `$a = []; $a += [curl_exec($c)]; eval($a[0]);`,
		"union of a variable": `$r = ['x' => curl_exec($c)]; $a += $r; eval($a['x']);`,
		"union on a property": `class A { private $b; function r() { $this->b += [curl_exec($c)]; eval($this->b[0]); } }`,
		"coalesce chain":      `$a ??= curl_exec($c); $b ??= $a; eval($b);`,
		"coalesce then alias": `$b = &$a; $a ??= curl_exec($c); eval($b);`,
	} {
		t.Run(name, func(t *testing.T) {
			if got := analyzedFlow(t, "<?php "+src); got.Sink != "eval" || got.Confidence != ConfidenceHigh || got.Basis != BasisAlwaysRemote {
				t.Errorf("got %+v", got)
			}
		})
	}
}

func TestCompoundAssignmentPathReachesHelper(t *testing.T) {
	requireHelperFlow(t, ConfidenceHigh, map[string]string{
		"coalesce": `function get($u) { static $b; $b ??= file_get_contents($u); return $b; } eval(@get('URL'));`,
	})
}

func TestCompoundAssignmentKeepsUnrelatedValuesClean(t *testing.T) {
	for name, src := range map[string]string{
		"other target": `$x ??= curl_exec($c); $y ??= 'a.php'; include $y;`,
		"index only":   `$m[curl_exec($c)] ??= 'a.php'; $z = 1; include $z;`,
		"sum":          `$n = 1; $n += (int) curl_exec($c); include 'v' . $n . '.php';`,
		"union aside":  `$a += [curl_exec($c)]; $b = ['x.php']; include $b[0];`,
		"arithmetic":   `$n = 1; $n -= strlen(curl_exec($c)); $f ^= 'a'; include $f;`,
	} {
		t.Run(name, func(t *testing.T) {
			if got := Analyze(context.Background(), []byte("<?php "+src)); got.Status != StatusAnalyzed || len(got.Results) != 0 {
				t.Errorf("got %+v", got)
			}
		})
	}
}

func TestCompoundAssignmentRecordsUnnamedTarget(t *testing.T) {
	for _, op := range []string{"??=", "^=", "+="} {
		got := Analyze(context.Background(), []byte(`<?php class A { static $b; function r() { self::$b `+op+` curl_exec($c); eval('1;'); } }`))
		if got.Status != StatusAnalyzed || !slices.Contains(got.PrecisionLoss, "unresolvable-assign-target") {
			t.Errorf("%s: got %+v", op, got)
		}
	}
}
