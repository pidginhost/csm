package phptaint

import (
	"context"
	"slices"
	"testing"
)

// Remote data that only picks between fixed values never supplies a byte.
func TestChoiceIsNotContent(t *testing.T) {
	for name, src := range map[string]string{
		"ternary":            `include is_wp_error($r) ? 'a.php' : 'b.php';`,
		"stored flag":        `$ok = !is_wp_error($r); $t = $ok ? 'a.php' : 'b.php'; include $t;`,
		"stored raw":         `$t = $r ? 'a.php' : 'b.php'; include $t;`,
		"source in test":     `include curl_exec($c) ? 'a.php' : 'b.php';`,
		"isset":              `include isset($r['x']) ? 'a.php' : 'b.php';`,
		"empty":              `$n = empty($r) . '.php'; include $n;`,
		"not":                `include 'v' . !$r;`,
		"not, whole side":    `$x = !$r; include $x;`,
		"comparison":         `$x = $r == 'a'; include $x;`,
		"ordering":           `$x = 'v' . ($r <=> 'a') . ($r >= 2); include $x;`,
		"logical":            `$x = $r && $y; include $x;`,
		"words":              `$x = ($r xor $y); include $x;`,
		"instanceof":         `$x = $r instanceof WP_Error; include $x;`,
		"match subject":      `$p = match($r) { 'a' => 'a.php', default => 'b.php' }; include $p;`,
		"match arm":          `$p = match(true) { $r === '1' => 'a.php', default => 'b.php' }; include $p;`,
		"match arm value":    `$p = match($v) { $r => 'a.php', default => 'b.php' }; include $p;`,
		"predicate":          `$x = 'v' . is_string($r); include $x;`,
		"assigned in test":   `include ($z = curl_exec($c)) ? 'a.php' : 'b.php';`,
		"helper":             `function pick($c) { return curl_exec($c) === 'x' ? 'a.php' : 'b.php'; } include pick($c);`,
		"generator":          `function g($c) { yield curl_exec($c) ? 'a.php' : 'b.php'; } foreach (g($c) as $f) { include $f; }`,
		"written":            `file_put_contents('a.php', $r ? 'x' : 'y'); include 'a.php';`,
		"nested in a branch": `include $y ? ($r ? 'a.php' : 'b.php') : 'c.php';`,
	} {
		t.Run(name, func(t *testing.T) {
			got := Analyze(context.Background(), []byte("<?php $r = curl_exec($h); "+src))
			if got.Status != StatusAnalyzed || len(got.Results) != 0 || len(got.PrecisionLoss) != 0 {
				t.Errorf("got %+v", got)
			}
		})
	}
}

func TestChoiceKeepsContent(t *testing.T) {
	for name, src := range map[string]string{
		"branch":             `eval($y ? $r : '');`,
		"other branch":       `eval($r ? $r : '');`,
		"short ternary":      `eval($r ?: '');`,
		"coalesce":           `eval($r ?? '');`,
		"assigned in test":   `eval(($z = $r) ? $z : '');`,
		"assigned, compared": `if (($z = $r) !== false) { eval($z); }`,
		"assigned in not":    `!$z = $r; eval($z);`,
		"assigned in empty":  `$w = empty($z = $r); eval($z);`,
		"assigned in arm":    `$w = match(true) { ($z = $r) => 1, default => 2 }; eval($z);`,
		"compound in and":    `$w = $y && $z .= $r; eval($z);`,
		"output in test":     `eval(preg_match('/x/', $r, $m) ? $m[0] : '');`,
		"arm value":          `eval(match($r) { 'a' => $r, default => '' });`,
		"yield in test":      `function g($r) { $x = (yield curl_exec($r)) ? 1 : 2; } foreach (g($c) as $f) { eval($f); }`,
		"shadowed predicate": `namespace A; function is_string($x) { return $x; } eval(is_string($r));`,
	} {
		t.Run(name, func(t *testing.T) {
			if got := analyzedFlow(t, "<?php "+inNamespace(src, `$r = curl_exec($h); `)); got.Sink != "eval" || got.Confidence != ConfidenceHigh {
				t.Errorf("got %+v", got)
			}
		})
	}
}

// inNamespace puts first in front of src, but behind a namespace.
func inNamespace(src, first string) string {
	const namespace = "namespace A; "
	if len(src) > len(namespace) && src[:len(namespace)] == namespace {
		return namespace + first + src[len(namespace):]
	}
	return first + src
}

func TestChoiceSentToGenerator(t *testing.T) {
	src := `<?php function g() { $x = yield 'a'; eval($x); } $g = g(); $w = $g->send(curl_exec($c)) ? 1 : 2;`
	if got := analyzedFlow(t, src); got.Sink != "eval" {
		t.Errorf("got %+v", got)
	}
}

func TestChoiceRecordsRealLoss(t *testing.T) {
	src := `<?php class A { static $b; function r() { $w = (self::$b = curl_exec($c)) ? 1 : 2; eval('1;'); } }`
	if got := Analyze(context.Background(), []byte(src)); !slices.Contains(got.PrecisionLoss, "unresolvable-assign-target") {
		t.Errorf("got %+v", got)
	}
}
