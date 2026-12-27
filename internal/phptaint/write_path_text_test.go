package phptaint

import (
	"context"
	"slices"
	"strings"
	"testing"
)

const testWriteLoss = "unresolvable-write-path"

func TestWritePathSameText(t *testing.T) {
	for name, paths := range map[string][2]string{
		"quotes":               {`"/tmp/x.php"`, `'/tmp/x.php'`},
		"escapes":              {`"/tmp/\x78.php"`, `'/tmp/x.php'`},
		"escaped dollar":       {`"/tmp/\$x.php"`, `'/tmp/$x.php'`},
		"binary prefix":        {`b"/tmp/x.php"`, `'/tmp/x.php'`},
		"split literal":        {`'/tmp/' . 'x.php'`, `'/tmp/x.php'`},
		"interpolated twice":   {`"$d/x.php"`, `"$d/x.php"`},
		"interpolated, joined": {`$d . '/x.php'`, `"$d/x.php"`},
		"braces":               {`"{$d}/x.php"`, `"$d/x.php"`},
		"dollar brace":         {`"${d}/x.php"`, `"$d/x.php"`},
		"grouping":             {`($d . '/a') . "/$f"`, `$d . ('/a/' . $f)`},
		"empty part":           {`'' . $d`, `$d`},
		"heredoc":              {"<<<A\n  $d/x.php\n  A", `"$d/x.php"`},
		"nowdoc":               {"<<<'A'\n/tmp/\\x.php\nA", `'/tmp/\x.php'`},
		"in a call":            {`f("$d/x.php", "a")`, `f($d . '/x.php', 'a')`},
	} {
		t.Run(name, func(t *testing.T) {
			got := analyzedFlow(t, "<?php file_put_contents("+paths[0]+", curl_exec($c)); include "+paths[1]+";")
			if got.Source != "curl_exec" || got.Sink != "include" || got.Confidence != ConfidenceHigh {
				t.Errorf("got %+v", got)
			}
		})
	}
}

func TestWritePathOtherText(t *testing.T) {
	for name, paths := range map[string][2]string{
		"escape kept in single": {`"/tmp/\x78.php"`, `'/tmp/\x78.php'`},
		"variable name as text": {`'$d/x.php'`, `"$d/x.php"`},
		"other variable":        {`"$d/x.php"`, `"$e/x.php"`},
		"other suffix":          {`"$d/x.json"`, `"$d/x.php"`},
		"argument boundary":     {`f('a' . 'b', 'c')`, `f('a', 'b' . 'c')`},
		"argument end":          {`f('a') . 'b'`, `f('ab')`},
		"fewer arguments":       {`f($a, $b)`, `f($a) . $b`},
		"variable or text":      {`'v1:d'`, `$d`},
	} {
		t.Run(name, func(t *testing.T) {
			got := Analyze(context.Background(), []byte("<?php file_put_contents("+paths[0]+", curl_exec($c)); include "+paths[1]+";"))
			if got.Status != StatusAnalyzed || len(got.Results) != 0 || len(got.PrecisionLoss) != 0 {
				t.Errorf("got %+v", got)
			}
		})
	}
}

func TestWritePathWithoutKeyIsRecorded(t *testing.T) {
	for name, tc := range map[string]struct {
		src  string
		want bool
	}{
		"property":         {`file_put_contents($this->p, curl_exec($c)); include $this->p;`, true},
		"in text":          {`file_put_contents("$this->p/x.php", curl_exec($c)); include 'a.php';`, true},
		"element in text":  {`file_put_contents("${p[0]}/x.php", curl_exec($c)); include 'a.php';`, true},
		"nothing included": {`file_put_contents($this->p, curl_exec($c)); eval('1;');`, false},
		"clean content":    {`$x = curl_exec($c); file_put_contents($this->p, 'a'); include 'a.php';`, false},
		"plain path":       {`file_put_contents($p, curl_exec($c)); include 'a.php';`, false},
	} {
		t.Run(name, func(t *testing.T) {
			got := Analyze(context.Background(), []byte("<?php class A { function r() { "+tc.src+" } }"))
			if got.Status != StatusAnalyzed || slices.Contains(got.PrecisionLoss, testWriteLoss) != tc.want {
				t.Errorf("got %+v, want loss %t", got, tc.want)
			}
		})
	}
}

// Text joined through many short parts must not cost more than its length.
func TestWritePathLongText(t *testing.T) {
	path := `"` + strings.Repeat("$d/", 100_000) + `x.php"`
	got := analyzedFlow(t, "<?php file_put_contents("+path+", curl_exec($c)); include "+path+";")
	if got.Sink != "include" {
		t.Errorf("got %+v", got)
	}
}
