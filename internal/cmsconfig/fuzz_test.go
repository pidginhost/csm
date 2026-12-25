package cmsconfig

import (
	"errors"
	"strings"
	"testing"
)

func FuzzEval(f *testing.F) {
	for _, tc := range wpCases {
		f.Add(tc.src, "v")
	}
	f.Add("<?php $a = <<<X\n x{$b['c']}\n X;", `a'b\c"$d{$e}`)
	f.Add("<?php return ['db' => ['x' => [1, 2, 'k' => __DIR__ . '/a']]];", "\\\x00\n")
	f.Add("<?php class C { public $db = 'x', $b; const A = 1; }", "")
	f.Fuzz(func(t *testing.T, src, value string) {
		if len(src)+len(value) > 32<<10 {
			return
		}
		eval := func(src string) *Result {
			return Eval([]byte(src), Options{
				Path: "/site/config.php", Consts: []string{"N"}, Class: "C", Stop: "stop.php",
				Vars: map[string]Value{"v": {}},
				Read: func(string) ([]byte, error) { return []byte(src), nil },
			})
		}
		text := func(v Value, want, what string) {
			t.Helper()
			if got, err := v.Text(); err == nil && got != want || err != nil && !errors.Is(err, ErrUndecidable) {
				t.Fatalf("%s: %q, %v, want %q", what, got, err, want)
			}
		}
		r := eval(src)
		for _, v := range []Value{r.Const("N"), r.Var("v"), r.Var("v", "a", "0"), r.Returned("db", "x"), r.Property("db")} {
			if s, err := v.Text(); err != nil && s != "" {
				t.Fatalf("undecidable value read as %q", s)
			}
		}

		single := "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(value) + "'"
		double := `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`).Replace(value) + `"`
		for _, literal := range []string{single, double} {
			got, err := eval("<?php define('N', " + literal + ");").Const("N").Text()
			if err != nil || got != value {
				t.Fatalf("%s read as %q, %v", literal, got, err)
			}
			// PHP keeps the first definition whatever follows.
			text(eval("<?php define('N', "+literal+"); ?>"+src).Const("N"), value, "first definition")
		}
		if !strings.Contains(src, "*/") {
			got, err := eval("<?php /*" + src + "*/ $v = " + single + ";").Var("v").Text()
			if err != nil || got != value {
				t.Fatalf("a comment changed the value to %q, %v", got, err)
			}
		}
		// Nothing after the end of the configuration counts.
		got, err := eval("<?php $v = " + single + "; return; ?>" + src).Var("v").Text()
		if err == nil && got != value {
			t.Fatalf("code after return changed the value to %q", got)
		}
	})
}
