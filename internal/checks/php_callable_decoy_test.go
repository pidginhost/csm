package checks

import (
	"slices"
	"strings"
	"testing"
)

// An assignment that never runs, or runs only sometimes, must not clear a
// name the script spelled in pieces before it.
func TestPHPCallableDecoyDoesNotClearName(t *testing.T) {
	want := []string{indicatorIndirectCall, indicatorHiddenName}
	for name, src := range map[string]string{
		"alternative if":         `$f='sy'.'stem'; if(0): $f='trim'; endif; $f(REQ);`,
		"alternative else":       `$f='sy'.'stem'; if(1): $y=1; else: $f='trim'; endif; $f(REQ);`,
		"else":                   `$f='sy'.'stem'; if(1) $y=1; else $f='trim'; $f(REQ);`,
		"while":                  `$f='sy'.'stem'; while(0) $f='trim'; $f(REQ);`,
		"for":                    `$f='sy'.'stem'; for(;0;) $f='trim'; $f(REQ);`,
		"foreach":                `$f='sy'.'stem'; foreach([] as $x) $f='trim'; $f(REQ);`,
		"switch":                 `$f='sy'.'stem'; switch(1){case 2: $f='trim';} $f(REQ);`,
		"and":                    `$f='sy'.'stem'; 0 && $f='trim'; $f(REQ);`,
		"word or":                `$f='sy'.'stem'; true or $f='trim'; $f(REQ);`,
		"ternary":                `$f='sy'.'stem'; $z=1?2:($f='trim'); $f(REQ);`,
		"coalesce":               `$f='sy'.'stem'; $z=1??($f='trim'); $f(REQ);`,
		"null assignment":        `$f='sy'.'stem'; $f??='trim'; $f(REQ);`,
		"goto":                   `$f='sy'.'stem'; goto a; $f='trim'; a: $f(REQ);`,
		"arrow function":         `$f='sy'.'stem'; $g=fn()=>$f='trim'; $f(REQ);`,
		"unbraced if array":      `$p=['a'=>'sy'.'stem']; if(0) $p=['a'=>'trim']; $p['a'](REQ);`,
		"braced if array":        `$p=['a'=>'sy'.'stem']; if(0){ $p=['a'=>'trim']; } $p['a'](REQ);`,
		"braced array element":   `$p=['a'=>'sy'.'stem']; if(0){ $p['a']='trim'; } $p['a'](REQ);`,
		"request decoy":          `$x=REQ; $f='sy'.'stem'; if(0): $x='date'; endif; $f($x);`,
		"digits decoy":           `$f="115121115116101109"; if(0): $f='trim'; endif; $g=$f; $h='sy'.'stem'; $h(REQ);`,
		"closure by reference":   `$h=function() use (&$f){ $f='sy'.'stem'; }; $h(); $f(REQ);`,
		"closure replaces copy":  `$p=['sy','stem']; $h=function() use ($p){ $p=[]; }; $f=implode('',$p); $f(REQ);`,
		"large captured array":   `$p=[]; ` + manyPHPAppends(100) + `$p['a']='sy'.'stem'; $h=function() use ($p){ $p['a'](REQ); };`,
		"global set in function": `function a(){ global $f; $f='sy'.'stem'; } a(); $f(REQ);`,
		"unknown key overwrites": `$p=['a'=>'trim']; $p[$k]='sy'.'stem'; $p['a'](REQ);`,
		"array replaced by call": `$p=['a'=>'sy'.'stem']; if(0): $p=render(); endif; $p['a'](REQ);`,
		"far runtime index":      `$p=[]; ` + manyPHPAppends(300) + `$p[]='sy'.'stem'; $p[$i](REQ);`,
	} {
		t.Run(name, func(t *testing.T) {
			if got := phpIndirectCallIndicators(hiddenCallableSource(src)); !slices.Equal(got, want) {
				t.Errorf("got %v", got)
			}
		})
	}
}

func manyPHPAppends(n int) string {
	return strings.Repeat("$p[]='trim'; ", n)
}
