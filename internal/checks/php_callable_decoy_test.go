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
		"arrow capture":          `$f='sy'.'stem'; $g=fn($v)=>$f(REQ);`,
		"arrow default":          `$g=fn($f='sy'.'stem')=>$f(REQ);`,
		"after arrow argument":   `$f='sy'.'stem'; render(fn($f)=>$f('x'), $f(REQ));`,
		"arrow array capture":    `$p=['sy','stem']; $g=fn()=>join($p)(REQ);`,
		"after broken arrow":     `render(fn()=>global, $x); $f='sy'.'stem'; $f(REQ);`,
		"unbraced if array":      `$p=['a'=>'sy'.'stem']; if(0) $p=['a'=>'trim']; $p['a'](REQ);`,
		"braced if array":        `$p=['a'=>'sy'.'stem']; if(0){ $p=['a'=>'trim']; } $p['a'](REQ);`,
		"braced array element":   `$p=['a'=>'sy'.'stem']; if(0){ $p['a']='trim'; } $p['a'](REQ);`,
		"request decoy":          `$x=REQ; $f='sy'.'stem'; if(0): $x='date'; endif; $f($x);`,
		"digits decoy":           `$f="115121115116101109"; if(0): $f='trim'; endif; $g=$f; $g(REQ);`,
		"copy after decoy":       `$f='sy'.'stem'; if(0) $f='trim'; $g=$f; $g(REQ);`,
		"unknown after decoy":    `$f='ass'.'ert'; if(0) $f=render(); $g=($f); $g(REQ);`,
		"copy into array":        `$f='sy'.'stem'; if(0) $f='trim'; $p=[$f]; $p[0](REQ);`,
		"copy from array":        `$p=['sy'.'stem']; if(0) $p=[]; $f=$p[0]; $f(REQ);`,
		"copy after string":      `$p=['sy'.'stem']; if(0) $p='label'; $f=$p[0]; $f(REQ);`,
		"grouped call":           `$f='ass'.'ert'; if(0) $f='trim'; ($f)(REQ);`,
		"grouped unknown":        `$f='ass'.'ert'; if(0) $f=render(); ($f)(REQ);`,
		"unknown array copy":     `$f='ass'.'ert'; if(0) $f=render(); $p=[$f]; $p[0](REQ);`,
		"decoder copy":           `$f='base'.'64_decode'; if(0) $f='trim'; $g=$f; EVAL($g($x));`,
		"parameter default":      `function a($f='sy'.'stem'){ $f(REQ); }`,
		"global during capture":  manyPHPAppends(300) + `$h=function() use ($p){ $GLOBALS['p']=['sy'.'stem']; }; $h(); $p[0](REQ);`,
		"nested array copy":      manyPHPAppends(300) + `$h=function() use ($p){ $p[0]='sy'.'stem'; $g=function() use ($p){ $p[0](REQ); }; };`,
		"grouped callback":       `$f='sy'.'stem'; if(0) $f='trim'; array_map(($f),POST);`,
		"reused dynamic key":     `$p[$i]='trim'; $p['a']='sy'.'stem'; $p[$i](REQ);`,
		"array request alias":    `$p=['date']; $p=POST; $f='sy'.'stem'; $f($p[0]);`,
		"dynamic request alias":  `$p[$i]=REQ; if(0) $p=[]; $f='sy'.'stem'; $f($p[0]);`,
		"literal request alias":  `$x=REQ; if(0) $x='date'; $p=[$x]; $f='sy'.'stem'; $f($p[0]);`,
		"large capture pieces":   manyPHPAppends(300) + `$p['a']='sy'; $h=function() use ($p){ $f=$p['a'].'stem'; $f(REQ); };`,
		"small join after reset": manyPHPAppends(300) + `$p=['sy','stem']; $h=function() use ($p){ $f=join($p); $f(REQ); };`,
		"reference array":        `$h=function() use (&$p){ $p[]='sy'.'stem'; }; $h(); $p[0](REQ);`,
		"closure by reference":   `$h=function() use (&$f){ $f='sy'.'stem'; }; $h(); $f(REQ);`,
		"closure replaces copy":  `$p=['sy','stem']; $h=function() use ($p){ $p=[]; }; $f=implode('',$p); $f(REQ);`,
		"capture before assign":  `$p=['sy','stem']; $p=function() use ($p){ $f=join($p); $f(REQ); }; $p();`,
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

func TestPHPCallableKeepsBindingsSeparate(t *testing.T) {
	for name, src := range map[string]string{
		"plain overwrite":       `$p[0]='system'; $p[0]='trim'; $p[$i](REQ);`,
		"dynamic overwrite":     `$p[$i]='system'; $p[$i]='trim'; $p[0](REQ);`,
		"same runtime key":      `$p[0]='system'; $p[$i]='trim'; $p[$i](REQ);`,
		"duplicate key":         `$p=['a'=>'system','a'=>'trim']; $p[$i](REQ);`,
		"char code overwrite":   `$p[0]=chr($n); $p[0]=$cb; $p[$i](REQ);`,
		"unrelated digits":      `$p=['115121115116101109','trim']; $p[1](REQ);`,
		"unrelated prefix":      `$f='sy'.'stem'; $f='label'; $g='render_'.$f; $g(REQ);`,
		"unrelated suffix":      `$f='sy'.'stem'; $f='label'; $g=$f.'_cb'; $g(REQ);`,
		"returned value":        `$f='base'.'64_decode'; $f='trim'; $g=$f('label');` + "\n" + `EVAL($g($x));`,
		"unresolved prefix":     `$f='sy'.'stem'; $f='label'; $g=$f.$suffix; $g(REQ);`,
		"comparison":            `$f='sy'.'stem'; $f='label'; $g=$f==='label' ? 'trim' : 'strlen'; $g(REQ);`,
		"unrelated request":     `$p=[REQ,'date']; $p=['time','date']; $f='system';` + "\n" + `$f($p[1]);`,
		"closure body input":    `$f='system'; $f(render(function() { return REQ; }));`,
		"copied array":          `$p=['trim']; $h=function() use ($p){ $p[0]='sy'.'stem'; }; $p[0](REQ);`,
		"large capture sibling": manyPHPAppends(300) + `$p['a']='sy'.'stem'; $h=function() use ($p){ $p[1](REQ); };`,
		"large capture write":   manyPHPAppends(300) + `$h=function() use ($p){ $p[1]='sy'.'stem'; }; $p[1](REQ);`,
		"global during capture": manyPHPAppends(300) + `$h=function() use ($p){ $GLOBALS['p']=['sy'.'stem']; $p[0](REQ); };`,
		"parameter default":     `function a($f='sy'.'stem') {} function b(){ global $f; $f(REQ); }`,
		"arrow parameter":       `$f='sy'.'stem'; $g=fn($f)=>$f(REQ);`,
		"arrow global":          `function a(){ $f='sy'.'stem'; $g=fn()=>$GLOBALS['f'](REQ); }`,
		"arrow local":           `$g=fn()=>$f='sy'.'stem'; $f='trim'; $f(REQ);`,
		"arrow array":           `$p=['trim']; $g=fn()=>$p[0]='sy'.'stem'; $p[0](REQ);`,
		"arrow request":         `$g=fn()=>$x=REQ; $f='system';` + "\n" + `$f($x);`,
		"capture is not a call": `$d='115121115116101109'; $h=function() use ($d){ return strlen($d); }; $h(REQ);`,
	} {
		t.Run(name, func(t *testing.T) {
			if got := phpIndirectCallIndicators(hiddenCallableSource(src)); len(got) != 0 {
				t.Errorf("unexpected indicators %v", got)
			}
		})
	}
}

func TestPHPCallableLiveArrayKinds(t *testing.T) {
	for _, src := range []string{
		`$p=['system','exec']; $p[0]='trim'; $p[$i](REQ);`,
		`$p[0]='system'; $p=['trim','exec']; $p[$i](REQ);`,
		`$p[$i]='system'; $p[$j]='exec'; $p[$i]='trim'; $p[0](REQ);`,
	} {
		if got := phpIndirectCallIndicators(hiddenCallableSource(src)); !slices.Equal(got, []string{indicatorIndirectCall}) {
			t.Errorf("got %v for %s", got, src)
		}
	}
}

func manyPHPAppends(n int) string {
	return strings.Repeat("$p[]='trim'; ", n)
}
