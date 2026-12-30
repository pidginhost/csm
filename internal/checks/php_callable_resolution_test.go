package checks

import (
	"slices"
	"strings"
	"testing"
)

func TestPHPCallableResolution(t *testing.T) {
	critical := []string{indicatorIndirectCall, indicatorHiddenName}
	high := []string{indicatorHiddenName}
	for _, tc := range []struct {
		name, src string
		want      []string
	}{
		{"heredoc", "$f=<<<TXT\n  \\x73YsTem\n  TXT; $f(REQ);", critical},
		{"interpolated heredoc", "$s='sys'; $f=<<<\"TXT\"\r\n{$s}tem\r\nTXT; $f(REQ);", critical},
		{"nowdoc fragment", "$f=<<<'TXT'\nsys\nTXT . 'tem'; $f(REQ);", critical},
		{"literal nowdoc", "$f=<<<'TXT'\n\\x73ystem\nTXT; $f(REQ);", nil},
		{"single quote", `$f='\x73ystem'; $f(REQ);`, nil},
		{"upper hex", `$f="\X73ys\u{74}em"; $f(REQ);`, critical},
		{"unicode overflow", `$f="\u{10000000000000073}ystem"; $f(REQ);`, nil},
		{"overflowing integer", `$f=chr(9223372036854775807+116).'ystem'; $f(REQ);`, []string{indicatorCharacterCode}},
		{"zero divisor", `$f=chr(115%0).'ystem'; $f(REQ);`, []string{indicatorCharacterCode}},
		{"signed and wide chr", `$f=\ChR(-141).chr(4294967417).'stem'; $f(REQ);`, critical},
		{"chr arithmetic", `$f=chr(100+3*5).chr((130-9)).'stem'; $f(REQ);`, critical},
		{"harmless arithmetic", `$f=chr(100+16).'rim'; $f(REQ);`, nil},
		{"joined list", `$f=\ImPlOdE('', ['Sy', 'ST', 'em']); $f(REQ);`, critical},
		{"joined variable", `$p=array('as','ser','t'); $f=join($p); $f(REQ);`, critical},
		{"array pieces", `$p=['sys','tem']; $f=$p[0].$p[1]; $f(REQ);`, critical},
		{"associative list", `$p=['safe'=>$cb,'run'=>'sy'.'stem']; $p['run'](REQ);`, critical},
		{"inline return", `return ('sy'.'stem')(REQ);`, critical},
		{"inline assignment", `($f='sy'.'stem')(REQ);`, critical},
		{"closure capture", `$f='sy'.'stem'; $x=function() use ($f){ $f(REQ); };`, critical},
		{"store callable", `$f='sy'.'stem'; $cb=$f(...);`, nil},
		{"unpack arguments", `$f='sy'.'stem'; $f(...[REQ]);`, critical},
		{"invoke stored callable", `$f='sy'.'stem'; $cb=$f(...); $cb(REQ);`, critical},
		{"invoke reference", `$f='sy'.'stem'; $f(...)(REQ);`, critical},
		{"reference as callback", `$f='sy'.'stem'; call_user_func($f(...),REQ);`, critical},
		{"reference as data", `$f='sy'.'stem'; call_user_func('render',$f(...),REQ);`, nil},
		{"capture in arrow", `$f='sy'.'stem'; $g=fn()=>function() use ($f){ $f(REQ); };`, critical},
		{"capture arrow local", `$f='trim'; $g=fn()=>function() use (&$f){ $f='sy'.'stem'; }; $f(REQ);`, nil},
		{"global binding", `$f='sy'.'stem'; function run(){ global $f; $f(REQ); }`, critical},
		{"array append", `$p[]='sy'; $p[]='stem'; $f=implode('', $p); $f(REQ);`, critical},
		{"known safe index", `$p=['sy'.'stem','trim']; $i=1; $p[$i](REQ);`, nil},
		{"known dangerous index", `$p=['sy'.'stem','trim']; $i=0; $p[$i](REQ);`, critical},
		{"interpolated sibling", `$p=["meta:$unknown",'sy'.'stem']; $p[1](REQ);`, critical},
		{"offset interpolation", `$s='sy'; $f="{$s[0]}{$s[1]}stem"; $f(REQ);`, critical},
		{"unbraced conditional", `$f='sy'.'stem'; if(0) $f='trim'; $f(REQ);`, critical},
		{"unknown chr callback", `array_map(chr($n).'ystem',REQ);`, []string{indicatorCharacterCode}},
		{"numeric base variable", `$n=0163; $f=chr($n).'ystem'; $f(REQ);`, critical},
		{"array append with unknown key", `$p=['sy','stem']; $p[$key]='suffix'; $f=implode('', $p); $f(REQ);`, nil},
		{"independent minified calls", `$f='sys'.'tem'; $f('date'); $cb=chr($a); $cb(REQ);`, high},
		{"indexed request alias", `$input=POST; $f='sy'.'stem'; $f($input['value']);`, critical},
		{"unrelated array request", `$input=[REQ,'date']; $f='sy'.'stem'; $f($input[1]);`, high},
		{"hidden array request", `$input=[REQ,'date']; $f='sy'.'stem'; $f($input[0]);`, critical},
		{"global assignment", `$f='trim'; $GLOBALS['f']='sy'.'stem'; $f(REQ);`, critical},
		{"other dynamic index", `$p[$i]='sy'.'stem'; $p[$j]='trim'; $p[$i](REQ);`, critical},
		{"unknown branch", `$f=$test ? $unknown : 'sy'.'stem'; $f(REQ);`, critical},
		{"unknown tail", `$f='sy'.'stem' ?? $unknown; $f(REQ);`, critical},
		{"known prefix next to call", `$x='prefix'.('sys'.'tem')(REQ);`, critical},
		{"nested decoder", `$f='base'.'64_decode'; $r='assert'; $r($f($x));`, critical},
		{"other decoder", `$f='hex'.'2bin'; EVAL($f($x));`, critical},
		{"other decoder alone", `$f='hex'.'2bin'; echo $f(REQ);`, nil},
		{"explicit global array", `$f='sy'.'stem'; function run(){ $GLOBALS['f'](REQ); }`, critical},
		{"character variable", `$n=100; $f=chr($n+15).'ystem'; $f(REQ);`, critical},
		{"unknown next to call", `$x=$unknown.('sys'.'tem')(REQ); `, critical},
		{"self assignment", `$f='sy'.'stem'; $f=$f(REQ);`, critical},
		{"global in namespace", `namespace Example; $f='\\Sy'.'stem'; $f(REQ);`, critical},
		{"local in namespace", `$f='Example\\Sy'.'stem'; $f(REQ);`, nil},
		{"namespaced helper", `$f=Example\chr(115).'ystem'; $f(REQ);`, nil},
		{"safe prefix", `$f='sy'.'stem'; $g='render_'.$f; $g(REQ);`, nil},
		{"different array key", `$p['cmd']='sy'.'stem'; $p['other'](REQ);`, nil},
		{"other function", `function a(){ $f='sy'.'stem'; } function b($f){ $f(REQ); }`, nil},
		{"callback data", `call_user_func('render', 'sy'.'stem', REQ);`, nil},
		{"callback array data", `array_map('trim',['sy'.'stem',REQ]);`, nil},
		{"later callback data", `array_reduce(REQ,'render','sy'.'stem');`, nil},
		{"method", `$f='sy'.'stem'; $obj -> $f(REQ);`, nil},
		{"unrelated request", `$f='sy'.'stem'; render(REQ,$f('date'));`, high},
		{"separate decoder", `$f='base'.'64_decode'; render(EVAL($tpl),$f($data));`, []string{indicatorIndirectCall}},
		{"unrelated chr", `$f='str'.'len'; $f(chr(65).REQ);`, nil},
		{"harmless inline chr", `(chr(116).'rim')(REQ);`, nil},
		{"method named chr", `$f=$obj -> chr(115).'ystem'; $f(REQ);`, nil},
		{"callback in place", `call_user_func(('sy'.'stem'),REQ);`, critical},
		// Whether the later assignment runs is not decided here, so it does not
		// clear what the variable held.
		{"conditional overwrite in branch", `$f='sy'.'stem'; if($x){$f='trim'; $f(REQ);}`, critical},
		{"global overwrite", `$f='sy'.'stem'; $GLOBALS['f']='trim'; $f(REQ);`, critical},
		{"dynamic index overwrite", `$p[$i]='sy'.'stem'; $p[$i]='trim'; $p[$i](REQ);`, critical},
		{"closure overwrite", `$f='sy'.'stem'; $x=function() use ($f){ $f='trim'; $f(REQ); };`, critical},
		{"safe overwrite", `$f='sy'.'stem'; $f='trim'; $f(REQ);`, critical},
		{"dynamic overwrite", `$f='sy'.'stem'; $f=$callbacks[$i]; $f(REQ);`, critical},
		{"safe append", `$f='sy'.'stem'; $f.='_label'; $f(REQ);`, critical},
		{"array replaced", `$p[0]='sy'.'stem'; $p=['trim']; $p[0](REQ);`, critical},
		{"decoder read overwritten", "$f='base'.'64_decode';\n$x=$f($data);\n$x='ok';\nEVAL($x);", critical},
		{"request overwritten", `$x=REQ; $x='date'; $f='sy'.'stem'; $f($x);`, critical},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := phpIndirectCallIndicators(hiddenCallableSource(tc.src)); !slices.Equal(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestPHPCallableResolutionBounds(t *testing.T) {
	for name, prefix := range map[string]string{
		"large join":      "$x=implode('',[" + strings.Repeat("'',", 100000) + "]);",
		"cyclic":          strings.Repeat("$a=$b;$b=$a;", 10000),
		"deep arithmetic": "$x=chr(" + strings.Repeat("(", 50000) + "1" + strings.Repeat(")", 50000) + ");",
		"long integer":    "$x=chr(" + strings.Repeat("9", 100000) + ");",
		"overflow":        "$x=chr(9223372036854775807+116);",
		"captured arrays": "$p=[" + strings.Repeat("'x',", 20) + "];" + strings.Repeat("$p[]='x';", 20000) +
			strings.Repeat("function() use ($p) { $p[]='x'; };", 20000),
		"replaced arrays": strings.Repeat("$p[]='x';", 20000) + strings.Repeat("$p=[];", 50000),
		"deep join":       strings.Repeat("$x=join([", 10000) + strings.Repeat("]);", 10000),
	} {
		t.Run(name, func(t *testing.T) {
			got := phpIndirectCallIndicators(hiddenCallableSource(prefix + `$f='sy'.'stem'; $f(REQ);`))
			if !slices.Equal(got, []string{indicatorIndirectCall, indicatorHiddenName}) {
				t.Fatalf("lost subsequent call: %v", got)
			}
		})
	}
}
