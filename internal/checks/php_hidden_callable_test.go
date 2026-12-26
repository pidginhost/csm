package checks

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/pidginhost/csm/internal/alert"
	"github.com/pidginhost/csm/internal/selftest"
)

// hiddenCallableSource expands the placeholders the samples below use, so this
// file never holds a complete shell that endpoint antivirus would delete.
func hiddenCallableSource(src string) string {
	return "<?php " + strings.NewReplacer("REQ", "$_"+"GET['c']", "POST", "$_"+"POST", "EVAL", "ev"+"al").Replace(src)
}

func judgeHiddenCallable(src string) phpAnalysisResult {
	data := []byte(hiddenCallableSource(src))
	return analyzePHPContentReaderAt("/home/alice/public_html/x.php", bytes.NewReader(data), int64(len(data)))
}

func TestHiddenCallableReachingRequestInputIsCritical(t *testing.T) {
	for name, src := range map[string]string{
		"split literal":             `$a='ass'.'ert'; $a(REQ);`,
		"mixed case":                `$a='AsS'.'eRt'; @$a(REQ);`,
		"three pieces":              `$a='a'.'sse'."rt"; $a(REQ);`,
		"comment between pieces":    "$a='ass'/* x */ . // y\n'ert'; $a /* z */ (REQ);",
		"pieces in variables":       `$x='ass'; $y='ert'; $a=$x.$y; $a(REQ);`,
		"appended pieces":           `$a='sys'; $a.='tem'; $a(REQ);`,
		"interpolated pieces":       `$x='ass'; $y='ert'; $a="$x{$y}"; $a(REQ);`,
		"dollar brace piece":        `$x='ass'; $a="${x}ert"; $a(REQ);`,
		"array element pieces":      `$p[0]='ass'; $p['b']="ert"; $a=$p[0].$p['b']; $a(REQ);`,
		"array element callable":    `$p[1]='ass'.'ert'; $p[1](REQ);`,
		"element picked at runtime": `$p[0]='ass'.'ert'; $p[$i](REQ);`,
		"element set at runtime":    `$p[$i]='ass'.'ert'; $p[$i](REQ);`,
		"globals element":           `$GLOBALS['z']='ass'.'ert'; $GLOBALS['z'](REQ);`,
		"letters from an index":     `$s='tesayrm'; $a=$s[2].$s[4].$s[2].$s[0].$s{1}.$s[6]; $a(REQ);`,
		"parenthesised":             `$a=('ass').('ert'); $a(REQ);`,
		"parenthesised in place":    `(('ass').('ert'))(REQ);`,
		"called in place":           `('ass'.'ert')(REQ);`,
		"as a callback":             `call_user_func('ass'.'ert', REQ);`,
		"as a later callback":       `array_filter(array(REQ), 'ass'.'ert');`,
		"variable as a callback":    `$a='ass'.'ert'; array_map($a, array(REQ));`,
		"assigned in a condition":   `if(($a='sys'.'tem') && isset(REQ)) { $a(REQ); }`,
		"copied":                    `$b='ass'.'ert'; $a=$b; $a(REQ);`,
		"global qualified":          `$a='\\ass'.'ert'; $a(REQ);`,
		"argument on other lines":   "$a='ass'.'ert';\n$a(\n  REQ\n);",
		"argument in a variable":    "$c=REQ;\n$a='ass'.'ert';\n$a($c);",
		"argument through a loop":   "foreach (POST as $k => $v) {\n$a='ass'.'ert';\n$a($v);\n}",
		"interpolated argument":     `$a='sys'.'tem'; $a("id {REQ}");`,
		"request body":              "$c=file_get_contents('php://input');\n$a='ass'.'ert';\n$a($c);",
		"decoy reassignment":        `$a='ass'.'ert'; if (0) { $a='strlen'; } $a(REQ);`,
		"hex escapes":               `$a="\x61\x73\x73\x65\x72\x74"; $a(REQ);`,
		"octal escapes":             `$a="\163\171\163\164\145\155"; $a(REQ);`,

		"chr decimal":       `$s=chr(115).chr(121).chr(115).chr(116).chr(101).chr(109); $s(REQ);`,
		"chr hex and octal": `$s=chr(0x73).CHR(0171).chr( 115 ).'t'.chr('101').chr(109); $s(REQ);`,
		"chr wraps":         `$s=chr(371).chr(377).chr(371).chr(372).chr(357).chr(365); $s(REQ);`,
		"chr appended":      `$s=''; $s.=chr(115); $s.=chr(121); $s.=chr(115); $s.=chr(116); $s.=chr(101); $s.=chr(109); $s(REQ);`,
		"chr over a list":   `$s=implode('',array_map('chr',array(115,121,115,116,101,109))); $s(REQ);`,
		"chr list loop":     `foreach([115,121,115,116,101,109] as $c) $s.=chr($c); $s(REQ);`,

		"digits in a loop":      `$d='115121115116101109'; $f=''; for($i=0;$i<strlen($d);$i+=3){$f.=chr((int)substr($d,$i,3));} $f(REQ);`,
		"digits split":          `$f=implode('',array_map('chr',str_split('097115115101114116',3))); $f(REQ);`,
		"digits foreach":        `$d='097115115101114116'; foreach(str_split($d,3) as $c) { $f.=chr($c); } $f(REQ);`,
		"digits through helper": `function d($s){$r='';for($i=0;$i<strlen($s);$i+=3)$r.=chr(substr($s,$i,3));return $r;} $f=d('115121115116101109'); $f(REQ);`,
		"digits called inline":  `function d($s){return $s;} d('115121115116101109')(REQ);`,
		"digits in pieces":      `$d='115121'.'115116'.'101109'; $f=d($d); $f(REQ);`,
		"digits with commas":    `$f=''; foreach(explode(',','115,121,115,116,101,109') as $c)$f.=chr($c); $f(REQ);`,
		"digits as a callback":  `$f=d('115121115116101109'); array_map($f, array(REQ));`,
		"digits as a number":    `$f=d(115121115116101109); $f(REQ);`,

		"decoder pieces":             `$f='base'.'64_de'.'code'; @EVAL($f('c3lzdGVtKCk7'));`,
		"decoder pieces then eval":   "$f='base'.'64_de'.'code';\n$c=$f('c3lzdGVtKCk7');\nEVAL($c);",
		"decoder pieces, open tag":   "$f='base'.'64_de'.'code';\n$c=$f('c3lzdGVtKCk7');\nEVAL('?>'.$c);",
		"decoder pieces as callback": `EVAL(call_user_func('base'.'64_decode', 'c3lzdGVtKCk7'));`,
		"decoder and runner pieces":  `$f='base'.'64_decode'; $r='ass'.'ert'; $r($f('c3lzdGVtKCk7'));`,
	} {
		t.Run(name, func(t *testing.T) {
			if got := judgeHiddenCallable(src); got.severity != alert.Critical || got.check != "obfuscated_php" {
				t.Fatalf("severity=%v check=%q indicators=%v, want a Critical obfuscated_php", got.severity, got.check, got.indicators)
			}
		})
	}
}

// One signal alone can still be a plugin: a hidden name without request input or
// a decoder in reach, or a name in plain sight. It is reported but never
// quarantined on its own.
func TestOneCallableSignalIsHigh(t *testing.T) {
	for name, src := range map[string]string{
		"argument from a parameter": `function r($c) { $a='ass'.'ert'; return $a($c); }`,
		"constant argument":         `$a='shell_'.'exec'; $a('uptime');`,
		"unresolved codes":          `$s=''; foreach($n as $c) { $s.=chr($c-3); } $s(REQ);`,
		"unresolved codes mapped":   `$s=implode('',array_map('chr',$n)); $s(REQ);`,
		"plain name as a callback":  `$a='system'; array_map($a, array(REQ));`,
		"plain name in a choice":    `$a='system' ?: 'trim'; $a(REQ);`,
		"computed codes":            `$s=chr(100+15).chr(100+$offset).chr(100+15); $s(REQ);`,
		"unresolved codes inline":   `(chr($x).chr($y))(REQ);`,
		"request on the same line":  `$a='shell_'.'exec'; $a('uptime'); echo REQ;`,
		"decoder on the same line":  `$f='base'.'64_decode'; $x=$f($y); echo $x; EVAL($tpl);`,
	} {
		t.Run(name, func(t *testing.T) {
			if got := judgeHiddenCallable(src); got.severity != alert.High || got.check != "suspicious_php_content" {
				t.Fatalf("severity=%v check=%q indicators=%v, want a High suspicious_php_content", got.severity, got.check, got.indicators)
			}
		})
	}
}

// Realtime quarantine accepts this signal as proof of obfuscated execution, so
// a name the scan could not resolve must not provide it.
func TestUnresolvedCallableIsNoQuarantineSignal(t *testing.T) {
	for src, want := range map[string]bool{
		`$s=''; foreach($n as $c) { $s.=chr($c-3); } $s(REQ);`: false,
		`$s='sys'.'tem'; $s($c);`:                              true,
	} {
		if got := hasObfuscatedExecutionSignal(hiddenCallableSource(src)); got != want {
			t.Errorf("signal for %s = %v, want %v", src, got, want)
		}
	}
}

func TestHiddenCallableLeavesOrdinaryCodeAlone(t *testing.T) {
	for name, src := range map[string]string{
		"computed harmless name":    `$s=chr(100+15).chr(100+21).chr(100+15); $s(REQ);`,
		"split harmless name":       `$a='str'.'len'; $a(REQ);`,
		"chr built harmless name":   `$a=chr(116).chr(114).chr(105).chr(109); $a(REQ);`,
		"decoder without a sink":    `$f='base'.'64_decode'; $x=$f(REQ); echo $x;`,
		"list of patterns":          `$p=array('ev'.'al','sys'.'tem','base'.'64_decode'); foreach($p as $n) { if (strpos($src,$n)!==false) { $hits++; } }`,
		"dynamic suffix":            `$cb='sys'.'tem'.$suffix; $cb(REQ);`,
		"dynamic prefix":            `array_map($prefix.'ex'.'ec', array(REQ));`,
		"part of a longer string":   `$m=$prefix.'ex'.'ec'; log_it($m, REQ);`,
		"control characters":        `$eol=chr(13).chr(10); $body=REQ.$eol; $render($body);`,
		"variable reused":           `$c=chr(rand(65,90)); $c=$handlers[$i]; $c(REQ);`,
		"digits that spell nothing": `$id='115121115116101110'; $f=lookup($id); $f(REQ);`,
		"digits left uncalled":      `$order='115121115116101109'; echo REQ;`,
		"quoted sample":             `echo '$a="ass"."ert"; $a(REQ);';`,
		"nowdoc sample":             "echo <<<'T'\n$a='ass'.'ert'; $a(REQ);\nT;\n",
		"commented out":             "// $a='ass'.'ert'; $a(REQ);\necho 1;",
		"method of the same name":   `$a='sys'.'tem'; $this->system(REQ); echo $a;`,
		"decoded elsewhere":         "$f='base'.'64_decode';\n$x=$f($y); echo $x;\nEVAL($tpl);",
	} {
		t.Run(name, func(t *testing.T) {
			if got := judgeHiddenCallable(src); got.severity >= 0 {
				t.Fatalf("flagged ordinary code: severity=%v indicators=%v", got.severity, got.indicators)
			}
		})
	}
}

// A hosting account picks the bytes, and the scan is shared by every account:
// each shape below once cost time quadratic or worse in the file size.
func TestIndirectCallScanStaysLinear(t *testing.T) {
	size := 1 << 20
	if testing.CoverMode() != "" {
		size /= 4 // coverage counters slow the scan about 25 times
	}
	repeat := func(unit string) string { return strings.Repeat(unit, size/len(unit)) }
	setup := `$d='base'.'64_decode';$s='system';`
	for name, src := range map[string]string{
		"decoder calls on one line": setup + repeat("$d(1);"),
		"shell calls on one line":   setup + repeat("$s(1);"),
		"calls in one statement":    setup + repeat("$d(1).$s(1)."),
		"nested calls":              setup + repeat("$s("),
		"nested parentheses":        setup + "$a=" + repeat("("),
		"assignment chain":          setup + repeat("$a="),
		"nested assignments":        setup + repeat("$a=("),
		"nested indexes":            setup + repeat("$a["),
		"empty pieces":              setup + "$a=" + repeat("''."),
		"empty pieces, nested":      setup + repeat("$a=''.("),
		"open strings":              setup + repeat("$a='b\""),
		"spaces after a variable":   setup + "$a" + strings.Repeat(" ", size/2) + repeat("$a "),
		"concatenation":             setup + "$a=" + repeat("'a'."),
		"appends":                   setup + repeat("$a.='aaaa';"),
		"doubling":                  "$a='a';" + repeat("$a=$a.$a;"),
		"interpolation":             setup + `$a="` + repeat("{$a}") + `";`,
		"open interpolation":        setup + `$a="` + repeat("{$a"),
		"character codes":           setup + "$a=" + repeat("chr(65)."),
		"code list":                 setup + "$a=[" + repeat("115,"),
		"digit string":              "$a='" + repeat("115") + "';$a(1);",
		"many variables":            repeat("$abc='x';$abd=$abc;"),
		"parenthesised callees":     setup + repeat("('a'.'b')(") + "1",
		"function keyword":          "function " + strings.Repeat(" ", size/2) + repeat("chr("),
	} {
		t.Run(name, func(t *testing.T) {
			done := make(chan struct{})
			go func() {
				defer close(done)
				phpIndirectCallIndicators("<?php " + src)
			}()
			// Linear work takes milliseconds here; quadratic takes minutes.
			select {
			case <-done:
			case <-time.After(20 * time.Second):
				t.Fatal("scan did not finish: work grows faster than the file")
			}
		})
	}
}

// The self-test bundle records which engine catches each sample. The PHP
// analysis must rate the obfuscated shells Critical, the level its responder
// acts on.
func TestObfuscatedSelfTestSamplesAreCritical(t *testing.T) {
	want := map[string]bool{
		"webshell_assert_request": true, "obfuscated_base64_loader": true,
		"obfuscated_chr_builder": true, "obfuscated_digit_builder": true,
	}
	for _, sample := range selftest.Samples() {
		if !want[sample.Name] {
			continue
		}
		delete(want, sample.Name)
		content, err := sample.Content()
		if err != nil {
			t.Fatal(err)
		}
		got := analyzePHPContentReaderAt("/home/alice/public_html/x.php", bytes.NewReader(content), int64(len(content)))
		if got.severity != alert.Critical {
			t.Errorf("%s: severity=%v indicators=%v, want Critical", sample.Name, got.severity, got.indicators)
		}
	}
	if len(want) != 0 {
		t.Fatalf("samples missing from the bundle: %v", want)
	}
}
