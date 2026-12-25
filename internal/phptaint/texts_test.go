package phptaint

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/base64"
	"encoding/hex"
	"io"
	"slices"
	"strings"
	"testing"
)

// addr64 and the others hide the test address the way a dropper does.
var (
	addr64  = base64.StdEncoding.EncodeToString([]byte(testURL))
	addrHex = hex.EncodeToString([]byte(testURL))
	hidden  = strings.NewReplacer("B64", addr64, "HEX", addrHex, "ROT", "uggc://rknzcyr.vainyvq/k", "REV", "x/dilavni.elpmaxe//:ptth")
)

func requireDecoded(t *testing.T, cases map[string]string) {
	t.Helper()
	list := make([]fetchPathCase, 0, len(cases))
	for name, src := range cases {
		list = append(list, fetchPathCase{name, hidden.Replace(src), BasisDecoded})
	}
	requireFetchPath(t, ConfidenceHigh, list)
}

func requireUndecoded(t *testing.T, cases map[string]string) {
	t.Helper()
	for name, src := range cases {
		cases[name] = hidden.Replace(src)
	}
	requireHelperLow(t, cases)
}

func TestEscapedAddressIsHigh(t *testing.T) {
	requireDecoded(t, map[string]string{
		"hex":                 `$u="\x68ttp://e"; eval(file_get_contents($u));`,
		"in the call":         `eval(file_get_contents("\x68\x74\x74\x70://e"));`,
		"octal":               `$u="\150ttp://e"; eval(file_get_contents($u));`,
		"unicode":             `$u="\u{68}ttp://e"; eval(file_get_contents($u));`,
		"interpolated":        `$u="\x68ttp://$h/x"; eval(file_get_contents($u));`,
		"heredoc":             "$u=<<<X\n\\x68ttp://e\nX; eval(file_get_contents($u));",
		"joined":              `$u="\x68t".'tp://e'; eval(file_get_contents($u));`,
		"escape decides last": `$u='ht'."t\x70://e"; eval(file_get_contents($u));`,
	})
	requireFetchPath(t, ConfidenceHigh, []fetchPathCase{
		{"escape elsewhere", `$u="http://e/\x41"; eval(file_get_contents($u));`, BasisLiteral},
		{"plain alternative", `$u=$c?"\x68ttp://e":'http://e'; eval(file_get_contents($u));`, BasisLiteral},
		{"plain alternative last", `$u=$c?'http://e':"\x68ttp://e"; eval(file_get_contents($u));`, BasisLiteral},
		{"plain pieces beside a decoded one", `$a='ht'; if($c) $a="\x71"; $u=$a.'tp://e'; eval(file_get_contents($u));`, BasisLiteral},
	})
	requireHelperLow(t, map[string]string{
		"form feed":     `$u="\ftp://e"; eval(file_get_contents($u));`,
		"single quotes": `$u='\x68ttp://e'; eval(file_get_contents($u));`,
		"nowdoc":        "$u=<<<'X'\n\\x68ttp://e\nX; eval(file_get_contents($u));",
		"split by one":  `$u="htt\x00p://e"; eval(file_get_contents($u));`,
	})
}

func compressed(t *testing.T, open func(io.Writer) io.WriteCloser, text string) string {
	t.Helper()
	var out bytes.Buffer
	w := open(&out)
	if _, err := io.WriteString(w, text); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(out.Bytes())
}

func TestDecodedAddressIsHigh(t *testing.T) {
	raw := func(w io.Writer) io.WriteCloser { f, _ := flate.NewWriter(w, 9); return f }
	zl := func(w io.Writer) io.WriteCloser { return zlib.NewWriter(w) }
	gz := func(w io.Writer) io.WriteCloser { return gzip.NewWriter(w) }
	const get = "eval(file_get_contents($u));"
	requireDecoded(t, map[string]string{
		"in the call":          "eval(file_get_contents(base64_decode('B64')));",
		"variable":             "$u=base64_decode('B64');" + get,
		"input in a variable":  "$b='B64'; $u=base64_decode($b);" + get,
		"input in a constant":  "const B='B64'; $u=base64_decode(B);" + get,
		"input in an array":    "$a=['k'=>'B64']; $u=base64_decode($a['k']);" + get,
		"input in pieces":      "$b='B'.$z; $u=base64_decode('" + addr64[:5] + "'.'" + addr64[5:] + "');" + get,
		"pieces and output":    "$u='ht'.base64_decode('" + base64.StdEncoding.EncodeToString([]byte("tp://e")) + "');" + get,
		"heredoc input":        "$u=base64_decode(<<<X\n  " + addr64[:8] + "\n  " + addr64[8:] + "\n  X);" + get,
		"named argument":       "$u=base64_decode(strict: true, string: 'B64');" + get,
		"named builtin case":   "$u=BASE64_Decode('B64');" + get,
		"imported":             "namespace A; use function base64_decode as d; $u=d('B64');" + get,
		"namespaced fallback":  "namespace A; $u=base64_decode('B64');" + get,
		"one of several":       "$b=$c?'!':'B64'; $u=base64_decode($b);" + get,
		"unknown alternative":  "$b=$c?$x:'B64'; $u=base64_decode($b);" + get,
		"nested":               "$u=base64_decode(strrev(str_rot13(str_rot13('" + reversed(addr64) + "'))));" + get,
		"nested three":         "$u=str_rot13(base64_decode(hex2bin('" + hex.EncodeToString([]byte(base64.StdEncoding.EncodeToString([]byte("uggc://e")))) + "')));" + get,
		"str_rot13":            "$u=str_rot13('ROT');" + get,
		"strrev":               "$u=strrev('REV');" + get,
		"hex2bin":              "$u=hex2bin('HEX');" + get,
		"urldecode":            "$u=urldecode('http%3A%2F%2Fe');" + get,
		"rawurldecode":         "$u=rawurldecode('%68ttp%3A//e');" + get,
		"gzinflate":            "$u=gzinflate(base64_decode('" + compressed(t, raw, testURL) + "'));" + get,
		"gzuncompress":         "$u=gzuncompress(base64_decode('" + compressed(t, zl, testURL) + "'));" + get,
		"gzdecode":             "$u=gzdecode(base64_decode('" + compressed(t, gz, testURL) + "'));" + get,
		"gzinflate length":     "$u=gzinflate(base64_decode('" + compressed(t, raw, testURL) + "'), 100);" + get,
		"gzinflate named":      "$u=gzinflate(max_length: 0, data: base64_decode('" + compressed(t, raw, testURL) + "'));" + get,
		"chr":                  "$u=chr(104).chr(0x74).chr(0164).chr(112).'://e';" + get,
		"chr wraps":            "$u=chr(360).'ttp://e';" + get,
		"chr negative":         "$u=chr(-152).'ttp://e';" + get,
		"implode":              "$u=implode('',['ht','tp:','//e']);" + get,
		"implode separator":    "$u=implode('t',['h','','p://e']);" + get,
		"implode one argument": "$u=implode(['ht','tp://e']);" + get,
		"implode reversed":     "$u=implode(['ht','tp://e'],'');" + get,
		"join":                 "$p=['ht','tp://e']; $u=join('',$p);" + get,
		"implode of chr":       "$u=implode('',[chr(104),'ttp://e']);" + get,
		"implode decoded":      "$u=base64_decode(implode('',['" + addr64[:4] + "','" + addr64[4:] + "']));" + get,
		"str_replace":          "$u=str_replace('#','t','h##p://e');" + get,
		"str_replace nothing":  "$u=str_replace('','q',base64_decode('B64'));" + get,
		"heredoc lines":        "$u=str_replace(\"\\n\",'',<<<X\n  ht\n  tp://e\n  X);" + get,
		"derived":              "$u=dirname(base64_decode('B64')).'/x';" + get,
		"derived escape":       "$u=dirname(\"\\x68ttp://e/a\").'/x';" + get,
		"str_replace named":    "$u=str_replace(subject:'h##p://e',search:'#',replace:'t');" + get,
		"str_replace input":    "$u=base64_decode(str_replace('*','','" + addr64[:3] + "*" + addr64[3:] + "'));" + get,
		"written and included": "$u=base64_decode('B64'); file_put_contents('/tmp/a',file_get_contents($u)); include '/tmp/a';",
	})
	requireHelperFlow(t, ConfidenceHigh, map[string]string{
		"helper decodes":        "function get($u) { return file_get_contents(base64_decode($u)); } eval(@get('" + addr64 + "'));",
		"caller decodes":        getHelper + "eval(@get(base64_decode('" + addr64 + "')));",
		"helper default":        "function get($u='" + addr64 + "') { return file_get_contents(base64_decode($u)); } eval(@get());",
		"wrapper":               "function get($u) { return file_get_contents(base64_decode($u)); } function w($a) { return get($a); } eval(@w('" + addr64 + "'));",
		"two parameters":        "function get($s,$u) { return file_get_contents(str_replace($s,'',$u)); } eval(@get('#','h#ttp://e'));",
		"recursion decodes":     "function get($u,$n) { if ($n) return get(base64_decode($u),$n-1); return file_get_contents($u); } eval(@get('" + base64.StdEncoding.EncodeToString([]byte(addr64)) + "',2));",
		"recursion found late":  "function get($a,$b,$c,$d,$n) { if ($n) return get($b,$c,$d,$a,$n-1); return file_get_contents(base64_decode($a)); } eval(@get('YQ','Yg','Yw','" + addr64 + "',3));",
		"recursion in an array": "function get($a,$n) { if ($n) return get(['x'=>$a['y'],'y'=>$a['z']],$n-1); return file_get_contents(base64_decode($a['x'])); } eval(@get(['x'=>'YQ','y'=>'Yg','z'=>'" + addr64 + "'],2));",
	})
}

func reversed(s string) string {
	b := []byte(s)
	slices.Reverse(b)
	return string(b)
}

func TestUndecodableStaysLow(t *testing.T) {
	const get = "eval(file_get_contents($u));"
	cases := map[string]string{
		"local result":           "$u=base64_decode('L2V0Yy94');" + get,
		"unknown input":          "$u=base64_decode($x);" + get,
		"strict rejects":         "$u=base64_decode('!B64',true);" + get,
		"unknown flag":           "$u=base64_decode('B64',$x);" + get,
		"odd hex":                "$u=hex2bin('HEX0');" + get,
		"not compressed":         "$u=gzinflate('http://e');" + get,
		"too long for the limit": "$u=gzinflate(base64_decode('" + compressed(t, func(w io.Writer) io.WriteCloser { f, _ := flate.NewWriter(w, 9); return f }, testURL+strings.Repeat("q", 900)) + "'),3);" + get,
		"negative limit":         "$u=gzinflate('x',-1);" + get,
		"too many arguments":     "$u=str_rot13('ROT','x');" + get,
		"own function":           "function base64_decode($x) { return '/l'; } $u=base64_decode('B64');" + get,
		"own in the namespace":   "namespace A; function base64_decode($x) { return '/l'; } $u=base64_decode('B64');" + get,
		"method":                 "$u=$o->base64_decode('B64');" + get,
		"static method":          "$u=C::base64_decode('B64');" + get,
		"property":               "$this->b='B64'; $u=base64_decode($this->b);" + get,
		"sprintf":                "$u=sprintf('%s','x');" + get,
		"chr of a variable":      "$u=chr($x).'ttp://e';" + get,
		"implode unordered":      "$p[]='ht'; $p[]='tp://e'; $u=implode('',$p);" + get,
		"implode other order":    "$u=implode('',['tp://e','ht']);" + get,
		"implode keyed":          "$u=implode('',['a'=>'ht','b'=>'tp://e']);" + get,
		"implode separated":      "$u=implode('-',['ht','tp://e']);" + get,
		"replace arrays":         "$u=str_replace(['#'],['t'],'h##p://e');" + get,
		"replace count":          "$u=str_replace('#','t','h##p://e',$n);" + get,
		"replace empty search":   "$u=str_replace('','t','h##p://e');" + get,
		"two helper calls":       "function get($s,$u) { return file_get_contents(str_replace($s,'t',$u)); } eval(get('#','/l').get('-','h##p://e'));",
	}
	requireUndecoded(t, cases)
}

// PHP returns false for input it rejects, which adds nothing to a text.
func TestRejectedInputIsEmpty(t *testing.T) {
	const get = " eval(file_get_contents($u));"
	requireDecoded(t, map[string]string{
		"odd hex":        "$u='ht'.hex2bin('zz').'tp://e';" + get,
		"strict base64":  "$u='ht'.base64_decode('!',true).'tp://e';" + get,
		"not compressed": "$u='ht'.gzuncompress('x').'tp://e';" + get,
		"list element":   "$u=implode('',['ht',gzdecode('x'),'tp://e']);" + get,
		"replacement":    "$u=str_replace('#',hex2bin('z'),'h#ttp://e');" + get,
		"nested":         "$u='ht'.strrev(hex2bin('z')).'tp://e';" + get,
	})
}

func TestUndecodedIsReported(t *testing.T) {
	for src, marked := range map[string]bool{
		"$u=hex2bin('zz');":                       true,
		"$u=chr($x);":                             true,
		"$u=str_replace(['a'],'b','c');":          true,
		"$p[]='a'; $p[]='b'; $u=join('',$p);":     true,
		"$u=base64_decode('L2V0Yy94');":           false,
		"$u=base64_decode($x);":                   false,
		"$u='/l'; $v=hex2bin('zz');":              false,
		"$b='YQ'; for(;;) $b.=$b; $u=strrev($b);": true,
		"for(;;) { $b.='YQ'; } $u=strrev($b);":    true,
		"$u=implode('',['a'=>'x','b'=>'y']);":     true,
		"$b.='YQ'; $b.='YQ'; $u=strrev($b);":      false,
	} {
		r := Analyze(context.Background(), []byte("<?php "+src+" eval(file_get_contents($u));"))
		if r.Status != StatusAnalyzed || slices.Contains(r.PrecisionLoss, "unresolved-static-decode") != marked {
			t.Errorf("%s: %v %s %v, want marker %v", src, r.Status, r.Reason, r.PrecisionLoss, marked)
		}
	}
}

func TestDecodedAppends(t *testing.T) {
	var lines strings.Builder
	for i := range len(addr64) {
		lines.WriteString("$b" + map[bool]string{true: "", false: "."}[i == 0] + "='" + addr64[i:i+1] + "'; ")
	}
	const get = " eval(file_get_contents(base64_decode($b)));"
	requireDecoded(t, map[string]string{
		"line by line":           lines.String() + get,
		"in a function":          "function f() { " + lines.String() + get + " }",
		"in a method":            "class C { function f() { " + lines.String() + get + " } }",
		"in a closure":           "$f=function() { " + lines.String() + get + " };",
		"in a block":             "if ($x) { " + lines.String() + "}" + get,
		"namespaced":             "namespace A { " + lines.String() + get + " }",
		"never set":              strings.Replace(lines.String(), "$b=", "$b.=", 1) + get,
		"never set once":         "$b.='B64';" + get,
		"never set in a method":  "class C { function f() { " + strings.Replace(lines.String(), "$b=", "$b.=", 1) + get + " } }",
		"never set in a closure": "$f=function() { $b.='B64';" + get + " };",
		"used in between":        "$b='" + base64.StdEncoding.EncodeToString([]byte(addr64)) + "'; $b.=base64_decode($b); $b.='x'; eval(file_get_contents(base64_decode(base64_decode($b))));",
		"decoded append":         "$u='ht'; $u.=base64_decode('" + base64.StdEncoding.EncodeToString([]byte("tp://e")) + "'); eval(file_get_contents($u));",
	})
	requireHelperLow(t, map[string]string{
		"other order": "$b='" + addr64[4:] + "'; $b.='" + addr64[:4] + "';" + get,
	})
	// Kept as a Warning: a buffer that grows in a loop must not become a gap.
	requireHelperLow(t, map[string]string{
		"never set, request":       "$u.=$_GET['x']; eval(file_get_contents($u));",
		"never set, parameter":     "function f($a) { $a.='tp://e'; eval(file_get_contents('ht'.$a)); }",
		"set before":               "$a='q'; $a.='tp://e'; eval(file_get_contents('ht'.$a));",
		"never set, start unknown": "$u.=$_GET['x']; $u.='/x'; eval(file_get_contents($u));",
		"grows in a loop":          "$b=''; foreach($x as $y) { $b.='" + addr64[:4] + "'; $b.='" + addr64[5:9] + "'; $b.='" + addr64[8:12] + "'; }" + get,
		"grows by itself":          "$b='YQ'; while ($x) $b=$b.'YWJj';" + get,
		"recursion grows":          "function get($u) { if ($x) return get($u.'YWJj'); return file_get_contents(base64_decode($u)); } eval(get('YWJj'));",
		"walks a tree":             "function get($p) { foreach ($x as $y) $s.=get($p.'/'.$y); $s.=file_get_contents($p); return $s; } eval(get('/l')); $z=base64_decode('YQ');",
	})
}

func TestDecodeLimitsAreVisible(t *testing.T) {
	choice := func(n int, f func(int) string) string {
		var out strings.Builder
		for i := range n {
			out.WriteString("$c==" + string(rune('0'+i%10)) + "?" + f(i) + ":(")
		}
		return out.String() + "''" + strings.Repeat(")", n)
	}
	quote := func(i int) string {
		return "'" + base64.StdEncoding.EncodeToString([]byte{byte('a' + i%26), byte('a' + i/26)}) + "'"
	}
	bomb := compressed(t, func(w io.Writer) io.WriteCloser { f, _ := flate.NewWriter(w, 9); return f }, strings.Repeat("a", 1<<20))
	long := strings.Repeat("YWFh", maxTextBytes/4)
	const get = " eval(file_get_contents($u));"
	for name, test := range map[string]struct{ src, reason string }{
		"alternatives": {"$b=" + choice(maxTexts, quote) + "; $u=base64_decode($b);", "locality-text-limit"},
		"input length": {"$b='" + long + "YWFh'; $u=base64_decode($b);", "locality-text-limit"},
		"joined":       {"$b='" + long + "'.'YWFh'; $u=base64_decode($b);", "locality-text-limit"},
		"part":         {"$b='" + long + "YWFh'; $u=base64_decode('YWFh'.$b);", "locality-text-limit"},
		"expansion":    {"$u=gzinflate(base64_decode('" + bomb + "'));", "decode-output-limit"},
		"work":         {"$b=" + choice(31, func(i int) string { return quote(i) + ".$a" }) + "; $a='" + strings.Repeat("a", 60<<10) + "'; $u=" + strings.Repeat("strrev('a'.", 10) + "$b" + strings.Repeat(")", 10) + ";", "decode-work-limit"},
	} {
		t.Run(name, func(t *testing.T) {
			r := Analyze(context.Background(), []byte("<?php "+test.src+get))
			if r.Status != StatusResourceLimit || r.Reason != "resource_limit: "+test.reason {
				t.Errorf("%v %s", r.Status, r.Reason)
			}
			r = Analyze(context.Background(), []byte("<?php "+test.src+get+" eval(curl_exec($c));"))
			if r.Status != StatusAnalyzed || !slices.Contains(r.PrecisionLoss, test.reason) {
				t.Errorf("proven flow lost: %v %s %v", r.Status, r.Reason, r.PrecisionLoss)
			}
			// The same value without a decoder is no limit.
			r = Analyze(context.Background(), []byte("<?php "+test.src+" eval(file_get_contents($b)); $z=strrev('a');"))
			if r.Status != StatusAnalyzed {
				t.Errorf("limit without a decoder: %v %s", r.Status, r.Reason)
			}
		})
	}
	// At the limits.
	requireDecoded(t, map[string]string{
		"alternatives": "$b=" + choice(maxTexts-2, quote) + "; if ($c) $b='B64'; $u=base64_decode($b);" + get,
		"joined":       "$u=base64_decode('B64'.'" + strings.Repeat("=", maxTextBytes-len(addr64)) + "');" + get,
		"length":       "$u=base64_decode('B64" + strings.Repeat("=", maxTextBytes-len(addr64)) + "');" + get,
	})
}
