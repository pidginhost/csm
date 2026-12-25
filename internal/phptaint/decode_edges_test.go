package phptaint

import (
	"compress/flate"
	"context"
	"encoding/base64"
	"io"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/VKCOM/php-parser/pkg/ast"
)

func TestAppendPrefixReads(t *testing.T) {
	requireDecoded(t, map[string]string{
		"fetch in append":        "$b='REV'; $b.=file_get_contents(strrev($b)); eval($b);",
		"fetch in second append": "$b='e//:'; $b.='ptth'; $b.=file_get_contents(strrev($b)); eval($b);",
		"nested assignment":      "$b='HEX'; $b.=($u=hex2bin($b)); eval(file_get_contents($u));",
		"interpolated name":      `$b='68'; $b.='74'; $b.=str_replace('68','',"${b}"); $b.='703a2f2f65'; eval(file_get_contents(hex2bin($b)));`,
		"after closure":          "$b='REV'; $b.=($c?function(){}:file_get_contents(strrev($b))); eval($b);",
	})
	requireUndecoded(t, map[string]string{
		"future suffix": "$b='e//:'; $b.=($c?file_get_contents(strrev($b)):'ptth'); eval($b);",
	})
}

func TestConsumedTextLimits(t *testing.T) {
	long := "'" + strings.Repeat("x", maxTextBytes+1) + "'"
	var choices strings.Builder
	for i := range maxTexts + 1 {
		choices.WriteString("$x='" + strconv.Itoa(i) + "';")
	}
	for name, src := range map[string]string{
		"list":                               "$u=implode([" + long + "]);",
		"separator":                          "$u=join(" + long + ",['a','b']);",
		"list alternatives":                  choices.String() + "$u=implode([$x]);",
		"independent choices after growth":   strings.ReplaceAll(choices.String(), "='", "="+strings.Repeat("''.", 100)+"'") + "$x='a'; while ($c) $x.='x'; $u=strrev($x);",
		"independent choices beside cycle":   choices.String() + "$x=$x.''; $u=strrev($x);",
		"independent choices beside decoder": choices.String() + "$x=strrev($x); $u=strrev($x);",
		"prefix in append":                   "$b=" + long + "; $b.=($u=strrev($b));",
	} {
		r := Analyze(context.Background(), []byte("<?php "+src+" eval(file_get_contents($u));"))
		if r.Status != StatusResourceLimit || r.Reason != "resource_limit: locality-text-limit" {
			t.Errorf("%s: %+v", name, r)
		}
	}
	for name, src := range map[string]string{
		"growth in list":      "$x='a'; while($c) $x.='x'; $u=implode([$x]);",
		"partial run":         "$x='a'; $x.=$unknown; $u=strrev($x);",
		"nested partial run":  "$x='a'; $x.=$unknown; $u=strrev('b'.$x);",
		"partial alternative": "$x='a'; $x.=$unknown; $u=strrev($c?'e':$x);",
	} {
		r := Analyze(context.Background(), []byte("<?php "+src+" eval(file_get_contents($u));"))
		if r.Status != StatusAnalyzed || !slices.Contains(r.PrecisionLoss, "unresolved-static-decode") {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

func TestOverwriteDoesNotDecode(t *testing.T) {
	const get = " eval(file_get_contents($u));"
	requireUndecoded(t, map[string]string{
		"nested array":              "$u=strrev([0=>['REV'],0=>['x']][0][0]);" + get,
		"nested list":               "$u=implode([0=>['ht','tp://e'],0=>['x']][0]);" + get,
		"overwritten decoded value": "$u=[0=>strrev('REV'),0=>'x'][0];" + get,
		"list via element":          "$u=implode([[0=>'ht',0=>'x'][0],'tp://e']);" + get,
		"negative key":              "$u=implode([-2=>'ht','tp://e',-1=>'x']);" + get,
	})
	requireDecoded(t, map[string]string{
		"overwritten negative key": "$u=implode([-2=>'ht','x',-1=>'tp://e']);" + get,
		"binary key":               `$u=implode([b"0"=>'x',0=>'ht','tp://e']);` + get,
	})
}

func TestUnresolvedHelperPreservesFlow(t *testing.T) {
	const body = "function get(){return file_get_contents(strrev('REV'));}"
	requireUndecoded(t, map[string]string{
		"unrelated method":    "class A{" + body + "} class B{} eval((new B)->get());",
		"unresolved function": "namespace A {" + body + "} namespace B { eval(get()); }",
		"callable":            body + " eval(get(...));",
	})
}

func TestRunRelationIsolation(t *testing.T) {
	const get = " eval(file_get_contents($u));"
	requireUndecoded(t, map[string]string{
		"skips middle":         "$u=chr(104); $u.='x'; $u.='ttp://e';" + get,
		"reorders":             "$u='h'; $u.='tp://e'; $u.=chr(116);" + get,
		"joins partial prefix": "$b='ht'; $b.='x'; $u=implode([$b,'tp://e']);" + get,
	})
	requireFetchPath(t, ConfidenceHigh, []fetchPathCase{
		{"old implicit index", "$a=[-2=>'a','URL']; $y=strrev($y); $u=$a[0];" + get, BasisLiteral},
		{"old element relation", "$u=[0=>'URL',0=>'x'][0]; $y=strrev($y);" + get, BasisLiteral},
		{"old nested relation", "$u=[0=>['URL'],0=>['x']][0][0]; $y=strrev($y);" + get, BasisLiteral},
		{"old partial relation", "$b='ht'; $b.='x'; $u=$b.'tp://e'; $y=strrev($y);" + get, BasisLiteral},
		{"old read relation", "$b='x'; $b.=($u=$b); $b.='URL'; $y=strrev($y);" + get, BasisLiteral},
	})
}

func TestPlainSchemeExcludesEscapeBytes(t *testing.T) {
	requireUndecoded(t, map[string]string{
		"end of escape": `$b="\x4f"; eval(file_get_contents($b.'tp://e'));`,
	})
	requireDecoded(t, map[string]string{
		"alternative": `$u=$c?"\ftp://e":strrev('REV'); eval(file_get_contents($u));`,
	})
}

func TestAppendReadIdentity(t *testing.T) {
	requireUndecoded(t, map[string]string{
		"repeated prefix":             "$b=$c?'e//:p':'tth'; $b.=($u=strrev($b.$b)); eval(file_get_contents($u));",
		"repeated prefix in function": "$b=$c?'#':'t'; $b.=($u=str_replace($b,$b,'h##p://e')); eval(file_get_contents($u));",
	})
}

func TestWithheldDecoderInputs(t *testing.T) {
	for name, src := range map[string]string{
		"unknown final value": "$u=strrev([0=>'a',0=>$unknown][0]);",
		"unknown final list":  "$u=implode([0=>'a',0=>$unknown]);",
		"prefix inside run":   "$b='a'; $b.=$unknown; $b.=($u=strrev($b));",
	} {
		r := Analyze(context.Background(), []byte("<?php "+src+" eval(file_get_contents($u));"))
		if r.Status != StatusAnalyzed || !slices.Contains(r.PrecisionLoss, "unresolved-static-decode") {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

func TestDecodedAlternativesKeepRequest(t *testing.T) {
	requireFetchPath(t, ConfidenceHigh, []fetchPathCase{
		{"unresolved method", "class A { function get(){return file_get_contents($c?strrev('x/dilavni.elpmaxe//:ptth'):$_GET['u']);} } class B {} eval((new B)->get());", BasisRequest},
	})
}

func TestHelperDecoderInvalidBindings(t *testing.T) {
	const get = "function get($u='REV'){return file_get_contents(strrev($u));}"
	requireUndecoded(t, map[string]string{
		"unpacked duplicate":   get + "eval(get(...['x'],u:'REV'));",
		"unpacked unknown":     get + "eval(get(...['U'=>'x']));",
		"unknown parameter":    get + "eval(get(U:'x'));",
		"repeated parameter":   get + "eval(get(u:'x',u:'REV'));",
		"duplicate positional": get + "eval(get('x',u:'REV'));",
	})
}

func TestImplodeUsesFinalPathStart(t *testing.T) {
	const get = " eval(file_get_contents($u));"
	requireUndecoded(t, map[string]string{
		"overwritten request":       "$u=implode([[0=>$_GET['u'],0=>'x'][0]]);" + get,
		"overwritten request array": "$u=implode([[0=>$_GET,0=>['x']][0][0]]);" + get,
		"overwritten server array":  "$u=implode([[0=>$_SERVER,0=>['HTTP_HOST'=>'x']][0]['HTTP_HOST']]);" + get,
		"overwritten empty":         "$u=implode([[0=>'',0=>'x'][0],$_GET['u']]);" + get,
		"run adds prefix":           "$b=''; $b.='x'; $u=implode([$b,$_GET['u']]);" + get,
	})
	requireFetchPath(t, ConfidenceHigh, []fetchPathCase{
		{"plain request", "$u=[0=>$_GET['u'],0=>'x'][0]; $y=strrev($y);" + get, BasisRequest},
		{"plain request array", "$u=[0=>$_GET,0=>['x']][0][0]; $y=strrev($y);" + get, BasisRequest},
		{"plain server array", "$u=[0=>$_SERVER,0=>['HTTP_HOST'=>'x']][0]['HTTP_HOST']; $y=strrev($y);" + get, BasisRequest},
		{"plain empty", "$u=[0=>'',0=>'x'][0].$_GET['u']; $y=strrev($y);" + get, BasisRequest},
		{"request after empty list item", "$u=implode(['',$_GET['u']]);" + get, BasisRequest},
	})
}

func TestInflateChargesReadAhead(t *testing.T) {
	packed := compressed(t, func(w io.Writer) io.WriteCloser { f, _ := flate.NewWriter(w, 9); return f }, strings.Repeat("x", 32<<10))
	data, err := base64.StdEncoding.DecodeString(packed)
	if err != nil {
		t.Fatal(err)
	}
	facts := newTextFacts(resolvedCallIndex{})
	key := foldKey{op: "gzinflate", option: 1, args: [3]int32{facts.literal(data)}}
	out, err := facts.run(key, 1)
	if err != errNotDecoded || out != nil || facts.decoded < len(data)+(32<<10) {
		t.Fatalf("got %d bytes, %v, charged %d", len(out), err, facts.decoded)
	}
	facts.decoded = maxDecodeWork - len(data) - 100
	if _, err = facts.run(key, 1); err != errDecodeWork || facts.decoded != maxDecodeWork {
		t.Errorf("err=%v, charged %d", err, facts.decoded)
	}
}

// The parser currently rejects the single-quoted binary spelling. Test
// those bytes directly at the boundary the path resolver consumes.
func TestBinaryQuotedValues(t *testing.T) {
	for _, value := range []string{"b'0'", "B'0'", `b"0"`, `B"0"`} {
		key := literalKey(&ast.ScalarString{Value: []byte(value)}, false, false)
		if !key.known || key.text != "0" {
			t.Errorf("%s: %+v", value, key)
		}
	}
	input, exact := literalText(&ast.ScalarString{Value: []byte(hidden.Replace("b'REV'"))})
	result, err := stringDecoders["strrev"].run([]byte(input), 0, maxDecodedBytes)
	if !exact || err != nil || string(result) != testURL {
		t.Fatalf("got %q, exact=%v err=%v", result, exact, err)
	}
}
