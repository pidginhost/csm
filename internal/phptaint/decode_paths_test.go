package phptaint

import (
	"compress/zlib"
	"context"
	"encoding/base64"
	"io"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestDecoderBindings(t *testing.T) {
	const read = " eval(file_get_contents($u));"
	requireUndecoded(t, map[string]string{
		"unknown option":            "$u=base64_decode('B64', Strict: true);" + read,
		"duplicate name":            "$u=base64_decode(string:'B64', string:'x');" + read,
		"reversed named list":       "$u=implode(separator:['ht','tp://e'],array:'');" + read,
		"import with builtin alias": "namespace X; use function Other\\f as strrev; $u=strrev('REV');" + read,
		"shadowed import":           "namespace A { function d($s){return '/l';} } namespace X {use function A\\d as strrev; $u=strrev('REV');" + read + "}",
		"negative length":           "$u='ht'.gzinflate('x',-1).'tp://e';" + read,
		"repeated operand":          "$x=$c?'e//:p':'tth'; $u=strrev($x.$x);" + read,
		"repeated argument":         "$x=$c?'#':'t'; $u=str_replace($x,$x,'h##p://e');" + read,
		"overwritten element":       "$u=implode([0=>'ht',0=>'x',1=>'tp://e']);" + read,
		"overwritten decoder input": "$u=strrev([0=>'REV',0=>'x'][0]);" + read,
	})
	requireDecoded(t, map[string]string{
		"positive code":      "$u=chr(codepoint:+104).'ttp://e';" + read,
		"binary string":      `$u=hex2bin(b"HEX");` + read,
		"binary escapes":     `$u=B"\x68ttp://e";` + read,
		"overwritten list":   "$u=implode([0=>'x',0=>'ht',1=>'tp://e']);" + read,
		"named list":         "$u=implode(array:['ht','tp://e'],separator:'');" + read,
		"import past shadow": "namespace A; function strrev($s){return '/l';} use function strrev as rev; $u=rev('REV');" + read,
	})
}

func TestRunsKeepOnlyCompleteTexts(t *testing.T) {
	const read = " eval(file_get_contents(hex2bin($b)));"
	requireUndecoded(t, map[string]string{
		"incomplete run":    "$b='HEX'; $b.='0';" + read,
		"closure parameter": "$f=function($b){ $b.='HEX';" + read + " };",
		"closure capture":   "$b='0'; $f=function() use ($b) { $b.='HEX';" + read + " };",
		"catch":             "try {} catch (Exception $b){ $b.='HEX';" + read + " }",
		"global":            "$b='0'; function f(){ global $b; $b.='HEX';" + read + " }",
		"foreach key":       "foreach($x as $b=>$v){ $b.='HEX';" + read + " }",
	})
	requireDecoded(t, map[string]string{
		"append expression": "eval(file_get_contents(hex2bin($b.='HEX')));",
		"case run":          "switch ($x){ case 1: $b='68'; $b.='7474703a2f2f65'; break;}" + read,
		"self read":         "$b='68'; $b.='74'; $b.=str_replace('68','',$b); $b.='703a2f2f65';" + read,
	})
}

func TestTextLossAtDecoder(t *testing.T) {
	var many strings.Builder
	for i := range maxTexts {
		many.WriteString("$x='" + strconv.Itoa(i) + "';")
	}
	for name, src := range map[string]string{
		"growing decoder": "$x='a'; while ($c) $x=strrev($x.'b');",
		"growing copy":    "$x='a'; while ($c) { $y=$x; $x=$y.'b'; }",
	} {
		r := Analyze(context.Background(), []byte("<?php "+src+" eval(file_get_contents(strrev($x)));"))
		if r.Status != StatusAnalyzed || !slices.Contains(r.PrecisionLoss, "unresolved-static-decode") {
			t.Errorf("%s: %v %s %v", name, r.Status, r.Reason, r.PrecisionLoss)
		}
	}
	for name, src := range map[string]string{
		"independent alternatives": "$x='0'.'a';" + many.String(),
		"independent long text":    "$x='q'.'" + strings.Repeat("a", maxTextBytes) + "'; $x='q';",
	} {
		r := Analyze(context.Background(), []byte("<?php "+src+" eval(file_get_contents(strrev($x)));"))
		if r.Status != StatusResourceLimit || r.Reason != "resource_limit: locality-text-limit" {
			t.Errorf("%s: %v %s %v", name, r.Status, r.Reason, r.PrecisionLoss)
		}
	}
}

func TestRejectedInflateChargesOutput(t *testing.T) {
	packed := compressed(t, func(w io.Writer) io.WriteCloser { return zlib.NewWriter(w) }, strings.Repeat("a", maxDecodedBytes))
	data, err := base64.StdEncoding.DecodeString(packed)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-1] ^= 1
	facts := newTextFacts(resolvedCallIndex{})
	key := foldKey{op: "gzuncompress", args: [3]int32{facts.literal(data)}}
	out, err := facts.run(key, 1)
	if err != errNotDecoded || len(out) != 0 || facts.decoded < maxDecodedBytes+len(data) {
		t.Fatalf("got %d bytes, %v, charged %d", len(out), err, facts.decoded)
	}
}

func TestReplaceEmptySearchRespectsWork(t *testing.T) {
	facts := newTextFacts(resolvedCallIndex{})
	facts.decoded = maxDecodeWork - 6
	key := foldKey{op: "str_replace", args: [3]int32{emptyText, emptyText, facts.literal([]byte("abc"))}}
	if out, err := facts.run(key, 3); err != errDecodeWork || out != nil || facts.decoded > maxDecodeWork {
		t.Errorf("got %q, %v, charged %d", out, err, facts.decoded)
	}
}

func TestHeredocWhitespace(t *testing.T) {
	const read = " eval(file_get_contents($u));"
	requireDecoded(t, map[string]string{
		"blank line":   "$u=str_replace(\"\\n\",'',<<<X\n  ht\n \n  tp://e\n  X);" + read,
		"escaped line": "$u=str_replace(\"\\n\",'',<<<X\n  ht\n  \\x74p://e\n  X);" + read,
	})
}

func TestDecoderImportForms(t *testing.T) {
	const read = " eval(file_get_contents($u));"
	requireUndecoded(t, map[string]string{
		"absolute import": `namespace X; use function \Other\strrev; $u=strrev('REV');` + read,
		"group":           `namespace X; use Other\{function strrev}; $u=strrev('REV');` + read,
		"relative":        `namespace X; $u=namespace\strrev('REV');` + read,
	})
}

func TestInvalidEscapeChargesSource(t *testing.T) {
	src := `<?php $u="\u{}` + strings.Repeat("x", maxTextBytes) + `"; eval(file_get_contents($u));`
	if _, _, err := resolveWithin(context.Background(), t, src, maxLocalityState, maxTextBytes/64); err != errLocalityState {
		t.Errorf("unescaping a full literal with insufficient work returned %v", err)
	}
}

func TestDecodedHelperScope(t *testing.T) {
	const helper = `namespace A { function readPath(){return file_get_contents(strrev('REV'));} } `
	requireUndecoded(t, map[string]string{
		"other namespace": helper + `namespace B {function readPath(){return file_get_contents($u);} eval(readPath());}`,
	})
	requireDecoded(t, map[string]string{
		"imported helper":  helper + `namespace B {use function A\readPath as read; eval(read());}`,
		"qualified helper": helper + `namespace B {eval(\A\readPath());}`,
	})
}

func TestAppendAfterArrayReference(t *testing.T) {
	requireFetchPath(t, ConfidenceHigh, []fetchPathCase{
		{"literal proof", "$a=[&$x]; $a.='URL'; eval(file_get_contents($a)); $v=strrev('a');", BasisLiteral},
	})
}
