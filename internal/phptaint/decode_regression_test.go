package phptaint

import (
	"context"
	"slices"
	"testing"
)

func TestDecodedSpreadKeys(t *testing.T) {
	const read = " eval(file_get_contents(strrev($u)));"
	requireDecoded(t, map[string]string{
		"negative offset":       "$u=[-2=>'a',...['REV']][-1];" + read,
		"large negative offset": "$u=[-5000000000=>'a',...['REV']][-4999999999];" + read,
	})
	requireUndecoded(t, map[string]string{
		"other position":            "$u=[-2=>'a',...['REV','x']][0];" + read,
		"overwritten spread":        "$u=[...['REV'],0=>'x'][0];" + read,
		"overwritten string":        "$u=[...['k'=>'REV'],'k'=>'x']['k'];" + read,
		"overwritten before spread": "$u=['k'=>'REV',...['k'=>'x']]['k'];" + read,
	})
	requireFetchPath(t, ConfidenceHigh, []fetchPathCase{
		{"old spread length", "$a=[-2=>'a','b',-1=>'x']; $u=[...$a,'URL'][3]; $y=strrev($y); eval(file_get_contents($u));", BasisLiteral},
		{"old reference", "$a=[-2=>'a',&$u]; $a[0]='URL'; $y=strrev($y); eval(file_get_contents($u));", BasisLiteral},
	})
}

func TestDecoderSpreadNames(t *testing.T) {
	const get = "function get($u='REV'){return file_get_contents(strrev($u));}"
	requireUndecoded(t, map[string]string{
		"parenthesized unknown": get + "eval(get(...(['U'=>'x'])));",
		"nested unknown":        get + "eval(get(...[...['U'=>'x']]));",
		"nested duplicate":      get + "eval(get(...[...['x']],u:'REV'));",
		"forwarded unknown":     get + "function w(...$args){return get(...$args);} eval(w(U:'x'));",
		"forwarded unpack":      get + "function w(...$args){return get(...$args);} eval(w(...['U'=>'x']));",
		"overwritten parameter": get + "eval(get(...[...['u'=>'REV'],'u'=>'x']));",
	})
}

func TestWithheldNestedValues(t *testing.T) {
	const read = " eval(file_get_contents($u));"
	for name, src := range map[string]string{
		"array":            "$u=implode([0=>['a'],0=>$unknown][0]);" + read,
		"element":          "$u=strrev([0=>['a'],0=>$unknown][0][0]);" + read,
		"whole":            "$u=strrev([0=>'a',0=>$unknown][$k]);" + read,
		"foreach":          "foreach ([0=>'a',0=>$unknown] as $v) $u=strrev($v);" + read,
		"spread":           "$u=strrev([...[0=>'a',0=>$unknown]][0]);" + read,
		"parameter spread": "function f($a){return file_get_contents(strrev([...$a,0=>$unknown][0]));} eval(f(['a']));",
	} {
		r := Analyze(context.Background(), []byte("<?php "+src))
		if r.Status != StatusAnalyzed || len(r.Results) != 1 || r.Results[0].Confidence != ConfidenceLow || !slices.Contains(r.PrecisionLoss, "unresolved-static-decode") {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

func TestDecodedUnpackPositions(t *testing.T) {
	const two = "function get($x,$u='REV'){return file_get_contents(strrev($u));}"
	const three = "function get($x,$y,$u='REV'){return file_get_contents(strrev($u));}"
	requireUndecoded(t, map[string]string{
		"overwritten positional":       two + "eval(get(...[...['REV','a'],1=>'x']));",
		"legacy shorter":               three + "eval(get(...[-2=>'x','y',0=>'z']));",
		"wrapped spread":               two + "eval(get(...[...(['x','REV']),1=>'x']));",
		"named followed by positional": two + "eval(get(...['u'=>'REV',0=>'x']));",
	})
	requireHelperFlow(t, ConfidenceHigh, map[string]string{
		"legacy default":    "function get($x,$y,$u='URL'){return file_get_contents($u);} $d=strrev('a'); eval(@get(...[-2=>'x','y',0=>'z']));",
		"nested named last": hidden.Replace("function get($x,$u='x'){return file_get_contents(strrev($u));} eval(@get('a',...[...['u'=>'x'],'u'=>'REV']));"),
	})
}

func TestAppendSameAlternative(t *testing.T) {
	requireUndecoded(t, map[string]string{
		"empty separator":  "$b=$c?'e//:p':'tth'; $u=strrev(implode('',[$b,$b])); eval(file_get_contents($u));",
		"self append":      "$b=$c?'e//:p':'tth'; $b.=$b; eval(file_get_contents(strrev($b)));",
		"interpolation":    "$b=$c?'e//:p':'tth'; $u=strrev(\"$b$b\"); eval(file_get_contents($u));",
		"repeated element": "$b=$c?'e//:p':'tth'; $u=strrev(implode([$b,$b])); eval(file_get_contents($u));",
	})
}

func TestOverwriteKeepsCompleteInputs(t *testing.T) {
	for name, src := range map[string]string{
		"scalar":            "$u=strrev([0=>['x'],0=>'a'][0]);",
		"list alternatives": "$u=implode([0=>['x'],0=>($c?['a']:['b'])][0]);",
		"separate element":  "$u=strrev([0=>'x',0=>$unknown,1=>'y'][1]);",
	} {
		r := Analyze(context.Background(), []byte("<?php "+src+" eval(file_get_contents($u));"))
		if r.Status != StatusAnalyzed || len(r.Results) != 1 || r.Results[0].Confidence != ConfidenceLow || slices.Contains(r.PrecisionLoss, "unresolved-static-decode") {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

func TestDecodedParameterSpread(t *testing.T) {
	const helper = "function get($x){$u=[-2=>'a',...$x]; return file_get_contents(strrev($u"
	requireHelperFlow(t, ConfidenceHigh, map[string]string{
		"negative": hidden.Replace(helper + "[-1]));} eval(@get(['REV','x']));"),
	})
	requireUndecoded(t, map[string]string{
		"other index": helper + "[0]));} eval(get(['REV','x']));",
		"overwritten": "function get($x){$u=[...$x,0=>'a']; return file_get_contents(strrev($u[0]));} eval(get(['REV']));",
	})
}

// PHP writes the word Array for an array inside a text. CSM does not follow
// that, so the lost address has to show up as a gap.
func TestArrayInsideTextIsReported(t *testing.T) {
	for name, src := range map[string]string{
		"list element":  "$u=strrev(implode([['a'],'REV']));",
		"later element": "$u=strrev(implode('',['REV',$c?['a']:'']));",
		"concatenation": "$u=strrev(['a'].'REV');",
		"append":        "$b=['a']; $b.='REV'; $u=strrev($b);",
	} {
		r := Analyze(context.Background(), []byte(hidden.Replace("<?php "+src+" eval(file_get_contents($u));")))
		if r.Status != StatusAnalyzed || !slices.Contains(r.PrecisionLoss, "unresolved-static-decode") {
			t.Errorf("%s: %+v", name, r)
		}
	}
	r := Analyze(context.Background(), []byte("<?php $u=strrev(implode(['a','b'])); $a=['x']; eval(file_get_contents($u));"))
	if slices.Contains(r.PrecisionLoss, "unresolved-static-decode") {
		t.Errorf("unrelated array: %+v", r)
	}
}
