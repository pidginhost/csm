package phptaint

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"testing"
)

const listFetch = "file_get_contents('data://text/plain,echo%207%3B')"

func TestListValues(t *testing.T) {
	for name, tc := range map[string]struct {
		src     string
		source  string
		dropped bool
	}{
		"grouped nested list":        {`[(['k'=>$v])]=[['k'=>FETCH]]; eval($v);`, "$v", false},
		"grouped nested reference":   {`$a=[['']]; [([&$v])] = $a; $v=FETCH; eval($a[0][0]);`, "$a", false},
		"grouped loop target":        {`foreach ([[[FETCH]]] as [([$v])]) eval($v);`, "$v", false},
		"keyed reference after hole": {`$a=['x'=>[0,'']]; list('x'=>list(,&$v))=$a; $v=FETCH; eval($a['x'][1]);`, "$a", false},
		"grouped unresolved":         {`class C {public static $x;} [([C::$x])]=[[FETCH]]; eval(C::$x);`, "", true},
		"hole":                       {`[,$v]=[0,FETCH]; eval($v);`, "$v", false},
		"list in index":              {`$x=$b[([$v]=[FETCH])[0]]=''; eval($x); eval($v);`, "$v", false},
		"list in loop target":        {`foreach ([['']] as [$b[([$v]=[FETCH])[0]]]) {} eval($b['echo 7;']); eval($v);`, "$v", false},
		"list in yield":              {`function g(){yield ([$v]=[FETCH])[0];} foreach(g() as $x) eval($x);`, "$x", false},
		"yield in list key":          {`function g(){ [(yield FETCH) ?? 'a'=>$v]=['a'=>'']; eval($v); } foreach(g() as $x) eval($x);`, "$x", false},
		"list in delegate":           {`function g(){ $x=yield from ([$v]=[FETCH]); eval($x ?? ''); eval($v); } foreach(g() as $unused) {}`, "$v", false},
		"cast sent back":             {`function g(){ $o=new stdClass; $o->a=FETCH; ['a'=>$v]=yield (array)$o; eval($v); } $g=g(); $g->send($g->current());`, "$v", false},
		"cast key in foreach":        {`$o=new stdClass; $o->strlen=FETCH; foreach (['strlen'=>$v]=(array)$o as $k=>$x) eval("return $k('');");`, "", false},
		"cast in foreach":            {`$o=new stdClass; $o->a=FETCH; foreach (['a'=>$v]=(array)$o as $x) eval($x);`, "$x", false},
		"sent back":                  {`function g(){ [$v]=yield [FETCH]; eval($v); } $g=g(); $g->send($g->current());`, "$v", false},
		"computed property":          {`class C {public $a; function get(){return $this->a;} function run(){ $n='a'; [$this->$n]=[FETCH]; eval($this->get()); }} (new C)->run();`, "$this", false},
		"computed list write":        {`$x=['']; $o=new stdClass; [&$o->a]=$x; $name='a'; [$o->$name]=[FETCH]; eval($x[0]);`, "$x", false},
		"computed reference write":   {`$x=['']; $o=new stdClass; [&$o->a]=$x; $name='a'; $o->$name=FETCH; eval($x[0]);`, "$x", false},
		"computed alias write":       {`$x=['']; $o=new stdClass; [&$o->a]=$x; $name='a'; $r=&$o->$name; $r=FETCH; eval($x[0]);`, "$x", false},
		"call argument":              {`function f($a){return $a[0];} $x=[FETCH]; eval(f([$a]=$x));`, "$x", false},
		"assigned cast":              {`$o=new stdClass; $o->a=FETCH; $x=['a'=>$v]=(array)$o; eval($x['a']);`, "$x", false},
		"cast in sink":               {`$o=new stdClass; $o->a=FETCH; eval((['a'=>$v]=(array)$o)['a']);`, "$o", false},
		"cast returned":              {`function f(){ $o=new stdClass; $o->a=FETCH; return ['a'=>$v]=(array)$o; } eval(f()['a']);`, "f", false},
		"copy between lists":         {`$o=new stdClass; $o->a=FETCH; ['a'=>$x]=$copy=['a'=>$v]=(array)$o; eval($copy['a']);`, "$copy", false},
		"copy of chained lists":      {`$o=new stdClass; $o->a=FETCH; $copy=['a'=>$x]=['a'=>$v]=(array)$o; eval($copy['a']);`, "$copy", false},
		"cast in chain":              {`$o=new stdClass; $o->a=FETCH; ['a'=>$x]=['a'=>$v]=(array)$o; eval($x);`, "$x", false},
		"reference in chain":         {`$a=['']; [$x]=[&$v]=$a; $v=FETCH; eval($a[0]);`, "$a", false},
		"target only":                {`$v=FETCH; $x=[$v]=['']; eval($x[0]);`, "", false},
		"object copy":                {`$o=new stdClass; $o->a=FETCH; $o->b=''; ['a'=>$v]=(array)($copy=$o); eval($copy->b); eval($v);`, "$v", false},
		"cast in index":              {`$o=new stdClass; $o->a=FETCH; $x=$b[(['a'=>$v]=(array)$o)['a']]=''; eval($x); eval($v);`, "$v", false},
		"cast in yield":              {`function g(){ $o=new stdClass; $o->a=FETCH; yield ['a'=>$v]=(array)$o; } foreach(g() as $x) eval($x['a']);`, "$x", false},
		"nested scope":               {`$o=new stdClass; $o->a=FETCH; ['a'=>$v]=(array)$o; eval((function($o){return (['a'=>$x]=(array)$o)['a'];})((object)['a'=>'']));`, "", false},
		"cast into static":           {`class C {public static $x;} $o=new stdClass; $o->a=FETCH; C::$x=['a'=>$v]=(array)$o; eval(C::$x['a']);`, "", true},
		"keyed reverse loss":         {`class C {public static $x=['k'=>''];} ['k'=>&$v]=C::$x; $v=FETCH; eval(C::$x['k']);`, "", true},
		"unrelated property write":   {`$a=['']; $o=new stdClass; [&$o->a]=$a; $o->b=FETCH; eval($a[0]);`, "", false},
		"different reference":        {`$a=['']; $o=new stdClass; [&$o->a]=$a; $o=(object)['a'=>FETCH]; eval($a[0]);`, "", false},
		"clean cast":                 {`$o=new stdClass; $o->a=FETCH; $p=(object)['a'=>'']; $x=['a'=>$v]=(array)$p; eval($x['a']);`, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			src := "<?php " + strings.ReplaceAll(tc.src, "FETCH", listFetch)
			r := Analyze(context.Background(), []byte(src))
			match := len(r.Results) == 0 && tc.source == ""
			if tc.source != "" {
				match = len(r.Results) == 1 && r.Results[0].Source == tc.source && r.Results[0].Confidence == ConfidenceHigh
			}
			if r.Status != StatusAnalyzed || !match || slices.Contains(r.PrecisionLoss, "unresolvable-assign-target") != tc.dropped {
				t.Errorf("got %+v, want source %q, dropped %v", r, tc.source, tc.dropped)
			}
			f := mustParse(t, src)
			if got, want := taintedLocalsFallback(f, summaryTables{}), taintedLocals(f, summaryTables{}); !reflect.DeepEqual(got, want) {
				t.Errorf("fallback = %v, solver = %v", got, want)
			}
		})
	}
}

func TestListChainSharesProperties(t *testing.T) {
	const n = 200
	src := "<?php $o=new stdClass; $o->a=" + listFetch + "; ['a'=>$x]=" + strings.Repeat("['a'=>$v]=", n) + "(array)(" + strings.Repeat("$missing ?? ", n) + "$o); eval($x);"
	r := Analyze(context.Background(), []byte(src))
	if r.Status != StatusAnalyzed || len(r.Results) != 1 || r.Results[0].Source != "$x" {
		t.Fatalf("chain: %+v", r)
	}
	c, ok := compileAssignments(mustParse(t, src), summaryTables{})
	if !ok {
		t.Fatal("failed to compile chain")
	}
	origins := 0
	for _, a := range c.assignments {
		origins += len(a.origins)
	}
	if origins > 10*n {
		t.Errorf("%d origins for %d bindings and alternatives", origins, n)
	}
}

func TestListDecoderAroundYield(t *testing.T) {
	const src = `<?php function g(){ [$v]=[base64_decode(yield file_get_contents('data://text/plain,ZWNobyA3Ow=='))]; eval($v); } $g=g(); $g->send($g->current());`
	r := Analyze(context.Background(), []byte(src))
	if r.Status != StatusAnalyzed || len(r.Results) != 1 || r.Results[0].Source != "$v" || r.Results[0].Confidence != ConfidenceCertain {
		t.Errorf("want one decoded flow through v, got %+v", r)
	}
}

func TestListPropertyRoute(t *testing.T) {
	const src = `<?php function f($path){ $o=new stdClass; $o->a=file_get_contents($path); return ['a'=>$v]=(array)$o; } eval(f('data://text/plain,echo%207%3B')['a']);`
	r := Analyze(context.Background(), []byte(src))
	if r.Status != StatusAnalyzed || len(r.Results) != 1 || r.Results[0].Basis != BasisCallArgument || r.Results[0].Confidence != ConfidenceHigh {
		t.Errorf("want one flow from the caller's path, got %+v", r)
	}
}
