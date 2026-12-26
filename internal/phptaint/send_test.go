package phptaint

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

// send() gives a generator the value of the yield it is paused at.
func TestGeneratorSentValue(t *testing.T) {
	for name, tc := range map[string]struct{ src, source string }{
		"assigned":               {`function g(){ $x=yield; eval($x); } $g=g(); $g->current(); $g->send(FETCH);`, "$x"},
		"sink":                   {`function g(){ eval(yield); } $g=g(); $g->current(); $g->send(FETCH);`, "yield"},
		"yields something":       {`function g(){ $x=yield 'n'; eval($x); } $g=g(); $g->current(); $g->send(FETCH);`, "$x"},
		"nullsafe":               {`function g(){ $x=yield; eval($x); } $g=g(); $g->current(); $g?->send(FETCH);`, "$x"},
		"variable":               {`function g(){ $x=yield; eval($x); } $g=g(); $g->current(); $t=FETCH; $g->send($t);`, "$x"},
		"from a function":        {`function g(){ $x=yield; eval($x); } function run($g){ $g->current(); $g->send(FETCH); } run(g());`, "$x"},
		"from a method":          {`function g(){ $x=yield; eval($x); } class C { function run($g){ $g->current(); $g->send(FETCH); } } (new C)->run(g());`, "$x"},
		"from same methods":      {`function g(){ $x=yield; eval($x); } class C { function run($g){ $g->current(); $g->send(FETCH); } } class E { function run($g){} } (new C)->run(g());`, "$x"},
		"from a closure":         {`function g(){ $x=yield; eval($x); } $run=function($g){ $g->current(); $g->send(FETCH); }; $run(g());`, "$x"},
		"from an arrow":          {`function g(){ $x=yield; eval($x); } $run=fn($g)=>[$g->current(),$g->send(FETCH)]; $run(g());`, "$x"},
		"generator method":       {`class C { function g(){ $x=yield; eval($x); } } $g=(new C)->g(); $g->current(); $g->send(FETCH);`, "$x"},
		"generator closure":      {`$f=function(){ $x=yield; eval($x); }; $g=$f(); $g->current(); $g->send(FETCH);`, "$x"},
		"inside a list":          {`function g(){ [$x]=yield; eval($x); } $g=g(); $g->current(); $g->send([FETCH]);`, "$x"},
		"inside an index":        {`function g(){ $x=$b[yield]=''; eval($x); } $g=g(); $g->current(); $g->send(FETCH);`, ""},
		"yielded again":          {`function g(){ yield (yield); } $g=g(); $g->current(); $g->send(FETCH); eval($g->current());`, "$g"},
		"returned":               {`function g(){ return yield; } $g=g(); $g->current(); $g->send(FETCH); eval($g->getReturn());`, "$g"},
		"through a delegate":     {`function i(){ $x=yield; eval($x); } function g(){ yield from i(); } $g=g(); $g->current(); $g->send(FETCH);`, "$x"},
		"relayed":                {`function a(){ $x=yield; $b=b(); $b->current(); $b->send($x); } function b(){ $y=yield; eval($y); } $a=a(); $a->current(); $a->send(FETCH);`, "$y"},
		"list as argument":       {`function g(){ $x=yield; eval($x['a']); } $o=new stdClass; $o->a=FETCH; $g=g(); $g->current(); $g->send(['a'=>$v]=(array)$o);`, "$x"},
		"nested send":            {`function g(){ while (1) { $x=yield 'n'; if ($x!=='n') eval($x); } } $g=g(); $g->current(); $g->send($g->send(FETCH));`, "$x"},
		"send in an index":       {`function g(){ $x=yield; eval($x); } $g=g(); $g->current(); $b[$g->send(FETCH)]='';`, "$x"},
		"clean":                  {`function g(){ $x=yield; eval($x); } $g=g(); $g->current(); $g->send('echo 1;'); $t=FETCH;`, ""},
		"index of an argument":   {`function g(){ $x=yield; eval($x); } $g=g(); $g->current(); $g->send($b[FETCH]='');`, ""},
		"own yields only":        {`function g(){ yield 'n'; yield 'm'; } $g=g(); $g->send(FETCH); eval($g->current());`, ""},
		"sent by a nested scope": {`function g(){ $x=yield; eval($x); } $t=FETCH; $f=function($g){ $t='n'; $g->current(); $g->send($t); }; $f(g());`, ""},
		"no generator":           {`class C { function send($x){} } (new C)->send(FETCH); eval('');`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			src := "<?php " + strings.ReplaceAll(tc.src, "FETCH", listFetch)
			r := Analyze(context.Background(), []byte(src))
			var got []string
			for _, f := range r.Results {
				got = append(got, f.Source)
				if f.Confidence != ConfidenceHigh {
					t.Errorf("confidence %v, want high", f.Confidence)
				}
			}
			if r.Status != StatusAnalyzed || strings.Join(got, " ") != tc.source {
				t.Errorf("got %+v, want a flow from %q", r, tc.source)
			}
			f := mustParse(t, src)
			tables := summaryTables{sent: setOf(grade{conf: ConfidenceLow, basis: BasisUnresolved, offset: 3})}
			if got, want := fallbackScope(f, tables), solveLocals(f, tables); !reflect.DeepEqual(got, want) {
				t.Errorf("fallback = %+v, solver = %+v", got, want)
			}
		})
	}
}

func TestGeneratorSentConfidence(t *testing.T) {
	const drive = ` $g=g(); $g->current(); $g->send(`
	for name, tc := range map[string]struct {
		src  string
		conf Confidence
	}{
		"plain":            {`function g(){ eval(yield); }` + drive + `file_get_contents($p));`, ConfidenceLow},
		"decoded inside":   {`function g(){ eval(base64_decode(yield)); }` + drive + `file_get_contents($p));`, ConfidenceCertain},
		"decoded later":    {`function g(){ $x=yield; eval(base64_decode($x)); }` + drive + `file_get_contents($p));`, ConfidenceCertain},
		"decoded outside":  {`function g(){ eval(yield); }` + drive + `base64_decode(file_get_contents($p)));`, ConfidenceCertain},
		"decoded by relay": {`function a(){ $b=g(); $b->current(); $b->send(base64_decode(yield)); } function g(){ eval(yield); } $a=a(); $a->current(); $a->send(file_get_contents($p));`, ConfidenceCertain},
		"path from caller": {`function g(){ eval(yield); } function run($g,$p){ $g->current(); $g->send(file_get_contents($p)); } run(g(),'data://text/plain,echo%207%3B');`, ConfidenceHigh},
	} {
		t.Run(name, func(t *testing.T) {
			r := Analyze(context.Background(), []byte("<?php "+tc.src))
			if r.Status != StatusAnalyzed || len(r.Results) != 1 || r.Results[0].Confidence != tc.conf {
				t.Errorf("got %+v, want one flow with confidence %v", r, tc.conf)
			}
		})
	}
}

func TestNestedSendsStayLinear(t *testing.T) {
	const n = 1000
	f := mustParse(t, "<?php "+strings.Repeat("$g->send(", n)+"curl_exec($h)"+strings.Repeat(")", n)+";")
	c, ok := compileAssignments(f, summaryTables{})
	if !ok {
		t.Fatal("failed to compile")
	}
	origins := 0
	for _, a := range c.assignments {
		origins += len(a.origins)
	}
	if origins > 4*n || solveLocals(f, summaryTables{}).sent.isEmpty() {
		t.Errorf("%d origins for %d calls", origins, n)
	}
}
