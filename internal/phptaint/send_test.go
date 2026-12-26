package phptaint

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// send() gives a generator the value of the yield it is paused at.
func TestGeneratorSentValue(t *testing.T) {
	for name, tc := range map[string]struct{ src, source string }{
		"anonymous arguments":        {`function g(){ $x=yield; eval($x); } $t=FETCH; new class(new class(g()->send($t)) {}) {};`, "$x"},
		"anonymous assignment":       {`function g(){ $x=yield; eval($x); } new class($t=FETCH) {}; g()->send($t);`, "$x"},
		"object":                     {`function g(){ $x=yield; eval($x->a); } $o=new stdClass; $o->a=FETCH; g()->send($o);`, "$x"},
		"cast to array":              {`function g(){ ['a'=>$x]=yield; eval($x); } $o=new stdClass; $o->a=FETCH; g()->send((array)$o);`, "$x"},
		"other property":             {`function g(){ $x=yield; eval($x); } $o=new stdClass; $o->a=FETCH; $o->b=''; g()->send($o->b);`, ""},
		"method called yield":        {`class C { function yield(){ return file_get_contents(urldecode('data%3A%2F%2Ftext/plain,echo%207%3B')); } } function g(){ eval(yield); } g()->send('echo 8;');`, ""},
		"decoded path yielded again": {`function g(){yield (yield);} $g=g(); $g->send(file_get_contents(urldecode('data%3A%2F%2Ftext/plain,echo%207%3B'))); eval($g->current());`, "$g"},
		"other argument":             {`class M {function send($value,$tag) {echo $value;}} function g(){eval(yield);} g()->send(''); (new M)->send('msg',FETCH);`, ""},
		"named value":                {`function g(){eval(yield);} g()->send(value:FETCH);`, "yield"},
		"spread":                     {`function g(){eval(yield);} g()->send(...[FETCH]);`, "yield"},
		"conditional":                {`function g(){eval(yield);} if (true) {function run($g){$g->send(FETCH);}} run(g());`, "yield"},
		"arrow in method":            {`function g(){eval(yield);} class C { function f(){ return fn($g)=>$g->send(FETCH); } } ((new C)->f())(g());`, "yield"},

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
		"scopes both send":       {`function g(){ $x=yield; eval($x); } $o=new stdClass; $o->a=FETCH; g()->send(''); $f=function($o){ g()->send($o); }; $f('');`, ""},
		"first of two":           {`class M {function send($value,$tag) {return $value;}} function g(){eval(yield);} g()->send(''); (new M)->send(FETCH,'tag');`, ""},
		"empty spread":           {`function g(){eval(yield);} g()->send(FETCH,...[]);`, "yield"},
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

func TestSenderSolversByScope(t *testing.T) {
	for name, code := range map[string]string{
		"imported": `use function file_get_contents as readText; function f(){g()->send(readText('data://text/plain,echo%207%3B'));} f();`,
		"shadow":   `$t=FETCH; g()->send((fn($t)=>$t)(''));`,
		"closure":  `$f=function(){g()->send(FETCH);}; $f();`,
		"arrow":    `$f=fn()=>g()->send(FETCH); $f();`,
		"method":   `class C {function f(){g()->send(FETCH);}} (new C)->f();`,
		"iterator": `class C implements IteratorAggregate {function getIterator(): Traversable { yield FETCH; }} foreach(new C as $v) g()->send($v);`,
	} {
		t.Run(name, func(t *testing.T) {
			src := "<?php function g(){eval(yield);} " + strings.ReplaceAll(code, "FETCH", listFetch)
			root, status, reason := parseSource([]byte(src))
			if status != StatusAnalyzed {
				t.Fatal(reason)
			}
			all := collectScope(root)
			p := filePaths{root: root, tree: all.declarationTree(), calls: newResolvedCallIndex(all)}
			all.iterators = p.iterators(all)
			p.calls.iterators = all.iterators
			tables, _, err := functionSummaries(context.Background(), all)
			if err != nil {
				t.Fatal(err)
			}
			scopes, err := p.senders(context.Background(), all)
			if err != nil {
				t.Fatal(err)
			}
			if len(scopes) != 1 {
				t.Fatalf("got %d senders", len(scopes))
			}
			f := scopes[0]
			c, ok := compileAssignments(f, tables)
			if !ok {
				t.Fatal("failed to compile")
			}
			got, want := solveScope(c), fallbackScope(f, tables)
			if !reflect.DeepEqual(got, want) || got.sent.isEmpty() != (name == "shadow") {
				t.Errorf("compiled = %+v, fallback = %+v", got, want)
			}
		})
	}
}

func TestSendPathScopes(t *testing.T) {
	const code = `<?php function g(){eval(yield);} function run($p){$x=file_get_contents($p); new class(g()->send($x)) {}; return $x;} run('data://text/plain,echo%207%3B'); eval(run('/dev/null'));`
	r := Analyze(context.Background(), []byte(code))
	if r.Status != StatusAnalyzed || len(r.Results) != 2 {
		t.Fatalf("got %+v", r)
	}
	local, remote := r.Results[0], r.Results[1]
	if local.Source != "run" || local.Confidence != ConfidenceLow || remote.Source != "yield" || remote.Basis != BasisCallArgument || remote.ResolutionOffset != strings.Index(code, "run('data") {
		t.Errorf("got %+v", r)
	}
}

func TestSendSummaryRounds(t *testing.T) {
	const n = 200
	var code strings.Builder
	code.WriteString("<?php function g(){eval(yield);} function relay(){g()->send(str_rot13(yield));}")
	for i := range n {
		fmt.Fprintf(&code, "function send%d($p){relay()->send(file_get_contents($p));} send%d('data://text/plain,rpub%%207%%3B');", i, i)
	}
	before := summaryBodyEvals.Load()
	r := Analyze(context.Background(), []byte(code.String()))
	if r.Status != StatusAnalyzed || len(r.Results) != 1 || r.Results[0].Confidence != ConfidenceCertain || r.Results[0].ResolutionOffset != strings.Index(code.String(), "send0('data") {
		t.Fatalf("got %+v", r)
	}
	if evals := summaryBodyEvals.Load() - before; evals > 3*(n+2) {
		t.Errorf("%d evaluations for %d senders", evals, n)
	}
}

func TestSendDeclarationOrder(t *testing.T) {
	decls := []string{
		"function get($p){return file_get_contents($p);}",
		"function run($p){g()->send(get($p));}",
		"function g(){yield str_rot13(yield);}",
		"function drive($p){$g=g();$g->send(get($p));eval($g->current());}",
	}
	var want string
	for i, order := range permutations(decls) {
		src := "<?php " + strings.Join(order, "") + "drive('data://text/plain,rpub%207%3B');run('/dev/null');"
		r := Analyze(context.Background(), []byte(src))
		if r.Status != StatusAnalyzed || len(r.Results) != 1 || r.Results[0].Confidence != ConfidenceCertain || r.Results[0].Basis != BasisCallArgument || r.Results[0].ResolutionOffset != strings.Index(src, "drive('data") {
			t.Fatalf("order %d: %+v", i, r)
		}
		got := reportFingerprint(r)
		if i == 0 {
			want = got
		} else if got != want {
			t.Errorf("order %d: %s, want %s", i, got, want)
		}
	}
}

func TestSendersCheckCancellation(t *testing.T) {
	root, status, reason := parseSource([]byte("<?php function g(){yield;} g()->send(''); function run(){g()->send('');}"))
	if status != StatusAnalyzed {
		t.Fatal(reason)
	}
	all := collectScope(root)
	p := filePaths{root: root, tree: all.declarationTree(), calls: newResolvedCallIndex(all)}
	ctx := newCancelOnErrCheck(2)
	t.Cleanup(ctx.cancel)
	if _, err := p.senders(ctx, all); err != context.Canceled {
		t.Errorf("got %v, want cancellation between scopes", err)
	}
	top := p.executionFacts(nil)
	if got, err := p.senders(context.Background(), all); err != nil || len(got) != 2 || got[0] != top {
		t.Errorf("want both scopes including the cached top level, got %d: %v", len(got), err)
	}
}
