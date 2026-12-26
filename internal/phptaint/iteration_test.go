package phptaint

import (
	"context"
	"fmt"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// The data stream makes these cases runnable with PHP CLI without a network.
func TestIterationResults(t *testing.T) {
	for name, tc := range map[string]struct {
		src     string
		flows   int
		dropped bool
	}{
		"object value":                              {`$o=new stdClass; $o->a=FETCH; foreach ($o as $v) eval($v);`, 1, false},
		"object target":                             {`class C {public static $x;} $o=new stdClass; $o->a=FETCH; foreach ($o as C::$x) eval(C::$x);`, 0, true},
		"object target clean":                       {`class C {public static $x;} $o=new stdClass; $o->a=''; $unused=FETCH; foreach ($o as C::$x) eval(C::$x);`, 0, false},
		"object list target":                        {`class C {public static $x;} $o=new stdClass; $o->a=[FETCH]; foreach ((array)$o as [C::$x]) eval(C::$x);`, 0, true},
		"object key":                                {`class C {public $strlen; function run(){ $this->strlen=FETCH; foreach ($this as $k=>$v) eval("return $k('');"); }} (new C)->run();`, 0, false},
		"object cast":                               {`$o=new stdClass; $o->a=FETCH; foreach ((object)$o as $v) eval($v);`, 1, false},
		"suppressed object":                         {`$o=new stdClass; $o->a=FETCH; foreach (@$o as $v) eval($v);`, 1, false},
		"conditional object":                        {`$o=new stdClass; $o->a=FETCH; foreach ($o ?? [] as $v) eval($v);`, 1, false},
		"other object":                              {`$n=null; $o=new stdClass; $o->a=FETCH; foreach ($n ?? $o as $v) eval($v);`, 1, false},
		"assigned object":                           {`$o=new stdClass; $o->a=FETCH; foreach ($p=$o as $v) eval($v);`, 1, false},
		"chosen object":                             {`$o=new stdClass; $o->a=FETCH; foreach (1 ? $o : [] as $v) eval($v);`, 1, false},
		"short choice":                              {`$o=new stdClass; $o->a=FETCH; foreach ($o ?: [] as $v) eval($v);`, 1, false},
		"matched object":                            {`$o=new stdClass; $o->a=FETCH; foreach (match(1) { 1 => $o } as $v) eval($v);`, 1, false},
		"reference kept by a later loop":            {`$a=['']; foreach ($a as &$v) {} foreach ([FETCH] as $v) {} eval($a[0]);`, 1, false},
		"reference taken after a loop":              {`$a=['']; for ($i=0; $i<2; $i++) { foreach ([FETCH] as $v) {} foreach ($a as &$v) {} } eval($a[0]);`, 1, false},
		"parenthesized access":                      {`$o=new stdClass; $o->a=[FETCH]; foreach (($o)->a as $v) eval($v);`, 1, false},
		"property case":                             {`$o=new stdClass; $o->code=FETCH; $o->Code=['']; foreach ($o->Code as $v) eval($v);`, 0, false},
		"array copy":                                {`$a=['']; foreach ((array)$a as &$v) $v=FETCH; eval($a[0]);`, 0, false},
		"object cast of array":                      {`$a=['']; foreach ((object)$a as &$v) $v=FETCH; eval($a[0]);`, 0, false},
		"object cast reference":                     {`$o=new stdClass; $o->a=''; foreach ((object)$o as &$v) $v=FETCH; eval($o->a);`, 1, false},
		"suppressed object reference":               {`$o=new stdClass; $o->a=''; foreach (@$o as &$v) $v=FETCH; eval($o->a);`, 1, false},
		"suppressed array reference":                {`$a=['']; foreach (@$a as &$v) $v=FETCH; eval($a[0]);`, 0, false},
		"array cast read":                           {`$a=[FETCH]; foreach ((array)$a as &$v) eval($v);`, 1, false},
		"reference to grouped static":               {`class C {public static $x=[''];} foreach ((C::$x) as &$v) $v=FETCH; eval(C::$x[0]);`, 0, true},
		"reference target index":                    {`class C {public static $x=[''];} $i=FETCH; foreach (C::$x as &$b[$i]) {} eval(C::$x[0]);`, 0, false},
		"reference property write":                  {`$a=[new stdClass]; foreach($a as &$v) $v->code=FETCH; eval($a[0]->code);`, 1, false},
		"reference without write":                   {`class C {public $a,$b=''; function run(){ $this->a=FETCH; foreach ($this as &$v) {} eval($this->b); }} (new C)->run();`, 0, false},
		"method after reference":                    {`class C {public $a; function lines(){return [''];} function run(){ $this->a=FETCH; foreach ($this as &$v) {} foreach ($this->lines() as $line) eval($line); }} (new C)->run();`, 0, false},
		"method may read a property write":          {`class C {public $a; function lines(){return [''];} function run(){ $name='a'; $this->$name=FETCH; foreach ($this->lines() as $line) eval($line); }} (new C)->run();`, 1, false},
		"method may read a write through reference": {`class C {public $a=''; function lines(){return [''];} function run(){ foreach ($this as &$v) $v=FETCH; foreach ($this->lines() as $line) eval($line); }} (new C)->run();`, 1, false},
		"method reads a computed property":          {`class C {public $a; function get(){return $this->a;} function run(){ $name='a'; $this->$name=FETCH; eval($this->get()); }} (new C)->run();`, 1, false},
		"iterator over this":                        {`class C implements IteratorAggregate {public function getIterator(): Traversable {yield FETCH;} function run(){ foreach ($this as $v) eval($v); }} (new C)->run();`, 1, false},
		"iterator hides properties":                 {`class C implements IteratorAggregate {public $a; public function getIterator(): Traversable {yield '';} function run(){ $this->a=FETCH; foreach ($this as $v) eval($v); }} (new C)->run();`, 0, false},
		"iterator uses property":                    {`class C implements IteratorAggregate {public $a; public function getIterator(): Traversable {yield $this->a;} function run(){ $this->a=FETCH; foreach ($this as $v) eval($v); }} (new C)->run();`, 1, false},
		"iterator over new":                         {`class C implements IteratorAggregate {public function getIterator(): Traversable {yield FETCH;}} foreach (new C as $v) eval($v);`, 1, false},
		"iterator local":                            {`class C implements IteratorAggregate {public function getIterator(): Traversable {yield FETCH;}} $o=new C; foreach ($o as $v) eval($v);`, 1, false},
		"iterator on one branch":                    {`class C implements IteratorAggregate {public $a; public function getIterator(): Traversable {yield '';}} if (0) $o=new C; else $o=new stdClass; $o->a=FETCH; foreach ($o as $v) eval($v);`, 1, false},
		"iterator of another class":                 {`class C implements IteratorAggregate {public function getIterator(): Traversable {yield '';}} class E {public $a; function run(){ $this->a=FETCH; foreach ($this as $v) eval($v); }} (new E)->run();`, 1, false},
		"unrelated iterator":                        {`class C implements IteratorAggregate {public function getIterator(): Traversable {yield FETCH;}} $o=new stdClass; $o->a=''; foreach ($o as $v) eval($v);`, 0, false},
		"delegated properties":                      {`function g(){ $o=new stdClass; $o->a=FETCH; yield from (array)$o; } foreach (g() as $v) eval($v);`, 1, false},
		"yielded object":                            {`function g(){ $o=new stdClass; $o->a=FETCH; yield $o; } foreach (g() as $v) eval($v->a);`, 1, false},
		"terminal return":                           {`function g(){yield ''; return FETCH;} foreach (g() as $v) eval($v);`, 0, false},
		"explicit return read":                      {`function g(){yield ''; return FETCH;} $gen=g(); foreach($gen as $v) {} eval($gen->getReturn());`, 1, false},
		"nullsafe return read":                      {`function g(){yield ''; return FETCH;} $gen=g(); foreach($gen as $v) {} eval($gen?->getReturn());`, 1, false},
		"clean return read":                         {`function g(){yield FETCH; return '';} $gen=g(); foreach($gen as $v) {} eval($gen->getReturn());`, 0, false},
		"return read in function":                   {`function g(){yield ''; return FETCH;} function done(){ $gen=g(); foreach($gen as $v) {} $x=$gen->getReturn(); return $x; } eval(done());`, 1, false},
		"delegation result":                         {`function inner(){yield '';return FETCH;} function g(){ $x=yield from inner(); yield $x; } foreach (g() as $v) eval($v);`, 1, false},
		"delegation result variable":                {`function inner(){yield '';return FETCH;} function g(){ $gen=inner(); $x=yield from $gen; eval($x); } foreach (g() as $v) {}`, 1, false},
		"delegation ignores return":                 {`function inner(){yield '';return FETCH;} function g(){ yield from inner(); } foreach (g() as $v) eval($v);`, 0, false},
		"delegation ignores yields in result":       {`function inner(){yield FETCH;return '';} function g(){ $x=yield from inner(); eval($x); } foreach (g() as $v) {}`, 0, false},
		"nested generator":                          {`function g(){yield (yield FETCH);} foreach (g() as $v) if ($v!==null) eval($v);`, 1, false},
	} {
		t.Run(name, func(t *testing.T) {
			src := "<?php " + strings.ReplaceAll(tc.src, "FETCH", "file_get_contents('data://text/plain,echo%207%3B')")
			r := Analyze(context.Background(), []byte(src))
			if r.Status != StatusAnalyzed || len(r.Results) != tc.flows || slices.Contains(r.PrecisionLoss, "unresolvable-assign-target") != tc.dropped {
				t.Errorf("got %+v, want %d flows, dropped %v", r, tc.flows, tc.dropped)
			}
			if tc.flows == 1 && len(r.Results) == 1 && (r.Results[0].Source == "unknown" || r.Results[0].Confidence != ConfidenceHigh) {
				t.Errorf("missing evidence: %+v", r.Results[0])
			}
			f := mustParse(t, src)
			if got, want := taintedLocalsFallback(f, summaryTables{}), taintedLocals(f, summaryTables{}); !reflect.DeepEqual(got, want) {
				t.Errorf("fallback = %v, solver = %v", got, want)
			}
		})
	}
}

func TestIterationLongPaths(t *testing.T) {
	const n = 600
	path := "$o" + strings.Repeat("->p", n)
	f := mustParse(t, "<?php "+path+"->code=curl_exec($h); foreach ("+path+" as $v) eval($v);")
	compiled, ok := compileAssignments(f, summaryTables{})
	if !ok {
		t.Fatal("failed to compile")
	}
	size := 0
	for _, a := range compiled.assignments {
		for _, o := range a.origins {
			size += len(o.variable)
		}
	}
	if size > 10*len(path) {
		t.Errorf("retained %d bytes of keys for a %d-byte path", size, len(path))
	}
	if _, ok := solveAssignments(compiled)["v"]; !ok {
		t.Error("deep property did not reach v")
	}
}

func TestIterationNestedYields(t *testing.T) {
	const n = 300
	f := mustParse(t, "<?php function gen(){"+strings.Repeat("yield (", n)+"curl_exec($h)"+strings.Repeat(")", n)+";}")
	keys, err := returnSummaryKeys(context.Background(), f, newResolvedCallIndex(f))
	if err != nil || len(keys) != 1 {
		t.Errorf("got %d dependencies, %v, want one", len(keys), err)
	}
}

// Each loop has a proof of its own. In reverse order a round-based queue
// can retain every intermediate offset on its way down the chain.
func TestIterationProofPropagation(t *testing.T) {
	const n = 800
	var src strings.Builder
	src.WriteString("<?php ")
	for i := n; i > 0; i-- {
		fmt.Fprintf(&src, "foreach ([$v%d,fetch%d()] as $v%d) {}", i-1, i, i)
	}
	f := mustParse(t, src.String())
	s := summaryTables{funcs: map[string]gradeSet{}}
	for i := 1; i <= n; i++ {
		s.funcs[fmt.Sprintf("fetch%d", i)] = setOf(grade{conf: ConfidenceHigh, basis: BasisCallArgument, offset: i})
	}
	c, ok := compileAssignments(f, s)
	if !ok {
		t.Fatal("failed to compile")
	}
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	st := solveAssignments(c)
	runtime.ReadMemStats(&after)
	if got := st[fmt.Sprintf("v%d", n)].strongest().offset; got != 1 {
		t.Errorf("last offset %d, want 1", got)
	}
	if used := after.TotalAlloc - before.TotalAlloc; used > 8192*n {
		t.Errorf("allocated %d bytes for %d loops", used, n)
	}
}

func TestIterationRoutesStaySeparate(t *testing.T) {
	const src = `<?php
function lines($path) {
    $o=new stdClass;
    $o->a=file_get_contents($path);
    yield from (array)$o;
}
foreach (lines('data://text/plain,echo%207%3B') as $v) { eval($v); }
foreach (lines('/local') as $w) { eval($w); }
`
	r := Analyze(context.Background(), []byte(src))
	if r.Status != StatusAnalyzed || len(r.Results) != 2 || r.Results[0].Source != "$v" || r.Results[0].Basis != BasisCallArgument || r.Results[1].Source != "$w" || r.Results[1].Confidence != ConfidenceLow {
		t.Errorf("results = %+v", r)
	}
}
