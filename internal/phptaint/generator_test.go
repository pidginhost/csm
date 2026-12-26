package phptaint

import (
	"context"
	"slices"
	"strings"
	"testing"
)

func TestGeneratorReadBoundaries(t *testing.T) {
	for name, tc := range map[string]struct {
		src    string
		source string
	}{
		"return":               {`function g(){ $t=FETCH; return $b[(yield $t) ?? '']=''; } $gen=g(); foreach($gen as $v) eval($v); eval($gen->getReturn());`, "$v"},
		"assignment":           {`function g(){ $t=FETCH; $x=$b[(yield $t) ?? '']=''; eval($x); } foreach(g() as $v) eval($v);`, "$v"},
		"sink":                 {`function g(){ $t=FETCH; eval($b[(yield $t) ?? '']=''); } foreach(g() as $v) eval($v);`, "$v"},
		"property":             {`function g(){ $o=new stdClass; $o->a=FETCH; yield $o->b[(yield $o->a) ?? '']=''; } foreach(g() as $v) eval($v);`, "$v"},
		"method":               {`class C {public $a; function get(){return $this->a;} function g(){ $n='a'; $this->$n=FETCH; yield $b[(yield ($this)?->get()) ?? '']=''; }} foreach((new C)->g() as $v) eval($v);`, "$v"},
		"delegate":             {`function i(){ yield FETCH; return ''; } function g(){ yield $b[yield from i()]=''; } foreach(g() as $v) eval($v);`, "$v"},
		"delegate variable":    {`function i(){ yield FETCH; return ''; } function g(){ $gen=i(); yield $b[yield from $gen]=''; } foreach(g() as $v) eval($v);`, "$v"},
		"delegate return":      {`function i(){ yield ''; return FETCH; } function g(){ yield $b[yield from i()]=''; } foreach(g() as $v) eval($v);`, ""},
		"delegate both":        {`function i(){ yield FETCH; return ''; } function g(){ yield (yield from i()); } foreach(g() as $v) eval($v);`, "$v"},
		"delegate result":      {`function i(){ yield ''; return FETCH; } function g(){ yield (yield from i()); } foreach(g() as $v) eval($v);`, "$v"},
		"nested assignment":    {`function g(){ $t=FETCH; yield $b[$x=$t]=''; eval($x); } foreach(g() as $v) eval($v);`, "$x"},
		"yielded assignment":   {`function g(){ $x=$b[(yield $t=FETCH) ?? '']=''; eval($x); } foreach(g() as $v) eval($v);`, "$v"},
		"assigned yield":       {`function g(){ $t=FETCH; $x=(yield $t) ?? ''; eval($x); } foreach(g() as $v) eval($v);`, "$v"},
		"yielded call":         {`function g(){ return $b[(yield FETCH) ?? '']=''; } $gen=g(); foreach($gen as $v) eval($v); eval($gen->getReturn());`, "$v"},
		"decoder around yield": {`function g(){ $t=FETCH; yield $b[base64_decode((yield $t) ?? '')]=''; } foreach(g() as $v) eval($v);`, "$v"},
		"key in index":         {`function g(){ $t=FETCH; yield $b[(yield $t => '') ?? '']=''; } foreach(g() as $k=>$v) if (is_string($k)) eval($k);`, "$k"},
		"same start":           {`function g(){ $t=FETCH; yield $b[(yield $t='') ?? '']=''; } foreach(g() as $v) eval($v);`, ""},
		"after nested write":   {`function g(){ $t=FETCH; yield $b[(yield $t='') ?? '']=$x=FETCH; } foreach(g() as $v) eval($v);`, "$v"},
		"coincident spans":     {`function g(){ $t=FETCH; $x=yield $t; eval($x ?? ''); } foreach(g() as $v) eval($v);`, "$v"},
		"unresolved target":    {`class C {public static $x;} function g(){ C::$x=$b[(yield $t=FETCH) ?? '']=''; eval(C::$x); } foreach(g() as $v) eval($v);`, "$v"},
		"index call":           {`function g(){ yield $b[FETCH]=''; } foreach(g() as $v) eval($v);`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			src := "<?php " + strings.ReplaceAll(tc.src, "FETCH", "file_get_contents('data://text/plain,echo%207%3B')")
			r := Analyze(context.Background(), []byte(src))
			if r.Status != StatusAnalyzed || slices.Contains(r.PrecisionLoss, "unresolvable-assign-target") {
				t.Fatalf("unexpected report: %+v", r)
			}
			if tc.source == "" {
				if len(r.Results) != 0 {
					t.Errorf("unexpected flows: %+v", r.Results)
				}
				return
			}
			if len(r.Results) != 1 || r.Results[0].Source != tc.source || r.Results[0].Sink != "eval" || r.Results[0].Confidence != ConfidenceHigh {
				t.Errorf("got %+v, want one high confidence flow from %q to eval", r.Results, tc.source)
			}
		})
	}
}

func TestDeepGeneratorTargets(t *testing.T) {
	const depth = 1000
	src := `<?php function g(){ $t=file_get_contents('data://text/plain,echo%207%3B'); ` +
		strings.Repeat("yield $b[(", depth) + "yield $t" + strings.Repeat(") ?? '']=''", depth) +
		`; } foreach(g() as $v) eval($v);`
	r := Analyze(context.Background(), []byte(src))
	if r.Status != StatusAnalyzed || len(r.Results) != 1 || r.Results[0].Source != "$v" || r.Results[0].Confidence != ConfidenceHigh {
		t.Fatalf("unexpected report: %+v", r)
	}
	f := mustParse(t, src)
	if len(f.yields) != 1 || len(f.yieldValues) != depth+1 || len(f.writes) != depth+1 {
		t.Fatal("expected one outer yield and all nested yields and writes")
	}
	if size := len(f.readIndex(generatorOutput)); size > 2*(len(f.yieldValues)+len(f.writes)) {
		t.Errorf("indexed %d boundaries for %d levels", size, depth)
	}
}

func TestGeneratorReadEvidence(t *testing.T) {
	const src = `<?php
function lines($path) {
    $t=file_get_contents($path);
    yield $b[base64_decode((yield $t) ?? '')]='';
}
foreach (lines('data://text/plain,echo%207%3B') as $v) eval($v);
`
	r := Analyze(context.Background(), []byte(src))
	if r.Status != StatusAnalyzed || len(r.Results) != 1 || r.Results[0].Source != "$v" || r.Results[0].Basis != BasisCallArgument || r.Results[0].Confidence != ConfidenceHigh {
		t.Errorf("unexpected caller evidence: %+v", r)
	}
}
