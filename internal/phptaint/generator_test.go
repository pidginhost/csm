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
		"assigned yield":       {`function g(){ $t=FETCH; $x=(yield $t) ?? ''; eval($x); } foreach(g() as $v) eval($v);`, "$v $x"},
		"yielded call":         {`function g(){ return $b[(yield FETCH) ?? '']=''; } $gen=g(); foreach($gen as $v) eval($v); eval($gen->getReturn());`, "$v"},
		"decoder around yield": {`function g(){ $t=FETCH; yield $b[base64_decode((yield $t) ?? '')]=''; } foreach(g() as $v) eval($v);`, "$v"},
		"key in index":         {`function g(){ $t=FETCH; yield $b[(yield $t => '') ?? '']=''; } foreach(g() as $k=>$v) if (is_string($k)) eval($k);`, "$k"},
		"same start":           {`function g(){ $t=FETCH; yield $b[(yield $t='') ?? '']=''; } foreach(g() as $v) eval($v);`, ""},
		"after nested write":   {`function g(){ $t=FETCH; yield $b[(yield $t='') ?? '']=$x=FETCH; } foreach(g() as $v) eval($v);`, "$v"},
		"coincident spans":     {`function g(){ $t=FETCH; $x=yield $t; eval($x ?? ''); } foreach(g() as $v) eval($v);`, "$v $x"},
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
			sources := strings.Fields(tc.source)
			if len(r.Results) != len(sources) {
				t.Fatalf("got %+v, want flows from %q", r.Results, tc.source)
			}
			for i, f := range r.Results {
				if f.Source != sources[i] || f.Sink != "eval" || f.Confidence != ConfidenceHigh {
					t.Errorf("got %+v, want a high confidence flow from %q to eval", f, sources[i])
				}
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

// send() gives the generator a value back, and it can be what the generator
// just yielded. A coroutine library makes that call from another file.
func TestGeneratorResumedWithItsYield(t *testing.T) {
	const drive = `$g=g(); $v=$g->current(); $g->send($v);`
	for name, tc := range map[string]struct {
		src    string
		source string
	}{
		"assigned":         {`function g(){ $x=yield FETCH; eval($x); } ` + drive, "$x"},
		"sink":             {`function g(){ eval(yield FETCH); } ` + drive, "file_get_contents"},
		"variable":         {`function g(){ $t=FETCH; $x=(yield $t); eval($x); } ` + drive, "$x"},
		"returned":         {`function g(){ return yield FETCH; } ` + drive + ` eval($g->getReturn());`, "$g"},
		"dynamic name":     {`function g(){ $x=yield FETCH; eval($x); } $g=g(); $m='send'; $g->$m($g->current());`, "$x"},
		"another file":     {`function g(){ $x=yield FETCH; eval($x); } drive(g());`, "$x"},
		"only in an index": {`function g(){ $x=$b[yield FETCH]=''; eval($x); } ` + drive, ""},
	} {
		t.Run(name, func(t *testing.T) {
			src := "<?php " + strings.ReplaceAll(tc.src, "FETCH", "file_get_contents('data://text/plain,echo%207%3B')")
			r := Analyze(context.Background(), []byte(src))
			var got []string
			for _, f := range r.Results {
				got = append(got, f.Source)
			}
			if r.Status != StatusAnalyzed || strings.Join(got, " ") != tc.source {
				t.Errorf("got %+v, want a flow from %q", r, tc.source)
			}
		})
	}
}

// A value handed back passes through the decoder around the yield. The one
// the iterator gets does not.
func TestGeneratorDecoderAroundYield(t *testing.T) {
	const drive = ` $g=g($q); $v=$g->current(); $g->send($v);`
	for name, tc := range map[string]struct {
		src  string
		conf Confidence
	}{
		"sink":     {`function g($p){ eval(base64_decode(yield file_get_contents($p))); }` + drive, ConfidenceCertain},
		"variable": {`function g($p){ $t=file_get_contents($p); eval(base64_decode((yield $t))); }` + drive, ConfidenceCertain},
		"assigned": {`function g($p){ $x=base64_decode(yield file_get_contents($p)); eval($x); }` + drive, ConfidenceCertain},
		"returned": {`function g($p){ return base64_decode(yield file_get_contents($p)); }` + drive + ` eval($g->getReturn());`, ConfidenceCertain},
		"iterator": {`function g($p){ $x=base64_decode(yield file_get_contents($p)); } foreach (g($q) as $v) eval($v);`, ConfidenceLow},
	} {
		t.Run(name, func(t *testing.T) {
			r := Analyze(context.Background(), []byte("<?php "+tc.src))
			if r.Status != StatusAnalyzed || len(r.Results) != 1 || r.Results[0].Confidence != tc.conf {
				t.Errorf("got %+v, want one flow with confidence %v", r, tc.conf)
			}
		})
	}
}
