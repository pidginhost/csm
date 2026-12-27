package jstaint

import (
	"context"
	"strconv"
	"strings"
	"testing"
)

func TestCallbackExitWorkLimit(t *testing.T) {
	// Every exit republishes the same global variables with another version of
	// the object they share. The fixed point terminates in one pass, so a later
	// iteration cannot catch the limit.
	var b strings.Builder
	b.WriteString("var shared={};")
	for i := range 2000 {
		b.WriteString("var a" + strconv.Itoa(i) + "=shared;")
	}
	b.WriteString("document.onkeydown=function(e){")
	for i := range 6000 {
		b.WriteString("if(c){shared.p" + strconv.Itoa(i) + "=1;return;}")
	}
	if got := Analyze(context.Background(), []byte(b.String()+`fetch("/c");};`)); got.Status != StatusResourceLimit || !strings.Contains(got.Reason, errWorkLimit.Error()) || got.TotalResults != 0 {
		t.Fatalf("expected a work limit, got %+v", got)
	}
	// A leak that was found before the limit is not lost.
	got := Analyze(context.Background(), []byte(b.String()+`fetch(e.key);};`))
	if got.Status != StatusAnalyzed || got.TotalResults != 1 || !got.EvidenceTruncated {
		t.Fatalf("expected the leak, marked as an incomplete list, got %+v", got)
	}
}

func TestJumpExitValues(t *testing.T) {
	for name, body := range map[string]string{
		"exception":                 `try{throw e.key;}catch(x){fetch("/?v="+x);}`,
		"exception through finally": `try{try{throw {v:e.key};}finally{note();}}catch({v}){fetch("/?v="+v);}`,
		"unmatched case":            `var k;switch(c){case (k=e.key):return;}fetch("/?v="+k);`,
		"default before test":       `var k;switch(c){default:fetch("/?v="+k);break;case (k=e.key):break;}`,
	} {
		t.Run(name, func(t *testing.T) { firstResult(t, `document.onkeydown=function(e){`+body+`};`) })
	}
	for name, body := range map[string]string{
		"exhaustive switch":   `switch(c){case 1:return;default:throw 1;}fetch(e.key);`,
		"loop requires break": `var k=e.key;for(;;){k="";break;}fetch(k);`,
		"throw is not return": `function f(x){throw x;}fetch(f(e.key));`,
	} {
		t.Run(name, func(t *testing.T) { mustNotDetect(t, `document.onkeydown=function(e){`+body+`};`) })
	}
}

func TestWorkLimitCoversCallbackResolutionAndBindings(t *testing.T) {
	// Repeated registrations of a variable with multiple possible values
	// expand before the first handler runs.
	for name, src := range map[string]string{
		"registrations": "var f;" + strings.Repeat("f=e=>{};", 4500) + strings.Repeat("document.onkeydown=f;", 4500) + "fetch('/');",
		"bindings":      "function f(" + strings.Repeat("[", 23) + "x" + strings.Repeat("=0]", 23) + "){} document.onkeydown=function(e){f([]);fetch(e.key);};",
	} {
		t.Run(name, func(t *testing.T) {
			got := Analyze(context.Background(), []byte(src))
			if got.Status != StatusResourceLimit || !strings.Contains(got.Reason, errWorkLimit.Error()) {
				t.Fatalf("got %+v, want work limit", got)
			}
		})
	}
}
