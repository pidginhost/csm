package jstaint

import (
	"context"
	"strconv"
	"strings"
	"testing"
)

// Reading all headers or serializing an array should build one union, not
// copy an ever larger map at every element.
func TestWideValuesShareNoMutableState(t *testing.T) {
	const n = 400
	fields := &object{array: true}
	args := make([]value, n)
	for i := range args {
		args[i] = value{scalar: taintSet{{source: i}: {"key"}}, allocs: allocSet{{id: allocID{site: i}}: true}}
		fields.setNamed(strconv.Itoa(i), args[i], true)
	}
	for name, collect := range map[string]func() value{
		"all headers": func() value { v, _ := getField(fields, fieldKey{kind: fieldWild}); return v },
		"arguments":   func() value { return value{scalar: unionArgScalars(args)} },
	} {
		t.Run(name, func(t *testing.T) {
			var got value
			allocations := testing.AllocsPerRun(3, func() { got = collect() })
			if len(got.scalar) != n || name == "all headers" && len(got.allocs) != n {
				t.Fatal("lost input values")
			}
			if allocations >= n {
				t.Errorf("%.0f allocations for %d values, want fewer than one per value", allocations, n)
			}
			for _, arg := range args {
				if len(arg.scalar) != 1 || len(arg.allocs) != 1 {
					t.Fatal("changed input during union")
				}
			}
		})
	}
}

func TestObjectLiteralComputedWritesRespectWorkLimit(t *testing.T) {
	var b strings.Builder
	b.WriteString("document.onkeydown=e=>{let h={")
	for i := range 1600 {
		b.WriteString("a" + strconv.Itoa(i) + ":0,")
	}
	b.WriteString(strings.Repeat("[x]:0,", 1600))
	b.WriteString("};fetch('/');};")
	if got := Analyze(context.Background(), []byte(b.String())); got.Status != StatusResourceLimit || !strings.Contains(got.Reason, errWorkLimit.Error()) {
		t.Fatalf("got %+v, want work limit", got)
	}
}
