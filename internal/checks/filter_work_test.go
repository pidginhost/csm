package checks

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestEximConditionKeepsQuotedOperatorsLiteral(t *testing.T) {
	script := `if $header_subject: contains "x\" or $sender_address contains \"@" then save inbox endif`
	got, err := parseEximFilter(script)
	if err != nil || len(got) != 1 || got[0].matchesAll {
		t.Fatalf("quoted text changed the condition: %+v, %v", got, err)
	}
}

func TestEximRepeatedComparisonsFinishWithinBudget(t *testing.T) {
	script := "if $sender_address " + strings.Repeat(`contains "@" `, 12000) + "then save inbox endif"
	start := time.Now()
	got, err := parseEximFilter(script)
	if err != nil || len(got) != 1 || time.Since(start) > 5*time.Second {
		t.Fatalf("%d rules, %v after %v", len(got), err, time.Since(start))
	}
}

func TestScoreFilterRepeatedDestinationsFinishWithinBudget(t *testing.T) {
	const count = 48000
	actions := make([]filterAction, 0, count*2)
	for i := range count {
		actions = append(actions, filterAction{verb: "deliver", arg: strconv.Itoa(i) + "@x.test"})
	}
	for range count {
		actions = append(actions, actions[count-1])
	}
	start := time.Now()
	got := scoreFilterRules([]filterRule{{matchesAll: true, actions: actions}}, filterMailbox{domain: "site.example"}, nil, nil)
	if len(got) != count || got[count-1].dest != actions[count-1].arg || time.Since(start) > 5*time.Second {
		t.Fatalf("%d destinations after %v", len(got), time.Since(start))
	}
}

func TestScoreFilterKeepsOrderAfterEscalation(t *testing.T) {
	a := filterAction{verb: "deliver", arg: "a@other.example"}
	b := filterAction{verb: "deliver", arg: "b@other.example"}
	rules := []filterRule{
		{actions: []filterAction{a, b}},
		{matchesAll: true, actions: []filterAction{a}},
		{actions: []filterAction{b, a}},
	}
	got := scoreFilterRules(rules, filterMailbox{domain: "site.example"}, nil, nil)
	if len(got) != 2 || got[0].kind != "forwarder" || got[0].dest != b.arg || got[1].kind != "exfil" || got[1].dest != a.arg {
		t.Fatalf("findings %+v", got)
	}
}

// An owner can write such a line, and the root daemon reads it.
func TestForwardListOfSpacesAndHashesFinishesWithinBudget(t *testing.T) {
	const count = 200_000
	line := strings.Repeat(" ", count) + "x" + strings.Repeat("#", count)
	start := time.Now()
	rules, err := parseEximFilterFile(line)
	if err != nil || len(rules) != 1 || len(rules[0].actions) != 1 || time.Since(start) > 5*time.Second {
		t.Fatalf("%d rules, %v after %v", len(rules), err, time.Since(start))
	}
}
