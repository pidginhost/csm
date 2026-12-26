package signatures

import (
	"fmt"
	"regexp/syntax"

	"github.com/pidginhost/csm/internal/remotedata"
)

// Go limits a single expression. A worker can return many expressions,
// each of which expands when compiled. Bound the total before installation,
// since the scanner keeps all compiled expressions alive at once.
func validateUpdate(file RuleFile) error {
	// The shipped rules use about 1.4 million units in total and
	// 66 thousand for the largest expression.
	remaining := int64(4 << 20)
	shared := make(map[string]*compiledRegex)
	// A rule can reference the same expression several times before
	// compileShared populates the cache for the next rule.
	charged := make(map[string]bool)
	check := func(pattern string) error {
		if len(pattern) > 16<<10 {
			return remotedata.ErrTooLarge
		}
		if charged[pattern] {
			return nil
		}
		re, err := syntax.Parse("(?i)"+pattern, syntax.Perl)
		if err != nil {
			return fmt.Errorf("invalid regex: %w", err)
		}
		cost := regexCost(re)
		remaining -= cost
		if cost > 1<<17 || remaining < 0 {
			return remotedata.ErrTooLarge
		}
		charged[pattern] = true
		return nil
	}
	for _, rule := range file.Rules {
		for _, group := range [][]string{rule.Regexes, rule.ExcludeRegexes, rule.MaxFileBytesExemptRegexes} {
			for _, pattern := range group {
				if err := check(pattern); err != nil {
					return err
				}
			}
		}
		for _, pair := range rule.RegexPairs {
			if err := check(pair.First); err != nil {
				return err
			}
			if err := check(pair.Second); err != nil {
				return err
			}
		}
		if err := rule.compileShared(shared); err != nil {
			return fmt.Errorf("rule %q failed validation: %w", rule.Name, err)
		}
	}
	return nil
}

// Charge nodes and character tables, including copies made by counted
// repetitions, without constructing the expanded program.
func regexCost(re *syntax.Regexp) int64 {
	cost := int64(1 + len(re.Rune))
	for _, sub := range re.Sub {
		cost += regexCost(sub)
		if cost > 1<<17 {
			return cost
		}
	}
	if re.Op == syntax.OpRepeat {
		cost *= int64(max(1, re.Min, re.Max))
	}
	return cost
}
