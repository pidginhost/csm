package webserver

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Each occurrence matters: one shared file can be loaded in several sites.
// Apache's dump supplies the parent line and indentation, including only
// includes whose conditions passed. Text alone cannot establish that.
type apacheInclude struct {
	path                 string
	line                 int
	indent               int
	children             []*apacheInclude
	inherited, ambiguous bool
}

func parseApacheIncludes(dump string) (*apacheInclude, error) {
	// Site coverage needs a reliable position for every include.
	return parseApacheIncludeTree(dump, false)
}

func parseApacheIncludeTree(dump string, shield bool) (*apacheInclude, error) {
	var root *apacheInclude
	var stack []*apacheInclude
	var lastLabel int
	for _, raw := range strings.Split(dump, "\n") {
		line := strings.TrimLeft(raw, " \t")
		if !strings.HasPrefix(line, "(") {
			continue
		}
		label, path, ok := strings.Cut(line, ") ")
		path = strings.TrimSpace(path)
		if !ok || !strings.HasPrefix(path, "/") {
			return nil, fmt.Errorf("invalid Apache include record: %q", line)
		}
		node := &apacheInclude{path: path, indent: len(raw) - len(line)}
		if label == "(*" {
			if root != nil {
				return nil, fmt.Errorf("multiple Apache include roots")
			}
			root = node
		} else {
			n, err := strconv.Atoi(strings.TrimPrefix(label, "("))
			if err != nil || n <= 0 {
				return nil, fmt.Errorf("invalid Apache include line: %q", label)
			}
			node.line = n
			for len(stack) > 0 && stack[len(stack)-1].indent >= node.indent {
				stack = stack[:len(stack)-1]
			}
			if len(stack) == 0 {
				return nil, fmt.Errorf("apache include has no parent: %q", path)
			}
			parent := stack[len(stack)-1]
			if count := len(parent.children); count > 0 {
				prev := parent.children[count-1]
				// Apache can repeat the last nested label for the rest
				// of a wildcard. A lower label cannot be a new directive.
				// A higher one could be, so never use it to prove scope.
				if shield && n == lastLabel && (len(prev.children) > 0 || prev.inherited) {
					node.inherited = true
					node.ambiguous = prev.ambiguous || n > prev.line
					node.line = prev.line
				}
				if prev.line > node.line {
					return nil, fmt.Errorf("apache includes are out of order: %q", path)
				}
			}
			lastLabel = n
			parent.children = append(parent.children, node)
		}
		stack = append(stack, node)
	}
	if root == nil {
		return nil, fmt.Errorf("apache did not report its loaded configuration files")
	}
	return root, nil
}

type apacheSiteCoverage struct {
	inSite, included, missing bool
}

func (c *apacheSiteCoverage) visit(file *apacheInclude) error {
	if file.path == plainApacheSiteSnippetPath {
		if c.inSite {
			c.included = true
		}
		return nil
	}
	return file.visitLines(func(fields []string, includes []*apacheInclude) error {
		if len(fields) > 0 {
			switch strings.ToLower(fields[0]) {
			case "<virtualhost":
				if c.inSite {
					return fmt.Errorf("nested VirtualHost in %s", file.path)
				}
				c.inSite, c.included = true, false
			case "</virtualhost>":
				if !c.inSite {
					return fmt.Errorf("unmatched VirtualHost end in %s", file.path)
				}
				c.missing = c.missing || !c.included
				c.inSite = false
			}
		}
		for _, include := range includes {
			if err := c.visit(include); err != nil {
				return err
			}
		}
		return nil
	})
}

// The dump names the including file even when only one virtual host
// loads a directive. Confirm its line is outside every section.
func (file *apacheInclude) serverWide(target *apacheInclude) (bool, error) {
	if target.ambiguous {
		return false, nil
	}
	depth := 0
	found := false
	err := file.visitLines(func(fields []string, includes []*apacheInclude) error {
		if len(fields) == 0 {
			return nil
		}
		switch {
		case strings.HasPrefix(fields[0], "</"):
			depth--
			if depth < 0 {
				return fmt.Errorf("unmatched Apache section end")
			}
		case strings.HasPrefix(fields[0], "<"):
			depth++
		case depth == 0 && len(fields) > 1 && (strings.EqualFold(fields[0], "Include") || strings.EqualFold(fields[0], "IncludeOptional")):
			for _, child := range includes {
				if child == target && (!target.inherited || target.matchesWildcard(fields)) {
					found = true
				}
			}
		}
		return nil
	})
	return found && depth == 0 && err == nil, err
}

// Only bind an inherited line to a wildcard that actually covers this
// file. Restrict relative paths to the standard Apache configuration tree.
func (file *apacheInclude) matchesWildcard(fields []string) bool {
	if len(fields) != 2 {
		return false
	}
	pattern := strings.Trim(fields[1], "'\"")
	if !strings.ContainsAny(pattern, "*?") || strings.ContainsAny(pattern, "[]\\") {
		return false
	}
	if !filepath.IsAbs(pattern) {
		pattern = filepath.Join(filepath.Dir(filepath.Dir(file.path)), pattern)
	}
	matches, err := filepath.Match(pattern, file.path)
	return err == nil && matches
}

func (file *apacheInclude) visitLines(visit func([]string, []*apacheInclude) error) error {
	// #nosec G304 -- a configuration file Apache itself reports loading.
	data, err := os.ReadFile(file.path)
	if err != nil {
		return err
	}
	child := 0
	var logical string
	for i, line := range strings.Split(string(data), "\n") {
		logical += strings.TrimSuffix(line, "\r")
		if strings.HasSuffix(logical, "\\") {
			logical = strings.TrimSuffix(logical, "\\")
			continue
		}
		fields := strings.Fields(logical)
		logical = ""
		first := child
		for child < len(file.children) && file.children[child].line <= i+1 {
			child++
		}
		if err := visit(fields, file.children[first:child]); err != nil {
			return err
		}
	}
	if child != len(file.children) || logical != "" {
		return fmt.Errorf("apache configuration changed while checking %s", file.path)
	}
	return nil
}
