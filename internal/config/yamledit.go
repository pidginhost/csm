package config

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// YAMLChange describes a single scalar, list, or map replacement to apply
// to a YAML document. Path is the dotted YAML key path from the document
// root. Value is the Go value to serialise; nil means YAML null.
type YAMLChange struct {
	Path  []string
	Value interface{}
}

// lineIndex maps 1-based line numbers to byte offsets of their first byte.
// lineIndex[i] is the byte offset of line i+1 (i.e. lineIndex[0] == 0 == start of line 1).
type lineIndex []int

func buildLineIndex(data []byte) lineIndex {
	idx := lineIndex{0} // line 1 starts at offset 0
	for i, b := range data {
		if b == '\n' {
			idx = append(idx, i+1) // line starts after the newline
		}
	}
	return idx
}

// offset returns the byte offset where a node starts.
func (li lineIndex) offset(n *yaml.Node, data []byte) int {
	// yaml.v3 counts characters, including those in preceding flow entries.
	pos := li.lineStart(n.Line)
	for col := 1; col < n.Column && pos < len(data); col++ {
		_, size := utf8.DecodeRune(data[pos:])
		pos += size
	}
	return pos
}

// lineStart returns the byte offset of the start of 1-based line.
func (li lineIndex) lineStart(line int) int {
	if line < 1 {
		return 0
	}
	if line > len(li) {
		return li[len(li)-1]
	}
	return li[line-1]
}

// yamlTarget is where a change lands. With missing set, the path ends early:
// at a null or empty value when val is set, else at a parent without the key.
type yamlTarget struct {
	key, val, parent *yaml.Node
	missing          []string
}

func findTarget(root *yaml.Node, path []string, shared map[*yaml.Node]bool) (yamlTarget, error) {
	if len(path) == 0 {
		return yamlTarget{}, errors.New("empty path")
	}
	// root is a DocumentNode; its Content[0] is the real root mapping.
	if len(root.Content) == 0 || len(root.Content[0].Content) == 0 {
		return yamlTarget{}, errors.New("empty document")
	}
	cur := root.Content[0]
	for i, seg := range path {
		if shared[cur] {
			return yamlTarget{}, fmt.Errorf("path %v: editing a mapping referenced by an alias would change other settings", path)
		}
		if cur.Kind != yaml.MappingNode {
			return yamlTarget{}, fmt.Errorf("path %v: segment %q: expected mapping, got kind %d", path[:i+1], seg, cur.Kind)
		}
		j := 0
		for j < len(cur.Content) && cur.Content[j].Value != seg {
			j += 2
		}
		if j == len(cur.Content) {
			return yamlTarget{parent: cur, missing: path[i:]}, nil
		}
		target := yamlTarget{key: cur.Content[j], val: cur.Content[j+1], parent: cur}
		if i == len(path)-1 {
			return target, nil
		}
		if target.val.ShortTag() == "!!null" || target.val.Kind == yaml.MappingNode && len(target.val.Content) == 0 {
			target.missing = path[i+1:]
			return target, nil
		}
		cur = target.val
	}
	panic("unreachable")
}

// yamlValueNode converts a Go value to the node its YAML form parses to.
func yamlValueNode(v interface{}) (*yaml.Node, error) {
	b, err := yaml.Marshal(v)
	if err != nil {
		return nil, err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	return doc.Content[0], nil
}

// renderInline renders value on one line. ok is false when it needs a block.
func renderInline(value *yaml.Node) (rendered string, ok bool, err error) {
	b, err := yaml.Marshal(map[string]*yaml.Node{"v": value})
	if err != nil {
		return "", false, err
	}
	// b looks like "v: VALUE\n"
	rendered, ok = strings.CutPrefix(strings.TrimSuffix(string(b), "\n"), "v: ")
	return rendered, ok && !strings.ContainsAny(rendered, "\n\r"), nil
}

// renderBlock renders value as whole lines indented to the 1-based column.
func renderBlock(value *yaml.Node, column int) (string, error) {
	var raw bytes.Buffer
	enc := yaml.NewEncoder(&raw)
	enc.SetIndent(2)
	if err := enc.Encode(value); err != nil {
		return "", err
	}
	prefix := strings.Repeat(" ", column-1)
	var sb strings.Builder
	for line := range strings.Lines(raw.String()) {
		if line != "\n" {
			sb.WriteString(prefix)
		}
		sb.WriteString(line)
	}
	return sb.String(), nil
}

// yamlValueEnd returns the offset just past the bytes of value n, before any
// comment that follows on its last line. The parser reports only where a
// node starts. indent is the indentation of the key or dash that owns n.
func yamlValueEnd(data []byte, li lineIndex, n *yaml.Node, indent int, inFlow bool) (int, error) {
	start := li.offset(n, data)
	if n.Kind == yaml.MappingNode || n.Kind == yaml.SequenceNode {
		if n.Style&yaml.FlowStyle != 0 {
			return flowCollectionEnd(data, start)
		}
		owner := n
		if n.Kind == yaml.MappingNode {
			owner = n.Content[len(n.Content)-2]
		}
		return yamlValueEnd(data, li, n.Content[len(n.Content)-1], owner.Column-1, false)
	}
	switch {
	case n.Style&yaml.DoubleQuotedStyle != 0:
		return quotedEnd(data, start, '"')
	case n.Style&yaml.SingleQuotedStyle != 0:
		return quotedEnd(data, start, '\'')
	case n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0:
		return textBlockEnd(data, start, indent), nil
	case n.Kind == yaml.ScalarNode && n.Value == "":
		return start, nil // implicit null
	}
	return plainEnd(data, start, indent, inFlow), nil
}

func quotedEnd(data []byte, start int, quote byte) (int, error) {
	// An anchor or a tag can come before the quote.
	open := bytes.IndexByte(data[start:], quote)
	if open < 0 {
		return 0, errors.New("quoted value has no opening quote")
	}
	for i := start + open + 1; i < len(data); i++ {
		switch {
		case data[i] == '\\' && quote == '"':
			i++
		case data[i] == quote && quote == '\'' && i+1 < len(data) && data[i+1] == quote:
			i++
		case data[i] == quote:
			return i + 1, nil
		}
	}
	return 0, errors.New("quoted value has no closing quote")
}

func flowCollectionEnd(data []byte, start int) (int, error) {
	depth := 0
	inPlain := false // a quote inside an unquoted word is an ordinary character
	for i := start; i < len(data); i++ {
		switch c := data[i]; {
		case (c == '"' || c == '\'') && !inPlain:
			end, err := quotedEnd(data, i, c)
			if err != nil {
				return 0, err
			}
			i = end - 1
		case c == '#' && isYAMLSpace(data[i-1]):
			for i+1 < len(data) && data[i+1] != '\n' {
				i++
			}
		case c == '[' || c == '{':
			depth++
			inPlain = false
		case c == ']' || c == '}':
			depth--
			inPlain = false
			if depth == 0 {
				return i + 1, nil
			}
		case c == ',' || c == ':' && i+1 < len(data) && isYAMLSpace(data[i+1]):
			inPlain = false
		case !isYAMLSpace(c):
			inPlain = true
		}
	}
	return 0, errors.New("inline list or map is not closed")
}

// textBlockEnd handles | and > values. Lines indented less than the text are
// not part of it, and blank lines at the end only count with a + header.
func textBlockEnd(data []byte, start, indent int) int {
	end := nextLine(data, start)
	header, _, _ := bytes.Cut(data[start:end], []byte("#"))
	header = header[max(0, bytes.IndexAny(header, "|>")):]
	textIndent := 0
	if i := bytes.IndexAny(header, "123456789"); i >= 0 {
		textIndent = indent + int(header[i]-'0')
	}
	for next := end; next < len(data); {
		line := data[next:nextLine(data, next)]
		next += len(line)
		if blank := len(bytes.TrimSpace(line)) == 0; blank {
			if bytes.IndexByte(header, '+') >= 0 {
				end = next
			}
			continue
		}
		if textIndent == 0 {
			textIndent = max(leadingSpaces(line), indent+1)
		}
		if leadingSpaces(line) < textIndent {
			break
		}
		end = next
	}
	return start + len(bytes.TrimRight(data[start:end], "\r\n"))
}

// plainEnd handles unquoted values, which can continue on deeper lines.
func plainEnd(data []byte, start, indent int, inFlow bool) int {
	end := start
	for pos := start; pos < len(data); {
		line := data[pos:nextLine(data, pos)]
		text := bytes.TrimSpace(line)
		if pos > start && len(text) > 0 && (leadingSpaces(line) <= indent || text[0] == '#') {
			break
		}
		stop := -1
		for i, c := range line {
			if c == '#' && i > 0 && isYAMLSpace(line[i-1]) || inFlow && bytes.IndexByte([]byte(",[]{}"), c) >= 0 {
				stop = i
				line = line[:i]
				break
			}
		}
		if trimmed := bytes.TrimRight(line, " \t\r\n"); len(trimmed) > 0 {
			end = pos + len(trimmed)
		}
		if stop >= 0 {
			break
		}
		pos += len(line)
	}
	return end
}

func isYAMLSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\r' || c == '\n' }

func leadingSpaces(line []byte) int { return len(line) - len(bytes.TrimLeft(line, " ")) }

// nextLine returns the offset of the line after the one that holds pos.
func nextLine(data []byte, pos int) int {
	if i := bytes.IndexByte(data[pos:], '\n'); i >= 0 {
		return pos + i + 1
	}
	return len(data)
}

// edit holds a resolved splice operation.
type edit struct {
	start, end  int
	replacement string
	// column orders edits at one offset: deeper lines come first in the text.
	column int
}

// YAMLEdit applies changes to data and returns the new document bytes.
// For every path that already exists, only the value is rewritten, at the
// same indent. Comments after it, comments on list items that stay, and all
// other bytes are kept. A path that does not exist is added at the end of its
// deepest existing parent, with the sections it needs. An edit that would
// change any other setting is refused.
func YAMLEdit(data []byte, changes []YAMLChange) ([]byte, error) {
	if len(changes) == 0 {
		return data, nil
	}

	seen := make(map[string]struct{}, len(changes))
	for _, ch := range changes {
		key := strings.Join(ch.Path, "\x00")
		if _, dup := seen[key]; dup {
			return nil, fmt.Errorf("yamledit: duplicate path %v", ch.Path)
		}
		seen[key] = struct{}{}
	}

	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("yamledit: parse: %w", err)
	}

	li := buildLineIndex(data)
	// The output tree can still have the same aliases even though a change
	// inside an anchor would alter the settings they supply elsewhere.
	shared := make(map[*yaml.Node]bool)
	var collectAliases func(*yaml.Node)
	collectAliases = func(n *yaml.Node) {
		if n.Alias != nil {
			shared[n.Alias] = true
		}
		for _, child := range n.Content {
			collectAliases(child)
		}
	}
	collectAliases(&root)

	// Changes that miss the same place share one new block there.
	type addition struct {
		target yamlTarget
		values map[string]interface{}
	}
	var edits []edit
	var apply []func() // brings root to the state the output must parse to
	additions := map[*yaml.Node]*addition{}
	replace := func(target yamlTarget, value *yaml.Node) error {
		ed, err := buildReplaceEdit(data, li, target, value)
		if err != nil {
			return fmt.Errorf("yamledit: replace %v: %w", target.key.Value, err)
		}
		edits = append(edits, ed)
		apply = append(apply, func() { *target.val = *value })
		return nil
	}

	for _, ch := range changes {
		target, err := findTarget(&root, ch.Path, shared)
		if err != nil {
			return nil, fmt.Errorf("yamledit: %w", err)
		}
		if len(target.missing) > 0 {
			place := target.val
			if place == nil {
				place = target.parent
			}
			add := additions[place]
			if add == nil {
				add = &addition{target: target, values: map[string]interface{}{}}
				additions[place] = add
			}
			if !setNested(add.values, target.missing, ch.Value) {
				return nil, fmt.Errorf("yamledit: path %v overlaps another change", ch.Path)
			}
			continue
		}
		value, err := yamlValueNode(ch.Value)
		if err != nil {
			return nil, fmt.Errorf("yamledit: value for %v: %w", ch.Path, err)
		}
		if err = replace(target, value); err != nil {
			return nil, err
		}
	}
	for _, add := range additions {
		value, err := yamlValueNode(add.values)
		if err != nil {
			return nil, fmt.Errorf("yamledit: new settings: %w", err)
		}
		if add.target.val != nil {
			if err = replace(add.target, value); err != nil {
				return nil, err
			}
			continue
		}
		parent := add.target.parent
		ed, err := buildInsertEdit(data, li, parent, value)
		if err != nil {
			return nil, fmt.Errorf("yamledit: insert %v: %w", add.target.missing[0], err)
		}
		edits = append(edits, ed)
		apply = append(apply, func() { parent.Content = append(parent.Content, value.Content...) })
	}

	// Splice end-to-start so earlier offsets stay valid.
	slices.SortFunc(edits, func(a, b edit) int {
		if a.start != b.start {
			return b.start - a.start
		}
		return a.column - b.column
	})
	result := data
	for i, ed := range edits {
		if i > 0 && ed.end > edits[i-1].start {
			return nil, errors.New("yamledit: changes overlap")
		}
		result = slices.Concat(result[:ed.start], []byte(ed.replacement), result[ed.end:])
	}

	// The spans above follow the common YAML layouts. Unusual input must
	// lead to an error, never to a file that lost or changed another setting.
	var check yaml.Node
	if err := yaml.Unmarshal(result, &check); err != nil {
		return nil, fmt.Errorf("yamledit: output is not valid YAML: %w", err)
	}
	for _, fn := range apply {
		fn()
	}
	if !sameYAMLData(&root, &check) {
		return nil, errors.New("yamledit: this YAML layout cannot be edited without changing other settings")
	}
	return result, nil
}

// setNested stores value under path. It reports false when a part of path
// already holds a value.
func setNested(m map[string]interface{}, path []string, value interface{}) bool {
	for _, seg := range path[:len(path)-1] {
		if _, ok := m[seg]; !ok {
			m[seg] = map[string]interface{}{}
		}
		next, ok := m[seg].(map[string]interface{})
		if !ok {
			return false
		}
		m = next
	}
	last := path[len(path)-1]
	if _, ok := m[last]; ok {
		return false
	}
	m[last] = value
	return true
}

// sameYAMLData compares what two trees say, not how they are written.
func sameYAMLData(a, b *yaml.Node) bool {
	if a.Kind != b.Kind || a.ShortTag() != b.ShortTag() || a.Anchor != b.Anchor || len(a.Content) != len(b.Content) {
		return false
	}
	if a.Value != b.Value && a.ShortTag() != "!!null" {
		return false
	}
	for i := range a.Content {
		if !sameYAMLData(a.Content[i], b.Content[i]) {
			return false
		}
	}
	return true
}

// Removing an anchor nested in a list can silently redirect an alias to
// an earlier anchor of the same name.
func containsYAMLAnchor(n *yaml.Node) bool {
	return n.Anchor != "" || slices.ContainsFunc(n.Content, containsYAMLAnchor)
}

// buildReplaceEdit computes the splice for replacing an existing value node.
func buildReplaceEdit(data []byte, li lineIndex, target yamlTarget, value *yaml.Node) (edit, error) {
	keyN, valN := target.key, target.val
	keyStart, start := li.offset(keyN, data), li.offset(valN, data)
	if start < keyStart {
		return edit{}, errors.New("unusual YAML layout")
	}
	// A tag or anchor may be separated from its value by comments. The
	// node position points to the property, not the value after it.
	if valN.Style&yaml.TaggedStyle != 0 || containsYAMLAnchor(valN) {
		return edit{}, errors.New("cannot replace a tagged or anchored value without losing its properties")
	}
	end, err := yamlValueEnd(data, li, valN, keyN.Column-1, target.parent.Style&yaml.FlowStyle != 0)
	if err != nil {
		return edit{}, err
	}
	if valN.Kind == yaml.SequenceNode && value.Kind == yaml.SequenceNode {
		keepListItems(valN, value)
	}
	if target.parent.Style&yaml.FlowStyle != 0 {
		value.Style |= yaml.FlowStyle
	}

	if (valN.Kind == yaml.SequenceNode || valN.Kind == yaml.MappingNode) && valN.Style&yaml.FlowStyle == 0 && valN.Line > keyN.Line {
		// Block sequence or mapping: replace its whole lines.
		column := valN.Column
		if column <= keyN.Column && (value.Kind != yaml.SequenceNode || len(value.Content) == 0) {
			column = keyN.Column + 2 // only list items may sit at the key's indent
		}
		rendered, renderErr := renderBlock(value, column)
		if renderErr != nil {
			return edit{}, renderErr
		}
		return edit{start: li.lineStart(valN.Line), end: nextLine(data, end), replacement: rendered, column: math.MaxInt}, nil
	}

	// The header of a text block carries the comment, not its last line.
	comment := ""
	if valN.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
		header := data[start:nextLine(data, start)]
		if i := bytes.IndexByte(header, '#'); i >= 0 {
			text := bytes.TrimRight(header[:i], " \t")
			comment = string(bytes.TrimRight(header[len(text):], "\r\n"))
		}
	}

	rendered, inline, err := renderInline(value)
	if err != nil {
		return edit{}, err
	}
	if inline {
		// An implicit null starts immediately after the colon, before any
		// whitespace. Its replacement needs a separator to remain a value.
		if start == end {
			rendered = " " + rendered
		}
		return edit{start: start, end: end, replacement: rendered + comment, column: math.MaxInt}, nil
	}
	if value.Kind == yaml.ScalarNode {
		return edit{}, errors.New("a text of several lines cannot replace this value")
	}
	// The value moves to lines of its own. The key and any comment beside the
	// old value stay on the key's line.
	blockStart := keyStart + len(bytes.TrimRight(data[keyStart:start], " \t\r\n"))
	afterValue, _, _ := bytes.Cut(data[end:], []byte("\n"))
	block, err := renderBlock(value, keyN.Column+2)
	if err != nil {
		return edit{}, err
	}
	return edit{
		start: blockStart, end: end + len(afterValue), column: math.MaxInt,
		replacement: comment + string(afterValue) + "\n" + strings.TrimSuffix(block, "\n"),
	}, nil
}

// keepListItems puts the old item in place of an equal new one, so that its
// comments and quotes stay.
func keepListItems(old, updated *yaml.Node) {
	if len(old.Content) == 0 {
		return
	}
	if old.Style&yaml.FlowStyle == 0 {
		// In a block list these comments lie outside the replaced lines.
		old.Content[0].HeadComment = ""
		old.Content[len(old.Content)-1].FootComment = ""
	}
	byValue := make(map[string][]*yaml.Node, len(old.Content))
	for _, item := range old.Content {
		byValue[item.Value] = append(byValue[item.Value], item)
	}
	for i, item := range updated.Content {
		matches := byValue[item.Value]
		for j, kept := range matches {
			if sameYAMLData(item, kept) {
				updated.Content[i] = kept
				// Each duplicate has its own comments. Consume it only once.
				if j == 0 {
					byValue[item.Value] = matches[1:]
				} else {
					byValue[item.Value] = slices.Delete(matches, j, j+1)
				}
				break
			}
		}
	}
}

// buildInsertEdit computes the splice for adding the keys of block to the end
// of a mapping.
func buildInsertEdit(data []byte, li lineIndex, parent, block *yaml.Node) (edit, error) {
	if parent.Style&yaml.FlowStyle != 0 {
		// Indentation means nothing inside an inline map, hence -1.
		end, err := yamlValueEnd(data, li, parent.Content[len(parent.Content)-1], -1, true)
		if err != nil {
			return edit{}, err
		}
		keys := *block
		keys.Style |= yaml.FlowStyle
		rendered, inline, err := renderInline(&keys)
		if err != nil {
			return edit{}, err
		}
		if !inline {
			return edit{}, errors.New("the value does not fit in an inline map")
		}
		return edit{start: end, end: end, replacement: ", " + rendered[1:len(rendered)-1]}, nil
	}
	end, err := yamlValueEnd(data, li, parent, 0, false)
	if err != nil {
		return edit{}, err
	}
	// Match the indent of existing siblings: in a nested mapping the parent
	// node's own column does not reflect child indentation.
	column := parent.Content[0].Column
	rendered, err := renderBlock(block, column)
	if err != nil {
		return edit{}, err
	}
	at := nextLine(data, end)
	if at > 0 && data[at-1] != '\n' {
		rendered = "\n" + rendered
	}
	return edit{start: at, end: at, replacement: rendered, column: column}, nil
}
