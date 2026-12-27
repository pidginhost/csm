package config

import (
	"strings"

	"gopkg.in/yaml.v3"
)

// DropInSource describes how fragments affect a scalar or list setting.
type DropInSource uint8

const (
	NoDropIn DropInSource = iota
	DropInSet
	DropInReset
)

// DropInFields tracks only the dotted paths requested by the caller.
type DropInFields map[string]DropInSource

// Observe each normalized overlay before merging it. An explicit null on
// a parent resets every descendant, even if a later fragment sets a sibling.
func (fields DropInFields) observe(base, overlay *yaml.Node) {
	for path := range fields {
		b, o := base, overlay
		for part := range strings.SplitSeq(path, ".") {
			o = mappingField(o, part)
			if o == nil {
				break
			}
			b = mappingField(b, part)
			if o.Kind == yaml.ScalarNode && o.ShortTag() == "!!null" {
				// A blank section is itself a null scalar in the merged
				// tree. Repeating it still leaves the section unset.
				hadValue := b != nil && b.Kind == yaml.ScalarNode && b.ShortTag() != "!!null"
				if !isUnsetOverlay(o, path) || hadValue {
					fields[path] = DropInReset
				}
				break
			}
			if o.Kind == yaml.SequenceNode {
				// Appending after a reset still replaces the main list.
				// An empty list can suppress defaults but adds no entries.
				if len(o.Content) == 0 {
					if b == nil || b.Kind != yaml.SequenceNode {
						fields[path] = DropInReset
					}
				} else if fields[path] != DropInReset {
					fields[path] = DropInSet
				}
				break
			}
			if o.Kind == yaml.ScalarNode {
				fields[path] = DropInSet
				break
			}
		}
	}
}

func mappingField(node *yaml.Node, key string) *yaml.Node {
	if node != nil && node.Kind == yaml.DocumentNode && len(node.Content) != 0 {
		node = node.Content[0]
	}
	if node != nil && node.Kind == yaml.MappingNode {
		if i := findKey(node, key); i >= 0 {
			return node.Content[i+1]
		}
	}
	return nil
}
