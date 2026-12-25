package phptaint

import (
	"bytes"
	"errors"
	"hash/maphash"
	"slices"
	"strconv"

	"github.com/VKCOM/php-parser/pkg/ast"
)

// Relations say whether a path is remote but not what it is. A decoder needs
// the whole input, so values also carry the exact texts they can hold. Only
// files that call one of these functions pay for it, and a value whose texts
// were dropped only matters once a decoder reads it.

const (
	maxTexts      = 32       // of one value
	maxTextBytes  = 64 << 10 // of one text
	maxTextWork   = 1 << 18  // passing texts between values, per file
	maxDecodeWork = 16 << 20 // bytes read and written by decoders, per file
	// maxTextRepeats is how many calls of a helper to itself may differ only
	// in the texts they pass. A path that grows on every call never repeats.
	maxTextRepeats = 32
)

var (
	errTextLimit  = errors.New("locality-text-limit")
	errDecodeWork = errors.New("decode-work-limit")
)

// textValue is a literal, or the text left followed by the text right. Joins
// are not copied until a decoder reads them.
type textValue struct {
	literal     []byte
	left, right int32
	size        int
}

// emptyText is the id of the empty text. Id 0 is no text.
const emptyText int32 = 1

type nodeText struct{ node, text int32 }

type textLink struct{ text, next int32 }

type textFacts struct {
	on       bool
	values   []textValue
	literals map[uint64]int32
	joins    map[[2]int32]int32
	seed     maphash.Seed

	has        map[nodeText]bool
	count      map[int32]int
	first      map[int32]int32 // 1-based index into links, published texts only
	links      []textLink
	queue      []nodeText
	withheld   []int32             // values awaiting complete texts
	muted      map[int32]bool      // values that only pass on their relation
	inputs     map[int32]int32     // final input node of each literal array element
	replaced   map[ast.Vertex]bool // surviving values of duplicate keys in a spread
	forwarded  map[int32]argumentNames
	plainSites map[int32]int32 // array views that only supply plain relations
	work       int

	folds    []foldSite
	results  map[foldKey]foldResult
	implodes []implodeSite
	decoded  int
	inflater inflateWork

	tooMany, tooLong, tooMuch bool // limits a decoder ran into
	undecoded                 bool // a decoder read something it cannot decode
}

// foldSite is one call of a decoder in one frame.
type foldSite struct {
	op     string
	option int
	args   []int32
	out    int32
}

type foldKey struct {
	op     string
	option int
	args   [3]int32
}

// foldResult is what a decoder returns. An input PHP rejects gives false,
// which is the empty text wherever a text is needed.
type foldResult struct {
	text, relation int32
	rejected       bool // PHP returns false, or may do so
}

type implodeSite struct{ separator, out int32 }

func newTextFacts(calls resolvedCallIndex) textFacts {
	t := textFacts{
		values: make([]textValue, 2), literals: map[uint64]int32{}, joins: map[[2]int32]int32{}, seed: maphash.MakeSeed(),
		has: map[nodeText]bool{}, count: map[int32]int{}, first: map[int32]int32{}, muted: map[int32]bool{},
		inputs: map[int32]int32{}, replaced: map[ast.Vertex]bool{}, forwarded: map[int32]argumentNames{},
		results: map[foldKey]foldResult{}, plainSites: map[int32]int32{},
	}
	for _, call := range calls.sites {
		if _, function := call.node.(*ast.ExprFunctionCall); !function {
			continue
		}
		if _, decoder := stringDecoders[call.name]; decoder || call.name == "chr" || call.name == "str_replace" || call.name == "implode" || call.name == "join" {
			t.on = true
			break
		}
	}
	return t
}

// isPathLimit reports whether following paths stopped at a limit, which leaves
// every flow found without them.
func isPathLimit(err error) bool {
	return err == errLocalityState || err == errTextLimit || err == errDecodeOutput || err == errDecodeWork
}

// limit is the first limit a decoder ran into, or nil.
func (t *textFacts) limit() error {
	switch {
	case t.tooMany:
		return errTextLimit
	case t.tooLong:
		return errDecodeOutput
	case t.tooMuch:
		return errDecodeWork
	}
	return nil
}

// spend charges the budget of the texts alone. Running out drops texts but
// never what is known without them.
func (t *textFacts) spend(units int) bool {
	if t.work > maxTextWork {
		return false
	}
	t.work += units
	return t.work <= maxTextWork
}

func (t *textFacts) literal(text []byte) int32 {
	if len(text) == 0 {
		return emptyText
	}
	if len(text) > maxTextBytes {
		return 0
	}
	key := maphash.Bytes(t.seed, text)
	if id, ok := t.literals[key]; ok && bytes.Equal(t.values[id].literal, text) {
		return id
	}
	t.values = append(t.values, textValue{literal: text, size: len(text)})
	id := int32(len(t.values) - 1) // #nosec G115 -- bounded by maxTextWork and maxLocalityState
	t.literals[key] = id
	return id
}

func (t *textFacts) join(a, b int32) int32 {
	switch {
	case a == emptyText:
		return b
	case b == emptyText:
		return a
	}
	key := [2]int32{a, b}
	if id, ok := t.joins[key]; ok {
		return id
	}
	size := t.values[a].size + t.values[b].size
	if size > maxTextBytes {
		return 0
	}
	t.values = append(t.values, textValue{left: a, right: b, size: size})
	id := int32(len(t.values) - 1) // #nosec G115 -- bounded by maxTextWork
	t.joins[key] = id
	return id
}

// bytes writes out a text. Joins can nest as deep as the file has operators.
func (t *textFacts) bytes(id int32) []byte {
	if v := t.values[id]; v.left == 0 {
		return v.literal
	}
	out := make([]byte, 0, t.values[id].size)
	for work := []int32{id}; len(work) > 0; {
		v := t.values[work[len(work)-1]]
		work = work[:len(work)-1]
		if v.left != 0 {
			work = append(work, v.right, v.left)
			continue
		}
		out = append(out, v.literal...)
	}
	return out
}

// Only a cycle through the input that overflowed can explain the loss.
// An unrelated append to the same variable must not hide a real limit.
func (g *pathGraph) grows(node, input int32) bool {
	type visit struct {
		node    int32
		changed bool
	}
	work := []visit{{node, false}}
	seen := map[visit]bool{}
	for len(work) > 0 {
		at := work[len(work)-1]
		work = work[:len(work)-1]
		if seen[at] {
			continue
		}
		seen[at] = true
		for i := g.nodes[at.node].firstLink; i != 0; i = g.links[i-1].next {
			if !g.texts.spend(1) {
				return false
			}
			l := g.links[i-1]
			next := visit{l.to, at.changed}
			switch l.kind {
			case linkCopy, linkBuilt:
			case linkLeft, linkRight:
				next.changed = true
			case linkFold:
				next.node = g.texts.folds[l.to].out
				next.changed = true
			default:
				continue
			}
			if g.texts.muted[next.node] {
				continue
			}
			if next.node == input && next.changed {
				return true
			}
			if !seen[next] {
				work = append(work, next)
			}
		}
	}
	return false
}

// withoutText preserves existing path proofs while keeping an intermediate
// value out of the exact inputs of a decoder.
func (g *pathGraph) withoutText(from int32) int32 {
	node := g.node(relNone, 0)
	g.texts.muted[node] = true
	g.link(from, pathLink{kind: linkCopy, to: node})
	return node
}

// addText records that node can hold a text.
func (g *pathGraph) addText(node, text int32) {
	g.offerText(node, text, node)
}

func (g *pathGraph) offerText(node, text, input int32) {
	t := &g.texts
	at := nodeText{node, text}
	if !t.on || t.muted[node] || t.has[at] || g.err != nil {
		return
	}
	switch {
	case text == 0 || !t.spend(1):
		g.join(node, relNone, startsCut)
	case t.count[node] >= maxTexts:
		g.dropTexts(node, input)
	default:
		t.has[at] = true
		t.count[node]++
		t.queue = append(t.queue, at)
	}
}

// dropTexts marks a value that can hold more than is recorded.
func (g *pathGraph) dropTexts(node, input int32) {
	// A growing cycle can fill the node before independent alternatives
	// arrive. Those later losses still count as a limit.
	s := g.nodes[node].starts
	if s&startsCut != 0 || input == node && s&startsGrown != 0 {
		return
	}
	why := startsCut
	if g.grows(node, input) {
		why = startsGrown
	}
	g.join(node, relNone, why)
}

func (g *pathGraph) publishText(at nodeText) {
	t := &g.texts
	t.links = append(t.links, textLink{text: at.text, next: t.first[at.node]})
	t.first[at.node] = int32(len(t.links)) // #nosec G115 -- bounded by maxTextWork
	for l := g.nodes[at.node].firstLink; l != 0 && g.step(); l = g.links[l-1].next {
		g.passText(at.node, at.text, g.links[l-1])
	}
}

func (g *pathGraph) eachText(node int32, visit func(text int32)) {
	for m := g.texts.first[node]; m != 0; m = g.texts.links[m-1].next {
		visit(g.texts.links[m-1].text)
	}
}

func (g *pathGraph) textInput(node int32) int32 {
	if input, ok := g.texts.inputs[node]; ok {
		return input
	}
	return node
}

func (g *pathGraph) passText(from, text int32, l pathLink) {
	// Both sides of $x . $x must pick the same alternative.
	if (l.kind == linkLeft || l.kind == linkRight) && g.textInput(from) == g.textInput(l.other) {
		if l.kind == linkLeft {
			g.joinTexts(l.to, text, text)
		}
		return
	}
	switch l.kind {
	case linkCopy, linkBuilt:
		g.offerText(l.to, text, from)
	case linkLeft:
		g.eachText(l.other, func(next int32) { g.joinTexts(l.to, text, next) })
	case linkRight:
		g.eachText(l.other, func(first int32) { g.joinTexts(l.to, first, text) })
	case linkFold:
		g.fold(l.to, int(l.other), text)
	}
}

func (g *pathGraph) joinTexts(to, first, second int32) {
	t := &g.texts
	if t.muted[to] {
		return
	}
	if t.count[to] >= maxTexts && g.nodes[to].starts&(startsCut|startsGrown) != 0 {
		return
	}
	if !t.spend(1) {
		g.join(to, relNone, startsCut)
		return
	}
	if text := t.join(first, second); text != 0 {
		g.addText(to, text)
	} else {
		g.dropTexts(to, to)
	}
}

// literal gives node the value of a string literal. quote is its delimiter, or 0
// in a heredoc; raw text has no escapes.
func (g *pathGraph) literal(node int32, source []byte, quote byte, raw bool) {
	text := source
	var visible []byte
	if !raw {
		if !g.work(1 + len(source)/64) {
			return
		}
		if quote != '\'' && bytes.IndexByte(source, '\\') >= 0 {
			visible = bytes.Clone(source)
		}
		var ok bool
		if text, ok = unescapeLiteral(source, quote, visible); !ok {
			g.join(node, relUnknown, startsOther)
			return
		}
	}
	if len(text) == 0 {
		g.join(node, relIdentity, startsEmpty)
		g.addText(node, emptyText)
		return
	}
	relation, ok := g.literalRelation(text)
	if !ok {
		return
	}
	plain := relation
	if visible != nil && len(text) != len(source) {
		if plain, ok = g.literalRelation(visible); !ok {
			return
		}
	}
	g.joinPlain(node, relation, plain, startsOther, startsOther)
	if g.texts.on {
		g.addText(node, g.texts.literal(text))
	}
}

func (g *pathGraph) text(node int32, text []byte) { g.literal(node, text, 0, true) }

func (g *pathGraph) literalRelation(text []byte) (int32, bool) {
	if !g.work(1 + len(text)/64) {
		return relNone, false
	}
	relation, err := g.relations.literal(text)
	if err != nil {
		g.err = err
		return relNone, false
	}
	return relation, true
}

// emptyNode is a value that is the empty text, to join others to.
func (g *pathGraph) emptyNode() int32 {
	node := g.node(relIdentity, startsEmpty)
	g.addText(node, emptyText)
	return node
}

// A decoder needs an exact binding for every argument, including optional
// ones. An unknown name or a duplicate makes the entire call invalid.
func (g *pathGraph) bindTextArgs(args []ast.Vertex, params []string) (values [3]ast.Vertex, named, ok bool) {
	if len(args) == 0 || len(args) > len(params) {
		return values, false, false
	}
	for i, n := range args {
		arg, isArg := n.(*ast.Argument)
		if !isArg || arg.VariadicTkn != nil || arg.Expr == nil {
			return values, false, false
		}
		if arg.Name != nil {
			if !g.chargeName(arg.Name) {
				return values, false, false
			}
			named = true
			i = slices.Index(params, identifierText(arg.Name))
		} else if named {
			return values, false, false
		}
		if i < 0 || values[i] != nil {
			return values, false, false
		}
		values[i] = arg.Expr
	}
	return values, named, values[0] != nil
}

func (g *pathGraph) decoderCall(node int32, name string, args []ast.Vertex, scope *frame) {
	decoder, single := stringDecoders[name]
	params := decoder.params
	switch name {
	case "str_replace":
		params = []string{"search", "replace", "subject"}
	case "chr":
		params = []string{"codepoint"}
	case "implode", "join":
		params = []string{"separator", "array"}
	default:
		if !single {
			return
		}
	}
	values, named, ok := g.bindTextArgs(args, params)
	if !ok || name == "str_replace" && len(args) != 3 {
		g.texts.undecoded = true
		return
	}
	switch name {
	case "chr":
		code, constant := g.constantInt(values[0])
		if !constant {
			g.texts.undecoded = true
			return
		}
		text := []byte{byte(code)} // #nosec G115 -- PHP keeps the low byte
		if relation, ok := g.literalRelation(text); ok {
			g.addDecoded(node, foldResult{text: g.texts.literal(text), relation: relation})
		}
		return
	case "implode", "join":
		first := g.expr(values[0], scope)
		if values[1] == nil {
			g.implodeInto(node, first, -1)
			return
		}
		second := g.expr(values[1], scope)
		g.implodeInto(node, second, separatorNode(values[0], first))
		if !named {
			// Older PHP versions allowed the array first, before named arguments.
			g.implodeInto(node, first, separatorNode(values[1], second))
		}
		return
	}
	fold := foldSite{op: name, out: node}
	if single && values[1] != nil {
		option, constant := g.constantInt(values[1])
		// A negative maximum throws instead of returning false.
		if !constant || name != "base64_decode" && option < 0 {
			g.texts.undecoded = true
			return
		}
		fold.option = option
	}
	for _, value := range values {
		fold.args = append(fold.args, g.expr(value, scope))
		if single {
			break
		}
	}
	if !g.reserve(1 + len(fold.args)) {
		return
	}
	g.texts.folds = append(g.texts.folds, fold)
	index := int32(len(g.texts.folds) - 1) // #nosec G115 -- bounded by maxState
	for i, arg := range fold.args {
		g.link(arg, pathLink{kind: linkFold, to: index, other: int32(i)}) // #nosec G115 -- at most three
	}
}

// constantInt is a literal integer or boolean.
func (g *pathGraph) constantInt(n ast.Vertex) (int, bool) {
	if !g.chargeName(n) {
		return 0, false
	}
	negative := false
	for {
		switch v := n.(type) {
		case *ast.ExprBrackets:
			n = v.Expr
			continue
		case *ast.ExprUnaryPlus:
			n = v.Expr
			continue
		case *ast.ExprUnaryMinus:
			negative = !negative
			n = v.Expr
			continue
		case *ast.ScalarLnumber:
			value, err := strconv.ParseInt(string(v.Value), 0, 64)
			if negative {
				value = -value
			}
			return int(value), err == nil
		case *ast.ExprConstFetch:
			switch calleeName(v.Const) {
			case "true":
				return 1, !negative
			case "false":
				return 0, !negative
			}
		}
		return 0, false
	}
}

// foldInput notes what else a decoder's argument can be.
func (g *pathGraph) foldInput(out int32, s starts) {
	if s&startsParam != 0 {
		g.join(out, relUnknown, startsOther|startsParam)
	}
	g.texts.tooMany = g.texts.tooMany || s&startsCut != 0
	g.texts.undecoded = g.texts.undecoded || s&startsGrown != 0
}

// fold runs a decoder for a new text of one argument, with every text the
// other arguments already have.
func (g *pathGraph) fold(index int32, arg int, text int32) {
	site := g.texts.folds[index]
	var in [3]int32
	in[arg] = text
	if len(site.args) == 1 {
		g.decode(site, in)
		return
	}
	first, second := (arg+1)%3, (arg+2)%3
	// Repeated reads of one variable in a call share a value.
	withFirst := func(a int32) {
		in[first] = a
		switch site.args[second] {
		case site.args[arg]:
			in[second] = text
		case site.args[first]:
			in[second] = a
		default:
			g.eachText(site.args[second], func(b int32) {
				in[second] = b
				g.decode(site, in)
			})
			return
		}
		g.decode(site, in)
	}
	if site.args[first] == site.args[arg] {
		withFirst(text)
	} else {
		g.eachText(site.args[first], withFirst)
	}
}

func (g *pathGraph) decode(site foldSite, in [3]int32) {
	t := &g.texts
	if !g.step() {
		return
	}
	key := foldKey{site.op, site.option, in}
	result, known := t.results[key]
	if !known {
		text, err := t.run(key, len(site.args))
		switch {
		case errors.Is(err, errDecodeWork):
			t.tooMuch = true
			return
		case errors.Is(err, errDecodeOutput):
			t.tooLong = true
			return
		}
		relation, ok := relIdentity, true
		if len(text) > 0 {
			relation, ok = g.literalRelation(text)
		}
		if !ok {
			return
		}
		result = foldResult{t.literal(text), relation, err != nil}
		if !g.reserve(4) {
			return
		}
		t.results[key] = result
	}
	g.addDecoded(site.out, result)
	if result.rejected {
		t.undecoded = true
		g.addDecoded(site.out, foldResult{text: emptyText, relation: relIdentity})
	}
}

// run computes one decoding step within the work left for the file.
func (t *textFacts) run(key foldKey, args int) ([]byte, error) {
	size := 1
	for _, id := range key.args[:args] {
		size += t.values[id].size
	}
	left := maxDecodeWork - t.decoded - size
	if left <= 0 {
		return nil, errDecodeWork
	}
	t.decoded += size
	limit := min(maxDecodedBytes, left)
	var out []byte
	var err error
	if key.op == "str_replace" {
		out, err = replaceText(t.bytes(key.args[0]), t.bytes(key.args[1]), t.bytes(key.args[2]), limit)
	} else {
		out, err = stringDecoders[key.op].apply(t.bytes(key.args[0]), key.option, limit, &t.inflater)
		t.decoded += t.inflater.discarded
		t.inflater.discarded = 0
	}
	if errors.Is(err, errDecodeOutput) {
		t.decoded += limit
	}
	t.decoded += len(out)
	if t.decoded > maxDecodeWork || err == errDecodeOutput && limit < maxDecodedBytes {
		t.decoded = maxDecodeWork
		return nil, errDecodeWork
	}
	return out, err
}

func replaceText(search, replace, subject []byte, limit int) ([]byte, error) {
	if len(search) == 0 {
		if len(subject) > limit {
			return nil, errDecodeOutput
		}
		return subject, nil
	}
	if len(subject)+bytes.Count(subject, search)*(len(replace)-len(search)) > limit {
		return nil, errDecodeOutput
	}
	return bytes.ReplaceAll(subject, search, replace), nil
}

// addDecoded gives a value a text that is not written in the file.
func (g *pathGraph) addDecoded(node int32, result foldResult) {
	s := startsOther
	if result.text == emptyText {
		s = startsEmpty
	}
	g.joinPlain(node, result.relation, relUnknown, s, startsOther)
	g.addText(node, result.text)
}

// An empty separator leaves adjacent reads of the same value adjacent.
func separatorNode(expr ast.Vertex, node int32) int32 {
	if s, ok := expr.(*ast.ScalarString); ok {
		if text, quote := quoted(s.Value); quote != 0 && len(text) == 0 {
			return -1
		}
	}
	return node
}

func (g *pathGraph) implodeInto(out, array, separator int32) {
	if !g.grow() {
		return
	}
	g.texts.implodes = append(g.texts.implodes, implodeSite{separator, out})
	g.link(array, pathLink{kind: linkImplode, to: int32(len(g.texts.implodes) - 1)}) // #nosec G115 -- bounded by maxState
}

// implode joins the elements of a list whose order is known. It is a
// concatenation, so unknown elements keep the known ones around them.
func (g *pathGraph) implode(index, array int32) {
	at, site := g.texts.implodes[index], g.sites[array]
	if site.plainOnly {
		return
	}
	_, spread := g.layouts[array]
	if site.unordered || spread || site.unpacked != 0 || site.projection != nil || len(site.numbers) != len(site.keyed) || array == g.serverSite || site.any == g.request {
		g.texts.undecoded = true
		return
	}
	var text int32
	if len(site.numbers) == 0 {
		text = g.emptyNode()
	}
	for i, element := range site.numbers {
		if g.err != nil {
			return
		}
		if i == 0 {
			text = element
			continue
		}
		if at.separator >= 0 {
			next := g.node(relNone, 0)
			g.pair(next, text, at.separator)
			text = next
		}
		next := g.node(relNone, 0)
		g.pair(next, text, element)
		text = next
	}
	g.link(text, pathLink{kind: linkBuilt, to: at.out})
}

// textKey identifies the exact texts of a value.
func (g *pathGraph) textKey(node int32) []uint64 {
	var ids []uint64
	g.eachText(node, func(text int32) { ids = append(ids, uint64(text)) }) // #nosec G115 -- positive
	slices.Sort(ids)
	return append(ids, uint64(len(ids)))
}
