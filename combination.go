package acregexp

import (
	"fmt"
	"strconv"
	"unicode"
)

const (
	combinationOperand uint8 = iota
	combinationNot
	combinationAnd
	combinationOr
)

const (
	maxCombinationNodes = 1_000_000
	maxCombinationDepth = 1_024
)

type combinationNode struct {
	Kind  uint8
	Left  int
	Right int
	Index int
}

type combinationSpec struct {
	Pattern  int
	Root     int
	Nodes    []combinationNode
	Operands []int
}

type combinationParser struct {
	input    string
	offset   int
	nodes    []combinationNode
	depths   []int
	operands []int
	idToIdx  map[uint32]int
	depth    int
}

func parseCombination(input string, idToIdx map[uint32]int) (combinationSpec, error) {
	if len(input) == 0 {
		return combinationSpec{}, fmt.Errorf("empty combination expression")
	}
	p := combinationParser{
		input:   input,
		idToIdx: idToIdx,
		nodes:   make([]combinationNode, 0, 8),
		depths:  make([]int, 0, 8),
	}
	root, err := p.parseOr()
	if err != nil {
		return combinationSpec{}, err
	}
	p.skipSpace()
	if p.offset != len(p.input) {
		return combinationSpec{}, p.errorf("unexpected character %q", p.input[p.offset])
	}
	return combinationSpec{
		Root:     root,
		Nodes:    p.nodes,
		Operands: p.operands,
	}, nil
}

func (p *combinationParser) parseOr() (int, error) {
	left, err := p.parseAnd()
	if err != nil {
		return -1, err
	}
	for {
		p.skipSpace()
		if !p.consume('|') {
			return left, nil
		}
		right, err := p.parseAnd()
		if err != nil {
			return -1, err
		}
		left = p.addNode(combinationNode{Kind: combinationOr, Left: left, Right: right})
		if left < 0 {
			return -1, p.errorf("combination expression is too large")
		}
	}
}

func (p *combinationParser) parseAnd() (int, error) {
	left, err := p.parseUnary()
	if err != nil {
		return -1, err
	}
	for {
		p.skipSpace()
		if !p.consume('&') {
			return left, nil
		}
		right, err := p.parseUnary()
		if err != nil {
			return -1, err
		}
		left = p.addNode(combinationNode{Kind: combinationAnd, Left: left, Right: right})
		if left < 0 {
			return -1, p.errorf("combination expression is too large")
		}
	}
}

func (p *combinationParser) parseUnary() (int, error) {
	p.skipSpace()
	if p.consume('!') {
		p.depth++
		if p.depth > maxCombinationDepth {
			return -1, p.errorf("combination expression nesting exceeds limit %d", maxCombinationDepth)
		}
		child, err := p.parseUnary()
		p.depth--
		if err != nil {
			return -1, err
		}
		node := p.addNode(combinationNode{Kind: combinationNot, Left: child, Right: -1})
		if node < 0 {
			return -1, p.errorf("combination expression is too large")
		}
		return node, nil
	}
	return p.parsePrimary()
}

func (p *combinationParser) parsePrimary() (int, error) {
	p.skipSpace()
	if p.consume('(') {
		p.depth++
		if p.depth > maxCombinationDepth {
			return -1, p.errorf("combination expression nesting exceeds limit %d", maxCombinationDepth)
		}
		node, err := p.parseOr()
		p.depth--
		if err != nil {
			return -1, err
		}
		p.skipSpace()
		if !p.consume(')') {
			return -1, p.errorf("missing closing parenthesis")
		}
		return node, nil
	}
	start := p.offset
	for p.offset < len(p.input) && p.input[p.offset] >= '0' && p.input[p.offset] <= '9' {
		p.offset++
	}
	if start == p.offset {
		if p.offset == len(p.input) {
			return -1, p.errorf("expected expression ID")
		}
		return -1, p.errorf("unexpected character %q", p.input[p.offset])
	}
	value, err := strconv.ParseUint(p.input[start:p.offset], 10, 32)
	if err != nil {
		return -1, p.errorf("invalid expression ID")
	}
	patternIndex, ok := p.idToIdx[uint32(value)]
	if !ok {
		return -1, p.errorf("unknown expression ID %d", value)
	}
	node := p.addNode(combinationNode{Kind: combinationOperand, Index: patternIndex, Left: -1, Right: -1})
	if node < 0 {
		return -1, p.errorf("combination expression is too large")
	}
	p.operands = appendUniqueInt(p.operands, patternIndex)
	return node, nil
}

func (p *combinationParser) addNode(node combinationNode) int {
	if len(p.nodes) >= maxCombinationNodes {
		return -1
	}
	depth := 1
	if node.Left >= 0 && p.depths[node.Left]+1 > depth {
		depth = p.depths[node.Left] + 1
	}
	if node.Right >= 0 && p.depths[node.Right]+1 > depth {
		depth = p.depths[node.Right] + 1
	}
	if depth > maxCombinationDepth {
		return -1
	}
	p.nodes = append(p.nodes, node)
	p.depths = append(p.depths, depth)
	return len(p.nodes) - 1
}

func (p *combinationParser) skipSpace() {
	for p.offset < len(p.input) {
		r := rune(p.input[p.offset])
		if r >= utf8RuneSelf || !unicode.IsSpace(r) {
			return
		}
		p.offset++
	}
}

func (p *combinationParser) consume(want byte) bool {
	if p.offset < len(p.input) && p.input[p.offset] == want {
		p.offset++
		return true
	}
	return false
}

func (p *combinationParser) errorf(format string, args ...any) error {
	return fmt.Errorf("invalid logical combination at byte %d: %s", p.offset, fmt.Sprintf(format, args...))
}

func appendUniqueInt(values []int, value int) []int {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

func (c combinationSpec) evaluate(matched []bool) bool {
	if c.Root < 0 || c.Root >= len(c.Nodes) {
		return false
	}
	return evalCombinationNode(c.Nodes, c.Root, matched)
}

func evalCombinationNode(nodes []combinationNode, index int, matched []bool) bool {
	node := nodes[index]
	switch node.Kind {
	case combinationOperand:
		return node.Index >= 0 && node.Index < len(matched) && matched[node.Index]
	case combinationNot:
		return !evalCombinationNode(nodes, node.Left, matched)
	case combinationAnd:
		return evalCombinationNode(nodes, node.Left, matched) &&
			evalCombinationNode(nodes, node.Right, matched)
	case combinationOr:
		return evalCombinationNode(nodes, node.Left, matched) ||
			evalCombinationNode(nodes, node.Right, matched)
	default:
		return false
	}
}

const utf8RuneSelf = 0x80
