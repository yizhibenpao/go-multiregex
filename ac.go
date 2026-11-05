package acregexp

import (
	"context"
	"fmt"
	"unicode"
)

type literalPattern struct {
	Pattern int
	Bytes   []byte
}

type acNode struct {
	Next   [256]int32
	Fail   int32
	Output []int
}

type acAutomaton struct {
	nodes []acNode
}

func foldByte(value byte) byte {
	lower := unicode.ToLower(rune(value))
	if lower >= 0 && lower <= 0xff {
		return byte(lower)
	}
	return value
}

func foldLiteralBytes(value []byte) []byte {
	folded := make([]byte, len(value))
	for i, b := range value {
		folded[i] = foldByte(b)
	}
	return folded
}

func caselessACPatterns(patterns []patternMeta) bool {
	hasFast := false
	for _, pattern := range patterns {
		if !pattern.Fast {
			continue
		}
		hasFast = true
		if pattern.Flags&FlagCaseless == 0 {
			return false
		}
	}
	return hasFast
}

func newACNode() acNode {
	node := acNode{}
	for i := range node.Next {
		node.Next[i] = -1
	}
	return node
}

func buildAC(patterns []literalPattern, maxNodes int) (*acAutomaton, error) {
	return buildACContext(context.Background(), patterns, maxNodes)
}

func buildACContext(ctx context.Context, patterns []literalPattern, maxNodes int) (*acAutomaton, error) {
	ctx = normalizeCompileContext(ctx)
	ac := &acAutomaton{nodes: []acNode{newACNode()}}
	for _, pattern := range patterns {
		if err := checkCompileContext(ctx); err != nil {
			return nil, err
		}
		state := 0
		for _, b := range pattern.Bytes {
			if err := checkCompileContext(ctx); err != nil {
				return nil, err
			}
			next := ac.nodes[state].Next[b]
			if next < 0 {
				if len(ac.nodes) >= maxNodes {
					return nil, fmt.Errorf("Aho-Corasick automaton exceeds MaxACNodes=%d", maxNodes)
				}
				next = int32(len(ac.nodes))
				ac.nodes[state].Next[b] = next
				ac.nodes = append(ac.nodes, newACNode())
			}
			state = int(next)
		}
		ac.nodes[state].Output = append(ac.nodes[state].Output, pattern.Pattern)
	}
	queue := make([]int, 0, len(ac.nodes))
	for b := 0; b < 256; b++ {
		if err := checkCompileContext(ctx); err != nil {
			return nil, err
		}
		next := ac.nodes[0].Next[b]
		if next < 0 {
			ac.nodes[0].Next[b] = 0
		} else {
			ac.nodes[next].Fail = 0
			queue = append(queue, int(next))
		}
	}
	for head := 0; head < len(queue); head++ {
		if err := checkCompileContext(ctx); err != nil {
			return nil, err
		}
		state := queue[head]
		fail := int(ac.nodes[state].Fail)
		for b := 0; b < 256; b++ {
			if err := checkCompileContext(ctx); err != nil {
				return nil, err
			}
			next := ac.nodes[state].Next[b]
			if next < 0 {
				ac.nodes[state].Next[b] = ac.nodes[fail].Next[b]
				continue
			}
			ac.nodes[next].Fail = ac.nodes[fail].Next[b]
			ac.nodes[next].Output = append(ac.nodes[next].Output, ac.nodes[ac.nodes[next].Fail].Output...)
			queue = append(queue, int(next))
		}
	}
	return ac, nil
}
