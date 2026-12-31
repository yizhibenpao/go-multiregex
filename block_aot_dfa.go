package acregexp

import (
	"encoding/binary"
	"sort"
)

type blockAOTGraph struct {
	states     []nfaState
	predicates []BlockAOTByteSet
	starts     []int
}

func blockAOTReducedGraph(db *Database, roots []int, covered, source []bool, o BlockAOTOptions, b *blockAOTBudget) *blockAOTGraph {
	if !b.reserve(int64(len(db.states)) * 24) {
		return nil
	}
	reachable := make([]bool, len(db.states))
	var queue []int
	add := func(i int) {
		if i >= 0 && !reachable[i] {
			reachable[i] = true
			queue = append(queue, i)
		}
	}
	for pattern, root := range roots {
		if !b.spend(1) {
			return nil
		}
		if root >= 0 && (!covered[pattern] || source[pattern]) {
			add(root)
		}
	}
	for head := 0; head < len(queue); head++ {
		if !b.spend(1) {
			return nil
		}
		s := db.states[queue[head]]
		switch s.Kind {
		case stateEpsilon:
			add(s.Out1)
			add(s.Out2)
		case stateChar, stateAssert:
			add(s.Out1)
		}
	}
	total := len(queue)
	for _, p := range db.patterns {
		if !b.spend(1) {
			return nil
		}
		if p.Fast {
			if len(p.Literal)+1 > o.MaxInputStates-total {
				b.reason = "expanded graph state budget"
				return nil
			}
			total += len(p.Literal) + 1
		}
	}
	if total > o.MaxInputStates {
		b.reason = "expanded graph state budget"
		return nil
	}
	if !b.reserve(int64(total)*160 + int64(len(roots))*8) {
		return nil
	}
	g := &blockAOTGraph{}
	mapping := make([]int, len(db.states))
	for i, yes := range reachable {
		if !b.spend(1) {
			return nil
		}
		mapping[i] = -1
		if yes {
			mapping[i] = len(g.states)
			g.states = append(g.states, db.states[i])
		}
	}
	remap := func(i int) int {
		if i < 0 {
			return -1
		}
		return mapping[i]
	}
	for i := range g.states {
		if !b.spend(1) {
			return nil
		}
		g.states[i].Out1 = remap(g.states[i].Out1)
		g.states[i].Out2 = remap(g.states[i].Out2)
	}
	for pattern, root := range roots {
		if !b.spend(1) {
			return nil
		}
		if root >= 0 && (!covered[pattern] || source[pattern]) {
			g.starts = append(g.starts, mapping[root])
		}
	}
	for _, p := range db.patterns {
		if !b.spend(1) {
			return nil
		}
		if !p.Fast {
			continue
		}
		g.starts = append(g.starts, len(g.states))
		for _, c := range p.Literal {
			if !b.spend(1) {
				return nil
			}
			s := nfaState{Kind: stateChar, Out1: len(g.states) + 1, Out2: -1, Rune: rune(c)}
			g.states = append(g.states, s)
		}
		g.states = append(g.states, nfaState{Kind: stateMatch, Out1: -1, Out2: -1})
	}
	g.predicates = make([]BlockAOTByteSet, len(g.states))
	for i, s := range g.states {
		if !b.spend(1) {
			return nil
		}
		if s.Kind != stateChar {
			continue
		}
		if !b.spend(1280 * int64(1+len(s.Ranges))) {
			return nil
		}
		for c := 0; c < 256; c++ {
			if matchesRune(&s, rune(c)) {
				g.predicates[i].add(byte(c))
			}
		}
	}
	// Literal-only databases may use the byte-folding AC constructor, whose
	// predicate is intentionally reconstructed from that exact byte function.
	if db.acCaseless {
		offset := len(g.states)
		for i := len(db.patterns) - 1; i >= 0; i-- {
			if !b.spend(1) {
				return nil
			}
			p := db.patterns[i]
			if !p.Fast {
				continue
			}
			offset -= len(p.Literal) + 1
			for j, literal := range p.Literal {
				if !b.spend(256) {
					return nil
				}
				g.predicates[offset+j] = BlockAOTByteSet{}
				for c := 0; c < 256; c++ {
					if foldByte(byte(c)) == foldByte(literal) {
						g.predicates[offset+j].add(byte(c))
					}
				}
			}
		}
	}
	return g
}

type blockAOTRawDFA struct {
	class   [256]uint8
	reps    []byte
	next    []uint16
	eof     []bool
	hit     int
	start   int
	subsets [][]int
	bol     []bool
}

func blockAOTClasses(g *blockAOTGraph, b *blockAOTBudget) (classes [256]uint8, reps []byte) {
	if !b.reserve(int64(len(g.states))*112 + 1024) {
		return classes, nil
	}
	var predicates []BlockAOTByteSet
	unique := make(map[BlockAOTByteSet]bool)
	for i, s := range g.states {
		if !b.spend(1) {
			return classes, nil
		}
		if s.Kind == stateChar && !unique[g.predicates[i]] {
			unique[g.predicates[i]] = true
			predicates = append(predicates, g.predicates[i])
		}
	}
	size := 1 + (len(predicates)+7)/8
	if !b.reserve(int64(256*size*3 + len(predicates)*96)) {
		return classes, nil
	}
	index := make(map[string]uint8)
	for c := 0; c < 256; c++ {
		if !b.spend(int64(1 + len(predicates))) {
			return classes, nil
		}
		key := make([]byte, size)
		if c == '\n' {
			key[0] = 1
		}
		for i, predicate := range predicates {
			if predicate.has(byte(c)) {
				key[1+i/8] |= 1 << (i % 8)
			}
		}
		id, exists := index[string(key)]
		if !exists {
			id = uint8(len(reps))
			index[string(key)] = id
			reps = append(reps, byte(c))
		}
		classes[c] = id
	}
	return classes, reps
}

type blockAOTClosure struct {
	graph      *blockAOTGraph
	seen       []uint32
	generation uint32
	queue      []int
	chars      []int
}

func (c *blockAOTClosure) close(raw []int, bol, eol bool, b *blockAOTBudget) (bool, bool) {
	if !b.spend(int64(1 + len(raw) + len(c.graph.starts))) {
		return false, false
	}
	c.generation++
	if c.generation == 0 {
		clear(c.seen)
		c.generation = 1
	}
	c.queue = c.queue[:0]
	c.chars = c.chars[:0]
	add := func(i int) {
		if i >= 0 && c.seen[i] != c.generation {
			c.seen[i] = c.generation
			c.queue = append(c.queue, i)
		}
	}
	for _, i := range raw {
		add(i)
	}
	for _, i := range c.graph.starts {
		add(i)
	}
	for head := 0; head < len(c.queue); head++ {
		if !b.spend(1) {
			return false, false
		}
		i := c.queue[head]
		s := c.graph.states[i]
		switch s.Kind {
		case stateEpsilon:
			add(s.Out1)
			add(s.Out2)
		case stateAssert:
			if s.Assert == assertBeginLine && bol || s.Assert == assertEndLine && eol {
				add(s.Out1)
			}
		case stateChar:
			c.chars = append(c.chars, i)
		case stateMatch:
			return true, true
		}
	}
	return false, true
}

func blockAOTDeterminize(g *blockAOTGraph, o BlockAOTOptions, b *blockAOTBudget) *blockAOTRawDFA {
	if o.MaxDFAStates < 2 {
		b.reason = "DFA state budget before minimization"
		return nil
	}
	classes, reps := blockAOTClasses(g, b)
	if len(reps) == 0 || !b.reserve(int64(len(g.states))*112) {
		return nil
	}
	d := &blockAOTRawDFA{class: classes, reps: reps, hit: 1, start: 0,
		subsets: [][]int{nil, nil}, bol: []bool{true, false}}
	if !b.reserve(int64(2 * (128 + len(reps)*2))) {
		return nil
	}
	index := map[string]int{blockAOTIntsKey(nil, 1): 0}
	closure := blockAOTClosure{graph: g, seen: make([]uint32, len(g.states))}
	nextSeen := make([]uint32, len(g.states))
	var generation uint32
	for q := 0; q < len(d.subsets); q++ {
		if q == d.hit {
			for range reps {
				d.next = append(d.next, uint16(d.hit))
			}
			d.eof = append(d.eof, true)
			continue
		}
		eof, ok := closure.close(d.subsets[q], d.bol[q], true, b)
		if !ok {
			return nil
		}
		d.eof = append(d.eof, eof)
		for _, value := range reps {
			matched, ok := closure.close(d.subsets[q], d.bol[q], value == '\n', b)
			if !ok {
				return nil
			}
			if matched {
				d.next = append(d.next, uint16(d.hit))
				continue
			}
			generation++
			if generation == 0 {
				clear(nextSeen)
				generation = 1
			}
			var next []int
			for _, i := range closure.chars {
				if !b.spend(1) {
					return nil
				}
				target := g.states[i].Out1
				if g.predicates[i].has(value) && target >= 0 && nextSeen[target] != generation {
					nextSeen[target] = generation
					next = append(next, target)
				}
			}
			if !b.spend(blockAOTSortWork(len(next)) + int64(1+len(next)*2)) {
				return nil
			}
			sort.Ints(next)
			bol := value == '\n'
			tag := byte(0)
			if bol {
				tag = 1
			}
			key := blockAOTIntsKey(next, tag)
			id, exists := index[key]
			if !exists {
				if len(d.subsets) >= o.MaxDFAStates {
					b.reason = "DFA state budget before minimization"
					return nil
				}
				if !b.reserve(int64(160 + len(reps)*2 + len(next)*24 + len(key)*2)) {
					return nil
				}
				id = len(d.subsets)
				index[key] = id
				d.subsets = append(d.subsets, next)
				d.bol = append(d.bol, bol)
			}
			d.next = append(d.next, uint16(id))
		}
	}
	return d
}

func blockAOTMinimize(raw *blockAOTRawDFA, o BlockAOTOptions, b *blockAOTBudget) (*BlockAOTPlan, int) {
	n, width := len(raw.eof), len(raw.reps)
	if !b.reserve(int64(n)*24 + int64(n*width)*2) {
		return nil, 0
	}
	partition := make([]int, n)
	count := 1
	for q, yes := range raw.eof {
		if !b.spend(1) {
			return nil, 0
		}
		if yes {
			partition[q] = 1
			count = 2
		}
	}
	rounds := 0
	for {
		live := b.bytes
		if !b.reserve(int64(n) * (128 + int64((width+1)*12))) {
			return nil, rounds
		}
		groups := make(map[string]int)
		refined := make([]int, n)
		for q := 0; q < n; q++ {
			if !b.spend(int64(1 + width)) {
				return nil, rounds
			}
			key := make([]byte, (width+1)*4)
			binary.LittleEndian.PutUint32(key, uint32(partition[q]))
			for c := 0; c < width; c++ {
				binary.LittleEndian.PutUint32(key[4+c*4:], uint32(partition[raw.next[q*width+c]]))
			}
			id, exists := groups[string(key)]
			if !exists {
				id = len(groups)
				groups[string(key)] = id
			}
			refined[q] = id
		}
		partition = refined
		rounds++
		b.bytes = live
		if len(groups) == count {
			count = len(groups)
			break
		}
		count = len(groups)
	}
	if int64(count*width)*2+int64(count)+352 > o.MaxPlanBytes {
		b.reason = "plan byte budget"
		return nil, rounds
	}
	if !b.reserve(int64(count*width)*2 + int64(count)*9 + 256) {
		return nil, rounds
	}
	p := &BlockAOTPlan{class: raw.class, classCount: width, next: make([]uint16, count*width),
		eof: make([]bool, count), start: uint16(partition[raw.start]), hit: uint16(partition[raw.hit])}
	filled := make([]bool, count)
	for q := 0; q < n; q++ {
		if !b.spend(int64(1 + width)) {
			return nil, rounds
		}
		group := partition[q]
		if filled[group] {
			continue
		}
		filled[group] = true
		p.eof[group] = raw.eof[q]
		for c := 0; c < width; c++ {
			p.next[group*width+c] = uint16(partition[raw.next[q*width+c]])
		}
	}
	// Verify every reachable subset's output and ALL 256 transitions against
	// its final partition, rather than relying on the class representatives.
	for q := 0; q < n; q++ {
		if !b.spend(257) {
			return nil, rounds
		}
		group := partition[q]
		if p.eof[group] != raw.eof[q] {
			b.err = ErrInvalidDatabase
			return nil, rounds
		}
		for c := 0; c < 256; c++ {
			class := int(raw.class[c])
			if int(p.next[group*width+class]) != partition[raw.next[q*width+class]] {
				b.err = ErrInvalidDatabase
				return nil, rounds
			}
		}
	}
	return p, rounds
}
