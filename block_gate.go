package acregexp

import (
	"bytes"
	"context"
	"sort"
	"unicode"
)

const (
	blockGateMaxStates       = 262_144
	blockGateMaxStarts       = 8192
	blockGateMaxWork         = 16 << 20
	blockGateMaxACNodes      = 16_384
	blockGateMaxLiteralBytes = 64
	blockGateMaxCandidates   = 16
	blockGateMaxRuleLiterals = 4
)

// blockGate is an immutable whole-block necessary-condition index. Its rule
// indexes are private: starts and ungated contain actual db.byteStarts values.
// AC outputs are literal IDs, not pattern indexes or matches. All selected
// literals for a rule must occur; order, span and assertions remain the
// verifier's responsibility. The database's pure-literal AC is independent.
type blockGate struct {
	ac           *acAutomaton
	ungated      []int
	starts       []int
	requiredMask []uint8
	literals     []Literal
	byLiteral    [][]blockGateRuleLiteral
	// Copies map only to a fixed, fully compared local-graph representative.
	representatives map[int]int
}

type blockGateRuleLiteral struct {
	rule int
	bit  uint8
}

// blockGateScratch has a reusable zero value and belongs to one scan at a time.
// Only its first use with a gate allocates; repeated inputs use generations
// rather than clearing the literal and rule tables. Each rule mask is lazily
// initialized on its first literal hit in a generation.
type blockGateScratch struct {
	gate        *blockGate
	generation  uint32
	literalSeen []uint32
	ruleSeen    []uint32
	ruleMasks   []uint8
	candidates  []int
	hits        uint64
	misses      uint64
	fallbacks   uint64
}

// Eligibility (block, byte-only, no extensions/combinations/prefilter) is checked
// by the caller. Discovery uses only the compiled graph, including after
// Deserialize. A missing proof or a resource limit can only remove an
// optimization; cancellation is the only construction error.
func buildBlockGate(ctx context.Context, db *Database) (*blockGate, error) {
	ctx = normalizeCompileContext(ctx)
	if err := checkCompileContext(ctx); err != nil {
		return nil, err
	}
	if db == nil || len(db.byteStarts) == 0 || len(db.states) == 0 ||
		len(db.states) > blockGateMaxStates || len(db.byteStarts) > blockGateMaxStarts {
		return nil, nil
	}
	b := blockGateBuilder{
		states:  db.states,
		chained: make([]bool, len(db.states)),
		seen:    make([]uint32, len(db.states)),
		work:    literalProofBudget{left: blockGateMaxWork, ctx: ctx},
	}
	// A merge terminates a chain: (?:foo)?bar must offer bar independently,
	// rather than offering only the unprovable foobar.
	incoming := make([]uint8, len(db.states))
	for i := range db.states {
		if !b.work.spend(3) {
			return nil, checkCompileContext(ctx)
		}
		one, two := blockGateEdges(&db.states[i])
		for _, next := range [2]int{one, two} {
			if next >= 0 && incoming[next] < 2 {
				incoming[next]++
			}
		}
	}
	for i := range db.states {
		if !b.work.take() {
			return nil, checkCompileContext(ctx)
		}
		state := &db.states[i]
		if _, ok := blockGateLiteralByte(state); ok && state.Out1 >= 0 && incoming[state.Out1] == 1 {
			b.chained[state.Out1] = true
		}
	}

	g := &blockGate{}
	ids := make(map[string]int)
	literalBytes := 0
	for ordinal, start := range db.byteStarts {
		candidates, ok := b.discover(start, uint32(ordinal+1))
		if !ok {
			return nil, checkCompileContext(ctx)
		}
		left := defaultMaxProofStates
		if left > b.work.left {
			left = b.work.left
		}
		budget := literalProofBudget{left: left, ctx: ctx}
		var proved []Literal
		for _, candidate := range candidates {
			proof := proveRequiredLiteral(db.states, start, candidate, false, &budget)
			if proof.Status == LiteralProven {
				proved = append(proved, candidate)
			}
			if len(proved) == blockGateMaxRuleLiterals || proof.Status == LiteralProofLimit {
				break
			}
		}
		b.work.left -= left - budget.left
		if err := checkCompileContext(ctx); err != nil {
			return nil, err
		}
		if len(proved) == 0 {
			g.ungated = append(g.ungated, start)
			continue
		}
		rule := len(g.starts)
		g.starts = append(g.starts, start)
		requiredMask := uint8(0)
		g.requiredMask = append(g.requiredMask, 0)
		for literalIndex, literal := range proved {
			bit := uint8(1 << uint(literalIndex))
			requiredMask |= bit
			key := string(literal)
			id, exists := ids[key]
			if !exists {
				// Sum of lengths bounds trie nodes without allocating the AC.
				// Length <= 64 also bounds inherited failure outputs per node.
				literalBytes += len(literal)
				if literalBytes >= blockGateMaxACNodes {
					return nil, nil
				}
				id = len(g.literals)
				ids[key] = id
				g.literals = append(g.literals, literal)
				g.byLiteral = append(g.byLiteral, nil)
			}
			g.byLiteral[id] = append(g.byLiteral[id], blockGateRuleLiteral{
				rule: rule,
				bit:  bit,
			})
		}
		g.requiredMask[rule] = requiredMask
	}
	if len(g.starts) == 0 {
		return nil, nil
	}
	patterns := make([]literalPattern, len(g.literals))
	for id, literal := range g.literals {
		patterns[id] = literalPattern{Pattern: id, Bytes: literal}
	}
	var err error
	g.ac, err = buildACContext(ctx, patterns, blockGateMaxACNodes)
	if err != nil {
		return nil, checkCompileContext(ctx)
	}
	sort.Ints(g.ungated)
	g.representatives = buildBlockStartRepresentatives(db, &b.work)
	if err := checkCompileContext(ctx); err != nil {
		return nil, err
	}
	return g, nil
}

type blockGateBuilder struct {
	states  []nfaState
	chained []bool
	seen    []uint32
	queue   []int
	work    literalProofBudget
}

func blockGateEdges(state *nfaState) (int, int) {
	switch state.Kind {
	case stateEpsilon:
		return state.Out1, state.Out2
	case stateChar, stateAssert:
		return state.Out1, -1
	default:
		return -1, -1
	}
}

func blockGateLiteralByte(state *nfaState) (byte, bool) {
	if state.Kind != stateChar || state.Any || state.AnyNoNL || state.Special != 0 {
		return 0, false
	}
	value := state.Rune
	if len(state.Ranges) != 0 {
		if len(state.Ranges) != 2 || state.Ranges[0] != state.Ranges[1] {
			return 0, false
		}
		value = state.Ranges[0]
	}
	if value < 0 || value > 255 || state.Fold && unicode.SimpleFold(value) != value {
		return 0, false
	}
	return byte(value), true
}

// Discover independent direct literal chains, longest first. Epsilon branches,
// nonliteral predicates and joins split chains. This is only a source of proof
// candidates, never a claim that a discovered chain is required.
func (b *blockGateBuilder) discover(start int, generation uint32) ([]Literal, bool) {
	b.queue = append(b.queue[:0], start)
	b.seen[start] = generation
	var candidates []Literal
	addCandidate := func(literal []byte) bool {
		// Charge even discarded and duplicate candidate comparisons.
		if !b.work.spend((len(candidates) + 1) * (len(literal) + 1)) {
			return false
		}
		find := func() int {
			at := 0
			for at < len(candidates) && (len(candidates[at]) > len(literal) ||
				len(candidates[at]) == len(literal) && bytes.Compare(candidates[at], literal) < 0) {
				at++
			}
			return at
		}
		at := find()
		if at < len(candidates) && bytes.Equal(candidates[at], literal) {
			return true
		}
		if len(candidates) == blockGateMaxCandidates {
			// Keep at least one proven one-byte candidate: branches can share
			// a required byte even when none of their full chains is required.
			if len(literal) == 1 {
				for i := len(candidates) - 1; i >= 0; i-- {
					if len(candidates[i]) > 1 {
						copy(candidates[i:], candidates[i+1:])
						candidates = candidates[:len(candidates)-1]
						break
					}
				}
			}
			if len(candidates) == blockGateMaxCandidates {
				return true
			}
			at = find()
		}
		candidates = append(candidates, nil)
		copy(candidates[at+1:], candidates[at:len(candidates)-1])
		candidates[at] = append(Literal(nil), literal...)
		return true
	}
	for head := 0; head < len(b.queue); head++ {
		if !b.work.spend(3) {
			return nil, false
		}
		index := b.queue[head]
		state := &b.states[index]
		if !b.chained[index] || index == start {
			var buffer [blockGateMaxLiteralBytes]byte
			literal := buffer[:0]
			for at := index; len(literal) < len(buffer); {
				value, ok := blockGateLiteralByte(&b.states[at])
				if !ok {
					break
				}
				if !b.work.take() {
					return nil, false
				}
				literal = append(literal, value)
				at = b.states[at].Out1
				if at < 0 || !b.chained[at] {
					break
				}
			}
			if len(literal) != 0 {
				if !addCandidate(literal) || !addCandidate(literal[:1]) {
					return nil, false
				}
			}
		}
		one, two := blockGateEdges(state)
		for _, next := range [2]int{one, two} {
			if next >= 0 && b.seen[next] != generation {
				b.seen[next] = generation
				b.queue = append(b.queue, next)
			}
		}
	}
	return candidates, true
}

// blockCandidates returns a scratch-owned list of actual NFA starts. Candidate
// order is not significant to the exact verifier.
// nil g means no usable gate; callers then use all db.byteStarts instead.
// Required literals are whole-input conditions, never verifier start offsets.
func blockCandidates[T ~string | ~[]byte](g *blockGate, w *blockGateScratch, data T) []int {
	if g == nil {
		return nil
	}
	if w.gate != g {
		w.gate = g
		w.generation = 0
		w.literalSeen = make([]uint32, len(g.literals))
		w.ruleSeen = make([]uint32, len(g.starts))
		w.ruleMasks = make([]uint8, len(g.starts))
		w.candidates = make([]int, 0, len(g.ungated)+len(g.starts))
	}
	w.generation++
	if w.generation == 0 {
		clear(w.literalSeen)
		clear(w.ruleSeen)
		w.generation = 1
	}
	generation := w.generation
	w.candidates = append(w.candidates[:0], g.ungated...)
	state := int32(0)
	for i := 0; i < len(data); i++ {
		state = g.ac.nodes[state].Next[data[i]]
		for _, literal := range g.ac.nodes[state].Output {
			if w.literalSeen[literal] == generation {
				continue
			}
			w.literalSeen[literal] = generation
			for _, link := range g.byLiteral[literal] {
				if w.ruleSeen[link.rule] != generation {
					w.ruleSeen[link.rule] = generation
					w.ruleMasks[link.rule] = 0
				}
				oldMask := w.ruleMasks[link.rule]
				if oldMask&link.bit != 0 {
					continue
				}
				newMask := oldMask | link.bit
				w.ruleMasks[link.rule] = newMask
				if newMask == g.requiredMask[link.rule] {
					w.candidates = append(w.candidates, g.starts[link.rule])
				}
			}
		}
		if len(w.candidates) == len(g.ungated)+len(g.starts) {
			break
		}
	}
	return w.candidates
}
