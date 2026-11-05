package acregexp

import (
	"bytes"
	"math/bits"
)

// Whole-input rejection is separate from positional activation. Until final,
// the complete streaming NFA remains live, regardless of missing literals.
func compileRuleGate(analyses []RuleAnalysis, options Options, db *Database, prefix *prefixIndex) *prefixIndex {
	p := &prefixIndex{lengths: make([]int, len(analyses)), words: (len(analyses) + 63) / 64}
	count := 0
	for i := range analyses {
		a := &analyses[i]
		a.GateReason = "no proved unbounded necessity"
		switch {
		case options.DisablePrefilter:
			a.GateReason = "disabled by option"
		case a.GateProof.Status != LiteralProven:
		case sameGateAnchor(a):
			a.GateReason = "same condition already indexed for activation"
		default:
			for _, atom := range a.GateProof.Atoms {
				length := len(a.GuardAtoms[atom])
				if p.lengths[i] == 0 || length < p.lengths[i] {
					p.lengths[i] = length
				}
			}
			count++
		}
	}
	if count == 0 {
		return nil
	}
	budget := options.Limits.MaxACBytes
	if budget == 0 {
		budget = defaultMaxPrefixBytes
	}
	budget -= estimateACBytes(db.ac)
	if prefix != nil {
		budget -= prefix.bytes
	}
	// Charge the retained eligibility table, seen bitmap and a worst-case
	// final root list (24 bytes per entry, conservative on 32-bit systems).
	memory := prefixMemory{limit: budget, used: 4096 + int64(len(p.lengths))*32 + int64(p.words)*8}
	built := memory.used <= memory.limit && p.initIndex(&memory)
	if built {
	build:
		for rule, length := range p.lengths {
			if length == 0 {
				continue
			}
			for _, atom := range analyses[rule].GateProof.Atoms {
				if !p.addLiteral(rule, analyses[rule].GuardAtoms[atom], 0, &memory) {
					built = false
					break build
				}
			}
		}
	}
	if built {
		p.finishFailures()
		p.chooseLiteralBackend(options.EnableWM, &memory)
	}
	for i, length := range p.lengths {
		if length == 0 {
			continue
		}
		analyses[i].GateActive = built
		if built {
			analyses[i].GateBackend, analyses[i].GateBackendReason = p.backend, p.backendReason
		}
		analyses[i].GateReason = "proved whole-input rejection; streaming NFA retained until final"
		if !built {
			analyses[i].GateReason = "gate index or seen workspace exceeds remaining AC budget"
		}
	}
	if !built {
		return nil
	}
	p.bytes = memory.used
	return p
}

func sameGateAnchor(a *RuleAnalysis) bool {
	if a.PrefixActive && len(a.GateProof.Atoms) == 1 {
		return bytes.Equal(a.GuardAtoms[a.GateProof.Atoms[0]], a.FixedPrefix)
	}
	if a.WindowActive && len(a.GateProof.Atoms) == 1 {
		return bytes.Equal(a.GuardAtoms[a.GateProof.Atoms[0]], a.WindowProofs[a.Activation.ProofIndex].Literal)
	}
	if a.ClauseActive {
		proof := provedGuardClause(a)
		if len(proof.Atoms) == len(a.GateProof.Atoms) {
			for i, atom := range proof.Atoms {
				if atom != a.GateProof.Atoms[i] {
					return false
				}
			}
			return true
		}
	}
	return false
}

type ruleGateMachine struct {
	index     *prefixIndex
	seen      []uint64
	search    *literalSearchMachine
	emit      func(uint32, int) bool
	scanEnd   int
	remaining int
	final     bool
	rejected  int
	scanned   uint64
	hits      uint64
	skipped   uint64
}

func newRuleGate(index *prefixIndex) *ruleGateMachine {
	if index == nil {
		return nil
	}
	g := &ruleGateMachine{index: index, seen: make([]uint64, index.words)}
	g.search = newLiteralSearcher(index)
	g.emit = g.record
	for _, length := range index.lengths {
		if length != 0 {
			g.remaining++
		}
	}
	return g
}

func (g *ruleGateMachine) scan(data []byte, final bool) {
	if g == nil {
		return
	}
	if g.remaining != 0 {
		g.search.Scan(data, g.emit)
		consumed := len(data)
		if g.remaining == 0 {
			consumed = g.scanEnd
		}
		g.scanned += uint64(consumed)
	}
	if final {
		g.final, g.rejected = true, g.remaining
	}
}

func (g *ruleGateMachine) record(node uint32, end int) bool {
	g.scanEnd = end
	for out := g.index.nodes[node].output; out != 0; out = g.index.outputs[out].next {
		rule := int(g.index.outputs[out].rule)
		word, bit := rule/64, uint64(1)<<uint(rule%64)
		g.hits++
		if g.seen[word]&bit == 0 {
			g.seen[word] |= bit
			g.remaining--
		}
	}
	// Seen bits are permanent for this stream, so this search can stop.
	return g.remaining != 0
}

func (g *ruleGateMachine) rejects(rule int) bool {
	return g != nil && g.final && g.index.lengths[rule] != 0 &&
		g.seen[rule/64]&(uint64(1)<<uint(rule%64)) == 0
}

// A final gate is fixed until Reset. Compact once instead of querying the
// rule bitmap at every root at every byte/rune boundary. Gaps retain the
// original skipped-root counts, including early acceptance and mixed input.
type orderedGateRoot struct {
	rank                 int // Retain rule identity even when execution roots alias.
	skipped, byteSkipped uint64
}

func (m *orderedMachine) compactGateRoots() {
	m.gatedRoots = make([]orderedGateRoot, 0, len(m.program.starts)-m.gate.rejected)
	for index := range m.program.starts {
		rule := m.program.startRules[index]
		if m.gate.rejects(rule) {
			m.gateTail++
			if !m.program.ruleUTF8[rule] {
				m.gateByteTail++
			}
			continue
		}
		m.gatedRoots = append(m.gatedRoots, orderedGateRoot{
			rank: index, skipped: m.gateTail, byteSkipped: m.gateByteTail,
		})
		m.gateTail, m.gateByteTail = 0, 0
	}
}

func (m *orderedMachine) seedRoots(add func(orderedThread) bool, runeBoundary bool, source uint32, next rune, hasNext bool) {
	seed := func(state, rule int) bool {
		if !runeBoundary && m.program.stateUTF8[state] {
			return true
		}
		if !m.prefix.allows(rule, m.pos) {
			m.prefixSkipped++
			return true
		}
		if first := m.program.first; first != nil && first.rules[rule] != nil {
			value := next
			if m.program.mixed && m.program.ruleUTF8[rule] {
				value = m.mixedInput.value
			}
			if !hasNext || !first.rules[rule].allows(value) {
				m.firstSkipped++
				return true
			}
		}
		return add(m.rootThread(state, source))
	}
	if m.gatedRoots == nil {
		if m.program.rootPrefix != nil && m.prefix == nil {
			if m.seedRootPrefixCandidates(func(rank int) bool {
				return seed(m.program.starts[rank], m.program.startRules[rank])
			}, hasNext) {
				return
			}
		}
		if p := m.prefix; p != nil && p.filtered && !p.allowAll && p.index.rootRanks != nil {
			if m.program.candidates != nil {
				m.seedCandidateRoots(add, source, next, hasNext, p)
				return
			}
			slot := int(m.pos % uint64(len(p.epochs)))
			nextRank := 0
			for word, always := range p.index.unfiltered {
				candidates := always
				if p.epochs[slot] == m.pos+1 {
					candidates |= p.bits[slot*p.index.words+word]
				}
				for candidates != 0 {
					rank := word*64 + bits.TrailingZeros64(candidates)
					m.prefixSkipped += uint64(rank - nextRank)
					if !seed(m.program.starts[rank], m.program.startRules[rank]) {
						return
					}
					nextRank = rank + 1
					candidates &= candidates - 1
				}
			}
			m.prefixSkipped += uint64(len(m.program.starts) - nextRank)
			return
		}
		if m.program.candidates != nil &&
			(m.prefix == nil || m.prefix.allowAll) {
			m.seedCandidateRoots(add, source, next, hasNext, nil)
			return
		}
		// Before final, or with no rejection, the original root list needs
		// no gate lookup at all. This is also the ungated fast path.
		for index, state := range m.program.starts {
			if !seed(state, m.program.startRules[index]) {
				return
			}
		}
		return
	}
	for _, root := range m.gatedRoots {
		if runeBoundary {
			m.gate.skipped += root.skipped
		} else {
			m.gate.skipped += root.byteSkipped
		}
		if !seed(m.program.starts[root.rank], m.program.startRules[root.rank]) {
			return
		}
	}
	if runeBoundary {
		m.gate.skipped += m.gateTail
	} else {
		m.gate.skipped += m.gateByteTail
	}
}
