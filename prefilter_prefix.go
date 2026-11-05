package acregexp

import (
	"fmt"
	"unicode/utf8"
)

const (
	defaultMaxPrefixWindow = 4096
	defaultMaxPrefixBytes  = 64 << 20
	literalPrefetchBytes   = 64
)

// Compact byte AC for proved prefixes, finite-window literals and clauses. Edges and outputs are flat indexed
// lists; dictionary links share failure outputs instead of copying them.
// The dense root avoids a linear alphabet search on ordinary misses.
type prefixNode struct {
	edge, fail, dict, output, depth uint32
}
type prefixEdge struct {
	value    byte
	to, next uint32
}
type prefixOutput struct {
	rule, next     uint32
	length, before int
}
type prefixIndex struct {
	nodes         []prefixNode
	edges         []prefixEdge
	outputs       []prefixOutput
	root          [256]uint32
	lengths       []int // Shortest selected member per rule; zero means unfiltered.
	before        []int
	maxLen        int
	maxBefore     int
	prefetch      int // Optional skip-search batching, backed by extra candidate slots.
	words         int
	bytes         int64 // Retained index plus one scanner's bounded candidate workspace.
	allAnchored   bool
	hasWindow     bool
	search        *literalSearchIndex
	backend       LiteralBackend
	backendReason string
	firstMask     [4]uint64 // Union of certified first bytes; all ones if any rule lacks a proof.
	rootRanks     []int     // Original rule index to ordered-root rank; nil keeps original bit order.
	unfiltered    []uint64  // Always eligible roots, in the same rank order as candidate bits.
}
type prefixMemory struct{ used, limit int64 }

// Reorder candidate bits once so sparse roots can be visited in priority order.
// Allocate only from the budget left after all existing proof indexes.
func (program *orderedProgram) orderPrefixRoots(options Options, db *Database) {
	p := program.prefix
	if p == nil || program.mixed {
		return
	}
	budget := options.Limits.MaxACBytes
	if budget == 0 {
		budget = defaultMaxPrefixBytes
	}
	budget -= estimateACBytes(db.ac) + p.bytes
	if program.gate != nil {
		budget -= program.gate.bytes
	}
	if program.first != nil {
		budget -= program.first.bytes
	}
	if program.candidates != nil {
		budget -= program.candidates.bytes
	}
	cost := int64(64) + int64(len(program.starts))*8 + int64(p.words)*8
	if cost > budget {
		return
	}
	p.rootRanks = make([]int, len(program.starts))
	p.unfiltered = make([]uint64, p.words)
	for rank, rule := range program.startRules {
		p.rootRanks[rule] = rank
		if p.lengths[rule] == 0 {
			p.unfiltered[rank/64] |= uint64(1) << uint(rank%64)
		}
	}
	p.bytes += cost
}

func reservePrefix[T any](values []T, memory *prefixMemory, size int64) ([]T, bool) {
	if len(values) < cap(values) {
		return values, true
	}
	capacity := int64(cap(values)) * 2
	if capacity < 16 {
		capacity = 16
	}
	max := int64(^uint(0) >> 1)
	if max > 1<<32-1 {
		max = 1<<32 - 1
	}
	if capacity > max {
		capacity = max
	}
	cost := (capacity - int64(cap(values))) * size
	if capacity <= int64(len(values)) || cost > memory.limit-memory.used {
		return nil, false
	}
	out := make([]T, len(values), int(capacity))
	copy(out, values)
	memory.used += cost
	return out, true
}

func (p *prefixIndex) child(state uint32, value byte) uint32 {
	if state == 0 {
		return p.root[value]
	}
	for edge := p.nodes[state].edge; edge != 0; edge = p.edges[edge].next {
		if p.edges[edge].value == value {
			return p.edges[edge].to
		}
	}
	return 0
}

func (p *prefixIndex) step(state uint32, value byte) uint32 {
	for {
		if next := p.child(state, value); next != 0 {
			return next
		}
		if state == 0 {
			return 0
		}
		state = p.nodes[state].fail
	}
}

func compilePrefixIndex(analyses []RuleAnalysis, options Options, db *Database) *prefixIndex {
	window := options.Limits.MaxActivationWindow
	if window == 0 {
		window = defaultMaxPrefixWindow
	}
	buffer := options.Limits.MaxBufferedBytes
	if buffer == 0 {
		buffer = defaultMaxBufferedBytes
	}
	if window > buffer {
		window = buffer
	}
	p := &prefixIndex{
		lengths: make([]int, len(analyses)), before: make([]int, len(analyses)),
		words: (len(analyses) + 63) / 64,
	}
	for _, a := range analyses {
		if a.FirstSetProof.Status != LiteralProven {
			p.firstMask = [4]uint64{^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0)}
			break
		}
		for value := 0; value < 256; value++ {
			if a.FirstSet.Contains(rune(value)) {
				p.firstMask[value/64] |= uint64(1) << uint(value%64)
			}
		}
	}
	for i := range analyses {
		a := &analyses[i]
		a.PrefixReason, a.WindowReason, a.ClauseReason = "not selected by proved-cost comparison",
			"not selected by proved-cost comparison", "not selected by proved-cost comparison"
		if options.DisablePrefilter {
			a.PrefixReason, a.WindowReason, a.ClauseReason = "disabled by option", "disabled by option", "disabled by option"
			continue
		}
		a.Activation = selectActivation(a, window)
		if a.Activation.Kind == AnchorNone {
			continue
		}
		p.lengths[i] = a.Activation.Lookahead - a.Activation.CandidateSpan + 1
		p.before[i] = a.Activation.CandidateSpan - 1
		lookahead := p.lengths[i] + p.before[i]
		if lookahead > p.maxLen {
			p.maxLen = lookahead
		}
		p.hasWindow = p.hasWindow || p.before[i] != 0
		if p.before[i] > p.maxBefore {
			p.maxBefore = p.before[i]
		}
	}
	if p.maxLen == 0 {
		return nil
	}
	p.allAnchored = true
	for _, length := range p.lengths {
		p.allAnchored = p.allAnchored && length != 0
	}
	budget := options.Limits.MaxACBytes
	if budget == 0 {
		budget = defaultMaxPrefixBytes
	}
	budget -= estimateACBytes(db.ac)
	// Charge conservative 64-bit headers/lengths plus a fixed-size candidate
	// ring. Array growth below is checked BEFORE allocation.
	memory := prefixMemory{
		used:  4096 + 32 + int64(len(p.lengths))*16 + int64(p.maxLen+1)*(int64(p.words)+1)*8,
		limit: budget,
	}
	if p.hasWindow {
		memory.used += int64(len(p.lengths)) * 16 // Scanner interval end/generation tables.
	}
	built := memory.used <= memory.limit && buildPrefixIndex(p, analyses, &memory)
	if built {
		p.chooseLiteralBackend(options.EnableWM, &memory)
		if p.search != nil {
			cost := int64(literalPrefetchBytes) * (int64(p.words) + 1) * 8
			if cost <= memory.limit-memory.used {
				p.prefetch = literalPrefetchBytes
				memory.used += cost
			}
		}
	}
	for i := range analyses {
		if p.lengths[i] == 0 {
			continue
		}
		if built {
			analyses[i].PrefilterBackend, analyses[i].PrefilterBackendReason = p.backend, p.backendReason
		}
		if analyses[i].Activation.Kind == AnchorPrefix {
			analyses[i].PrefixActive = built
			analyses[i].PrefixReason = "proved prefix " + p.backend.String() + " activation"
			if !built {
				analyses[i].PrefixReason = "prefix index or candidate workspace exceeds AC budget"
			}
		} else if analyses[i].Activation.Clause {
			analyses[i].ClauseActive = built
			analyses[i].ClauseReason = "proved clause " + p.backend.String() + " activation"
			if !built {
				analyses[i].ClauseReason = "clause index or candidate workspace exceeds AC budget"
			}
		} else {
			analyses[i].WindowActive = built
			analyses[i].WindowReason = "proved finite-window " + p.backend.String() + " activation"
			if !built {
				analyses[i].WindowReason = "window index or candidate workspace exceeds AC budget"
			}
		}
	}
	if !built {
		return nil
	}
	p.bytes = memory.used
	return p
}

func provedGuardClause(a *RuleAnalysis) *GuardClauseProof {
	if a.Activation.Clause {
		return &a.ClauseProofs[a.Activation.ProofIndex]
	}
	for i := range a.ClauseProofs {
		if a.ClauseProofs[i].Status == LiteralProven {
			return &a.ClauseProofs[i]
		}
	}
	return nil
}

func buildPrefixIndex(p *prefixIndex, analyses []RuleAnalysis, memory *prefixMemory) bool {
	if !p.initIndex(memory) {
		return false
	}
	for rule, length := range p.lengths {
		if length == 0 {
			continue
		}
		a := &analyses[rule]
		if a.Activation.Clause {
			proof := &a.ClauseProofs[a.Activation.ProofIndex]
			for _, atom := range proof.Atoms {
				literal := analyses[rule].GuardAtoms[atom]
				if !p.addLiteral(rule, literal, proof.MaxEnd-len(literal), memory) {
					return false
				}
			}
			continue
		}
		literal := a.FixedPrefix
		if a.Activation.Kind != AnchorPrefix {
			literal = a.WindowProofs[a.Activation.ProofIndex].Literal
		}
		if !p.addLiteral(rule, literal, p.before[rule], memory) {
			return false
		}
	}
	p.finishFailures()
	return true
}

func (p *prefixIndex) initIndex(memory *prefixMemory) bool {
	var ok bool
	if p.nodes, ok = reservePrefix(p.nodes, memory, 20); !ok {
		return false
	}
	p.nodes = append(p.nodes, prefixNode{})
	if p.edges, ok = reservePrefix(p.edges, memory, 12); !ok {
		return false
	}
	p.edges = append(p.edges, prefixEdge{})
	if p.outputs, ok = reservePrefix(p.outputs, memory, 24); !ok {
		return false
	}
	p.outputs = append(p.outputs, prefixOutput{})
	return true
}

func (p *prefixIndex) finishFailures() {
	queue := make([]uint32, 0, len(p.nodes))
	for _, state := range p.root {
		if state != 0 {
			queue = append(queue, state)
		}
	}
	for head := 0; head < len(queue); head++ {
		state := queue[head]
		for edge := p.nodes[state].edge; edge != 0; edge = p.edges[edge].next {
			child := p.edges[edge].to
			fail := p.step(p.nodes[state].fail, p.edges[edge].value)
			p.nodes[child].fail = fail
			p.nodes[child].dict = p.nodes[fail].dict
			if p.nodes[fail].output != 0 {
				p.nodes[child].dict = fail
			}
			queue = append(queue, child)
		}
	}
}

func (p *prefixIndex) addLiteral(rule int, literal Literal, before int, memory *prefixMemory) bool {
	state := uint32(0)
	var ok bool
	for _, value := range literal {
		next := p.child(state, value)
		if next == 0 {
			if p.nodes, ok = reservePrefix(p.nodes, memory, 20); !ok {
				return false
			}
			if p.edges, ok = reservePrefix(p.edges, memory, 12); !ok {
				return false
			}
			next = uint32(len(p.nodes))
			p.nodes = append(p.nodes, prefixNode{depth: p.nodes[state].depth + 1})
			edge := uint32(len(p.edges))
			p.edges = append(p.edges, prefixEdge{value: value, to: next, next: p.nodes[state].edge})
			p.nodes[state].edge = edge
			if state == 0 {
				p.root[value] = next
			}
		}
		state = next
	}
	if p.outputs, ok = reservePrefix(p.outputs, memory, 24); !ok {
		return false
	}
	out := uint32(len(p.outputs))
	p.outputs = append(p.outputs, prefixOutput{
		rule: uint32(rule), next: p.nodes[state].output, length: len(literal), before: before,
	})
	p.nodes[state].output = out
	return true
}

type prefixMachine struct {
	index      *prefixIndex
	bits       []uint64
	epochs     []uint64
	pos        uint64
	state      uint32
	filtered   bool
	allowAll   bool
	scanned    uint64
	hits       uint64
	marked     uint64
	fallbacks  uint64
	skipRoots  bool
	markEnds   []uint64
	markEpoch  []uint64
	generation uint64
	rootUntil  uint64
	search     *literalSearchMachine
	emit       func(uint32, int) bool
	scanBase   uint64
	origin     uint64
}

func newPrefixMachine(index *prefixIndex) *prefixMachine {
	if index == nil {
		return nil
	}
	p := &prefixMachine{
		index: index, bits: make([]uint64, (index.maxLen+index.prefetch+1)*index.words),
		epochs: make([]uint64, index.maxLen+index.prefetch+1), generation: 1,
	}
	if index.hasWindow {
		p.markEnds = make([]uint64, len(index.lengths))
		p.markEpoch = make([]uint64, len(index.lengths))
	}
	if index.search != nil {
		p.search = newLiteralSearcher(index)
		p.emit = func(node uint32, end int) bool {
			p.record(node, p.scanBase+uint64(end), p.origin)
			return true
		}
	}
	return p
}

func (p *prefixMachine) allows(rule int, at uint64) bool {
	if p == nil || p.allowAll || p.index.lengths[rule] == 0 {
		return true
	}
	if p.index.rootRanks != nil {
		rule = p.index.rootRanks[rule]
	}
	slot := int(at % uint64(len(p.epochs)))
	return p.epochs[slot] == at+1 && p.bits[slot*p.index.words+rule/64]&(uint64(1)<<uint(rule%64)) != 0
}

func (p *prefixMachine) allowsRootRank(rank int, at uint64) bool {
	if p == nil || p.allowAll {
		return true
	}
	if p.index == nil || rank < 0 ||
		rank/64 >= len(p.index.unfiltered) {
		return false
	}
	bit := uint64(1) << uint(rank%64)
	word := rank / 64
	if p.index.unfiltered[word]&bit != 0 {
		return true
	}
	if len(p.epochs) == 0 {
		return false
	}
	slot := int(at % uint64(len(p.epochs)))
	return p.epochs[slot] == at+1 &&
		p.bits[slot*p.index.words+word]&(uint64(1)<<uint(rank%64)) != 0
}

func (p *prefixMachine) reset(at uint64) {
	// Old true hits remain true at the same absolute offsets. Epoch tags
	// make overwritten slots harmless; no per-result bitmap clear is needed.
	p.pos, p.state = at, 0
	if p.search != nil {
		checks, fallback := p.search.checks, p.search.fallback
		p.search.Reset()
		p.search.checks, p.search.fallback = checks, fallback
	}
	p.generation++
	p.rootUntil = at
}

// A committed cursor inside the retained lookahead still has all its
// candidate bits: no later origin can wrap its ring slot yet. Keep that AC
// pass and interval frontier instead of rescanning a window per short match.
// A deeper rewind or a cursor beyond scanned input requires a fresh pass.
func (p *prefixMachine) resume(at uint64) {
	if p.pos < at || p.pos-at >= uint64(len(p.epochs)) {
		p.reset(at)
	}
}

// Per-rule hit intervals have monotone left endpoints during one AC pass.
// Their right endpoints may regress for variable-length clause members.
// Mark only new tails, keeping the maximum frontier. A replay generation
// restarts this frontier without clearing valid absolute-position hits.
func (p *prefixMachine) mark(rule int, from, through uint64) {
	if p.index.hasWindow {
		if p.markEpoch[rule] == p.generation && from < p.markEnds[rule] {
			from = p.markEnds[rule]
			if from > through {
				// A longer clause member may end later but start earlier.
				// Its interval is already covered; never move the frontier back.
				return
			}
		}
		p.markEnds[rule], p.markEpoch[rule] = through+1, p.generation
	}
	if p.index.rootRanks != nil {
		rule = p.index.rootRanks[rule]
	}
	for at := from; at <= through; at++ {
		slot := int(at % uint64(len(p.epochs)))
		offset := slot * p.index.words
		if p.epochs[slot] != at+1 {
			for i := 0; i < p.index.words; i++ {
				p.bits[offset+i] = 0
			}
			p.epochs[slot] = at + 1
		}
		p.bits[offset+rule/64] |= uint64(1) << uint(rule%64)
		p.marked++
	}
}

func (p *prefixMachine) record(node uint32, end, origin uint64) {
	for out := p.index.nodes[node].output; out != 0; out = p.index.outputs[out].next {
		output := &p.index.outputs[out]
		through := end - uint64(output.length)
		if through < origin {
			continue
		}
		from := uint64(0)
		if through >= uint64(output.before) {
			from = through - uint64(output.before)
		}
		if from < origin {
			from = origin
		}
		p.mark(int(output.rule), from, through)
		p.hits++
	}
}

// No literal starts before the next root-alphabet byte. With all rules
// anchored, origins earlier than that byte minus the largest proved gap
// cannot match. Retain that gap for ordinary NFA seeding at chunk edges.
// Cache the next root position to avoid rescanning a gap per origin. The
// caller excludes mixed groups and any live or pending match. UTF-8
// skipping validates the skipped complete runes and never leaves the cursor
// inside a code point.
func (m *orderedMachine) skipLiteralMisses(mode MatchMode, final bool) (bool, error) {
	begin := m.pos
	until := begin
	if until < m.prefix.rootUntil {
		until = m.prefix.rootUntil
	}
	at := int(until - m.base)
	for at < len(m.buffer) && m.prefix.index.root[m.buffer[at]] == 0 {
		at++
	}
	rootUntil := m.base + uint64(at)
	m.prefix.scanned += rootUntil - until
	m.prefix.rootUntil = rootUntil
	if rootUntil-begin <= uint64(m.prefix.index.maxBefore) {
		return false, nil
	}
	target := rootUntil - uint64(m.prefix.index.maxBefore)
	if m.program.utf8 {
		target = m.utf8SkipBoundary(begin, target)
		start := int(begin - m.base)
		end := int(target - m.base)
		complete, err := validateUTF8Prefix(m.buffer[start:end], begin, final)
		if err != nil {
			return false, err
		}
		if !complete {
			return false, nil
		}
	}
	skipped := target - begin
	if skipped == 0 {
		return false, nil
	}
	m.pos += skipped
	if m.program.utf8 {
		m.prev, _ = utf8.DecodeLastRune(m.buffer[:int(m.pos-m.base)])
		m.hasPrev = true
	} else {
		m.prev, m.hasPrev = rune(m.buffer[int(m.pos-m.base)-1]), true
	}
	m.steps += skipped
	m.prefixSkipped += skipped * uint64(len(m.program.starts))
	if m.prefix.pos < m.pos {
		m.prefix.reset(m.pos)
		m.prefix.rootUntil = rootUntil
	}
	if m.cache != nil && !m.cache.frozen {
		m.cache.current, m.cacheDirty = m.cache.initial, false
	}
	m.release(mode)
	return true, nil
}

func (m *orderedMachine) utf8SkipBoundary(begin, target uint64) uint64 {
	if m == nil || target <= begin {
		return target
	}
	offset := int(target - m.base)
	lower := int(begin - m.base)
	for offset > lower && offset < len(m.buffer) &&
		(m.buffer[offset]&0xc0) == 0x80 {
		offset--
	}
	return m.base + uint64(offset)
}

func validateUTF8Prefix(data []byte, offset uint64, final bool) (bool, error) {
	for len(data) != 0 {
		if !utf8.FullRune(data) {
			if !final {
				return false, nil
			}
			return false, fmt.Errorf("acregexp: invalid UTF-8 input at byte offset %d", offset)
		}
		r, width := utf8.DecodeRune(data)
		if r == utf8.RuneError && width == 1 {
			return false, fmt.Errorf("acregexp: invalid UTF-8 input at byte offset %d", offset)
		}
		data = data[width:]
		offset += uint64(width)
	}
	return true, nil
}

// Use available lookahead to decide literal-filtered roots at this origin. If
// incomplete lookahead reaches a chunk edge, use full NFA seeding rather than delaying
// a higher-priority result or retaining additional input. During replay reset
// starts at the new search origin, never at reported \K Start.
func (p *prefixMachine) prepare(m *orderedMachine, final bool) {
	if p == nil || m.haveMatch {
		return
	}
	if p.pos < m.pos {
		p.reset(m.pos)
	}
	end := m.base + uint64(len(m.buffer))
	target := m.pos + uint64(p.index.maxLen)
	ready := false
	if m.pos == end || !p.index.hasWindow && p.index.root[m.buffer[int(m.pos-m.base)]] == 0 {
		ready = true
	} else {
		ready = p.search == nil && !p.index.hasWindow && p.pos > m.pos && uint64(p.index.nodes[p.state].depth) < p.pos-m.pos
		if p.search != nil && p.pos < target {
			until := target + uint64(p.index.prefetch)
			if until > end {
				until = end
			}
			if p.pos < until {
				p.scanBase, p.origin = p.pos, m.pos
				p.search.Scan(m.buffer[int(p.pos-m.base):int(until-m.base)], p.emit)
				p.scanned += until - p.pos
				p.pos = until
			}
		}
		for p.search == nil && !ready && p.pos < target && p.pos < end {
			p.state = p.index.step(p.state, m.buffer[int(p.pos-m.base)])
			p.pos++
			p.scanned++
			for node := p.state; node != 0; node = p.index.nodes[node].dict {
				p.record(node, p.pos, m.pos)
			}
			if !p.index.hasWindow && uint64(p.index.nodes[p.state].depth) < p.pos-m.pos {
				ready = true
				break
			}
		}
		ready = ready || p.pos >= target || final && p.pos == end
	}
	if !ready {
		p.allowAll, p.filtered, p.skipRoots = true, false, false
		p.fallbacks++
		return
	}
	p.allowAll = false
	slot := int(m.pos % uint64(len(p.epochs)))
	p.skipRoots = p.index.allAnchored && p.epochs[slot] != m.pos+1
	p.filtered = false
	if p.index.rootRanks != nil {
		for word, always := range p.index.unfiltered {
			candidates := always
			if p.epochs[slot] == m.pos+1 {
				candidates |= p.bits[slot*p.index.words+word]
			}
			full := ^uint64(0)
			if word == p.index.words-1 && len(p.index.lengths)%64 != 0 {
				full = uint64(1)<<uint(len(p.index.lengths)%64) - 1
			}
			if candidates != full {
				p.filtered = true
				break
			}
		}
		return
	}
	for rule, length := range p.index.lengths {
		if length != 0 && !p.allows(rule, m.pos) {
			p.filtered = true
			break
		}
	}
}
