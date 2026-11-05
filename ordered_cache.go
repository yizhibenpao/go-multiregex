package acregexp

import (
	"encoding/binary"
	"slices"
)

const defaultDFAPromoteAfter = 3
const emptyOrderedCacheKey = "\x00"

// Ordered cache keys retain thread order and the pending-match bit. Unlike
// all-endpoint DFA subsets, these relations select the FIRST source register,
// not the minimum start, and prune paths after the first ordered acceptance.
type orderedCache struct {
	config           lazyDFAConfig
	states           map[string]*orderedCacheState
	initial, current *orderedCacheState
	bytes            int64
	rootStart        uint64
	hits, misses     uint64
	frozen           bool
	rootsDeferred    bool   // A certified root self-loop shares this one start tag.
	key              []byte // Reused lookup encoding; stored map keys remain independent strings.
	cold             map[string]uint32
	promoteAfter     uint32
	deferred         uint64
	sample, reused   uint16
	freezeReason     string
}

type orderedCacheState struct {
	raw         []int
	transitions [256]*orderedTransition
}

type orderedTransition struct {
	target      *orderedCacheState
	sources     []uint32
	pattern     int
	matchSource uint32
	before      bool
	rootLoop    bool
}

func newOrderedCache(program *orderedProgram, config lazyDFAConfig, promoteAfter uint32) *orderedCache {
	if program.utf8 {
		return nil
	}
	for _, state := range program.states {
		if state.Kind == stateAssert {
			return nil
		}
	}
	if config.maxStates <= 0 {
		config.maxStates = defaultMaxDFAStates
	}
	if config.maxBytes <= 0 {
		config.maxBytes = defaultMaxDFABytes
	}
	if promoteAfter == 0 {
		promoteAfter = defaultDFAPromoteAfter
	}
	c := &orderedCache{config: config, promoteAfter: promoteAfter}
	base := int64(512)
	if promoteAfter > 1 {
		base += 256 // Cold-count map header/bucket allowance, before allocation.
	}
	if config.maxBytes < base {
		c.frozen, c.freezeReason = true, "byte budget"
		return c
	}
	c.bytes = base
	c.states = make(map[string]*orderedCacheState)
	if promoteAfter > 1 {
		c.cold = make(map[string]uint32)
	}
	c.initial = c.intern(nil, false)
	c.current = c.initial
	c.frozen = c.initial == nil
	return c
}

// reset reinitializes a small cache in place. Larger caches are rebuilt by
// the caller so their retained map buckets remain covered by fresh accounting.
func (c *orderedCache) reset() bool {
	if c == nil || c.initial == nil || len(c.states) != 1 || len(c.cold) != 0 {
		return false
	}
	base := int64(512)
	if c.promoteAfter > 1 {
		base += 256
	}
	if c.config.maxBytes < base {
		return false
	}
	for key := range c.states {
		if key != emptyOrderedCacheKey {
			delete(c.states, key)
		}
	}
	c.initial.raw = c.initial.raw[:0]
	c.initial.transitions = [256]*orderedTransition{}
	c.current = c.initial
	c.bytes = base + int64(cap(c.key)) + int64(dfaStateBytes+16)
	c.rootStart = 0
	c.hits, c.misses = 0, 0
	c.frozen = false
	c.rootsDeferred = false
	c.key = c.key[:0]
	c.deferred = 0
	c.sample, c.reused = 0, 0
	c.freezeReason = ""
	return true
}

func (c *orderedCache) intern(raw []orderedThread, pending bool) *orderedCacheState {
	if c.frozen {
		return nil
	}
	size := 1 + 4*len(raw)
	if size == 1 && !pending && c.initial != nil {
		return c.initial
	}
	if size > cap(c.key) {
		cost := int64(size - cap(c.key))
		if cost > c.config.maxBytes-c.bytes {
			c.frozen, c.freezeReason = true, "byte budget"
			return nil
		}
		c.key = make([]byte, size)
		c.bytes += cost
	}
	key := c.key[:size]
	key[0] = 0
	if pending {
		key[0] = 1
	}
	for index, thread := range raw {
		binary.LittleEndian.PutUint32(key[1+index*4:], uint32(thread.state))
	}
	if existing := c.states[string(key)]; existing != nil {
		return existing
	}
	// Bootstrap the empty initial state. All other ordered subsets (including
	// their pending-match bit) need exact repeated observations, not hash-only
	// heat estimates. Cold entries have no raw copy or dense transition table.
	if c.promoteAfter > 1 && (len(raw) != 0 || pending) {
		visits := c.cold[string(key)]
		if visits == 0 {
			if len(c.states)+len(c.cold) >= c.config.maxStates {
				c.frozen, c.freezeReason = true, "state/candidate budget"
				return nil
			}
			cost := int64(96 + len(key))
			if cost > c.config.maxBytes-c.bytes {
				c.frozen, c.freezeReason = true, "byte budget"
				return nil
			}
			c.bytes += cost
		}
		visits++
		if visits < c.promoteAfter {
			c.cold[string(key)] = visits
			c.deferred++
			return nil
		}
		// Do not refund cold charges: the map's allocated buckets survive
		// deletion, and conservative accounting must include that storage.
		delete(c.cold, string(key))
	}
	cost := int64(dfaStateBytes+16) + int64(len(raw))*16
	if len(c.states) >= c.config.maxStates {
		c.frozen, c.freezeReason = true, "state/candidate budget"
		return nil
	}
	if cost > c.config.maxBytes-c.bytes {
		c.frozen, c.freezeReason = true, "byte budget"
		return nil
	}
	state := &orderedCacheState{raw: make([]int, len(raw))}
	for index, thread := range raw {
		state.raw[index] = thread.state
	}
	c.states[string(key)] = state
	c.bytes += cost
	return state
}

// Every eligible lookup belongs to one fixed-size sample, across chunk and
// match boundaries. A persistently unprofitable cache freezes in place; the
// already authoritative NFA threads continue without transferring or replay.
func (c *orderedCache) observe(hit bool) {
	c.sample++
	if hit {
		c.hits++
		c.reused++
	} else {
		c.misses++
	}
	if c.sample == 1024 {
		if c.reused < 16 {
			c.frozen, c.freezeReason = true, "low reuse"
		}
		c.sample, c.reused = 0, 0
	}
}

// Final whole-input rejection changes the set of injected rule roots.
// State keys still describe the actual ordered subset, but transitions
// computed with all roots are no longer valid. Retain charged subsets and
// cumulative counters, refund discarded transitions, and rebuild under the
// fixed final gate. A previously frozen cache stays frozen.
func (c *orderedCache) invalidateTransitions() {
	if c == nil || c.frozen {
		return
	}
	c.sample, c.reused = 0, 0
	for _, state := range c.states {
		for value, transition := range state.transitions {
			if transition != nil {
				c.bytes -= 96 + int64(len(transition.sources))*4
				state.transitions[value] = nil
			}
		}
	}
}

// record caches the NFA step that has just executed. On budget exhaustion no
// live state is discarded: the same ordered machine simply continues uncached.
func (c *orderedCache) record(m *orderedMachine, value byte, next []orderedThread, before bool) {
	if c.frozen {
		return
	}
	source := c.current
	target := c.intern(next, m.haveMatch)
	c.current = target
	if source == nil || target == nil {
		return // Cold subsets continue in the NFA; this is not exhaustion.
	}
	cost := int64(96) + int64(len(next))*4
	if cost > c.config.maxBytes-c.bytes {
		c.frozen, c.freezeReason = true, "byte budget"
		return
	}
	c.bytes += cost
	t := &orderedTransition{
		target: target, sources: make([]uint32, len(next)),
		pattern: -1, before: before,
		rootLoop: source == target && !before && !m.haveMatch && len(next) != 0,
	}
	for index, thread := range next {
		t.sources[index] = thread.source
		t.rootLoop = t.rootLoop && int(thread.source) == len(m.raw)
	}
	if m.updated {
		t.pattern, t.matchSource = m.matchPattern, m.matchSource
	}
	source.transitions[value] = t
}

// State order is unchanged on a root-only self-loop; every start is the last
// consumed byte's origin. Materialize only when a path needs individual tags.
func (m *orderedMachine) materializeCachedRoots() {
	c := m.cache
	if c == nil || !c.rootsDeferred {
		return
	}
	for index := range m.raw {
		m.raw[index] = orderedThread{state: m.raw[index].state, start: c.rootStart}
	}
	c.rootsDeferred = false
}

func (m *orderedMachine) applyCached(t *orderedTransition, value rune) {
	if t.rootLoop {
		m.cache.rootStart, m.cache.rootsDeferred = m.pos, true
		m.pos++
		m.steps++
		m.prev, m.hasPrev = value, true
		return
	}
	m.materializeCachedRoots()
	from := func(source uint32) uint64 {
		if int(source) < len(m.raw) {
			return m.raw[source].start
		}
		return m.pos
	}
	if t.pattern >= 0 {
		m.candidate = Match{
			RuleID: m.program.ids[t.pattern],
			Start:  int64(from(t.matchSource)), End: int64(m.pos),
		}
		m.haveMatch = true
		m.matchPrev, m.matchHasPrev = m.prev, m.hasPrev
	}
	// A cached target can be wider than this buffer's previous frontier.
	// Keep the warm transfer allocation-free once that capacity is available.
	next := slices.Grow(m.next[:0], len(t.target.raw))[:len(t.target.raw)]
	for index, state := range t.target.raw {
		next[index] = orderedThread{state: state, start: from(t.sources[index])}
	}
	m.raw, m.next = next, m.raw
	m.cache.current = t.target
	if !t.before {
		m.pos++
		m.steps++
		m.prev, m.hasPrev = value, true
	}
}
