package acregexp

import "sort"

const (
	blockDFAStateBytes      = 1152
	blockDFATransitionBytes = 8
)

// blockVerifier is reusable, non-concurrent state for exact block existence
// checks. The counters are cumulative for the lifetime of the workspace.
type blockVerifier struct {
	config    lazyDFAConfig
	hits      uint64
	misses    uint64
	fallbacks uint64

	db                  *Database
	view                Database
	rt                  *runtimeState
	patternByStart      []uint32
	startClass          []uint8
	classSeen           []uint32
	classGeneration     uint32
	classWork           []blockClassItem
	startSeen           []uint32
	startGeneration     uint32
	byteStartOrdinal    []uint32
	allStarts           []int
	allFilters          []startFilter
	dfaStarts           []int
	nfaStarts           []int
	nfaFilters          []startFilter
	disableStartFilters bool
	dfa                 blockBooleanDFA
}

type blockClassItem struct {
	state    int
	consumed bool
}

type blockBooleanState struct {
	subset      []int
	transitions [256]uint32
}

type blockBooleanDFA struct {
	config      lazyDFAConfig
	starts      []int
	states      []blockBooleanState
	index       map[string]uint32
	current     uint32
	bytes       int64
	frozen      bool
	initialized bool
	seen        []uint32
	nextSeen    []uint32
	generation  uint32
	nextGen     uint32
	queue       []int
	next        []int
}

// verifyBlock exactly checks the supplied byte-mode NFA starts. The caller
// handles db.ac independently and must provide all starts that remain possible
// after its conservative filtering.
func verifyBlock[T ~string | ~[]byte](db *Database, w *blockVerifier, data T, starts []int) bool {
	if db == nil || w == nil {
		return false
	}
	w.prepare(db)
	w.collectStarts(db, starts)
	if len(w.allStarts) == 0 {
		return false
	}

	config := w.config
	if config.maxStates <= 0 {
		config.maxStates = defaultMaxDFAStates
	}
	if config.maxBytes <= 0 {
		config.maxBytes = defaultMaxDFABytes
	}
	if len(w.dfaStarts) != 0 {
		w.dfa.prepare(db, w.dfaStarts, config)
	}

	rt := w.rt
	rt.reset()
	// The verifier only needs existence, so use the runtime's early-accept path.
	rt.anyMode = true
	rt.nfaStarts = w.nfaStarts
	rt.nfaStartFilters = nil
	if !w.disableStartFilters && !db.trackAllStarts {
		rt.nfaStartFilters = w.nfaFilters
	}
	useDFA := len(w.dfaStarts) != 0 && !w.dfa.frozen
	if !useDFA {
		// No DFA starts needs only the exact NFA execution set. A frozen
		// DFA must instead restore every original candidate and filter.
		if len(w.dfaStarts) != 0 {
			rt.nfaStarts = w.allStarts
			rt.nfaStartFilters = nil
			if !w.disableStartFilters && !db.trackAllStarts {
				rt.nfaStartFilters = w.allFilters
			}
		}
		w.fallbacks++
	} else if len(w.nfaStarts) != 0 {
		w.fallbacks++
	}

	for i := 0; i < len(data); i++ {
		if useDFA {
			matched, exhausted := w.dfa.step(db, byte(data[i]), w)
			if matched {
				return true
			}
			if exhausted {
				for _, state := range w.dfa.states[w.dfa.current].subset {
					rt.raw.add(state, 0)
				}
				rt.nfaStarts = w.allStarts
				rt.nfaStartFilters = nil
				if !w.disableStartFilters && !db.trackAllStarts {
					rt.nfaStartFilters = w.allFilters
				}
				w.fallbacks++
				useDFA = false
			}
		}
		if !useDFA && blockNFAByte(rt, byte(data[i]), i+1 == len(data)) {
			return true
		}
		if useDFA && len(w.nfaStarts) != 0 {
			if blockNFAByte(rt, byte(data[i]), i+1 == len(data)) {
				return true
			}
		} else if useDFA {
			blockAdvanceByte(rt, byte(data[i]))
		}
	}

	if useDFA && w.dfa.acceptsAtEOF(db) {
		return true
	}
	return blockNFAEOF(rt)
}

func (w *blockVerifier) prepare(db *Database) {
	if w.db == db {
		return
	}
	config := w.config
	disableStartFilters := w.disableStartFilters
	*w = blockVerifier{config: config, disableStartFilters: disableStartFilters}
	w.db = db
	w.patternByStart = make([]uint32, len(db.states))
	root := 0
	for patternIndex, pattern := range db.patterns {
		if pattern.Fast || pattern.Combination {
			continue
		}
		if root == len(db.byteStarts) {
			break
		}
		start := db.byteStarts[root]
		if start >= 0 && start < len(w.patternByStart) {
			w.patternByStart[start] = uint32(patternIndex + 1)
		}
		root++
	}
	w.byteStartOrdinal = make([]uint32, len(db.states))
	for ordinal, start := range db.byteStarts {
		if start >= 0 && start < len(w.byteStartOrdinal) && w.byteStartOrdinal[start] == 0 {
			w.byteStartOrdinal[start] = uint32(ordinal + 1)
		}
	}
	w.startClass = make([]uint8, len(db.states))
	w.classSeen = make([]uint32, 2*len(db.states))
	w.startSeen = make([]uint32, len(db.states))
	w.dfa.seen = make([]uint32, len(db.states))
	w.dfa.nextSeen = make([]uint32, len(db.states))

	// The block verifier invokes only the NFA runtime primitives. Keep a
	// private view so those primitives cannot also scan the caller-owned AC.
	w.view = *db
	w.view.starts = nil
	w.view.byteStarts = nil
	w.view.startFilters = nil
	w.view.byteStartFilters = nil
	w.view.ac = nil
	w.view.acCaseless = false
	w.view.combinations = nil
	w.view.comboRefs = nil
	w.view.requiresUTF8 = false
	w.rt = newRuntime(&w.view)
}

func (w *blockVerifier) collectStarts(db *Database, starts []int) {
	w.allStarts = w.allStarts[:0]
	w.allFilters = w.allFilters[:0]
	w.dfaStarts = w.dfaStarts[:0]
	w.nfaStarts = w.nfaStarts[:0]
	w.nfaFilters = w.nfaFilters[:0]

	w.startGeneration++
	if w.startGeneration == 0 {
		clear(w.startSeen)
		w.startGeneration = 1
	}
	for _, start := range starts {
		if start < 0 || start >= len(db.states) || w.startSeen[start] == w.startGeneration {
			continue
		}
		w.startSeen[start] = w.startGeneration
		filter := startFilter{}
		ordinal := w.byteStartOrdinal[start]
		if ordinal != 0 && len(db.byteStartFilters) == len(db.byteStarts) {
			filterIndex := int(ordinal - 1)
			if filterIndex < len(db.byteStartFilters) {
				filter = db.byteStartFilters[filterIndex]
			}
		}
		w.allStarts = append(w.allStarts, start)
		w.allFilters = append(w.allFilters, filter)
	}
	// Membership is complete before sharing: candidate order cannot make an
	// absent representative suppress a copy, or a later representative fail
	// to suppress it. The full candidate/filter lists remain intact for NFA
	// fallback and are not the reduced execution lists.
	for index, start := range w.allStarts {
		if db.blockGate != nil {
			if representative, ok := db.blockGate.representatives[start]; ok &&
				w.startSeen[representative] == w.startGeneration {
				continue
			}
		}
		if w.isDFAStart(db, start) {
			w.dfaStarts = append(w.dfaStarts, start)
		} else {
			w.nfaStarts = append(w.nfaStarts, start)
			w.nfaFilters = append(w.nfaFilters, w.allFilters[index])
		}
	}
	sort.Ints(w.dfaStarts)
}

func (w *blockVerifier) isDFAStart(db *Database, start int) bool {
	if w.startClass[start] != 0 {
		return w.startClass[start] == 1
	}
	pattern := w.patternByStart[start]
	if pattern == 0 || db.patterns[pattern-1].Ext != (ExpressionExtensions{}) {
		w.startClass[start] = 2
		return false
	}
	w.classGeneration++
	if w.classGeneration == 0 {
		clear(w.classSeen)
		w.classGeneration = 1
	}
	gen := w.classGeneration
	w.classWork = append(w.classWork[:0], blockClassItem{state: start})
	eligible := true
	for head := 0; head < len(w.classWork); head++ {
		item := w.classWork[head]
		key := item.state * 2
		if item.consumed {
			key++
		}
		if w.classSeen[key] == gen {
			continue
		}
		w.classSeen[key] = gen
		state := &db.states[item.state]
		switch state.Kind {
		case stateAssert:
			eligible = false
		case stateMatch:
			if !item.consumed || state.Pattern < 0 || state.Pattern >= len(db.patterns) ||
				db.patterns[state.Pattern].Quiet ||
				db.patterns[state.Pattern].Ext != (ExpressionExtensions{}) {
				eligible = false
			}
		case stateEpsilon:
			if state.Out1 >= 0 {
				w.classWork = append(w.classWork, blockClassItem{state: state.Out1, consumed: item.consumed})
			}
			if state.Out2 >= 0 {
				w.classWork = append(w.classWork, blockClassItem{state: state.Out2, consumed: item.consumed})
			}
		case stateChar:
			if state.Out1 >= 0 {
				w.classWork = append(w.classWork, blockClassItem{state: state.Out1, consumed: true})
			}
		}
		if !eligible {
			break
		}
	}
	if eligible {
		w.startClass[start] = 1
	} else {
		w.startClass[start] = 2
	}
	return eligible
}

func (d *blockBooleanDFA) prepare(db *Database, starts []int, config lazyDFAConfig) {
	if d.initialized && d.config == config && equalBlockStarts(d.starts, starts) {
		d.current = 0
		return
	}
	d.config = config
	d.initialized = true
	d.starts = append(d.starts[:0], starts...)
	d.states = d.states[:0]
	d.index = make(map[string]uint32)
	d.current = 0
	d.bytes = int64(512) + int64(len(starts))*8
	d.frozen = false
	if d.bytes+blockDFAStateBytes > config.maxBytes || config.maxStates < 1 {
		d.frozen = true
		return
	}
	d.bytes += blockDFAStateBytes
	d.addState(nil, "")
}

func equalBlockStarts(left, right []int) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

// step returns before consuming the byte when the bounded cache cannot retain
// the transition. The caller can then transfer the live subset to exact NFA.
func (d *blockBooleanDFA) step(db *Database, value byte, w *blockVerifier) (matched, exhausted bool) {
	state := &d.states[d.current]
	if cached := state.transitions[value]; cached != 0 {
		w.hits++
		d.current = cached - 1
		return false, false
	}
	w.misses++
	next, found, ok := d.build(db, value)
	if found {
		return true, false
	}
	if !ok || d.frozen {
		d.frozen = true
		return false, true
	}

	key := lazyDFAKey(next)
	target, exists := d.index[key]
	stateCost := int64(0)
	if !exists {
		stateCost = blockDFAStateBytes + int64(len(next))*8
		if len(d.states) >= d.config.maxStates {
			d.frozen = true
			return false, true
		}
	}
	if d.bytes+stateCost+blockDFATransitionBytes > d.config.maxBytes {
		d.frozen = true
		return false, true
	}
	if !exists {
		target = d.addState(next, key)
		d.bytes += stateCost
	}
	d.states[d.current].transitions[value] = target + 1
	d.bytes += blockDFATransitionBytes
	d.current = target
	return false, false
}

func (d *blockBooleanDFA) build(db *Database, value byte) (next []int, matched, ok bool) {
	d.generation++
	if d.generation == 0 {
		clear(d.seen)
		d.generation = 1
	}
	gen := d.generation
	d.queue = d.queue[:0]
	add := func(state int) {
		if state >= 0 && state < len(db.states) && d.seen[state] != gen {
			d.seen[state] = gen
			d.queue = append(d.queue, state)
		}
	}
	for _, state := range d.states[d.current].subset {
		add(state)
	}
	for _, state := range d.starts {
		add(state)
	}
	for head := 0; head < len(d.queue); head++ {
		state := &db.states[d.queue[head]]
		switch state.Kind {
		case stateEpsilon:
			add(state.Out1)
			add(state.Out2)
		case stateAssert:
			return nil, false, false
		case stateMatch:
			if blockVisibleAccept(db, state) {
				return nil, true, true
			}
		}
	}

	d.next = d.next[:0]
	d.nextGen++
	if d.nextGen == 0 {
		clear(d.nextSeen)
		d.nextGen = 1
	}
	nextGen := d.nextGen
	for _, index := range d.queue {
		state := &db.states[index]
		if state.Kind == stateChar && state.Out1 >= 0 && matchesRune(state, rune(value)) &&
			d.nextSeen[state.Out1] != nextGen {
			d.nextSeen[state.Out1] = nextGen
			d.next = append(d.next, state.Out1)
		}
	}
	sort.Ints(d.next)
	if found, valid := d.accepts(db, d.next); !valid {
		return nil, false, false
	} else if found {
		return nil, true, true
	}
	return d.next, false, true
}

func (d *blockBooleanDFA) acceptsAtEOF(db *Database) bool {
	seeds := d.states[d.current].subset
	found, _ := d.accepts(db, seeds, d.starts...)
	return found
}

func (d *blockBooleanDFA) accepts(db *Database, seeds []int, extra ...int) (found, valid bool) {
	d.generation++
	if d.generation == 0 {
		clear(d.seen)
		d.generation = 1
	}
	gen := d.generation
	d.queue = d.queue[:0]
	add := func(state int) {
		if state >= 0 && state < len(db.states) && d.seen[state] != gen {
			d.seen[state] = gen
			d.queue = append(d.queue, state)
		}
	}
	for _, state := range seeds {
		add(state)
	}
	for _, state := range extra {
		add(state)
	}
	for head := 0; head < len(d.queue); head++ {
		state := &db.states[d.queue[head]]
		switch state.Kind {
		case stateEpsilon:
			add(state.Out1)
			add(state.Out2)
		case stateAssert:
			return false, false
		case stateMatch:
			if blockVisibleAccept(db, state) {
				return true, true
			}
		}
	}
	return false, true
}

func blockVisibleAccept(db *Database, state *nfaState) bool {
	return state.Pattern >= 0 && state.Pattern < len(db.patterns) &&
		!db.patterns[state.Pattern].Quiet
}

func (d *blockBooleanDFA) addState(subset []int, key string) uint32 {
	id := uint32(len(d.states))
	var storage []int
	if len(d.states) < cap(d.states) {
		states := d.states[:len(d.states)+1]
		storage = states[len(d.states)].subset[:0]
		states[len(d.states)] = blockBooleanState{subset: append(storage, subset...)}
		d.states = states
	} else {
		d.states = append(d.states, blockBooleanState{subset: append(storage, subset...)})
	}
	d.index[key] = id
	return id
}

func blockNFAByte(rt *runtimeState, value byte, final bool) bool {
	err := rt.boundary(rune(value), true, final, false, nil)
	if blockNFAAccepted(rt, err) {
		return true
	}
	err = rt.consume(rune(value), 1, nil, nil)
	rt.prev = rune(value)
	rt.hasPrev = true
	return blockNFAAccepted(rt, err)
}

func blockNFAEOF(rt *runtimeState) bool {
	err := rt.boundary(0, false, false, true, nil)
	return blockNFAAccepted(rt, err)
}

func blockNFAAccepted(rt *runtimeState, err error) bool {
	return err == errAnyMatch || err == nil && rt.anyMatched
}

func blockAdvanceByte(rt *runtimeState, value byte) {
	r := rune(value)
	rt.pos++
	rt.graphemeState, _ = graphemeTransitionForProperty(rt.graphemeState, graphemeProperty(r))
	rt.prev = r
	rt.hasPrev = true
}
