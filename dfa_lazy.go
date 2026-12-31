package acregexp

import (
	"encoding/binary"
	"sort"
)

const (
	defaultMaxDFAStates = 65_536
	defaultMaxDFABytes  = 1 << 40
	// Conservative 64-bit charges include headers, map storage and the dense
	// transition table, and also upper-bound 32-bit retained storage. These
	// limits are ceilings only; DFA storage is allocated lazily.
	dfaStateBytes = 2560
	dfaPairBytes  = 192
)

type lazyDFAConfig struct {
	maxStates int
	maxBytes  int64
}

// Subsets contain raw NFA states, not offsets. Transition source registers
// preserve minimum starts. The synthetic register len(subset) injects the
// current position for newly started paths, never a previous start offset.
type lazyDFA struct {
	db          *Database
	config      lazyDFAConfig
	states      map[string]*lazyDFAState
	current     *lazyDFAState
	offsets     []uint64
	nextOffsets []uint64
	position    uint64
	prev        rune
	reported    []bool
	bytes       int64
	hits        uint64
	misses      uint64
	frozen      bool
}

type lazyDFAState struct {
	subset      []int
	transitions [256]*lazyDFATransition
}

type lazyDFAOutput struct {
	pattern   int
	register  int
	immediate bool
}

type lazyDFATransition struct {
	target  *lazyDFAState
	ends    []uint32
	sources []uint32
	outputs []lazyDFAOutput
}

func lazyDFAEligible(db *Database) bool {
	if db == nil || len(db.states) == 0 || len(db.byteStarts) == 0 ||
		db.requiresUTF8 || db.trackAllStarts || db.requiresEndBeforeFinalNL ||
		len(db.starts) != 0 || len(db.combinations) != 0 || db.ac != nil {
		return false
	}
	for _, state := range db.states {
		if state.Kind == stateAssert {
			return false
		}
	}
	for _, pattern := range db.patterns {
		if pattern.Ext != (ExpressionExtensions{}) {
			return false
		}
	}
	// Empty matches require separate boundary-selection semantics.
	seen := make([]bool, len(db.states))
	queue := append([]int(nil), db.byteStarts...)
	for len(queue) != 0 {
		index := queue[len(queue)-1]
		queue = queue[:len(queue)-1]
		if index < 0 || seen[index] {
			continue
		}
		seen[index] = true
		state := &db.states[index]
		if state.Kind == stateMatch {
			return false
		}
		if state.Kind == stateEpsilon {
			queue = append(queue, state.Out1, state.Out2)
		}
	}
	return true
}

func newLazyDFA(db *Database, config lazyDFAConfig) *lazyDFA {
	if !lazyDFAEligible(db) {
		return nil
	}
	if config.maxStates <= 0 {
		config.maxStates = defaultMaxDFAStates
	}
	if config.maxBytes <= 0 {
		config.maxBytes = defaultMaxDFABytes
	}
	d := &lazyDFA{db: db, config: config}
	registers := len(db.states) + 2*len(db.patterns)
	baseBytes := int64(512) + int64(registers)*16 + int64(len(db.patterns))
	if baseBytes > config.maxBytes {
		d.frozen = true
		return d
	}
	d.bytes = baseBytes
	d.states = make(map[string]*lazyDFAState)
	d.offsets = make([]uint64, 0, registers)
	d.nextOffsets = make([]uint64, 0, registers)
	d.reported = make([]bool, len(db.patterns))
	d.current = d.newState(nil)
	d.frozen = d.current == nil
	return d
}

// scan stops BEFORE a byte if its transition cannot be cached. Transferring
// this live raw subset to the NFA resumes without replaying or buffering input.
func (d *lazyDFA) scan(data []byte, emit MatchHandler) (int, error) {
	for i, value := range data {
		if d.frozen {
			return i, nil
		}
		transition := d.current.transitions[value]
		if transition == nil {
			d.misses++
			var ok bool
			transition, ok = d.buildTransition(d.current, value)
			if !ok {
				d.frozen = true
				return i, nil
			}
			d.current.transitions[value] = transition
		} else {
			d.hits++
		}
		next := d.nextOffsets[:len(transition.ends)]
		first := uint32(0)
		for target, end := range transition.ends {
			start := d.position
			for _, source := range transition.sources[first:end] {
				if int(source) < len(d.offsets) && d.offsets[source] < start {
					start = d.offsets[source]
				}
			}
			next[target] = start
			first = end
		}
		for _, output := range transition.outputs {
			pattern := &d.db.patterns[output.pattern]
			if pattern.Single && d.reported[output.pattern] {
				continue
			}
			if pattern.Single {
				d.reported[output.pattern] = true
			}
			to := d.position
			if output.immediate {
				to++
			}
			if !pattern.Quiet && emit != nil {
				if err := emit(Match{ID: pattern.ID, From: next[output.register], To: to}); err != nil {
					return i, err
				}
			}
		}
		d.current = transition.target
		d.offsets, d.nextOffsets = next[:len(d.current.subset)], d.offsets
		d.position++
		d.prev = rune(value)
	}
	return len(data), nil
}

func (d *lazyDFA) newState(subset []int) *lazyDFAState {
	key := lazyDFAKey(subset)
	if state := d.states[key]; state != nil {
		return state
	}
	cost := int64(dfaStateBytes) + int64(cap(subset))*16
	if len(d.states) >= d.config.maxStates || cost > d.config.maxBytes-d.bytes {
		return nil
	}
	state := &lazyDFAState{subset: subset}
	d.states[key] = state
	d.bytes += cost
	return state
}

func (d *lazyDFA) buildTransition(state *lazyDFAState, value byte) (*lazyDFATransition, bool) {
	type pair struct {
		state  int
		source uint32
	}
	// Bound temporary closure/source relations as well as retained storage.
	pairLimit := (d.config.maxBytes - d.bytes) / dfaPairBytes
	seen := make(map[pair]bool)
	var queue []pair
	add := func(target int, source uint32) bool {
		if target < 0 {
			return true
		}
		item := pair{state: target, source: source}
		if seen[item] {
			return true
		}
		if int64(len(seen)) >= pairLimit {
			return false
		}
		seen[item] = true
		queue = append(queue, item)
		return true
	}
	for index, seed := range state.subset {
		if !add(seed, uint32(index)) {
			return nil, false
		}
	}
	for _, seed := range d.db.byteStarts {
		if !add(seed, uint32(len(state.subset))) {
			return nil, false
		}
	}
	closure := make(map[int][]uint32)
	for head := 0; head < len(queue); head++ {
		item := queue[head]
		nfa := &d.db.states[item.state]
		if nfa.Kind == stateEpsilon {
			if !add(nfa.Out1, item.source) || !add(nfa.Out2, item.source) {
				return nil, false
			}
		} else if nfa.Kind == stateChar || nfa.Kind == stateMatch {
			closure[item.state] = append(closure[item.state], item.source)
		}
	}
	raw := make(map[int][]uint32)
	direct := make(map[int][]uint32)
	var boundary []int
	for index, sources := range closure {
		nfa := &d.db.states[index]
		if nfa.Kind == stateMatch {
			boundary = append(boundary, index)
		} else if nfa.Out1 >= 0 && matchesRune(nfa, rune(value)) {
			if d.db.states[nfa.Out1].Kind == stateMatch {
				direct[nfa.Out1] = append(direct[nfa.Out1], sources...)
			} else {
				raw[nfa.Out1] = append(raw[nfa.Out1], sources...)
			}
		}
	}
	subset := sortedDFAKeys(raw)
	immediate := sortedDFAKeys(direct)
	sort.Ints(boundary)
	transition := &lazyDFATransition{}
	appendSources := func(sources []uint32) int {
		transition.sources = append(transition.sources, sources...)
		index := len(transition.ends)
		transition.ends = append(transition.ends, uint32(len(transition.sources)))
		return index
	}
	for _, index := range subset {
		appendSources(raw[index])
	}
	for _, index := range boundary {
		transition.outputs = append(transition.outputs, lazyDFAOutput{
			pattern: d.db.states[index].Pattern, register: appendSources(closure[index]),
		})
	}
	for _, index := range immediate {
		transition.outputs = append(transition.outputs, lazyDFAOutput{
			pattern: d.db.states[index].Pattern, register: appendSources(direct[index]), immediate: true,
		})
	}
	cost := int64(160) + int64(cap(transition.ends))*4 +
		int64(cap(transition.sources))*4 + int64(cap(transition.outputs))*24
	if cost > d.config.maxBytes-d.bytes {
		return nil, false
	}
	d.bytes += cost
	transition.target = d.newState(subset)
	if transition.target == nil {
		d.bytes -= cost
		return nil, false
	}
	return transition, true
}

func (d *lazyDFA) transfer(stream *Stream) {
	rt := stream.rt
	rt.raw.clear()
	rt.nextRaw.clear()
	rt.closure.clear()
	if d.current != nil {
		for index, state := range d.current.subset {
			rt.raw.add(state, d.offsets[index])
		}
	}
	rt.pos = d.position
	rt.prev = d.prev
	rt.hasPrev = d.position != 0
	copy(rt.reported, d.reported)
}

func sortedDFAKeys(values map[int][]uint32) []int {
	keys := make([]int, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Ints(keys)
	return keys
}

func lazyDFAKey(states []int) string {
	data := make([]byte, len(states)*4)
	for i, state := range states {
		binary.LittleEndian.PutUint32(data[i*4:], uint32(state))
	}
	return string(data)
}
