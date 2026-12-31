package acregexp

import (
	"fmt"
	"unicode"
	"unicode/utf8"
)

type stateSet struct {
	states    []int
	seen      []uint32
	start     []uint64
	allStarts [][]uint64
	trackAll  bool
	leftmost  bool
	policies  []uint8
	stamp     uint32
	budget    *activeStartBudget
	active    int
}

type activeStartBudget struct {
	limit    int
	count    int
	exceeded bool
}

func newStateSet(size int, trackAll bool, budget *activeStartBudget) stateSet {
	var allStarts [][]uint64
	if trackAll {
		allStarts = make([][]uint64, size)
	}
	return stateSet{
		seen:      make([]uint32, size),
		start:     make([]uint64, size),
		allStarts: allStarts,
		trackAll:  trackAll,
		stamp:     1,
		budget:    budget,
	}
}

func newStateSetPtr(size int, trackAll bool, budget *activeStartBudget) *stateSet {
	set := newStateSet(size, trackAll, budget)
	return &set
}

func cloneStateSet(src *stateSet, budget *activeStartBudget) *stateSet {
	if src == nil {
		return nil
	}
	dst := &stateSet{
		states:   append([]int(nil), src.states...),
		seen:     append([]uint32(nil), src.seen...),
		start:    append([]uint64(nil), src.start...),
		trackAll: src.trackAll,
		leftmost: src.leftmost,
		policies: src.policies,
		stamp:    src.stamp,
		budget:   budget,
		active:   src.active,
	}
	if src.trackAll {
		dst.allStarts = make([][]uint64, len(src.allStarts))
		for i, starts := range src.allStarts {
			dst.allStarts[i] = append([]uint64(nil), starts...)
		}
	}
	return dst
}

func (s *stateSet) reset() {
	s.release()
	s.stamp++
	if s.stamp == 0 {
		for i := range s.seen {
			s.seen[i] = 0
		}
		s.stamp = 1
	}
	s.states = s.states[:0]
}

func (s *stateSet) clear() {
	s.release()
	for i := range s.seen {
		s.seen[i] = 0
	}
	s.states = s.states[:0]
	s.stamp = 1
}

func (s *stateSet) release() {
	if s.budget != nil {
		s.budget.count -= s.active
		if s.budget.count < 0 {
			s.budget.count = 0
		}
	}
	s.active = 0
}

func (s *stateSet) add(state int, start uint64) bool {
	if s.seen[state] != s.stamp {
		if s.trackAll && s.budget != nil && s.budget.count >= s.budget.limit {
			s.budget.exceeded = true
			return false
		}
		s.seen[state] = s.stamp
		s.start[state] = start
		if s.trackAll {
			s.allStarts[state] = append(s.allStarts[state][:0], start)
			s.active++
			s.budget.count++
		}
		s.states = append(s.states, state)
		return true
	}
	if s.trackAll {
		if s.leftmost || (s.policies != nil && s.policies[state] == startLeftmost) {
			if start < s.start[state] {
				s.start[state] = start
				s.allStarts[state][0] = start
				return true
			}
			return false
		}
		for _, existing := range s.allStarts[state] {
			if existing == start {
				return false
			}
		}
		if s.budget != nil && s.budget.count >= s.budget.limit {
			s.budget.exceeded = true
			return false
		}
		s.allStarts[state] = append(s.allStarts[state], start)
		s.active++
		s.budget.count++
		if start < s.start[state] {
			s.start[state] = start
		}
		return true
	}
	if start < s.start[state] {
		s.start[state] = start
		return true
	}
	return false
}

type runtimeState struct {
	db        *Database
	budget    *activeStartBudget
	byteNFA   *nfaTrack
	nfaStarts []int

	raw             *stateSet
	nextRaw         *stateSet
	closure         *stateSet
	queue           []closureItem
	nfaStartFilters []startFilter
	startPolicies   []uint8

	acState       int32
	pos           uint64
	startLimit    uint64
	prev          rune
	hasPrev       bool
	graphemeState int
	boundedStarts bool

	pendingUTF8      []byte
	pendingFinalNL   bool
	reported         []bool
	emitted          []uint32
	emitStamp        uint32
	comboMatched     []bool
	comboSeen        []uint32
	comboCandidates  []int
	comboStamp       uint32
	comboMatchedAny  bool
	terminated       bool
	finished         bool
	initialized      bool
	resourceExceeded bool
	anyMode          bool
	anyMatched       bool
}

type blockInput struct {
	bytes       []byte
	text        string
	stringInput bool
	offset      int
	length      int
	prefixNL    bool
}

func byteBlockInput(data []byte) blockInput {
	return blockInput{bytes: data, length: len(data)}
}

func stringBlockInput(data string) blockInput {
	return blockInput{text: data, stringInput: true, length: len(data)}
}

func (data blockInput) len() int {
	if data.prefixNL {
		return data.length + 1
	}
	return data.length
}

func (data blockInput) byteAt(offset int) byte {
	if data.prefixNL {
		if offset == 0 {
			return '\n'
		}
		offset--
	}
	offset += data.offset
	if data.stringInput {
		return data.text[offset]
	}
	return data.bytes[offset]
}

func (data blockInput) runeAt(offset int, utf8Mode bool) (rune, int) {
	if data.prefixNL {
		if offset == 0 {
			return '\n', 1
		}
		offset--
	}
	offset += data.offset
	if data.stringInput {
		if utf8Mode {
			return utf8.DecodeRuneInString(data.text[offset:])
		}
		return rune(data.text[offset]), 1
	}
	if utf8Mode {
		return utf8.DecodeRune(data.bytes[offset:])
	}
	return rune(data.bytes[offset]), 1
}

func (data blockInput) slice(start, end int) blockInput {
	if data.prefixNL {
		if start == 0 {
			if end == 0 {
				data.prefixNL = false
				data.length = 0
				return data
			}
			data.length = end - 1
			return data
		}
		data.offset += start - 1
		data.length = end - start
		data.prefixNL = false
		return data
	}
	data.offset += start
	data.length = end - start
	return data
}

type closureItem struct {
	state int
	start uint64
}

func (rt *runtimeState) reset() {
	rt.raw.reset()
	rt.nextRaw.reset()
	rt.closure.reset()
	rt.queue = rt.queue[:0]
	rt.acState = 0
	rt.pos = 0
	rt.prev = 0
	rt.hasPrev = false
	rt.graphemeState = grAny
	rt.pendingUTF8 = rt.pendingUTF8[:0]
	rt.pendingFinalNL = false
	for i := range rt.reported {
		rt.reported[i] = false
	}
	rt.emitStamp = 1
	for i := range rt.emitted {
		rt.emitted[i] = 0
	}
	for i := range rt.comboMatched {
		rt.comboMatched[i] = false
	}
	for i := range rt.comboSeen {
		rt.comboSeen[i] = 0
	}
	rt.comboCandidates = rt.comboCandidates[:0]
	rt.comboStamp = 1
	rt.comboMatchedAny = false
	rt.terminated = false
	rt.finished = false
	rt.resourceExceeded = false
	rt.anyMode = false
	rt.anyMatched = false
	rt.budget.exceeded = false
	if rt.byteNFA != nil {
		rt.byteNFA.reset()
	}
}

func newRuntime(db *Database) *runtimeState {
	size := len(db.states)
	budget := &activeStartBudget{limit: db.maxActiveStarts}
	rt := &runtimeState{
		db:         db,
		budget:     budget,
		raw:        newStateSetPtr(size, db.trackAllStarts, budget),
		nextRaw:    newStateSetPtr(size, db.trackAllStarts, budget),
		closure:    newStateSetPtr(size, db.trackAllStarts, budget),
		reported:   make([]bool, len(db.patterns)),
		emitted:    make([]uint32, len(db.patterns)),
		emitStamp:  1,
		comboSeen:  make([]uint32, len(db.combinations)),
		comboStamp: 1,
	}
	if len(db.combinations) != 0 {
		rt.comboMatched = make([]bool, len(db.patterns))
	}
	if len(db.byteStarts) != 0 && (len(db.starts) != 0 || db.requiresUTF8) {
		rt.byteNFA = newNFATrack(size, db.byteStarts, db.byteStartFilters, db.trackAllStarts, budget, len(db.patterns))
		rt.byteNFA.observe = rt.observeMatch
	}
	if rt.byteNFA != nil {
		rt.nfaStarts = db.starts
		rt.nfaStartFilters = db.startFilters
	} else if len(db.starts) != 0 {
		rt.nfaStarts = db.starts
		rt.nfaStartFilters = db.startFilters
	} else {
		rt.nfaStarts = db.byteStarts
		rt.nfaStartFilters = db.byteStartFilters
	}
	rt.startPolicies, rt.startLimit = mixedStartPolicies(db)
	rt.useStartDominance()
	rt.useStartWindow()
	return rt
}

func (rt *runtimeState) useStartWindow() {
	if !rt.db.trackAllStarts {
		return
	}
	if rt.db.reportAllStarts {
		return
	}
	if rt.startPolicies != nil {
		rt.boundedStarts = true
		if rt.byteNFA != nil {
			rt.byteNFA.startLimit, rt.byteNFA.boundedStarts = rt.startLimit, true
		}
		return
	}
	var limit uint64
	for _, pattern := range rt.db.patterns {
		if !pattern.Ext.HasMaxLength {
			return
		}
		if pattern.Ext.MaxLength > limit {
			limit = pattern.Ext.MaxLength
		}
	}
	for _, state := range rt.db.states {
		if state.Kind == stateAssert && state.Assert == assertResetStart {
			return
		}
	}
	// Without start resets, a span already longer than every expression's
	// upper bound cannot become valid later. Keep all starts inside the
	// window; a later start may be the only one satisfying an upper bound.
	rt.startLimit, rt.boundedStarts = limit, true
	if rt.byteNFA != nil {
		rt.byteNFA.startLimit, rt.byteNFA.boundedStarts = limit, true
	}
}

func (rt *runtimeState) useStartDominance() {
	if !rt.db.trackAllStarts {
		return
	}
	if rt.db.reportAllStarts {
		return
	}
	if rt.startPolicies != nil {
		rt.raw.policies = rt.startPolicies
		rt.nextRaw.policies = rt.startPolicies
		rt.closure.policies = rt.startPolicies
		if rt.byteNFA != nil {
			rt.byteNFA.raw.policies = rt.startPolicies
			rt.byteNFA.nextRaw.policies = rt.startPolicies
			rt.byteNFA.closure.policies = rt.startPolicies
		}
		return
	}
	for _, pattern := range rt.db.patterns {
		if pattern.Ext.HasMaxLength {
			return
		}
	}
	// Without an upper length bound, the earliest start reaching the same
	// state at the same position dominates every later start. Lower length
	// and end-offset bounds cannot make a later start uniquely eligible.
	// Keep the existing track-all representation for wire compatibility.
	rt.raw.leftmost = true
	rt.nextRaw.leftmost = true
	rt.closure.leftmost = true
	if rt.byteNFA != nil {
		rt.byteNFA.raw.leftmost = true
		rt.byteNFA.nextRaw.leftmost = true
		rt.byteNFA.closure.leftmost = true
	}
}

func (rt *runtimeState) clone() *runtimeState {
	if rt == nil {
		return nil
	}
	budget := &activeStartBudget{}
	if rt.budget != nil {
		*budget = *rt.budget
	}
	clone := &runtimeState{
		db:               rt.db,
		budget:           budget,
		raw:              cloneStateSet(rt.raw, budget),
		nextRaw:          cloneStateSet(rt.nextRaw, budget),
		closure:          cloneStateSet(rt.closure, budget),
		queue:            append([]closureItem(nil), rt.queue...),
		nfaStarts:        rt.nfaStarts,
		nfaStartFilters:  rt.nfaStartFilters,
		startPolicies:    rt.startPolicies,
		acState:          rt.acState,
		pos:              rt.pos,
		startLimit:       rt.startLimit,
		prev:             rt.prev,
		hasPrev:          rt.hasPrev,
		graphemeState:    rt.graphemeState,
		boundedStarts:    rt.boundedStarts,
		pendingUTF8:      append([]byte(nil), rt.pendingUTF8...),
		pendingFinalNL:   rt.pendingFinalNL,
		reported:         append([]bool(nil), rt.reported...),
		emitted:          append([]uint32(nil), rt.emitted...),
		emitStamp:        rt.emitStamp,
		comboMatched:     append([]bool(nil), rt.comboMatched...),
		comboSeen:        append([]uint32(nil), rt.comboSeen...),
		comboCandidates:  append([]int(nil), rt.comboCandidates...),
		comboStamp:       rt.comboStamp,
		comboMatchedAny:  rt.comboMatchedAny,
		terminated:       rt.terminated,
		finished:         rt.finished,
		initialized:      rt.initialized,
		resourceExceeded: rt.resourceExceeded,
	}
	if rt.byteNFA != nil {
		clone.byteNFA = rt.byteNFA.clone(budget)
		clone.byteNFA.observe = clone.observeMatch
	}
	return clone
}

// Scratch is reusable block-scan state. It must not be used concurrently.
type Scratch struct {
	db               *Database
	rt               *runtimeState
	blockGateScratch blockGateScratch
	blockVerifier    blockVerifier
}

func AllocateScratch(db *Database) (*Scratch, error) {
	if db == nil {
		return nil, ErrInvalidDatabase
	}
	return &Scratch{db: db, rt: newRuntime(db)}, nil
}

func (d *Database) AllocateScratch() (*Scratch, error) {
	return AllocateScratch(d)
}

func (s *Scratch) Reset() error {
	if s == nil || s.db == nil || s.rt == nil {
		return ErrInvalidDatabase
	}
	s.rt.reset()
	return nil
}

// Clone returns a fresh scratch workspace for the same immutable database.
func (s *Scratch) Clone() (*Scratch, error) {
	if s == nil || s.db == nil || s.rt == nil {
		return nil, ErrInvalidDatabase
	}
	return AllocateScratch(s.db)
}

func (d *Database) ScanWithScratch(scratch *Scratch, data []byte, handler MatchHandler) error {
	if d == nil || d.mode != ModeBlock || scratch == nil || scratch.db != d {
		return ErrInvalidMode
	}
	if err := scratch.Reset(); err != nil {
		return err
	}
	if gate := d.blockGate; gate != nil && d.ac == nil && len(gate.ungated) == 0 {
		if len(blockCandidates(gate, &scratch.blockGateScratch, data)) == 0 {
			scratch.blockGateScratch.misses++
			return nil
		}
		scratch.blockGateScratch.hits++
	}
	return scratch.rt.scan(data, handler, true)
}

func (d *Database) ScanVectoredWithScratch(scratch *Scratch, chunks [][]byte, handler MatchHandler) error {
	if d == nil || d.mode != ModeVectored || scratch == nil || scratch.db != d {
		return ErrInvalidMode
	}
	if err := scratch.Reset(); err != nil {
		return err
	}
	for _, chunk := range chunks {
		if err := scratch.rt.scan(chunk, handler, false); err != nil {
			return err
		}
	}
	return scratch.rt.scan(nil, handler, true)
}

func (rt *runtimeState) resetEmit() {
	rt.emitStamp++
	if rt.emitStamp == 0 {
		for i := range rt.emitted {
			rt.emitted[i] = 0
		}
		rt.emitStamp = 1
	}
}

func (rt *runtimeState) scan(data []byte, handler MatchHandler, final bool) error {
	return rt.scanInput(byteBlockInput(data), handler, final, false)
}

func (rt *runtimeState) scanString(data string, handler MatchHandler, final bool) error {
	return rt.scanInput(stringBlockInput(data), handler, final, true)
}

func (rt *runtimeState) scanInput(data blockInput, handler MatchHandler, final, utf8Validated bool) error {
	if rt.finished {
		return ErrClosedStream
	}
	if rt.terminated {
		return ErrScanTerminated
	}
	if rt.resourceExceeded {
		return ErrResourceLimit
	}
	if rt.requiresUTF8() && data.stringInput && !utf8Validated {
		return fmt.Errorf("acregexp: invalid UTF-8 input")
	}
	if rt.requiresUTF8() && !data.stringInput {
		var err error
		prepared, err := rt.prepareUTF8(data.bytes, final)
		if err != nil {
			return err
		}
		data = byteBlockInput(prepared)
	}
	if rt.pendingFinalNL {
		if data.len() == 0 && !final {
			return nil
		}
		data.prefixNL = true
		rt.pendingFinalNL = false
	}
	if rt.db.requiresEndBeforeFinalNL && !final && data.len() != 0 && data.byteAt(data.len()-1) == '\n' {
		data = data.slice(0, data.len()-1)
		rt.pendingFinalNL = true
	}
	if rt.db.ac != nil && len(rt.db.states) == 0 && len(rt.db.combinations) == 0 {
		if data.stringInput {
			return rt.scanACString(data.text, handler)
		}
		return rt.scanAC(data.bytes, handler)
	}
	hasCombinations := len(rt.db.combinations) != 0

	for offset := 0; offset < data.len(); {
		var r rune
		var width int
		if rt.requiresUTF8() {
			r, width = data.runeAt(offset, true)
		} else {
			r, width = rune(data.byteAt(offset)), 1
		}
		if r == utf8.RuneError && width == 1 && rt.requiresUTF8() {
			return fmt.Errorf("acregexp: invalid UTF-8 input at byte offset %d", rt.pos)
		}
		nextIsFinal := final && offset+width == data.len()
		idleMain := rt.idleStartFilterRejects(r, true, nextIsFinal, false)
		if idleMain {
			rt.closure.reset()
			rt.queue = rt.queue[:0]
		} else {
			if err := rt.boundary(r, true, nextIsFinal, false, handler); err != nil {
				return err
			}
		}
		if rt.byteNFA != nil {
			for i := 0; i < width; i++ {
				b := data.byteAt(offset + i)
				byteIsFinal := final && offset+i+1 == data.len()
				if rt.byteNFA.idleStartFilterRejects(rune(b), true, byteIsFinal, false) {
					rt.byteNFA.closure.reset()
					rt.byteNFA.queue = rt.byteNFA.queue[:0]
					rt.byteNFA.pos++
					rt.byteNFA.prev = rune(b)
					rt.byteNFA.hasPrev = true
				} else {
					if err := rt.byteNFA.boundary(rt.db, rune(b), true, byteIsFinal, false, rt.reported, handler); err != nil {
						if err == ErrScanTerminated {
							rt.terminated = true
						} else if err == ErrResourceLimit {
							rt.resourceExceeded = true
						}
						return err
					}
					if rt.anyMatched {
						return errAnyMatch
					}
					if hasCombinations {
						if err := rt.finishCombinations(rt.byteNFA.pos, false, handler); err != nil {
							return err
						}
					}
					if err := rt.byteNFA.consume(rt.db, rune(b), 1, rt.reported, handler); err != nil {
						if err == ErrScanTerminated {
							rt.terminated = true
						} else if err == ErrResourceLimit {
							rt.resourceExceeded = true
						}
						return err
					}
					if rt.anyMatched {
						return errAnyMatch
					}
					rt.byteNFA.prev = rune(b)
					rt.byteNFA.hasPrev = true
					if hasCombinations && width > 1 && rt.byteNFA.pos < rt.pos+uint64(width) {
						if err := rt.finishCombinations(rt.byteNFA.pos, false, handler); err != nil {
							return err
						}
					}
				}
			}
		} else {
			if hasCombinations {
				if err := rt.finishCombinations(rt.pos, false, handler); err != nil {
					return err
				}
			}
		}
		if err := rt.consumeInput(r, width, data.slice(offset, offset+width), handler); err != nil {
			return err
		}
		if hasCombinations {
			if err := rt.finishCombinations(rt.pos, false, handler); err != nil {
				return err
			}
		}
		offset += width
		rt.prev = r
		rt.hasPrev = true
	}
	if final {
		if rt.byteNFA != nil {
			if err := rt.byteNFA.boundary(rt.db, 0, false, false, true, rt.reported, handler); err != nil {
				if err == ErrScanTerminated {
					rt.terminated = true
				} else if err == ErrResourceLimit {
					rt.resourceExceeded = true
				}
				return err
			}
			if rt.anyMatched {
				return errAnyMatch
			}
		}
		if err := rt.boundary(0, false, false, true, handler); err != nil {
			return err
		}
		if hasCombinations {
			return rt.finishCombinations(rt.pos, true, handler)
		}
	}
	return nil
}

func (rt *runtimeState) idleStartFilterRejects(next rune, hasNext, nextIsFinal, end bool) bool {
	if len(rt.raw.states) != 0 {
		return false
	}
	if len(rt.nfaStarts) == 0 {
		return true
	}
	for i := range rt.nfaStarts {
		if i >= len(rt.nfaStartFilters) ||
			rt.nfaStartFilters[i].allows(next, hasNext, end) {
			return false
		}
	}
	return true
}

func (rt *runtimeState) scanAC(data []byte, handler MatchHandler) error {
	for _, b := range data {
		if rt.db.acCaseless {
			b = foldByte(b)
		}
		rt.acState = rt.db.ac.nodes[rt.acState].Next[b]
		rt.pos++
		for _, patternIndex := range rt.db.ac.nodes[rt.acState].Output {
			pattern := &rt.db.patterns[patternIndex]
			if pattern.Single && rt.reported[patternIndex] {
				continue
			}
			length := uint64(len(pattern.Literal))
			if rt.pos < length {
				continue
			}
			from := rt.pos - length
			if !matchWithin(&pattern.Ext, from, rt.pos) {
				continue
			}
			if pattern.Single {
				rt.reported[patternIndex] = true
			}
			if rt.anyMode && !pattern.Quiet {
				rt.anyMatched = true
				return errAnyMatch
			}
			if pattern.Quiet || handler == nil {
				continue
			}
			if err := handler(Match{ID: pattern.ID, From: from, To: rt.pos, Flags: 0}); err != nil {
				if err == ErrScanTerminated {
					rt.terminated = true
				}
				return err
			}
		}
	}
	return nil
}

func (rt *runtimeState) scanACString(data string, handler MatchHandler) error {
	for i := 0; i < len(data); i++ {
		b := data[i]
		if rt.db.acCaseless {
			b = foldByte(b)
		}
		rt.acState = rt.db.ac.nodes[rt.acState].Next[b]
		rt.pos++
		for _, patternIndex := range rt.db.ac.nodes[rt.acState].Output {
			pattern := &rt.db.patterns[patternIndex]
			if pattern.Single && rt.reported[patternIndex] {
				continue
			}
			length := uint64(len(pattern.Literal))
			if rt.pos < length {
				continue
			}
			from := rt.pos - length
			if !matchWithin(&pattern.Ext, from, rt.pos) {
				continue
			}
			if pattern.Single {
				rt.reported[patternIndex] = true
			}
			if rt.anyMode && !pattern.Quiet {
				rt.anyMatched = true
				return errAnyMatch
			}
			if pattern.Quiet || handler == nil {
				continue
			}
			if err := handler(Match{ID: pattern.ID, From: from, To: rt.pos, Flags: 0}); err != nil {
				if err == ErrScanTerminated {
					rt.terminated = true
				}
				return err
			}
		}
	}
	return nil
}

func (rt *runtimeState) prepareUTF8(data []byte, final bool) ([]byte, error) {
	if len(rt.pendingUTF8) != 0 {
		combined := make([]byte, 0, len(rt.pendingUTF8)+len(data))
		combined = append(combined, rt.pendingUTF8...)
		combined = append(combined, data...)
		data = combined
		rt.pendingUTF8 = rt.pendingUTF8[:0]
	}
	if validUTF8(data) {
		return data, nil
	}
	for offset := 0; offset < len(data); {
		if data[offset] < utf8.RuneSelf {
			offset++
			continue
		}
		r, width := utf8.DecodeRune(data[offset:])
		if r != utf8.RuneError || width != 1 {
			offset += width
			continue
		}
		if !utf8.FullRune(data[offset:]) {
			if final {
				return nil, fmt.Errorf("acregexp: incomplete UTF-8 sequence at byte offset %d", rt.pos+uint64(offset))
			}
			rt.pendingUTF8 = append(rt.pendingUTF8[:0], data[offset:]...)
			return data[:offset], nil
		}
		return nil, fmt.Errorf("acregexp: invalid UTF-8 input at byte offset %d", rt.pos+uint64(offset))
	}
	if final {
		return nil, fmt.Errorf("acregexp: invalid UTF-8 input")
	}
	return data, nil
}

func (rt *runtimeState) requiresUTF8() bool {
	return rt.db.requiresUTF8
}

func (rt *runtimeState) boundary(next rune, hasNext, nextIsFinal, end bool, handler MatchHandler) error {
	rt.resetEmit()
	rt.closure.reset()
	rt.queue = rt.queue[:0]
	var minimum uint64
	if rt.boundedStarts && rt.pos > rt.startLimit {
		minimum = rt.pos - rt.startLimit
	}
	for _, state := range rt.raw.states {
		if rt.raw.trackAll {
			stateMinimum := minimum
			if minimum != 0 && rt.raw.policies != nil && rt.raw.policies[state] != startBounded {
				stateMinimum = 0
			}
			for _, start := range rt.raw.allStarts[state] {
				if start < stateMinimum {
					continue
				}
				if rt.closure.add(state, start) {
					rt.queue = append(rt.queue, closureItem{state: state, start: start})
				}
			}
		} else if rt.closure.add(state, rt.raw.start[state]) {
			rt.queue = append(rt.queue, closureItem{state: state, start: rt.raw.start[state]})
		}
	}
	if rt.budget.exceeded {
		rt.resourceExceeded = true
		return ErrResourceLimit
	}
	for i, state := range rt.nfaStarts {
		if i < len(rt.nfaStartFilters) &&
			!rt.nfaStartFilters[i].allows(next, hasNext, end) {
			continue
		}
		if rt.closure.add(state, rt.pos) {
			rt.queue = append(rt.queue, closureItem{state: state, start: rt.pos})
		}
	}
	if rt.budget.exceeded {
		rt.resourceExceeded = true
		return ErrResourceLimit
	}
	for head := 0; head < len(rt.queue); head++ {
		item := rt.queue[head]
		stateIndex := item.state
		state := &rt.db.states[stateIndex]
		switch state.Kind {
		case stateEpsilon:
			if state.Out1 >= 0 && rt.closure.add(state.Out1, item.start) {
				rt.queue = append(rt.queue, closureItem{state: state.Out1, start: item.start})
			}
			if state.Out2 >= 0 && rt.closure.add(state.Out2, item.start) {
				rt.queue = append(rt.queue, closureItem{state: state.Out2, start: item.start})
			}
		case stateAssert:
			if state.Assert == assertResetStart {
				if state.Out1 >= 0 && rt.closure.add(state.Out1, rt.pos) {
					rt.queue = append(rt.queue, closureItem{state: state.Out1, start: rt.pos})
				}
				break
			}
			if !assertionHoldsState(state, rt.pos, rt.prev, rt.hasPrev, next, hasNext, nextIsFinal, end, rt.graphemeState) {
				// A failed assertion is terminal for this path. It remains in
				// closure only as a harmless marker and is not transitioned.
				continue
			}
			if state.Out1 >= 0 && rt.closure.add(state.Out1, item.start) {
				rt.queue = append(rt.queue, closureItem{state: state.Out1, start: item.start})
			}
		}
		if rt.budget.exceeded {
			rt.resourceExceeded = true
			return ErrResourceLimit
		}
	}
	for _, stateIndex := range rt.closure.states {
		state := &rt.db.states[stateIndex]
		if state.Kind != stateMatch {
			continue
		}
		if rt.closure.trackAll {
			if err := rt.emitStarts(state.Pattern, rt.closure.allStarts[stateIndex], rt.pos, handler); err != nil {
				return err
			}
		} else if err := rt.emit(state.Pattern, rt.closure.start[stateIndex], rt.pos, handler); err != nil {
			return err
		}
	}
	if rt.budget.exceeded {
		rt.resourceExceeded = true
		return ErrResourceLimit
	}
	return nil
}

func (rt *runtimeState) consume(r rune, width int, rawBytes []byte, handler MatchHandler) error {
	return rt.consumeInput(r, width, byteBlockInput(rawBytes), handler)
}

func (rt *runtimeState) consumeInput(r rune, width int, rawInput blockInput, handler MatchHandler) error {
	rt.nextRaw.reset()
	for _, stateIndex := range rt.closure.states {
		state := &rt.db.states[stateIndex]
		if state.Kind != stateChar || !matchesRune(state, r) || state.Out1 < 0 {
			continue
		}
		if rt.closure.trackAll {
			for _, start := range rt.closure.allStarts[stateIndex] {
				rt.nextRaw.add(state.Out1, start)
			}
		} else {
			rt.nextRaw.add(state.Out1, rt.closure.start[stateIndex])
		}
		if rt.budget.exceeded {
			rt.resourceExceeded = true
			return ErrResourceLimit
		}
	}
	rt.raw, rt.nextRaw = rt.nextRaw, rt.raw
	rt.pos += uint64(width)
	rt.graphemeState, _ = graphemeTransitionForProperty(rt.graphemeState, graphemeProperty(r))

	// A normal expression ending in a character is fully known immediately at
	// this byte offset. Reporting it here avoids delaying stream matches until
	// the next chunk. Paths ending in assertions remain in raw and are tested
	// at the next boundary when the look-ahead is known.
	rt.resetEmit()
	for i := 0; i < len(rt.raw.states); {
		stateIndex := rt.raw.states[i]
		state := &rt.db.states[stateIndex]
		if state.Kind != stateMatch {
			i++
			continue
		}
		if rt.raw.trackAll {
			if err := rt.emitStarts(state.Pattern, rt.raw.allStarts[stateIndex], rt.pos, handler); err != nil {
				return err
			}
		} else if err := rt.emit(state.Pattern, rt.raw.start[stateIndex], rt.pos, handler); err != nil {
			return err
		}
		last := len(rt.raw.states) - 1
		rt.raw.states[i] = rt.raw.states[last]
		rt.raw.states = rt.raw.states[:last]
	}
	if rt.db.ac != nil {
		bytePos := rt.pos - uint64(width)
		for i := 0; i < rawInput.len(); i++ {
			b := rawInput.byteAt(i)
			if rt.db.acCaseless {
				b = foldByte(b)
			}
			bytePos++
			rt.acState = rt.db.ac.nodes[rt.acState].Next[b]
			for _, patternIndex := range rt.db.ac.nodes[rt.acState].Output {
				pattern := &rt.db.patterns[patternIndex]
				if pattern.Single && rt.reported[patternIndex] {
					continue
				}
				length := uint64(len(pattern.Literal))
				if bytePos < length {
					continue
				}
				from := bytePos - length
				if !matchWithin(&pattern.Ext, from, bytePos) {
					continue
				}
				rt.observeMatch(patternIndex)
				if pattern.Single {
					rt.reported[patternIndex] = true
				}
				if rt.anyMode && !pattern.Quiet {
					rt.anyMatched = true
					return errAnyMatch
				}
				if pattern.Quiet {
					continue
				}
				if handler != nil {
					if err := handler(Match{ID: pattern.ID, From: from, To: bytePos, Flags: 0}); err != nil {
						if err == ErrScanTerminated {
							rt.terminated = true
						}
						return err
					}
				}
			}
		}
	}
	return nil
}

func (rt *runtimeState) emitStarts(patternIndex int, starts []uint64, to uint64, handler MatchHandler) error {
	if patternIndex < 0 || patternIndex >= len(rt.db.patterns) {
		return nil
	}
	if rt.db.patterns[patternIndex].Flags&FlagSOMLeftmost != 0 {
		var leftmost uint64
		found := false
		for _, start := range starts {
			if !matchWithin(&rt.db.patterns[patternIndex].Ext, start, to) {
				continue
			}
			if !found || start < leftmost {
				leftmost = start
				found = true
			}
		}
		if !found {
			return nil
		}
		return rt.emit(patternIndex, leftmost, to, handler)
	}
	for _, start := range starts {
		if err := rt.emit(patternIndex, start, to, handler); err != nil {
			return err
		}
	}
	return nil
}

func (rt *runtimeState) emit(patternIndex int, from, to uint64, handler MatchHandler) error {
	if patternIndex < 0 || patternIndex >= len(rt.db.patterns) {
		return nil
	}
	pattern := &rt.db.patterns[patternIndex]
	if pattern.Single && rt.reported[patternIndex] {
		return nil
	}
	if !rt.db.reportAllStarts && rt.emitted[patternIndex] == rt.emitStamp {
		return nil
	}
	if !matchWithin(&pattern.Ext, from, to) {
		return nil
	}
	rt.observeMatch(patternIndex)
	if !rt.db.reportAllStarts {
		rt.emitted[patternIndex] = rt.emitStamp
	}
	if pattern.Single {
		rt.reported[patternIndex] = true
	}
	if rt.anyMode && !pattern.Quiet {
		rt.anyMatched = true
		return errAnyMatch
	}
	if pattern.Quiet {
		return nil
	}
	if handler == nil {
		return nil
	}
	if err := handler(Match{ID: pattern.ID, From: from, To: to, Flags: 0}); err != nil {
		if err == ErrScanTerminated {
			rt.terminated = true
		}
		return err
	}
	return nil
}

func (rt *runtimeState) observeMatch(patternIndex int) {
	if patternIndex < 0 || patternIndex >= len(rt.db.patterns) ||
		rt.db.patterns[patternIndex].Combination {
		return
	}
	if rt.anyMode && !rt.db.patterns[patternIndex].Quiet {
		rt.anyMatched = true
	}
	if len(rt.db.combinations) == 0 {
		return
	}
	rt.comboMatched[patternIndex] = true
	rt.comboMatchedAny = true
	if rt.comboStamp == 0 {
		rt.comboStamp = 1
	}
	for _, combinationIndex := range rt.db.comboRefs[patternIndex] {
		if rt.comboSeen[combinationIndex] == rt.comboStamp {
			continue
		}
		rt.comboSeen[combinationIndex] = rt.comboStamp
		rt.comboCandidates = append(rt.comboCandidates, combinationIndex)
	}
}

func (rt *runtimeState) finishCombinations(to uint64, final bool, handler MatchHandler) error {
	if len(rt.db.combinations) == 0 {
		return nil
	}
	if len(rt.comboCandidates) == 0 && !(final && !rt.comboMatchedAny) {
		return nil
	}
	if len(rt.comboCandidates) == 0 && !rt.comboMatchedAny {
		for i := range rt.db.combinations {
			if rt.db.combinations[i].evaluate(rt.comboMatched) {
				if err := rt.emitCombination(i, to, handler); err != nil {
					return err
				}
			}
		}
	} else {
		for _, combinationIndex := range rt.comboCandidates {
			if rt.db.combinations[combinationIndex].evaluate(rt.comboMatched) {
				if err := rt.emitCombination(combinationIndex, to, handler); err != nil {
					return err
				}
			}
		}
	}
	rt.comboCandidates = rt.comboCandidates[:0]
	rt.comboStamp++
	if rt.comboStamp == 0 {
		for i := range rt.comboSeen {
			rt.comboSeen[i] = 0
		}
		rt.comboStamp = 1
	}
	return nil
}

func (rt *runtimeState) emitCombination(combinationIndex int, to uint64, handler MatchHandler) error {
	if combinationIndex < 0 || combinationIndex >= len(rt.db.combinations) {
		return nil
	}
	spec := rt.db.combinations[combinationIndex]
	if spec.Pattern < 0 || spec.Pattern >= len(rt.db.patterns) {
		return nil
	}
	pattern := &rt.db.patterns[spec.Pattern]
	if pattern.Quiet || pattern.Single && rt.reported[spec.Pattern] {
		return nil
	}
	if pattern.Single {
		rt.reported[spec.Pattern] = true
	}
	if rt.anyMode {
		rt.anyMatched = true
		return errAnyMatch
	}
	if handler == nil {
		return nil
	}
	if err := handler(Match{ID: pattern.ID, From: 0, To: to, Flags: 0}); err != nil {
		if err == ErrScanTerminated {
			rt.terminated = true
		}
		return err
	}
	return nil
}

func matchWithin(ext *ExpressionExtensions, from, to uint64) bool {
	if ext == nil {
		return true
	}
	if ext.HasMinOffset && to < ext.MinOffset {
		return false
	}
	if ext.HasMaxOffset && to > ext.MaxOffset {
		return false
	}
	length := to - from
	if ext.HasMinLength && length < ext.MinLength {
		return false
	}
	if ext.HasMaxLength && length > ext.MaxLength {
		return false
	}
	return true
}

func matchesRune(state *nfaState, r rune) bool {
	if state.Special >= specialGraphemePropertyBase &&
		state.Special <= specialGraphemePropertyBase+prExtendedPictographic {
		return graphemeProperty(r) == int(state.Special-specialGraphemePropertyBase)
	}
	switch state.Special {
	case specialHorizontal:
		return isHorizontal(r)
	case specialNotHorizontal:
		return !isHorizontal(r)
	case specialVertical:
		return isVertical(r)
	case specialNotVertical:
		return !isVertical(r)
	case specialAnyByte:
		return r >= 0 && r <= 0xff
	}
	if state.Any {
		return true
	}
	if state.AnyNoNL {
		return r != '\n'
	}
	if len(state.Ranges) != 0 {
		if state.Fold {
			return foldCharInRanges(r, state.Ranges)
		}
		return charInRanges(r, state.Ranges)
	}
	if state.Fold {
		if r == state.Rune {
			return true
		}
		for folded := unicodeSimpleFold(r); folded != r; folded = unicodeSimpleFold(folded) {
			if folded == state.Rune {
				return true
			}
		}
		return false
	}
	return r == state.Rune
}

func unicodeSimpleFold(r rune) rune {
	// Kept in this small wrapper so the hot matcher does not need to expose
	// unicode details elsewhere.
	return unicode.SimpleFold(r)
}

func assertionHolds(kind uint8, pos uint64, prev rune, hasPrev bool, next rune, hasNext, nextIsFinal, end bool) bool {
	switch kind {
	case assertBeginLine:
		return pos == 0 || hasPrev && prev == '\n'
	case assertEndLine:
		return end || hasNext && next == '\n'
	case assertBeginText:
		return pos == 0
	case assertEndText:
		return end
	case assertEndBeforeFinalNL:
		return end || hasNext && next == '\n' && nextIsFinal
	case assertWordBoundary:
		return isWord(prev) != isWord(next) && (hasPrev || hasNext)
	case assertNoWordBoundary:
		return isWord(prev) == isWord(next) && (hasPrev || hasNext)
	case assertWordBoundaryUCP:
		return isUCPWord(prev) != isUCPWord(next) && (hasPrev || hasNext)
	case assertNoWordBoundaryUCP:
		return isUCPWord(prev) == isUCPWord(next) && (hasPrev || hasNext)
	case assertNextNotLF:
		return end || hasNext && next != '\n'
	default:
		return false
	}
}

func assertionHoldsState(state *nfaState, pos uint64, prev rune, hasPrev bool, next rune,
	hasNext, nextIsFinal, end bool, graphemeState int) bool {
	if state.Assert == assertGraphemeBoundary {
		if end {
			return true
		}
		if !hasNext {
			return false
		}
		_, boundary := graphemeTransitionForProperty(int(state.Rune), graphemeProperty(next))
		return boundary
	}
	if state.Assert == assertNotGraphemeBoundary {
		if end || !hasNext {
			return false
		}
		_, boundary := graphemeTransitionForProperty(int(state.Rune), graphemeProperty(next))
		return !boundary
	}
	if state.Assert == assertGraphemeStart {
		if !hasNext || !hasPrev {
			return hasNext
		}
		_, boundary := graphemeTransitionForProperty(graphemeState, graphemeProperty(next))
		return boundary
	}
	return assertionHolds(state.Assert, pos, prev, hasPrev, next, hasNext, nextIsFinal, end)
}

// Scan executes a block scan.
func (d *Database) Scan(data []byte, handler MatchHandler) error {
	if d == nil || d.mode != ModeBlock {
		return ErrInvalidMode
	}
	rt := newRuntime(d)
	return rt.scan(data, handler, true)
}

// ScanVectored executes a logical block scan over multiple non-contiguous
// chunks. Match offsets are relative to the concatenated logical input.
func (d *Database) ScanVectored(chunks [][]byte, handler MatchHandler) error {
	if d == nil || d.mode != ModeVectored {
		return ErrInvalidMode
	}
	rt := newRuntime(d)
	for _, chunk := range chunks {
		if err := rt.scan(chunk, handler, false); err != nil {
			return err
		}
	}
	return rt.scan(nil, handler, true)
}

// Stream holds mutable scan state and is not safe for concurrent use.
type Stream struct {
	rt *runtimeState
}

func (d *Database) OpenStream() (*Stream, error) {
	if d == nil || d.mode != ModeStream {
		return nil, ErrInvalidMode
	}
	return &Stream{rt: newRuntime(d)}, nil
}

func (s *Stream) Scan(data []byte, handler MatchHandler) error {
	if s == nil || s.rt == nil {
		return ErrClosedStream
	}
	return s.rt.scan(data, handler, false)
}

// skipExecutionCandidates advances an idle byte-mode execution shard without
// walking bytes that cannot begin any pattern in the database. The caller must
// prove that the stream has no live continuation and that the input contains
// no candidate leading byte. The previous byte is retained because later
// assertion checks may depend on it.
func (s *Stream) skipExecutionCandidates(data []byte, literal bool) error {
	if s == nil || s.rt == nil {
		return ErrClosedStream
	}
	rt := s.rt
	if rt.finished {
		return ErrClosedStream
	}
	if rt.terminated {
		return ErrScanTerminated
	}
	if rt.resourceExceeded {
		return ErrResourceLimit
	}
	if rt.acState != 0 || len(rt.raw.states) != 0 ||
		(rt.byteNFA != nil && len(rt.byteNFA.raw.states) != 0) {
		return ErrInvalidMode
	}
	if literal {
		if rt.db.ac == nil || len(rt.db.states) != 0 ||
			len(rt.db.combinations) != 0 {
			return ErrInvalidMode
		}
		if rt.requiresUTF8() {
			var err error
			data, err = rt.prepareUTF8(data, false)
			if err != nil {
				return err
			}
		}
	} else if rt.pendingFinalNL {
		return ErrInvalidMode
	} else if rt.requiresUTF8() {
		var err error
		data, err = rt.prepareUTF8(data, false)
		if err != nil {
			return err
		}
	}
	rt.pos += uint64(len(data))
	if len(data) != 0 {
		if rt.requiresUTF8() {
			last, width := utf8.DecodeLastRune(data)
			if last == utf8.RuneError && width == 1 {
				return fmt.Errorf("acregexp: invalid UTF-8 input")
			}
			rt.prev = last
		} else {
			rt.prev = rune(data[len(data)-1])
		}
		rt.hasPrev = true
	}
	return nil
}

// Clone returns an independent stream with the same scan state.
func (s *Stream) Clone() (*Stream, error) {
	if s == nil || s.rt == nil || s.rt.finished {
		return nil, ErrClosedStream
	}
	return &Stream{rt: s.rt.clone()}, nil
}

func (s *Stream) Close(handler MatchHandler) error {
	if s == nil || s.rt == nil {
		return ErrClosedStream
	}
	if s.rt.finished {
		return ErrClosedStream
	}
	err := s.rt.scan(nil, handler, true)
	s.rt.finished = true
	return err
}

// Reset discards the current input state and reopens the stream for a new
// logical input. It may be called after Close; the Stream object itself is
// reusable even though Scan, Clone, and serialization reject the closed state.
func (s *Stream) Reset() error {
	if s == nil || s.rt == nil {
		return ErrClosedStream
	}
	s.rt = newRuntime(s.rt.db)
	return nil
}
