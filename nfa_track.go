package acregexp

type nfaTrack struct {
	raw          *stateSet
	nextRaw      *stateSet
	closure      *stateSet
	queue        []closureItem
	starts       []int
	startFilters []startFilter

	pos           uint64
	startLimit    uint64
	prev          rune
	hasPrev       bool
	boundedStarts bool

	emitted    []uint32
	emitStamp  uint32
	observe    func(int)
	terminated bool
}

func newNFATrack(size int, starts []int, startFilters []startFilter, trackAll bool, budget *activeStartBudget, patternCount int) *nfaTrack {
	return &nfaTrack{
		raw:          newStateSetPtr(size, trackAll, budget),
		nextRaw:      newStateSetPtr(size, trackAll, budget),
		closure:      newStateSetPtr(size, trackAll, budget),
		starts:       starts,
		startFilters: startFilters,
		emitted:      make([]uint32, patternCount),
		emitStamp:    1,
	}
}

func (nt *nfaTrack) clone(budget *activeStartBudget) *nfaTrack {
	if nt == nil {
		return nil
	}
	return &nfaTrack{
		raw:           cloneStateSet(nt.raw, budget),
		nextRaw:       cloneStateSet(nt.nextRaw, budget),
		closure:       cloneStateSet(nt.closure, budget),
		queue:         append([]closureItem(nil), nt.queue...),
		starts:        nt.starts,
		startFilters:  nt.startFilters,
		pos:           nt.pos,
		startLimit:    nt.startLimit,
		prev:          nt.prev,
		hasPrev:       nt.hasPrev,
		boundedStarts: nt.boundedStarts,
		emitted:       append([]uint32(nil), nt.emitted...),
		emitStamp:     nt.emitStamp,
		terminated:    nt.terminated,
	}
}

func (nt *nfaTrack) reset() {
	nt.raw.clear()
	nt.nextRaw.clear()
	nt.closure.clear()
	nt.queue = nt.queue[:0]
	nt.pos = 0
	nt.prev = 0
	nt.hasPrev = false
	nt.emitStamp = 1
	nt.terminated = false
	for i := range nt.emitted {
		nt.emitted[i] = 0
	}
}

func (nt *nfaTrack) resetEmit() {
	nt.emitStamp++
	if nt.emitStamp == 0 {
		for i := range nt.emitted {
			nt.emitted[i] = 0
		}
		nt.emitStamp = 1
	}
}

func (nt *nfaTrack) idleStartFilterRejects(next rune, hasNext, nextIsFinal, end bool) bool {
	if len(nt.raw.states) != 0 {
		return false
	}
	if len(nt.starts) == 0 {
		return true
	}
	for i := range nt.starts {
		if i >= len(nt.startFilters) ||
			nt.startFilters[i].allows(next, hasNext, end) {
			return false
		}
	}
	return true
}

func (nt *nfaTrack) boundary(db *Database, next rune, hasNext, nextIsFinal, end bool, reported []bool, handler MatchHandler) error {
	nt.resetEmit()
	nt.closure.reset()
	nt.queue = nt.queue[:0]
	var minimum uint64
	if nt.boundedStarts && nt.pos > nt.startLimit {
		minimum = nt.pos - nt.startLimit
	}
	for _, state := range nt.raw.states {
		if nt.raw.trackAll {
			stateMinimum := minimum
			if minimum != 0 && nt.raw.policies != nil && nt.raw.policies[state] != startBounded {
				stateMinimum = 0
			}
			for _, start := range nt.raw.allStarts[state] {
				if start < stateMinimum {
					continue
				}
				if nt.closure.add(state, start) {
					nt.queue = append(nt.queue, closureItem{state: state, start: start})
				}
			}
		} else if nt.closure.add(state, nt.raw.start[state]) {
			nt.queue = append(nt.queue, closureItem{state: state, start: nt.raw.start[state]})
		}
	}
	if nt.closure.budget != nil && nt.closure.budget.exceeded {
		return ErrResourceLimit
	}
	for i, state := range nt.starts {
		if i < len(nt.startFilters) &&
			!nt.startFilters[i].allows(next, hasNext, end) {
			continue
		}
		if nt.closure.add(state, nt.pos) {
			nt.queue = append(nt.queue, closureItem{state: state, start: nt.pos})
		}
	}
	if nt.closure.budget != nil && nt.closure.budget.exceeded {
		return ErrResourceLimit
	}
	for head := 0; head < len(nt.queue); head++ {
		item := nt.queue[head]
		state := &db.states[item.state]
		switch state.Kind {
		case stateEpsilon:
			if state.Out1 >= 0 && nt.closure.add(state.Out1, item.start) {
				nt.queue = append(nt.queue, closureItem{state: state.Out1, start: item.start})
			}
			if state.Out2 >= 0 && nt.closure.add(state.Out2, item.start) {
				nt.queue = append(nt.queue, closureItem{state: state.Out2, start: item.start})
			}
		case stateAssert:
			if state.Assert == assertResetStart {
				if state.Out1 >= 0 && nt.closure.add(state.Out1, nt.pos) {
					nt.queue = append(nt.queue, closureItem{state: state.Out1, start: nt.pos})
				}
				break
			}
			if !assertionHoldsState(state, nt.pos, nt.prev, nt.hasPrev, next, hasNext, nextIsFinal, end, grAny) {
				continue
			}
			if state.Out1 >= 0 && nt.closure.add(state.Out1, item.start) {
				nt.queue = append(nt.queue, closureItem{state: state.Out1, start: item.start})
			}
		}
		if nt.closure.budget != nil && nt.closure.budget.exceeded {
			return ErrResourceLimit
		}
	}
	for _, stateIndex := range nt.closure.states {
		state := &db.states[stateIndex]
		if state.Kind != stateMatch {
			continue
		}
		if nt.closure.trackAll {
			if err := nt.emitStarts(db, state.Pattern, nt.closure.allStarts[stateIndex], nt.pos, reported, handler); err != nil {
				return err
			}
		} else if err := nt.emit(db, state.Pattern, nt.closure.start[stateIndex], nt.pos, reported, handler); err != nil {
			return err
		}
	}
	if nt.closure.budget != nil && nt.closure.budget.exceeded {
		return ErrResourceLimit
	}
	return nil
}

func (nt *nfaTrack) consume(db *Database, r rune, width int, reported []bool, handler MatchHandler) error {
	nt.nextRaw.reset()
	for _, stateIndex := range nt.closure.states {
		state := &db.states[stateIndex]
		if state.Kind != stateChar || !matchesRune(state, r) || state.Out1 < 0 {
			continue
		}
		if nt.closure.trackAll {
			for _, start := range nt.closure.allStarts[stateIndex] {
				nt.nextRaw.add(state.Out1, start)
			}
		} else {
			nt.nextRaw.add(state.Out1, nt.closure.start[stateIndex])
		}
		if nt.nextRaw.budget != nil && nt.nextRaw.budget.exceeded {
			return ErrResourceLimit
		}
	}
	nt.raw, nt.nextRaw = nt.nextRaw, nt.raw
	nt.pos += uint64(width)

	nt.resetEmit()
	for i := 0; i < len(nt.raw.states); {
		stateIndex := nt.raw.states[i]
		state := &db.states[stateIndex]
		if state.Kind != stateMatch {
			i++
			continue
		}
		if nt.raw.trackAll {
			if err := nt.emitStarts(db, state.Pattern, nt.raw.allStarts[stateIndex], nt.pos, reported, handler); err != nil {
				return err
			}
		} else if err := nt.emit(db, state.Pattern, nt.raw.start[stateIndex], nt.pos, reported, handler); err != nil {
			return err
		}
		last := len(nt.raw.states) - 1
		nt.raw.states[i] = nt.raw.states[last]
		nt.raw.states = nt.raw.states[:last]
	}
	return nil
}

func (nt *nfaTrack) emitStarts(db *Database, patternIndex int, starts []uint64, to uint64, reported []bool, handler MatchHandler) error {
	if patternIndex < 0 || patternIndex >= len(db.patterns) {
		return nil
	}
	if db.patterns[patternIndex].Flags&FlagSOMLeftmost != 0 {
		var leftmost uint64
		found := false
		for _, start := range starts {
			if !matchWithin(&db.patterns[patternIndex].Ext, start, to) {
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
		return nt.emit(db, patternIndex, leftmost, to, reported, handler)
	}
	for _, start := range starts {
		if err := nt.emit(db, patternIndex, start, to, reported, handler); err != nil {
			return err
		}
	}
	return nil
}

func (nt *nfaTrack) emit(db *Database, patternIndex int, from, to uint64, reported []bool, handler MatchHandler) error {
	if patternIndex < 0 || patternIndex >= len(db.patterns) {
		return nil
	}
	pattern := &db.patterns[patternIndex]
	if pattern.Single && reported[patternIndex] {
		return nil
	}
	if !db.reportAllStarts && nt.emitted[patternIndex] == nt.emitStamp {
		return nil
	}
	if !matchWithin(&pattern.Ext, from, to) {
		return nil
	}
	if nt.observe != nil {
		nt.observe(patternIndex)
	}
	if !db.reportAllStarts {
		nt.emitted[patternIndex] = nt.emitStamp
	}
	if pattern.Single {
		reported[patternIndex] = true
	}
	if pattern.Quiet {
		return nil
	}
	if handler == nil {
		return nil
	}
	if err := handler(Match{ID: pattern.ID, From: from, To: to, Flags: 0}); err != nil {
		if err == ErrScanTerminated {
			nt.terminated = true
		}
		return err
	}
	return nil
}
