package acregexp

const (
	startFull uint8 = iota
	startLeftmost
	startBounded
)

// mixedStartPolicies derives immutable, runtime-local policies. Graphs decoded
// from databases may share paths between patterns, so pattern ownership or
// compiler state ordering is not a sufficient proof of start dominance.
func mixedStartPolicies(db *Database) ([]uint8, uint64) {
	if !db.trackAllStarts || len(db.states) == 0 {
		return nil, 0
	}
	var bounded, unbounded bool
	var limit uint64
	for _, pattern := range db.patterns {
		if pattern.Ext.HasMaxLength {
			bounded = true
			if pattern.Ext.MaxLength > limit {
				limit = pattern.Ext.MaxLength
			}
		} else {
			unbounded = true
		}
	}
	if !bounded || !unbounded {
		return nil, 0
	}

	// Reverse CSR. Following even unused Out fields is conservative: it can
	// prevent an optimization, but cannot incorrectly prove one safe.
	size := len(db.states)
	offsets := make([]int, size+1)
	for _, state := range db.states {
		if state.Out1 >= 0 {
			offsets[state.Out1+1]++
		}
		if state.Out2 >= 0 {
			offsets[state.Out2+1]++
		}
	}
	for i := 1; i <= size; i++ {
		offsets[i] += offsets[i-1]
	}
	predecessors := make([]int, offsets[size])
	cursor := append([]int(nil), offsets[:size]...)
	for from, state := range db.states {
		for _, to := range [...]int{state.Out1, state.Out2} {
			if to >= 0 {
				predecessors[cursor[to]] = from
				cursor[to]++
			}
		}
	}
	const reachesBounded, reachesUnbounded uint8 = 1, 2
	reach := make([]uint8, size)
	hasReset := false
	for i, state := range db.states {
		if state.Kind == stateMatch {
			if db.patterns[state.Pattern].Ext.HasMaxLength {
				reach[i] = reachesBounded
			} else {
				reach[i] = reachesUnbounded
			}
		} else if state.Kind == stateAssert && state.Assert == assertResetStart {
			hasReset = true
		}
	}
	// Each node is queued at most once per bit. Reuse the fill cursor's
	// storage; cycles and shared edges do not require recursion or growth.
	for bit := uint8(1); bit <= reachesUnbounded; bit <<= 1 {
		pending := cursor[:0]
		for i, flags := range reach {
			if flags&bit != 0 {
				pending = append(pending, i)
			}
		}
		for head := 0; head < len(pending); head++ {
			to := pending[head]
			for _, from := range predecessors[offsets[to]:offsets[to+1]] {
				if reach[from]&bit == 0 {
					reach[from] |= bit
					pending = append(pending, from)
				}
			}
		}
	}
	for i, flags := range reach {
		switch {
		case flags&reachesBounded == 0:
			reach[i] = startLeftmost
		case flags&reachesUnbounded == 0 && !hasReset:
			reach[i] = startBounded
		default:
			reach[i] = startFull
		}
	}
	// A reset anywhere keeps the existing no-expiration fallback. Expiring
	// independent bounded paths can reorder same-endpoint callbacks relative
	// to reset paths, even when the complete match set would remain equal.
	return reach, limit
}
