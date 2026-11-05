package acregexp

import "bytes"

// orderedRootPrefixIndex is a compact fallback for proved fixed prefixes and
// finite-window literals when the full positional AC index does not fit the
// shared AC budget. It only filters roots at their search origin; the ordered
// NFA remains the authority for every accepted match.
type orderedRootPrefixEntry struct {
	offset uint32
	rank   uint32
	length uint32
	before uint32
}

type orderedRootPrefixBucket struct {
	start uint32
	end   uint32
}

type orderedRootPrefixIndex struct {
	entries    []orderedRootPrefixEntry // Search-origin order.
	lead       []uint32                 // Entry indexes grouped by first byte.
	buckets    [256]orderedRootPrefixBucket
	pool       []byte
	unfiltered []int
	maxLen     int
	bytes      int64
}

func compileOrderedRootPrefixIndex(
	analyses []RuleAnalysis,
	options Options,
	db *Database,
	program *orderedProgram,
) *orderedRootPrefixIndex {
	if program == nil || program.mixed || options.DisablePrefilter ||
		program.prefix != nil || program.gate != nil {
		return nil
	}
	index := &orderedRootPrefixIndex{
		entries:    make([]orderedRootPrefixEntry, 0, len(program.starts)),
		unfiltered: make([]int, 0, len(program.starts)),
	}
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
	for rank, rule := range program.startRules {
		if rule < 0 || rule >= len(analyses) {
			return nil
		}
		analysis := &analyses[rule]
		var literal Literal
		before := 0
		switch {
		case analysis.PrefixProof.Status == LiteralProven &&
			len(analysis.FixedPrefix) != 0:
			literal = analysis.FixedPrefix
		case analysis.Activation.Kind == AnchorFiniteWindow &&
			!analysis.Activation.Clause &&
			analysis.Activation.ProofIndex >= 0 &&
			analysis.Activation.ProofIndex < len(analysis.WindowProofs):
			proof := analysis.WindowProofs[analysis.Activation.ProofIndex]
			if proof.Status == LiteralProven && len(proof.Literal) != 0 {
				literal = proof.Literal
				before = analysis.Activation.CandidateSpan - 1
			}
		}
		if len(literal) == 0 || before < 0 || len(literal)+before > window {
			index.unfiltered = append(index.unfiltered, rank)
			continue
		}
		lookahead := len(literal) + before
		if lookahead > index.maxLen {
			index.maxLen = lookahead
		}
		index.entries = append(index.entries, orderedRootPrefixEntry{
			offset: uint32(len(index.pool)),
			rank:   uint32(rank),
			length: uint32(len(literal)),
			before: uint32(before),
		})
		index.pool = append(index.pool, literal...)
	}
	if len(index.entries) == 0 {
		return nil
	}
	for _, entry := range index.entries {
		index.buckets[index.pool[entry.offset]].end++
	}
	var start uint32
	for value := range index.buckets {
		count := index.buckets[value].end
		index.buckets[value] = orderedRootPrefixBucket{start: start, end: start + count}
		start += count
	}
	index.lead = make([]uint32, len(index.entries))
	next := [256]uint32{}
	for value, bucket := range index.buckets {
		next[value] = bucket.start
	}
	for entryIndex, entry := range index.entries {
		value := index.pool[entry.offset]
		at := next[value]
		index.lead[at] = uint32(entryIndex)
		next[value] = at + 1
	}
	index.bytes = 64 + 256*8 +
		int64(len(index.entries))*16 +
		int64(len(index.lead))*4 +
		int64(len(index.pool)) +
		int64(len(index.unfiltered))*8
	budget := options.Limits.MaxACBytes
	if budget == 0 {
		budget = defaultMaxPrefixBytes
	}
	budget -= estimateACBytes(db.ac)
	if program.first != nil {
		budget -= program.first.bytes
	}
	if program.candidates != nil {
		budget -= program.candidates.bytes
	}
	if index.bytes > budget {
		return nil
	}
	return index
}

func (m *orderedMachine) seedRootPrefixCandidates(
	seed func(int) bool,
	hasNext bool,
) bool {
	index := m.program.rootPrefix
	if index == nil || !hasNext || m.pos < m.base {
		return false
	}
	offset := m.pos - m.base
	if offset > uint64(len(m.buffer)) ||
		uint64(len(m.buffer))-offset < uint64(index.maxLen) {
		return false
	}
	m.rootStamp++
	if m.rootStamp == 0 {
		for i := range m.rootMarks {
			m.rootMarks[i] = 0
		}
		m.rootStamp = 1
	}
	for relative := 0; relative < index.maxLen; relative++ {
		value := m.buffer[int(offset)+relative]
		bucket := index.buckets[value]
		for at := bucket.start; at < bucket.end; at++ {
			entryIndex := index.lead[at]
			entry := index.entries[entryIndex]
			if uint32(relative) > entry.before ||
				m.rootMarks[entry.rank] == m.rootStamp {
				continue
			}
			prefix := index.pool[entry.offset : entry.offset+entry.length]
			if bytes.HasPrefix(m.buffer[int(offset)+relative:], prefix) {
				m.rootMarks[entry.rank] = m.rootStamp
			}
		}
	}
	m.rootCandidates = m.rootCandidates[:0]
	for _, entry := range index.entries {
		if m.rootMarks[entry.rank] == m.rootStamp {
			m.rootCandidates = append(m.rootCandidates, int(entry.rank))
		}
	}
	m.prefixSkipped += uint64(len(index.entries) - len(m.rootCandidates))
	unfilteredAt, matchedAt := 0, 0
	for unfilteredAt < len(index.unfiltered) ||
		matchedAt < len(m.rootCandidates) {
		rank := -1
		if matchedAt == len(m.rootCandidates) ||
			unfilteredAt < len(index.unfiltered) &&
				index.unfiltered[unfilteredAt] < m.rootCandidates[matchedAt] {
			rank = index.unfiltered[unfilteredAt]
			unfilteredAt++
		} else {
			rank = m.rootCandidates[matchedAt]
			matchedAt++
		}
		if !seed(rank) {
			return true
		}
	}
	return true
}
