package acregexp

import "sort"

// orderedCandidateIndex is an input-leading-byte root candidate index. It
// contains only roots covered by the proved first-set filters; roots without
// such a filter stay in unfiltered so their original priority order can be
// merged at scan time. The index is an optimization certificate, not a
// language decision.
type orderedCandidateIndex struct {
	byByte     [256][]int
	unfiltered []int
	active     int
	bytes      int64
	utf8       bool
}

func compileOrderedCandidateIndex(
	program *orderedProgram,
	options Options,
	db *Database,
) *orderedCandidateIndex {
	if program == nil || program.first == nil || program.mixed {
		return nil
	}
	index := &orderedCandidateIndex{utf8: program.utf8}
	for rank, rule := range program.startRules {
		if rule < 0 || rule >= len(program.first.rules) {
			return nil
		}
		filter := program.first.rules[rule]
		if filter == nil {
			index.unfiltered = append(index.unfiltered, rank)
			continue
		}
		index.active++
		for value := 0; value < 256; value++ {
			allowed := false
			if index.utf8 {
				lo, hi, valid := utf8LeadRange(byte(value))
				allowed = valid && filter.intersects(lo, hi)
			} else {
				allowed = filter.allows(rune(value))
			}
			if allowed {
				index.byByte[value] = append(index.byByte[value], rank)
			}
		}
	}
	if index.active == 0 {
		return nil
	}
	entries := int64(len(index.unfiltered))
	for value := range index.byByte {
		entries += int64(len(index.byByte[value]))
	}
	// Charge pointer slots and uint-sized root ranks conservatively for both
	// 32-bit and 64-bit Go targets.
	index.bytes = 256*24 + entries*8 + int64(len(index.unfiltered))*8
	budget := options.Limits.MaxACBytes
	if budget == 0 {
		budget = defaultMaxPrefixBytes
	}
	budget -= estimateACBytes(db.ac)
	for _, existing := range []*prefixIndex{program.prefix, program.gate} {
		if existing != nil {
			budget -= existing.bytes
		}
	}
	budget -= program.first.bytes
	if index.bytes > budget {
		return nil
	}
	return index
}

func (f *firstSetFilter) intersects(lo, hi rune) bool {
	if f == nil || lo > hi {
		return false
	}
	if lo < 0 {
		lo = 0
	}
	if lo <= 255 {
		end := hi
		if end > 255 {
			end = 255
		}
		for value := lo; value <= end; value++ {
			if f.mask[value/64]&(uint64(1)<<uint(value%64)) != 0 {
				return true
			}
		}
		if hi <= 255 {
			return false
		}
		lo = 256
	}
	at := sort.Search(len(f.ranges), func(index int) bool {
		return f.ranges[index].Hi >= lo
	})
	return at < len(f.ranges) && f.ranges[at].Lo <= hi
}

func utf8LeadRange(value byte) (lo, hi rune, ok bool) {
	switch {
	case value <= 0x7f:
		return rune(value), rune(value), true
	case value >= 0xc2 && value <= 0xdf:
		lo = rune(value&0x1f) << 6
		return lo, lo + 0x3f, true
	case value == 0xe0:
		return 0x800, 0xfff, true
	case value == 0xed:
		return 0xd000, 0xd7ff, true
	case value >= 0xe1 && value <= 0xef:
		lo = rune(value&0x0f) << 12
		return lo, lo + 0xfff, true
	case value == 0xf0:
		return 0x10000, 0x3ffff, true
	case value >= 0xf1 && value <= 0xf3:
		lo = 0x40000 + rune(value-0xf1)*0x40000
		return lo, lo + 0x3ffff, true
	case value == 0xf4:
		return 0x100000, 0x10ffff, true
	default:
		return 0, 0, false
	}
}

func (m *orderedMachine) seedCandidateRoots(
	add func(orderedThread) bool,
	source uint32,
	next rune,
	hasNext bool,
	prefix *prefixMachine,
) {
	index := m.program.candidates
	if index == nil {
		return
	}
	filtered := []int(nil)
	if hasNext {
		value, ok := m.candidateByte(next, hasNext)
		if ok {
			filtered = index.byByte[value]
		}
	}
	if !hasNext || len(filtered) == 0 && index.active != 0 {
		m.firstSkipped += uint64(index.active)
	} else if index.active >= len(filtered) {
		m.firstSkipped += uint64(index.active - len(filtered))
	}

	unfiltered, filteredAt := index.unfiltered, 0
	for unfilteredAt := 0; unfilteredAt < len(unfiltered) ||
		filteredAt < len(filtered); {
		rank := -1
		if filteredAt == len(filtered) ||
			unfilteredAt < len(unfiltered) && unfiltered[unfilteredAt] < filtered[filteredAt] {
			rank = unfiltered[unfilteredAt]
			unfilteredAt++
		} else {
			rank = filtered[filteredAt]
			filteredAt++
		}
		if prefix != nil && !prefix.allowsRootRank(rank, m.pos) {
			m.prefixSkipped++
			continue
		}
		if !add(m.rootThread(m.program.starts[rank], source)) {
			return
		}
	}
}

func (m *orderedMachine) candidateByte(next rune, hasNext bool) (byte, bool) {
	if !hasNext {
		return 0, false
	}
	if m.program.utf8 {
		if m.pos < m.base {
			return 0, false
		}
		offset := m.pos - m.base
		if offset >= uint64(len(m.buffer)) {
			return 0, false
		}
		return m.buffer[int(offset)], true
	}
	if next < 0 || next > 255 {
		return 0, false
	}
	return byte(next), true
}
