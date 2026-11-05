package acregexp

import (
	"encoding/binary"
	"sort"
)

type firstSetFilter struct {
	mask   [4]uint64
	ranges []RuneRange
}

type firstSetIndex struct {
	rules []*firstSetFilter
	bytes int64
}

func compileFirstSetIndex(analyses []RuleAnalysis, options Options, db *Database, program *orderedProgram) *firstSetIndex {
	count := 0
	for i := range analyses {
		a := &analyses[i]
		switch {
		case options.DisablePrefilter:
			a.FirstSetReason = "disabled by option"
		case a.Nullable:
			a.FirstSetReason = "nullable rule retains every root"
		case !sparseFirstSet(a.FirstSet, program.ruleUTF8[i]):
			a.FirstSetReason = "first-character set exceeds half the symbol domain"
		case a.FirstSetProof.Status != LiteralProven:
			a.FirstSetReason = "first-character coverage not proved within shared budget"
		case a.PrefixActive || a.WindowActive || a.ClauseActive:
			a.FirstSetReason = "proved positional literal selected"
		default:
			a.FirstSetActive = true
			a.FirstSetReason = "proved first-character exclusion"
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
	for _, index := range []*prefixIndex{program.prefix, program.gate} {
		if index != nil {
			budget -= index.bytes
		}
	}
	// The immutable range slices share private analysis storage. Equivalent
	// first sets also share one immutable filter; charge the rule pointer table
	// and one mask/header allowance per distinct filter.
	filters := make(map[string]*firstSetFilter, count)
	for i, a := range analyses {
		if !a.FirstSetActive {
			continue
		}
		key := firstSetFilterKey(a.FirstSet)
		filter := filters[key]
		if filter == nil {
			filter = &firstSetFilter{ranges: a.FirstSet.Ranges}
			for _, interval := range filter.ranges {
				if interval.Lo > 255 {
					break
				}
				hi := interval.Hi
				if hi > 255 {
					hi = 255
				}
				for value := interval.Lo; value <= hi; value++ {
					filter.mask[value/64] |= uint64(1) << uint(value%64)
				}
			}
			filters[key] = filter
		}
		analyses[i].FirstSetActive = true
	}
	cost := int64(64) + int64(len(analyses))*8 + int64(len(filters))*64
	if cost > budget {
		for i := range analyses {
			if analyses[i].FirstSetActive {
				analyses[i].FirstSetActive = false
				analyses[i].FirstSetReason = "first-character index exceeds remaining AC budget"
			}
		}
		return nil
	}
	index := &firstSetIndex{rules: make([]*firstSetFilter, len(analyses)), bytes: cost}
	for i, a := range analyses {
		if !a.FirstSetActive {
			continue
		}
		index.rules[i] = filters[firstSetFilterKey(a.FirstSet)]
	}
	return index
}

func firstSetFilterKey(set CharSet) string {
	if set.Any {
		return "\x01"
	}
	key := make([]byte, 1+len(set.Ranges)*8)
	for i, interval := range set.Ranges {
		binary.LittleEndian.PutUint32(key[1+i*8:], uint32(interval.Lo))
		binary.LittleEndian.PutUint32(key[1+i*8+4:], uint32(interval.Hi))
	}
	return string(key)
}

func (f *firstSetFilter) allows(value rune) bool {
	if uint32(value) <= 255 {
		return f.mask[value/64]&(uint64(1)<<uint(value%64)) != 0
	}
	at := sort.Search(len(f.ranges), func(i int) bool { return f.ranges[i].Hi >= value })
	return at < len(f.ranges) && f.ranges[at].Lo <= value
}
