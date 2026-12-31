package acregexp

import (
	"bytes"
	"slices"
)

type blockRuleSegment struct {
	first, end, start, pattern int
}

// This is deliberately stricter than language equivalence. Accepts delimit
// complete, disjoint compiler-style segments; both raw edges must stay local.
// Only a validated accept's owner and the expression ID may be normalized.
// A limit or ambiguous layout discards the entire optional sharing index.
func buildBlockStartRepresentatives(db *Database, work *literalProofBudget) map[int]int {
	if db == nil || !work.spend(len(db.states)+len(db.patterns)) ||
		!computeBlockGateDatabaseEligible(db) || db.trackAllStarts || db.reportAllStarts {
		return nil
	}
	buckets := make(map[uint64][]blockRuleSegment)
	var representatives map[int]int
	first, ordinal := 0, 0
	for pattern, meta := range db.patterns {
		if !work.take() {
			return nil
		}
		if meta.Fast || meta.Combination {
			continue
		}
		if ordinal >= len(db.byteStarts) || meta.Accept < first || meta.Accept >= len(db.states) {
			return nil
		}
		segment := blockRuleSegment{first, meta.Accept + 1, db.byteStarts[ordinal], pattern}
		ordinal++
		if segment.start < segment.first || segment.start >= segment.end {
			return nil
		}
		// A fingerprint only selects a bucket. Full comparison below is the
		// proof, including fields that do not affect a state's current kind.
		hash := uint64(14695981039346656037)
		add := func(value int) { hash = (hash ^ uint64(value)) * 1099511628211 }
		add(segment.end - segment.first)
		add(segment.start - segment.first)
		add(int(meta.Flags))
		for index := segment.first; index < segment.end; index++ {
			state := &db.states[index]
			if !work.spend(16 + len(state.Ranges)) {
				return nil
			}
			if state.Kind > stateMatch || len(state.Ranges)%2 != 0 {
				return nil
			}
			for _, edge := range [2]int{state.Out1, state.Out2} {
				if edge != -1 && (edge < segment.first || edge >= segment.end) {
					return nil
				}
			}
			if state.Kind == stateMatch {
				if index != meta.Accept || state.Pattern != pattern || state.Out1 != -1 || state.Out2 != -1 {
					return nil
				}
			} else if index == meta.Accept {
				return nil
			}
			if (state.Kind == stateChar || state.Kind == stateAssert) && state.Out1 == -1 ||
				state.Kind == stateEpsilon && state.Out1 == -1 && state.Out2 == -1 {
				return nil
			}
			key := blockLocalState(state, segment.first)
			add(int(key.kind))
			add(key.one)
			add(key.two)
			add(int(key.char))
			add(int(key.special))
			add(int(key.assert))
			add(key.pattern)
			add(int(key.predicates))
			add(len(state.Ranges))
			for _, value := range state.Ranges {
				add(int(value))
			}
		}
		first = segment.end
		if !blockShareablePattern(meta) {
			continue
		}
		found := false
		for _, prior := range buckets[hash] {
			equal, complete := equalBlockRuleSegments(db, prior, segment, work)
			if !complete {
				return nil
			}
			if equal {
				if representatives == nil {
					representatives = make(map[int]int)
				}
				representatives[segment.start] = prior.start
				found = true
				break
			}
		}
		if !found {
			buckets[hash] = append(buckets[hash], segment)
		}
	}
	if ordinal != len(db.byteStarts) || first != len(db.states) {
		return nil
	}
	return representatives
}

func blockShareablePattern(meta patternMeta) bool {
	const supported = FlagCaseless | FlagDotAll | FlagMultiline | FlagAllowEmpty | FlagSOMLeftmost | FlagLiteral
	return !meta.Fast && !meta.Combination && !meta.Quiet && !meta.Single &&
		meta.Flags & ^supported == 0 && meta.Ext == (ExpressionExtensions{}) &&
		len(meta.Literal) == 0 && meta.CombinationIndex == -1 && meta.combinationExpr == ""
}

type blockLocalStateKey struct {
	kind          uint8
	one, two      int
	char, special rune
	assert        uint8
	pattern       int
	predicates    uint8
}

func blockLocalState(state *nfaState, first int) blockLocalStateKey {
	key := blockLocalStateKey{
		kind: state.Kind, one: state.Out1, two: state.Out2,
		char: state.Rune, special: state.Special, assert: state.Assert,
		pattern: state.Pattern,
	}
	if key.one >= 0 {
		key.one -= first
	}
	if key.two >= 0 {
		key.two -= first
	}
	if state.Kind == stateMatch {
		key.pattern = 0 // Ownership was validated against this segment's rule.
	}
	if state.Any {
		key.predicates |= 1
	}
	if state.AnyNoNL {
		key.predicates |= 2
	}
	if state.Fold {
		key.predicates |= 4
	}
	return key
}

func equalBlockRuleSegments(db *Database, a, b blockRuleSegment, work *literalProofBudget) (bool, bool) {
	if !work.take() {
		return false, false
	}
	x, y := &db.patterns[a.pattern], &db.patterns[b.pattern]
	if a.end-a.first != b.end-b.first || a.start-a.first != b.start-b.first ||
		x.Flags != y.Flags || x.Ext != y.Ext || x.Fast != y.Fast ||
		x.Quiet != y.Quiet || x.Single != y.Single || x.Combination != y.Combination ||
		x.CombinationIndex != y.CombinationIndex || x.combinationExpr != y.combinationExpr ||
		!bytes.Equal(x.Literal, y.Literal) {
		return false, true
	}
	for offset := 0; offset < a.end-a.first; offset++ {
		x, y := &db.states[a.first+offset], &db.states[b.first+offset]
		if !work.spend(16 + len(x.Ranges) + len(y.Ranges)) {
			return false, false
		}
		if blockLocalState(x, a.first) != blockLocalState(y, b.first) || !slices.Equal(x.Ranges, y.Ranges) {
			return false, true
		}
	}
	return true, true
}
