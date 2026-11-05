package acregexp

import (
	"unicode"
	"unicode/utf8"
)

// FirstSetProof certifies that the assertion-relaxed NFA cannot accept
// without consuming, and that every first consuming predicate is in FirstSet.
// Work shares the rule's MaxProofStates budget with the literal proofs.
type FirstSetProof struct {
	Status LiteralProofStatus
	States int
	Work   int
}

func sparseFirstSet(set CharSet, utf8Mode bool) bool {
	if set.Any {
		return false
	}
	limit := uint64(128)
	if utf8Mode {
		limit = (utf8.MaxRune + 1) / 2
	}
	var count uint64
	for _, interval := range set.Ranges {
		count += uint64(interval.Hi - interval.Lo + 1)
		if count > limit {
			return false
		}
	}
	return true
}

func proveFirstSet(states []nfaState, start int, set CharSet, utf8Mode bool, budget *literalProofBudget) FirstSetProof {
	proof := FirstSetProof{}
	before := budget.left
	finish := func(status LiteralProofStatus) FirstSetProof {
		proof.Status, proof.Work = status, before-budget.left
		return proof
	}
	seen := make(map[int]bool)
	var stack []int
	add := func(state int) bool {
		if state < 0 || seen[state] {
			return true
		}
		if !budget.take() {
			return false
		}
		seen[state] = true
		proof.States++
		stack = append(stack, state)
		return true
	}
	if !add(start) {
		return finish(LiteralProofLimit)
	}
	for len(stack) != 0 {
		at := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		state := &states[at]
		switch state.Kind {
		case stateMatch:
			return finish(LiteralUnproven)
		case stateEpsilon:
			if !add(state.Out1) || !add(state.Out2) {
				return finish(LiteralProofLimit)
			}
		case stateAssert:
			if !add(state.Out1) {
				return finish(LiteralProofLimit)
			}
		case stateChar:
			if status := firstPredicateSubset(state, set, utf8Mode, budget); status != LiteralProven {
				return finish(status)
			}
		}
	}
	return finish(LiteralProven)
}

func firstPredicateSubset(state *nfaState, set CharSet, utf8Mode bool, budget *literalProofBudget) LiteralProofStatus {
	maxRune := rune(255)
	if utf8Mode {
		maxRune = utf8.MaxRune
	}
	contains := func(value rune) (bool, bool) {
		if value > maxRune || value >= 0xd800 && value <= 0xdfff {
			return true, true
		}
		if !budget.spend(1 + len(set.Ranges)) {
			return false, false
		}
		return set.Contains(value), true
	}
	ranges := proofRuneRanges(state)
	for i := 0; i+1 < len(ranges); i += 2 {
		if !budget.take() {
			return LiteralProofLimit
		}
		lo, hi := ranges[i], ranges[i+1]
		if state.Fold {
			// Do not clip base runes to the byte domain: an out-of-domain
			// base (Kelvin sign, long s) may fold back into that domain.
			for value := lo; value <= hi; value++ {
				if !budget.take() {
					return LiteralProofLimit
				}
				for partner := value; ; {
					if !budget.take() {
						return LiteralProofLimit
					}
					ok, complete := contains(partner)
					if !complete {
						return LiteralProofLimit
					}
					if !ok {
						return LiteralUnproven
					}
					partner = unicode.SimpleFold(partner)
					if partner == value {
						break
					}
				}
			}
			continue
		}
		for _, domain := range [][2]rune{{0, 0xd7ff}, {0xe000, maxRune}} {
			left, right := lo, hi
			if left < domain[0] {
				left = domain[0]
			}
			if right > domain[1] {
				right = domain[1]
			}
			if right > maxRune {
				right = maxRune
			}
			if left > right {
				continue
			}
			if set.Any {
				continue
			}
			for _, interval := range set.Ranges {
				if !budget.take() {
					return LiteralProofLimit
				}
				if interval.Hi < left {
					continue
				}
				if interval.Lo > left {
					return LiteralUnproven
				}
				left = interval.Hi + 1
				if left > right {
					break
				}
			}
			if left <= right {
				return LiteralUnproven
			}
		}
	}
	return LiteralProven
}
