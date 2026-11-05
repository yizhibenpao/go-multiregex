package acregexp

import (
	"bytes"
	"context"
	"sort"
	"unicode"
	"unicode/utf8"
)

const defaultMaxProofStates = 65_536

// LiteralProofStatus describes a conservative compile-time necessity check.
type LiteralProofStatus uint8

const (
	LiteralUnchecked LiteralProofStatus = iota
	LiteralProven
	// LiteralUnproven means the candidate is ineligible (empty or invalid
	// UTF-8), or an accepting path avoids it in the assertion-relaxed NFA.
	// Such a path need not be a realizable input witness.
	LiteralUnproven
	LiteralProofLimit
)

// LiteralProof checks whether every consumed rule span contains Literal.
// States counts distinct product states; Work also charges KMP construction,
// character classification and transitions. The per-rule budget is shared
// across candidates, so proofs cannot hide unbounded work behind a small graph.
type LiteralProof struct {
	Literal Literal
	Status  LiteralProofStatus
	States  int
	Work    int
}

// LiteralWindowProof certifies that every accepted consumed span completes
// its first Literal occurrence within MaxEnd bytes of the search origin.
// MaxEnd is valid only when Status is LiteralProven. Unproven can also mean
// a consuming cycle or an overestimate exceeds the requested window.
type LiteralWindowProof struct {
	LiteralProof
	MaxEnd int
}

type literalProofBudget struct {
	left     int
	ctx      context.Context
	canceled bool
}

func (b *literalProofBudget) take() bool {
	return b.spend(1)
}

func (b *literalProofBudget) contextOK() bool {
	if b == nil {
		return false
	}
	if b.ctx != nil {
		if err := b.ctx.Err(); err != nil {
			b.canceled = true
			return false
		}
	}
	return true
}

func (b *literalProofBudget) spend(work int) bool {
	if !b.contextOK() {
		return false
	}
	if work > b.left {
		return false
	}
	b.left -= work
	return true
}

func proveAnalysisLiterals(ctx context.Context, a *RuleAnalysis, index int, ordered *orderedProgram, db *Database, limits Limits) error {
	limit := limits.MaxProofStates
	if limit == 0 {
		limit = defaultMaxProofStates
	}
	budget := literalProofBudget{left: limit, ctx: ctx}
	for i := range a.LiteralProofs {
		if !budget.contextOK() {
			return checkCompileContext(ctx)
		}
		candidate := a.LiteralProofs[i].Literal
		if ordered == nil {
			// A fast literal is a singleton language. This is the equivalent
			// chain-NFA check without allocating a second literal automaton.
			work := len(db.patterns[index].Literal) + 1
			proof := LiteralProof{Literal: candidate, Status: LiteralProofLimit}
			if budget.spend(work) {
				proof.Work = work
				proof.Status = LiteralUnproven
				if bytes.Contains(db.patterns[index].Literal, candidate) {
					proof.Status = LiteralProven
				}
			}
			a.LiteralProofs[i] = proof
		} else {
			a.LiteralProofs[i] = proveRequiredLiteral(ordered.states, ordered.ruleStarts[index],
				candidate, ordered.ruleUTF8[index], &budget)
		}
	}
	if !budget.contextOK() {
		return checkCompileContext(ctx)
	}
	if len(a.FixedPrefix) != 0 {
		if ordered == nil {
			a.PrefixProof = LiteralProof{Literal: a.FixedPrefix, Status: LiteralProofLimit}
			work := len(db.patterns[index].Literal) + 1
			if budget.spend(work) {
				a.PrefixProof.Work = work
				a.PrefixProof.Status = LiteralUnproven
				if bytes.HasPrefix(db.patterns[index].Literal, a.FixedPrefix) {
					a.PrefixProof.Status = LiteralProven
				}
			}
		} else {
			a.PrefixProof = proveLiteral(ordered.states, ordered.ruleStarts[index],
				a.FixedPrefix, ordered.ruleUTF8[index], &budget, true)
		}
	}
	if !budget.contextOK() {
		return checkCompileContext(ctx)
	}
	if ordered != nil && a.PrefixProof.Status != LiteralProven {
		window := limits.MaxActivationWindow
		if window == 0 {
			window = defaultMaxPrefixWindow
		}
		buffer := limits.MaxBufferedBytes
		if buffer == 0 {
			buffer = defaultMaxBufferedBytes
		}
		if window > buffer {
			window = buffer
		}
		windowProven := false
		for _, candidate := range a.LiteralProofs {
			if !budget.contextOK() {
				return checkCompileContext(ctx)
			}
			if candidate.Status != LiteralProven {
				continue
			}
			proof := proveWindowLiteral(ordered.states, ordered.ruleStarts[index],
				candidate.Literal, ordered.ruleUTF8[index], &budget, window)
			a.WindowProofs = append(a.WindowProofs, proof)
			if proof.Status == LiteralProven {
				windowProven = true
				break
			}
			if budget.left == 0 {
				break
			}
		}
		if !budget.contextOK() {
			return checkCompileContext(ctx)
		}
		if !windowProven {
			buildGuardCNF(a, limits, &budget)
			for _, clause := range a.GuardClauses {
				if !budget.contextOK() {
					return checkCompileContext(ctx)
				}
				// Singleton candidates already had a bounded attempt above.
				if len(clause) < 2 {
					continue
				}
				proof := proveGuardClause(ordered.states, ordered.ruleStarts[index],
					clause, a.GuardAtoms, ordered.ruleUTF8[index], &budget, window)
				a.ClauseProofs = append(a.ClauseProofs, proof)
				if proof.Status == LiteralProven || budget.left == 0 {
					break
				}
			}
		}
	}
	if !budget.contextOK() {
		return checkCompileContext(ctx)
	}
	if ordered != nil {
		proveAnalysisGate(a, index, ordered, &budget)
		if !budget.contextOK() {
			return checkCompileContext(ctx)
		}
		if !a.Nullable && sparseFirstSet(a.FirstSet, ordered.ruleUTF8[index]) {
			a.FirstSetProof = proveFirstSet(ordered.states, ordered.ruleStarts[index],
				a.FirstSet, ordered.ruleUTF8[index], &budget)
		}
		if !budget.contextOK() {
			return checkCompileContext(ctx)
		}
		proveActivationAlternatives(a, index, ordered, limits, &budget)
	}
	if !budget.contextOK() {
		return checkCompileContext(ctx)
	}
	return nil
}

func proveAnalysisGate(a *RuleAnalysis, index int, ordered *orderedProgram, budget *literalProofBudget) {
	if budget == nil || !budget.contextOK() {
		return
	}
	if a.MaxLen != MaxInf {
		return
	}
	// Prefer a certified suffix: unlike a prefix it can reject a.*b when
	// b is absent from the whole input. This is not a distance certificate.
	selectLiteral := func(literal Literal) bool {
		for atom, value := range a.GuardAtoms {
			if bytes.Equal(literal, value) {
				a.GateProof = RuleGateProof{Atoms: []uint32{uint32(atom)}, Status: LiteralProven}
				return true
			}
		}
		return false
	}
	for _, proof := range a.LiteralProofs {
		if !budget.contextOK() {
			return
		}
		if proof.Status == LiteralProven && bytes.Equal(proof.Literal, a.FixedSuffix) && selectLiteral(proof.Literal) {
			return
		}
	}
	for _, proof := range a.LiteralProofs {
		if !budget.contextOK() {
			return
		}
		if proof.Status == LiteralProven && selectLiteral(proof.Literal) {
			return
		}
	}
	if a.PrefixProof.Status == LiteralProven && selectLiteral(a.PrefixProof.Literal) {
		return
	}
	for _, proof := range a.ClauseProofs {
		if !budget.contextOK() {
			return
		}
		if proof.Status == LiteralProven {
			a.GateProof = RuleGateProof{Atoms: proof.Atoms, Status: LiteralProven}
			return
		}
	}
	for _, atoms := range a.GuardClauses {
		if !budget.contextOK() {
			return
		}
		if len(atoms) < 2 {
			continue
		}
		proof := proveGuardUnion(ordered.states, ordered.ruleStarts[index], atoms,
			a.GuardAtoms, ordered.ruleUTF8[index], budget, 0)
		a.GateProof = RuleGateProof{Atoms: proof.Atoms, Status: proof.Status, States: a.GateProof.States + proof.States, Work: a.GateProof.Work + proof.Work}
		if proof.Status == LiteralProven || budget.left == 0 {
			return
		}
	}
}

type literalProductState struct{ state, matched int }
type literalProductItem struct {
	literalProductState
	distance, parent int
}

// Both KMP and the clause AC partition predicates by these literal symbols.
// advance returns the next state, whether any literal completed, and whether
// the charged transition finished within the shared budget.
type literalProofAutomaton struct {
	alphabet []rune
	other    int
	advance  func(int, rune) (int, bool, bool)
}

// Search only paths which have NOT completed the KMP pattern. Reaching Match
// disproves necessity in this over-approximation; exhausting reachability
// proves it. Assertions (including \K) are epsilon edges: ignoring context and
// path priority can only add witnesses, never create an unsound proof.
func proveRequiredLiteral(states []nfaState, start int, candidate Literal, utf8Mode bool, budget *literalProofBudget) LiteralProof {
	return proveLiteral(states, start, candidate, utf8Mode, budget, false)
}

// Prefix mode remembers a mismatch with -1 instead of restarting KMP. Once
// the entire prefix succeeds the path is safe and excluded from the search.
func proveLiteral(states []nfaState, start int, candidate Literal, utf8Mode bool, budget *literalProofBudget, prefix bool) LiteralProof {
	proof, _ := proveLiteralDistance(states, start, candidate, utf8Mode, budget, prefix, 0)
	return proof
}

func proveWindowLiteral(states []nfaState, start int, candidate Literal, utf8Mode bool, budget *literalProofBudget, window int) LiteralWindowProof {
	if window <= 0 {
		return LiteralWindowProof{LiteralProof: LiteralProof{Literal: candidate, Status: LiteralUnproven}}
	}
	proof, maxEnd := proveLiteralDistance(states, start, candidate, utf8Mode, budget, false, window)
	return LiteralWindowProof{LiteralProof: proof, MaxEnd: maxEnd}
}

// For bounded-distance checks, retain the longest candidate-avoiding path
// to each product state. Improving an ancestor creates a consuming cycle;
// reject that conservative window rather than unfolding the cycle to its
// byte limit. Parent walks and repeated relaxations share the proof budget.
func proveLiteralDistance(states []nfaState, start int, candidate Literal, utf8Mode bool, budget *literalProofBudget, prefix bool, window int) (LiteralProof, int) {
	proof := LiteralProof{Literal: candidate, Status: LiteralProofLimit}
	before := budget.left
	maxEnd := len(candidate)
	finish := func(status LiteralProofStatus) (LiteralProof, int) {
		proof.Status, proof.Work = status, before-budget.left
		if window == 0 || status != LiteralProven {
			return proof, 0
		}
		return proof, maxEnd
	}
	if len(candidate) == 0 || utf8Mode && !utf8.Valid(candidate) {
		return finish(LiteralUnproven)
	}
	if window > 0 && len(candidate) > window {
		return finish(LiteralUnproven)
	}
	if len(candidate) > budget.left {
		return finish(LiteralProofLimit)
	}
	pattern := make([]rune, 0, len(candidate))
	if utf8Mode {
		pattern = append(pattern, []rune(string(candidate))...)
	} else {
		for _, value := range candidate {
			pattern = append(pattern, rune(value))
		}
	}
	failure := make([]int, len(pattern))
	for i, q := 1, 0; i < len(pattern); i++ {
		if !budget.take() {
			return finish(LiteralProofLimit)
		}
		for q > 0 && pattern[q] != pattern[i] {
			if !budget.take() {
				return finish(LiteralProofLimit)
			}
			q = failure[q-1]
		}
		if pattern[q] == pattern[i] {
			q++
		}
		failure[i] = q
	}
	alphabet := append([]rune(nil), pattern...)
	sort.Slice(alphabet, func(i, j int) bool { return alphabet[i] < alphabet[j] })
	unique := alphabet[:0]
	for _, value := range alphabet {
		if !budget.take() {
			return finish(LiteralProofLimit)
		}
		if len(unique) == 0 || value != unique[len(unique)-1] {
			unique = append(unique, value)
		}
	}
	alphabet = unique
	automaton := literalProofAutomaton{alphabet: alphabet}
	if prefix {
		automaton.other = -1
	}
	automaton.advance = func(q int, value rune) (int, bool, bool) {
		if prefix {
			if q >= 0 && pattern[q] == value {
				q++
			} else {
				q = -1
			}
		} else {
			for q > 0 && pattern[q] != value {
				if !budget.take() {
					return 0, false, false
				}
				q = failure[q-1]
			}
			if pattern[q] == value {
				q++
			}
		}
		return q, q == len(pattern), true
	}
	result, end := proveLiteralGraph(states, start, utf8Mode, budget, &automaton, window, maxEnd)
	result.Literal, result.Work = candidate, before-budget.left
	return result, end
}

func proveLiteralGraph(states []nfaState, start int, utf8Mode bool, budget *literalProofBudget, automaton *literalProofAutomaton, window, maxEnd int) (LiteralProof, int) {
	proof := LiteralProof{Status: LiteralProofLimit}
	before := budget.left
	finish := func(status LiteralProofStatus) (LiteralProof, int) {
		proof.Status, proof.Work = status, before-budget.left
		if window == 0 || status != LiteralProven {
			return proof, 0
		}
		return proof, maxEnd
	}
	seen := make(map[literalProductState]int)
	var items []literalProductItem
	var queue []int
	unbounded := false
	add := func(state, matched, distance, parent int) bool {
		if state < 0 {
			return true
		}
		key := literalProductState{state, matched}
		index := seen[key] - 1
		if index >= 0 {
			if window == 0 || items[index].distance >= distance {
				return true
			}
			for at := parent; at >= 0; at = items[at].parent {
				if !budget.take() {
					return false
				}
				if at == index {
					unbounded = true
					return false
				}
			}
		}
		if !budget.take() {
			return false
		}
		if index < 0 {
			index = len(items)
			seen[key] = index + 1
			items = append(items, literalProductItem{literalProductState: key})
			proof.States++
		}
		items[index].distance, items[index].parent = distance, parent
		queue = append(queue, index)
		return true
	}
	addFailure := func() (LiteralProof, int) {
		if unbounded {
			return finish(LiteralUnproven)
		}
		return finish(LiteralProofLimit)
	}
	if !add(start, 0, 0, -1) {
		return finish(LiteralProofLimit)
	}
	for head := 0; head < len(queue); head++ {
		index := queue[head]
		item := items[index]
		state := &states[item.state]
		switch state.Kind {
		case stateMatch:
			return finish(LiteralUnproven)
		case stateEpsilon:
			if !add(state.Out1, item.matched, item.distance, index) || !add(state.Out2, item.matched, item.distance, index) {
				return addFailure()
			}
		case stateAssert:
			if !add(state.Out1, item.matched, item.distance, index) {
				return addFailure()
			}
		case stateChar:
			for _, value := range automaton.alphabet {
				// matchesRune may walk every range for each fold partner.
				// Charge that conservative cost before invoking it.
				cost := 1 + len(state.Ranges)/2
				if !budget.spend(cost) {
					return finish(LiteralProofLimit)
				}
				if state.Fold {
					for partner := unicode.SimpleFold(value); partner != value; partner = unicode.SimpleFold(partner) {
						if !budget.spend(cost) {
							return finish(LiteralProofLimit)
						}
					}
				}
				if !matchesRune(state, value) {
					continue
				}
				distance := item.distance
				if window > 0 {
					width := 1
					if utf8Mode {
						width = utf8.RuneLen(value)
					}
					if width > window-distance {
						return finish(LiteralUnproven)
					}
					distance += width
				}
				q, completed, complete := automaton.advance(item.matched, value)
				if !complete {
					return finish(LiteralProofLimit)
				}
				if completed {
					if distance > maxEnd {
						maxEnd = distance
					}
				} else if !add(state.Out1, q, distance, index) {
					return addFailure()
				}
			}
			other, complete := proofHasOther(state, automaton.alphabet, utf8Mode, budget)
			if !complete {
				return finish(LiteralProofLimit)
			}
			if other {
				distance := item.distance
				if window > 0 {
					width := 1
					if utf8Mode {
						// Other scalar symbols may use up to four bytes.
						width = utf8.UTFMax
					}
					if width > window-distance {
						return finish(LiteralUnproven)
					}
					distance += width
				}
				if !add(state.Out1, automaton.other, distance, index) {
					return addFailure()
				}
			}
		}
	}
	return finish(LiteralProven)
}

// KMP and clause AC map every symbol absent from their alphabet to root. Determine
// whether the consuming predicate admits at least one such symbol, without
// enumerating the Unicode domain or treating UTF-8 continuation bytes as runes.
func proofHasOther(state *nfaState, alphabet []rune, utf8Mode bool, budget *literalProofBudget) (bool, bool) {
	ranges := proofRuneRanges(state)
	fold := state.Fold
	maxRune := rune(255)
	if utf8Mode {
		maxRune = utf8.MaxRune
	}
	for i := 0; i+1 < len(ranges); i += 2 {
		if !budget.take() {
			return false, false
		}
		lo, hi := ranges[i], ranges[i+1]
		if lo < 0 {
			lo = 0
		}
		if hi > maxRune {
			hi = maxRune
		}
		for _, domain := range [][2]rune{{0, 0xd7ff}, {0xe000, utf8.MaxRune}} {
			left, right := lo, hi
			if left < domain[0] {
				left = domain[0]
			}
			if right > domain[1] {
				right = domain[1]
			}
			if left > right {
				continue
			}
			if !budget.take() {
				return false, false
			}
			at := sort.Search(len(alphabet), func(j int) bool { return alphabet[j] >= left })
			// If all base runes are present, inspect their fold partners too.
			for r := left; r <= right; r++ {
				if !budget.take() {
					return false, false
				}
				if at >= len(alphabet) || alphabet[at] != r {
					return true, true
				}
				at++
				if fold {
					for partner := unicode.SimpleFold(r); partner != r; partner = unicode.SimpleFold(partner) {
						if !budget.take() {
							return false, false
						}
						if partner <= maxRune {
							index := sort.Search(len(alphabet), func(j int) bool { return alphabet[j] >= partner })
							if index == len(alphabet) || alphabet[index] != partner {
								return true, true
							}
						}
					}
				}
			}
		}
	}
	// In byte mode a fold partner may lie inside the byte domain even when
	// its base rune does not (e.g. Kelvin sign -> K). Conservatively retain
	// the other-symbol edge for these rare predicates.
	if fold && !utf8Mode {
		for i := 0; i+1 < len(ranges); i += 2 {
			if !budget.take() {
				return false, false
			}
			if ranges[i] < 0 || ranges[i+1] > 255 {
				return true, true
			}
		}
	}
	return false, true
}

// The literal and first-character proofs must interpret NFA predicates alike.
func proofRuneRanges(state *nfaState) []rune {
	if state.Special >= specialGraphemePropertyBase &&
		state.Special <= specialGraphemePropertyBase+prExtendedPictographic {
		return []rune{0, utf8.MaxRune}
	}
	switch state.Special {
	case specialHorizontal:
		return horizontalRuneRanges()
	case specialNotHorizontal:
		return complementRuneRanges(horizontalRuneRanges(), utf8.MaxRune)
	case specialVertical:
		return verticalRuneRanges()
	case specialNotVertical:
		return complementRuneRanges(verticalRuneRanges(), utf8.MaxRune)
	case specialAnyByte:
		return []rune{0, 255}
	default:
		switch {
		case state.Any:
			return []rune{0, utf8.MaxRune}
		case state.AnyNoNL:
			return []rune{0, '\n' - 1, '\n' + 1, utf8.MaxRune}
		case len(state.Ranges) != 0:
			return state.Ranges
		default:
			return []rune{state.Rune, state.Rune}
		}
	}
}
