package acregexp

import (
	"sort"
	"unicode/utf8"
)

// GuardClauseProof certifies that every accepted consumed span completes at
// least one GuardAtoms member within MaxEnd bytes of the search origin.
// Atoms are GuardAtoms indexes, not separately necessary literals. MaxEnd is
// valid only for LiteralProven; attempts share the per-rule proof budget.
type GuardClauseProof struct {
	Atoms  []uint32
	Status LiteralProofStatus
	States int
	Work   int
	MaxEnd int
}

// RuleGateProof certifies that every consumed match span contains at least
// one GuardAtoms member, without claiming any finite distance from its origin.
// Work/States count only additional proof work; reused necessity/window
// evidence has zero additional cost. Atoms are alternatives, not individual
// necessities.
type RuleGateProof struct {
	Atoms  []uint32
	Status LiteralProofStatus
	States int
	Work   int
}

type clauseRuneNode struct {
	edge, fail int
	terminal   bool
}
type clauseRuneEdge struct {
	value    rune
	to, next int
}
type clauseRuneAC struct {
	nodes []clauseRuneNode
	edges []clauseRuneEdge
}

func (a *clauseRuneAC) child(state int, value rune, budget *literalProofBudget) (int, bool) {
	for edge := a.nodes[state].edge; edge != 0; edge = a.edges[edge].next {
		if !budget.take() {
			return 0, false
		}
		if a.edges[edge].value == value {
			return a.edges[edge].to, true
		}
	}
	return 0, true
}

func (a *clauseRuneAC) step(state int, value rune, budget *literalProofBudget) (int, bool) {
	for {
		if !budget.take() {
			return 0, false
		}
		next, complete := a.child(state, value, budget)
		if !complete || next != 0 || state == 0 {
			return next, complete
		}
		state = a.nodes[state].fail
	}
}

func proveGuardClause(states []nfaState, start int, atoms []uint32, literals []Literal, utf8Mode bool, budget *literalProofBudget, window int) GuardClauseProof {
	if window <= 0 {
		return GuardClauseProof{Atoms: atoms, Status: LiteralUnproven}
	}
	return proveGuardUnion(states, start, atoms, literals, utf8Mode, budget, window)
}

// A zero window asks only for necessity. It must never be published as a
// finite-window proof or used to remove origins near a literal hit.
func proveGuardUnion(states []nfaState, start int, atoms []uint32, literals []Literal, utf8Mode bool, budget *literalProofBudget, window int) GuardClauseProof {
	proof := GuardClauseProof{Atoms: atoms, Status: LiteralProofLimit}
	before := budget.left
	finish := func(status LiteralProofStatus) GuardClauseProof {
		proof.Status, proof.Work = status, before-budget.left
		return proof
	}
	if len(atoms) == 0 {
		return finish(LiteralUnproven)
	}
	if !budget.take() {
		return finish(LiteralProofLimit)
	}
	ac := clauseRuneAC{nodes: []clauseRuneNode{{}}, edges: []clauseRuneEdge{{}}}
	var alphabet []rune
	maxLength := 0
	for _, atom := range atoms {
		literal := literals[atom]
		if len(literal) == 0 || utf8Mode && !utf8.Valid(literal) || window > 0 && len(literal) > window {
			return finish(LiteralUnproven)
		}
		if len(literal) > budget.left {
			return finish(LiteralProofLimit)
		}
		if len(literal) > maxLength {
			maxLength = len(literal)
		}
		symbols := make([]rune, 0, len(literal))
		if utf8Mode {
			symbols = append(symbols, []rune(string(literal))...)
		} else {
			for _, value := range literal {
				symbols = append(symbols, rune(value))
			}
		}
		state := 0
		for _, value := range symbols {
			if !budget.take() {
				return finish(LiteralProofLimit)
			}
			alphabet = append(alphabet, value)
			next, complete := ac.child(state, value, budget)
			if !complete {
				return finish(LiteralProofLimit)
			}
			if next == 0 {
				next = len(ac.nodes)
				ac.nodes = append(ac.nodes, clauseRuneNode{})
				edge := len(ac.edges)
				ac.edges = append(ac.edges, clauseRuneEdge{value: value, to: next, next: ac.nodes[state].edge})
				ac.nodes[state].edge = edge
			}
			state = next
		}
		ac.nodes[state].terminal = true
	}
	sort.Slice(alphabet, func(i, j int) bool { return alphabet[i] < alphabet[j] })
	unique := alphabet[:0]
	for _, value := range alphabet {
		if !budget.take() {
			return finish(LiteralProofLimit)
		}
		if len(unique) == 0 || unique[len(unique)-1] != value {
			unique = append(unique, value)
		}
	}
	alphabet = unique
	var queue []int
	for edge := ac.nodes[0].edge; edge != 0; edge = ac.edges[edge].next {
		if !budget.take() {
			return finish(LiteralProofLimit)
		}
		queue = append(queue, ac.edges[edge].to)
	}
	for head := 0; head < len(queue); head++ {
		state := queue[head]
		for edge := ac.nodes[state].edge; edge != 0; edge = ac.edges[edge].next {
			if !budget.take() {
				return finish(LiteralProofLimit)
			}
			child := ac.edges[edge].to
			fail, complete := ac.step(ac.nodes[state].fail, ac.edges[edge].value, budget)
			if !complete {
				return finish(LiteralProofLimit)
			}
			ac.nodes[child].fail = fail
			ac.nodes[child].terminal = ac.nodes[child].terminal || ac.nodes[fail].terminal
			queue = append(queue, child)
		}
	}
	automaton := literalProofAutomaton{alphabet: alphabet}
	automaton.advance = func(state int, value rune) (int, bool, bool) {
		next, complete := ac.step(state, value, budget)
		return next, ac.nodes[next].terminal, complete
	}
	result, maxEnd := proveLiteralGraph(states, start, utf8Mode, budget, &automaton, window, maxLength)
	proof.States, proof.MaxEnd = result.States, maxEnd
	return finish(result.Status)
}
