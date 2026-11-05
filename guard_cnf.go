package acregexp

const (
	defaultMaxGuardClauses      = 32
	defaultMaxLiteralsPerClause = 16
)

type guardCNFBuilder struct {
	budget           *literalProofBudget
	clauses, members int
	limited          bool
}

// Dropping a whole conjunct weakens the guard. Dropping a member of a
// disjunction would strengthen it and is forbidden. All forms are immutable;
// AND may share member slices, while Explain copies the retained root.
func buildGuardCNF(a *RuleAnalysis, limits Limits, budget *literalProofBudget) {
	before := budget.left
	defer func() { a.GuardCNFWork = before - budget.left }()
	b := guardCNFBuilder{budget: budget, clauses: limits.MaxGuardClauses, members: limits.MaxLiteralsPerClause}
	if b.clauses == 0 {
		b.clauses = defaultMaxGuardClauses
	}
	if b.members == 0 {
		b.members = defaultMaxLiteralsPerClause
	}
	// The DAG is built in child-before-parent order. Charge at least one
	// visit per node before allocating its temporary form table.
	if uint64(a.GuardRoot)+1 > uint64(budget.left) {
		a.GuardCNFLimited = true
		return
	}
	forms := make([][][]uint32, int(a.GuardRoot)+1)
	for index := range forms {
		if !budget.take() {
			a.GuardCNFLimited = true
			return
		}
		node := a.GuardNodes[index]
		switch node.Op {
		case GuardAtom:
			if !budget.take() {
				a.GuardCNFLimited = true
				return
			}
			forms[index] = [][]uint32{{node.Atom}}
		case GuardAnd, GuardOr:
			left, right := forms[node.Left], forms[node.Right]
			var out [][]uint32
			complete := true
			if node.Op == GuardAnd {
				for _, side := range [][][]uint32{left, right} {
					for _, clause := range side {
						if len(out) == b.clauses {
							b.limited = true
							break
						}
						out, complete = b.add(out, clause)
						if !complete {
							break
						}
					}
					if !complete {
						break
					}
				}
			} else if len(left) != 0 && len(right) != 0 {
			pairs:
				for _, l := range left {
					for _, r := range right {
						if len(out) == b.clauses {
							b.limited = true
							break pairs
						}
						var clause []uint32
						clause, complete = b.union(l, r)
						if !complete {
							break pairs
						}
						if clause != nil {
							out, complete = b.add(out, clause)
							if !complete {
								break pairs
							}
						}
					}
				}
			}
			if !complete {
				a.GuardCNFLimited = true
				return
			}
			forms[index] = out
		}
	}
	a.GuardClauses = forms[a.GuardRoot]
	a.GuardCNFLimited = b.limited
}

func (b *guardCNFBuilder) add(out [][]uint32, clause []uint32) ([][]uint32, bool) {
	for _, existing := range out {
		if !b.budget.take() {
			return nil, false
		}
		if len(existing) != len(clause) {
			continue
		}
		equal := true
		for i, atom := range existing {
			if !b.budget.take() {
				return nil, false
			}
			if atom != clause[i] {
				equal = false
				break
			}
		}
		if equal {
			return out, true
		}
	}
	if !b.budget.take() {
		return nil, false
	}
	return append(out, clause), true
}

func (b *guardCNFBuilder) union(left, right []uint32) ([]uint32, bool) {
	var out []uint32
	for i, j := 0, 0; i < len(left) || j < len(right); {
		if !b.budget.take() {
			return nil, false
		}
		var atom uint32
		if j == len(right) || i < len(left) && left[i] < right[j] {
			atom = left[i]
			i++
		} else if i == len(left) || right[j] < left[i] {
			atom = right[j]
			j++
		} else {
			atom = left[i]
			i++
			j++
		}
		if len(out) == b.members {
			// Discard this entire conjunct, never just its excess disjuncts.
			b.limited = true
			return nil, true
		}
		out = append(out, atom)
	}
	return out, true
}
