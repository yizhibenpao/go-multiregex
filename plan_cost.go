package acregexp

import "math/bits"

// ActivationPlan selects one proved positional condition. Anchor remains the
// static hint; this plan is filled by CompileSet, not AnalyzeRule.
// SelectivityBits is a ranking proxy under independent uniform input bytes,
// NOT an observed hit rate or a semantic certificate.
type ActivationPlan struct {
	Kind            AnchorKind
	Clause          bool
	ProofIndex      int // WindowProofs or ClauseProofs index; -1 for PrefixProof.
	SelectivityBits int // floor(-log2(union bound)), conservatively rounded.
	Lookahead       int
	CandidateSpan   int // Largest number of candidate origins marked per hit.
	LiteralBytes    int // Sum before global trie deduplication.
	Members         int
}

func singletonActivation(kind AnchorKind, index, length, end int) ActivationPlan {
	span := end - length + 1
	return ActivationPlan{
		Kind: kind, ProofIndex: index, Lookahead: end, CandidateSpan: span,
		LiteralBytes: length, Members: 1,
		SelectivityBits: length*8 - bits.Len64(uint64(span-1)),
	}
}

func clauseActivation(index int, proof *GuardClauseProof, literals []Literal) ActivationPlan {
	p := ActivationPlan{Kind: AnchorFiniteWindow, Clause: true, ProofIndex: index,
		Lookahead: proof.MaxEnd, Members: len(proof.Atoms)}
	shortest := proof.MaxEnd
	var origins uint64
	for _, atom := range proof.Atoms {
		length := len(literals[atom])
		p.LiteralBytes += length
		if length < shortest {
			shortest = length
		}
		span := uint64(proof.MaxEnd - length + 1)
		if span > ^uint64(0)-origins {
			return ActivationPlan{} // No positive modeled bound representable.
		}
		origins += span
	}
	p.CandidateSpan = proof.MaxEnd - shortest + 1
	// Treat every member as if it had the shortest length. The union bound
	// is deliberately loose for variable-length clauses, never optimistic.
	p.SelectivityBits = shortest*8 - bits.Len64(origins-1)
	return p
}

func betterActivation(a, b ActivationPlan) bool {
	if a.Kind == AnchorNone || a.SelectivityBits <= 0 {
		return false
	}
	if b.Kind == AnchorNone || a.SelectivityBits != b.SelectivityBits {
		return b.Kind == AnchorNone || a.SelectivityBits > b.SelectivityBits
	}
	left := [...]int{a.CandidateSpan, a.Lookahead, a.LiteralBytes, a.Members}
	right := [...]int{b.CandidateSpan, b.Lookahead, b.LiteralBytes, b.Members}
	for i, value := range left {
		if value != right[i] {
			return value < right[i]
		}
	}
	return false // Stable: prefix, then proof order, when all estimates tie.
}

func selectActivation(a *RuleAnalysis, window int) ActivationPlan {
	var best ActivationPlan
	choose := func(p ActivationPlan) {
		if betterActivation(p, best) {
			best = p
		}
	}
	if a.PrefixProof.Status == LiteralProven && len(a.FixedPrefix) <= window {
		choose(singletonActivation(AnchorPrefix, -1, len(a.FixedPrefix), len(a.FixedPrefix)))
	}
	for i, proof := range a.WindowProofs {
		if proof.Status == LiteralProven && proof.MaxEnd <= window {
			choose(singletonActivation(AnchorFiniteWindow, i, len(proof.Literal), proof.MaxEnd))
		}
	}
	for i := range a.ClauseProofs {
		proof := &a.ClauseProofs[i]
		if proof.Status == LiteralProven && proof.MaxEnd <= window {
			choose(clauseActivation(i, proof, a.GuardAtoms))
		}
	}
	return best
}

// The existing gate and first-set attempts run first. Exploration may use
// only what remains of that same per-rule budget; it never erases earlier
// certificates or replaces their recorded work.
func proveActivationAlternatives(a *RuleAnalysis, index int, ordered *orderedProgram, limits Limits, budget *literalProofBudget) {
	spend := func(work int) bool {
		if !budget.spend(work) {
			return false
		}
		a.PlanWork += work
		return true
	}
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
	best := selectActivation(a, window)
	seen := make(map[string]bool)
	for _, proof := range a.WindowProofs {
		if !spend(len(proof.Literal) + 1) {
			return
		}
		seen[string(proof.Literal)] = true
	}
	for _, candidate := range a.LiteralProofs {
		if !spend(1) {
			return
		}
		if candidate.Status != LiteralProven {
			continue
		}
		length := len(candidate.Literal)
		if length > window || !betterActivation(singletonActivation(AnchorFiniteWindow, 0, length, length), best) {
			continue // Even a zero-gap proof cannot improve the selected cost.
		}
		if !spend(len(candidate.Literal)) {
			return
		}
		if seen[string(candidate.Literal)] || a.PrefixProof.Status == LiteralProven &&
			string(candidate.Literal) == string(a.FixedPrefix) {
			continue
		}
		proof := proveWindowLiteral(ordered.states, ordered.ruleStarts[index],
			candidate.Literal, ordered.ruleUTF8[index], budget, window)
		a.WindowProofs = append(a.WindowProofs, proof)
		if proof.Status == LiteralProven {
			choice := singletonActivation(AnchorFiniteWindow, len(a.WindowProofs)-1, length, proof.MaxEnd)
			if betterActivation(choice, best) {
				best = choice
			}
		}
	}
	if budget.left == 0 {
		return
	}
	if a.GuardCNFWork == 0 && !a.GuardCNFLimited {
		possible := best.Kind == AnchorNone
		for _, atom := range a.GuardAtoms {
			if !spend(1) {
				return
			}
			possible = possible || len(atom)*8 > best.SelectivityBits
		}
		if !possible {
			return
		}
		buildGuardCNF(a, limits, budget)
	}
	for _, clause := range a.GuardClauses {
		if !spend(1) {
			return
		}
		if len(clause) < 2 {
			continue
		}
		if !spend(len(clause)) {
			return
		}
		shortestEnd := 0
		for _, atom := range clause {
			if length := len(a.GuardAtoms[atom]); length > shortestEnd {
				shortestEnd = length
			}
		}
		if shortestEnd > window || !betterActivation(clauseActivation(0,
			&GuardClauseProof{Atoms: clause, MaxEnd: shortestEnd}, a.GuardAtoms), best) {
			continue
		}
		tried := false
		for _, proof := range a.ClauseProofs {
			if !spend(len(clause) + 1) {
				return
			}
			if len(clause) != len(proof.Atoms) {
				continue
			}
			equal := true
			for i, atom := range clause {
				equal = equal && atom == proof.Atoms[i]
			}
			tried = tried || equal
		}
		if !tried {
			proof := proveGuardClause(ordered.states, ordered.ruleStarts[index],
				clause, a.GuardAtoms, ordered.ruleUTF8[index], budget, window)
			a.ClauseProofs = append(a.ClauseProofs, proof)
			if proof.Status == LiteralProven {
				choice := clauseActivation(len(a.ClauseProofs)-1, &proof, a.GuardAtoms)
				if betterActivation(choice, best) {
					best = choice
				}
			}
		}
	}
}
