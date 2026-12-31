package acregexp

import "slices"

// Validate the actual reachable graph per original rule; graph ownership is
// not inferred from contiguous compiler allocation or accept ordering.
func blockAOTValidateOwnership(db *Database, roots []int, b *blockAOTBudget) bool {
	if !b.reserve(int64(len(db.states)) * 24) {
		return false
	}
	owner := make([]int, len(db.states))
	for i := range owner {
		owner[i] = -1
	}
	for pattern, root := range roots {
		if root < 0 {
			continue
		}
		var queue []int
		valid := true
		add := func(i int) {
			if i < 0 {
				return
			}
			if owner[i] >= 0 {
				if owner[i] != pattern {
					valid = false
				}
				return
			}
			owner[i] = pattern
			queue = append(queue, i)
		}
		add(root)
		accepts := 0
		for head := 0; head < len(queue); head++ {
			if !b.spend(1) {
				return false
			}
			i := queue[head]
			s := db.states[i]
			switch s.Kind {
			case stateEpsilon:
				add(s.Out1)
				add(s.Out2)
			case stateChar, stateAssert:
				add(s.Out1)
			case stateMatch:
				if i != db.patterns[pattern].Accept || s.Pattern != pattern {
					valid = false
				}
				accepts++
			}
		}
		if !valid {
			b.err = ErrInvalidDatabase
			return false
		}
		if accepts != 1 {
			b.reason = "unsupported graph without one reachable owned accept"
			return false
		}
	}
	return true
}

// Reconstruct and compare the actual Fast AC, including input folding,
// failure links and inherited outputs. Fast.Accept is deliberately ignored.
func blockAOTValidateFast(db *Database, o BlockAOTOptions, b *blockAOTBudget) bool {
	totalBytes, fastCount, allCaseless := 0, 0, true
	for _, p := range db.patterns {
		if !b.spend(1) {
			return false
		}
		if !p.Fast {
			continue
		}
		if len(p.Literal) > o.MaxInputStates-1-totalBytes {
			b.reason = "Fast canonical expansion state budget"
			return false
		}
		totalBytes += len(p.Literal)
		fastCount++
		allCaseless = allCaseless && p.Flags&FlagCaseless != 0
	}
	if fastCount == 0 {
		if db.ac != nil {
			b.err = ErrInvalidDatabase
			return false
		}
		return true
	}
	if db.ac == nil || len(db.ac.nodes) == 0 || db.acCaseless != allCaseless {
		b.err = ErrInvalidDatabase
		return false
	}
	live := b.bytes
	defer func() { b.bytes = live }()
	// Independent bounds come from original literals, never source AC claims.
	// Every failure-output list contains at most one entry per Fast pattern.
	upperNodes := int64(totalBytes) + 1
	upperOutputs := upperNodes * int64(fastCount)
	if !b.reserve(upperNodes*2304+upperOutputs*24+int64(totalBytes)*16+int64(fastCount)*64) ||
		!b.spend(upperNodes*512+upperOutputs*2+int64(totalBytes)*256) {
		return false
	}
	if int64(len(db.ac.nodes)) > upperNodes {
		b.err = ErrInvalidDatabase
		return false
	}
	literals := make([]literalPattern, 0, fastCount)
	for i, p := range db.patterns {
		if !b.spend(1) {
			return false
		}
		if p.Fast {
			bytes := p.Literal
			if db.acCaseless {
				bytes = foldLiteralBytes(bytes)
			}
			literals = append(literals, literalPattern{Pattern: i, Bytes: bytes})
		}
	}
	expected, err := buildACContext(b.ctx, literals, int(upperNodes))
	if err != nil {
		if canceled := checkCompileContext(b.ctx); canceled != nil {
			b.err = canceled
		} else {
			b.err = ErrInvalidDatabase
		}
		return false
	}
	if len(expected.nodes) != len(db.ac.nodes) {
		b.err = ErrInvalidDatabase
		return false
	}
	for i, node := range expected.nodes {
		if !b.spend(257 + int64(len(node.Output))) {
			return false
		}
		actual := db.ac.nodes[i]
		if actual.Next != node.Next || actual.Fail != node.Fail || !slices.Equal(actual.Output, node.Output) {
			b.err = ErrInvalidDatabase
			return false
		}
	}
	return true
}

func blockAOTRuleCosts(db *Database, roots []int, b *blockAOTBudget) []int {
	if !b.reserve(int64(len(db.states))*16 + int64(len(roots))*8) {
		return nil
	}
	costs := make([]int, len(roots))
	seen := make([]bool, len(db.states))
	for pattern, root := range roots {
		if root < 0 {
			continue
		}
		queue := []int{root}
		seen[root] = true
		for head := 0; head < len(queue); head++ {
			if !b.spend(1) {
				return nil
			}
			s := db.states[queue[head]]
			edges := [2]int{-1, -1}
			switch s.Kind {
			case stateEpsilon:
				edges = [2]int{s.Out1, s.Out2}
			case stateChar, stateAssert:
				edges[0] = s.Out1
			}
			for _, next := range edges {
				if next >= 0 && !seen[next] {
					seen[next] = true
					queue = append(queue, next)
				}
			}
		}
		costs[pattern] = len(queue)
	}
	return costs
}
