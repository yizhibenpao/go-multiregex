package acregexp

import (
	"encoding/binary"
	"math/bits"
	"slices"
)

func (s *BlockAOTByteSet) add(c byte)     { s[int(c)>>6] |= uint64(1) << (c & 63) }
func (s BlockAOTByteSet) has(c byte) bool { return s[int(c)>>6]&(uint64(1)<<(c&63)) != 0 }
func (s BlockAOTByteSet) union(t BlockAOTByteSet) BlockAOTByteSet {
	return BlockAOTByteSet{s[0] | t[0], s[1] | t[1], s[2] | t[2], s[3] | t[3]}
}

func blockAOTWitnessKey(predicates []BlockAOTByteSet, skip int) string {
	key := make([]byte, 8+32*len(predicates))
	binary.LittleEndian.PutUint64(key, uint64(len(predicates)))
	for i, set := range predicates {
		if i == skip {
			continue
		}
		for j, bits := range set {
			binary.LittleEndian.PutUint64(key[8+i*32+j*8:], bits)
		}
	}
	return string(key)
}

// Enumerate all distinct shortest assertion-free accepting paths per root,
// subject to independent length/path/work/byte bounds. Longer paths are not
// needed for soundness: omission only loses optimization opportunities.
func blockAOTDiscover(db *Database, roots []int, predicates []BlockAOTByteSet, o BlockAOTOptions, b *blockAOTBudget, report *BlockAOTReport) []BlockAOTWitness {
	depth := min(o.MaxPathDepth, len(db.states))
	if !b.reserve(int64(len(db.states))*96 + int64(depth)*256 + int64(o.MaxWitnessLength)*128 + 512) {
		return nil
	}
	type reverseEdge struct{ from, cost int }
	reverse := make([][]reverseEdge, len(db.states))
	distance := make([]int, len(db.states))
	queue := make([]int, 0, len(db.states))
	for i, s := range db.states {
		if !b.spend(1) {
			return nil
		}
		distance[i] = len(db.states) + 1
		if s.Kind == stateMatch {
			distance[i] = 0
			queue = append(queue, i)
		}
		if s.Kind != stateEpsilon && s.Kind != stateChar {
			continue
		}
		cost := 0
		if s.Kind == stateChar {
			cost = 1
		}
		for _, next := range [2]int{s.Out1, s.Out2} {
			if next >= 0 && (s.Kind == stateEpsilon || next == s.Out1) {
				reverse[next] = append(reverse[next], reverseEdge{i, cost})
			}
			if s.Kind == stateChar {
				break
			}
		}
	}
	for head := 0; head < len(queue); head++ {
		for _, e := range reverse[queue[head]] {
			if !b.spend(1) {
				return nil
			}
			d := distance[queue[head]] + e.cost
			if d < distance[e.from] {
				distance[e.from] = d
				if !b.reserve(8) {
					return nil
				}
				queue = append(queue, e.from)
			}
		}
	}
	seen := make(map[string]bool)
	onPath := make([]bool, len(db.states))
	var candidates []BlockAOTWitness
	var path []int
	var chars []BlockAOTByteSet
	localWork := 0
	localLimited := false
	var walk func(int, int, int) bool
	walk = func(index, pattern, left int) bool {
		localWork++
		if localWork > o.MaxPathWork {
			localLimited = true
			return false
		}
		if !b.spend(1) {
			return false
		}
		if index < 0 || distance[index] != left || onPath[index] {
			return true
		}
		if len(path) >= o.MaxPathDepth {
			localLimited = true
			return true
		}
		onPath[index] = true
		path = append(path, index)
		defer func() { path = path[:len(path)-1]; onPath[index] = false }()
		s := db.states[index]
		switch s.Kind {
		case stateMatch:
			if s.Pattern != pattern {
				b.err = ErrInvalidDatabase
				return false
			}
			if !b.spend(int64(1 + len(chars)*4)) {
				return false
			}
			key := blockAOTWitnessKey(chars, -1)
			if seen[key] {
				return true
			}
			if len(report.Paths) == o.MaxWitnessPaths {
				localLimited = true
				return false
			}
			if !b.reserve(int64(256 + len(key) + len(path)*8 + len(chars)*64)) {
				return false
			}
			seen[key] = true
			source := BlockAOTPath{PatternID: db.patterns[pattern].ID, Start: roots[pattern],
				States: append([]int(nil), path...), Predicates: append([]BlockAOTByteSet(nil), chars...)}
			report.Paths = append(report.Paths, source)
			report.Merges = append(report.Merges, BlockAOTMerge{Path: len(report.Paths) - 1, Left: -1, Right: -1, Position: -1})
			candidates = append(candidates, BlockAOTWitness{Predicates: source.Predicates, Proof: len(report.Merges) - 1})
		case stateEpsilon:
			if !walk(s.Out1, pattern, left) || !walk(s.Out2, pattern, left) {
				return false
			}
		case stateChar:
			if left > 0 && predicates[index] != (BlockAOTByteSet{}) {
				chars = append(chars, predicates[index])
				ok := walk(s.Out1, pattern, left-1)
				chars = chars[:len(chars)-1]
				return ok
			}
		}
		return true
	}
	for pattern, root := range roots {
		if !b.spend(1) {
			return nil
		}
		localWork, localLimited = 0, false
		if root >= 0 && distance[root] <= o.MaxWitnessLength {
			if !walk(root, pattern, distance[root]) {
				if b.err != nil || b.reason != "" {
					return nil
				}
			}
			if localLimited {
				report.DiscoverySkippedRoots = append(report.DiscoverySkippedRoots, db.patterns[pattern].ID)
			}
			if len(report.Paths) >= o.MaxWitnessPaths {
				break
			}
		}
	}
	return blockAOTMergeWitnesses(candidates, b, report)
}

// Each operation preserves the exact union, including correlations between
// positions. A merge at position i requires equality at EVERY other position.
func blockAOTMergeWitnesses(candidates []BlockAOTWitness, b *blockAOTBudget, report *BlockAOTReport) []BlockAOTWitness {
	for {
		before := len(candidates)
		maxLength := 0
		for _, c := range candidates {
			if !b.spend(1) {
				return nil
			}
			if len(c.Predicates) > maxLength {
				maxLength = len(c.Predicates)
			}
		}
		for position := 0; position < maxLength; position++ {
			temporaryBytes := int64(len(candidates)) * int64(320+maxLength*96)
			if !b.reserve(temporaryBytes) {
				return nil
			}
			index := make(map[string]int)
			var groups [][]BlockAOTWitness
			var next []BlockAOTWitness
			for _, c := range candidates {
				if !b.spend(int64(1 + len(c.Predicates)*4)) {
					return nil
				}
				if position >= len(c.Predicates) {
					next = append(next, c)
					continue
				}
				key := blockAOTWitnessKey(c.Predicates, position)
				i, exists := index[key]
				if !exists {
					i = len(groups)
					index[key] = i
					groups = append(groups, nil)
				}
				groups[i] = append(groups[i], c)
			}
			for _, group := range groups {
				var remaining BlockAOTByteSet
				for _, c := range group {
					if !b.spend(4) {
						return nil
					}
					remaining = remaining.union(c.Predicates[position])
				}
				var merged BlockAOTWitness
				first := true
				for remaining != (BlockAOTByteSet{}) {
					best, gain := -1, 0
					for i, c := range group {
						if !b.spend(4) {
							return nil
						}
						n := 0
						for j, value := range c.Predicates[position] {
							n += bits.OnesCount64(value & remaining[j])
						}
						if n > gain {
							best, gain = i, n
						}
					}
					c := group[best]
					if first {
						merged, first = c, false
					} else {
						if !b.reserve(int64(64 + len(merged.Predicates)*64)) {
							return nil
						}
						predicates := append([]BlockAOTByteSet(nil), merged.Predicates...)
						predicates[position] = predicates[position].union(c.Predicates[position])
						report.Merges = append(report.Merges, BlockAOTMerge{Path: -1, Left: merged.Proof, Right: c.Proof, Position: position})
						merged = BlockAOTWitness{Predicates: predicates, Proof: len(report.Merges) - 1}
					}
					for j, value := range c.Predicates[position] {
						remaining[j] &^= value
					}
				}
				next = append(next, merged)
			}
			candidates = next
			// Grouping maps and keys are temporary; retained proof nodes and
			// predicate copies remain charged after this position.
			b.bytes -= temporaryBytes
		}
		if len(candidates) == before {
			return candidates
		}
	}
}

func blockAOTSources(proof int, merges []BlockAOTMerge, paths []BlockAOTPath, db *Database, sources []bool, b *blockAOTBudget) bool {
	live := b.bytes
	defer func() { b.bytes = live }()
	if !b.reserve(int64(len(merges))*24+16) || !b.spend(int64(len(merges))) {
		return false
	}
	seen := make([]bool, len(merges))
	pending := []int{proof}
	for len(pending) > 0 {
		if !b.spend(1) {
			return false
		}
		id := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if seen[id] {
			continue
		}
		seen[id] = true
		node := merges[id]
		if node.Path >= 0 {
			patternID := paths[node.Path].PatternID
			for i, p := range db.patterns {
				if !b.spend(1) {
					return false
				}
				if p.ID == patternID {
					sources[i] = true
					break
				}
			}
		} else {
			pending = append(pending, node.Left, node.Right)
		}
	}
	return true
}

// Replay the sufficient-match certificate without using coverage results.
func blockAOTVerifyWitnesses(db *Database, report *BlockAOTReport) bool {
	return blockAOTVerifyWitnessesBudget(db, report, nil)
}

func blockAOTVerifyWitnessesBudget(db *Database, report *BlockAOTReport, b *blockAOTBudget) bool {
	spend := func(n int64) bool { return b == nil || b.prove(n) }
	values := make([][]BlockAOTByteSet, len(report.Merges))
	for i, node := range report.Merges {
		if !spend(1) {
			return false
		}
		if node.Path >= 0 {
			if node.Path >= len(report.Paths) {
				return false
			}
			path := report.Paths[node.Path]
			if len(path.States) == 0 || path.States[0] != path.Start {
				return false
			}
			ordinal, realStart, realPattern := 0, -1, -1
			for pattern, p := range db.patterns {
				if !spend(1) {
					return false
				}
				if p.Fast {
					continue
				}
				if p.ID == path.PatternID {
					if ordinal >= len(db.byteStarts) {
						return false
					}
					realStart = db.byteStarts[ordinal]
					realPattern = pattern
					break
				}
				ordinal++
			}
			if realStart < 0 || path.Start != realStart {
				return false
			}
			chars := []BlockAOTByteSet{}
			for j, index := range path.States {
				if !spend(1) {
					return false
				}
				if index < 0 || index >= len(db.states) {
					return false
				}
				s := db.states[index]
				if j+1 == len(path.States) {
					if s.Kind != stateMatch || s.Pattern != realPattern || db.patterns[realPattern].Accept != index {
						return false
					}
					continue
				}
				next := path.States[j+1]
				switch s.Kind {
				case stateEpsilon:
					if next != s.Out1 && next != s.Out2 {
						return false
					}
				case stateChar:
					if next != s.Out1 {
						return false
					}
					var set BlockAOTByteSet
					if !spend(1280 * int64(1+len(s.Ranges))) {
						return false
					}
					for c := 0; c < 256; c++ {
						if matchesRune(&s, rune(c)) {
							set.add(byte(c))
						}
					}
					chars = append(chars, set)
				default:
					return false
				}
			}
			if !spend(int64(1+len(chars)*4)) || !slices.Equal(chars, path.Predicates) {
				return false
			}
			values[i] = chars
		} else {
			if node.Left < 0 || node.Left >= i || node.Right < 0 || node.Right >= i {
				return false
			}
			a, z := values[node.Left], values[node.Right]
			if len(a) != len(z) || node.Position < 0 || node.Position >= len(a) {
				return false
			}
			result := append([]BlockAOTByteSet(nil), a...)
			for position := range a {
				if !spend(1) {
					return false
				}
				if position != node.Position && a[position] != z[position] {
					return false
				}
			}
			result[node.Position] = a[node.Position].union(z[node.Position])
			values[i] = result
		}
	}
	for _, w := range report.Witnesses {
		if !spend(int64(1+len(w.Predicates)*4)) || w.Proof < 0 || w.Proof >= len(values) ||
			!slices.Equal(values[w.Proof], w.Predicates) {
			return false
		}
	}
	return true
}
