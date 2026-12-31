package acregexp

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math/bits"
	"sort"
)

type blockAOTWitnessDFA struct {
	always bool
	next   [][256]int32 // -1 means that a witness has occurred.
	moves  map[BlockAOTByteSet][][]int
}

func blockAOTIntsKey(values []int, tag byte) string {
	key := make([]byte, 1+len(values)*4)
	key[0] = tag
	for i, value := range values {
		binary.LittleEndian.PutUint32(key[1+i*4:], uint32(value))
	}
	return string(key)
}

func blockAOTSortWork(n int) int64 {
	return int64(n) * int64(1+bits.Len(uint(n)))
}

// This is a generic substring automaton for a union of predicate sequences.
// No numeric, punctuation, source-ID, or corpus-specific history is encoded.
func blockAOTBuildWitnessDFA(witnesses []BlockAOTWitness, predicates []BlockAOTByteSet, o BlockAOTOptions, b *blockAOTBudget) *blockAOTWitnessDFA {
	type position struct {
		set BlockAOTByteSet
		end bool
	}
	total := 0
	for _, w := range witnesses {
		if !b.prove(int64(1 + len(w.Predicates))) {
			return nil
		}
		total += len(w.Predicates)
	}
	if !b.reserve(int64(total)*176 + int64(len(witnesses))*32 + 2048) {
		return nil
	}
	var positions []position
	var starts []int
	for _, w := range witnesses {
		if len(w.Predicates) == 0 {
			return &blockAOTWitnessDFA{always: true}
		}
		starts = append(starts, len(positions))
		for i, set := range w.Predicates {
			positions = append(positions, position{set, i+1 == len(w.Predicates)})
		}
	}
	d := &blockAOTWitnessDFA{moves: make(map[BlockAOTByteSet][][]int)}
	subsets := [][]int{nil}
	index := map[string]int{"\x00": 0}
	for head := 0; head < len(subsets); head++ {
		var row [256]int32
		for c := 0; c < 256; c++ {
			if !b.prove(int64(1 + len(starts) + len(subsets[head]))) {
				return nil
			}
			hit := false
			next := []int{}
			add := func(i int) {
				if positions[i].set.has(byte(c)) {
					if positions[i].end {
						hit = true
					} else {
						next = append(next, i+1)
					}
				}
			}
			for _, i := range starts {
				add(i)
			}
			for _, i := range subsets[head] {
				add(i)
			}
			if hit {
				row[c] = -1
				continue
			}
			if !b.prove(blockAOTSortWork(len(next)) + int64(1+len(next)*2)) {
				return nil
			}
			sort.Ints(next)
			next = blockAOTUnique(next)
			key := blockAOTIntsKey(next, 0)
			id, exists := index[key]
			if !exists {
				if len(subsets) >= o.MaxWitnessStates {
					b.reason = "witness automaton state budget"
					return nil
				}
				if !b.reserve(int64(1280 + len(next)*16 + len(key)*2)) {
					return nil
				}
				id = len(subsets)
				index[key] = id
				subsets = append(subsets, next)
			}
			row[c] = int32(id)
		}
		d.next = append(d.next, row)
	}
	for _, set := range predicates {
		if !b.prove(1) {
			return nil
		}
		if set == (BlockAOTByteSet{}) {
			continue
		}
		if _, exists := d.moves[set]; exists {
			continue
		}
		if !b.reserve(int64(64 + len(d.next)*40)) {
			return nil
		}
		moves := make([][]int, len(d.next))
		seen := make([]int, len(d.next))
		for h := range d.next {
			if !b.prove(256) {
				return nil
			}
			for c, next := range d.next[h] {
				if next >= 0 && set.has(byte(c)) && seen[next] != h+1 {
					seen[next] = h + 1
					if !b.reserve(16) {
						return nil
					}
					moves[h] = append(moves[h], int(next))
				}
			}
		}
		d.moves[set] = moves
	}
	return d
}

func blockAOTUnique(values []int) []int {
	n := 0
	for _, v := range values {
		if n == 0 || values[n-1] != v {
			values[n] = v
			n++
		}
	}
	return values[:n]
}

// Assertions are deliberately relaxed only in this counterexample search.
// A reachable accept prevents elimination; exhaustion proves containment.
func blockAOTProve(db *Database, start, pattern int, predicates []BlockAOTByteSet, witness *blockAOTWitnessDFA, o BlockAOTOptions, b *blockAOTBudget) (result BlockAOTCoverage) {
	result.PatternID = db.patterns[pattern].ID
	if !b.prove(1) {
		return
	}
	if witness.always {
		result.Covered = true
		result.Reason = "empty sufficient witness"
		return
	}
	live := b.bytes
	defer func() { b.bytes = live }()
	if !b.reserve(384) {
		return
	}
	type pair struct{ state, history int }
	var queue []pair
	seen := make(map[uint64]bool)
	digest := sha256.New()
	limited := false
	localWork := 0
	add := func(state, history int) {
		if state < 0 || limited || b.reason != "" || b.err != nil {
			return
		}
		key := uint64(uint32(state))<<32 | uint64(uint32(history))
		if seen[key] {
			return
		}
		if len(queue) >= o.MaxProductStates {
			limited = true
			return
		}
		if !b.reserve(96) {
			return
		}
		seen[key] = true
		queue = append(queue, pair{state, history})
		var raw [8]byte
		binary.LittleEndian.PutUint64(raw[:], key)
		_, _ = digest.Write(raw[:])
	}
	add(start, 0)
	for head := 0; head < len(queue); head++ {
		localWork++
		if localWork > o.MaxProofWork {
			limited = true
		}
		if !b.prove(1) || limited {
			break
		}
		p := queue[head]
		s := db.states[p.state]
		switch s.Kind {
		case stateMatch:
			result.Reason = "counterexample in assertion-relaxed graph"
			result.ProductStates = len(queue)
			result.Digest = hex.EncodeToString(digest.Sum(nil))
			return
		case stateEpsilon:
			add(s.Out1, p.history)
			add(s.Out2, p.history)
		case stateAssert:
			add(s.Out1, p.history)
		case stateChar:
			if predicates[p.state] == (BlockAOTByteSet{}) {
				continue
			}
			for _, next := range witness.moves[predicates[p.state]][p.history] {
				localWork++
				if localWork > o.MaxProofWork {
					limited = true
					break
				}
				if !b.prove(1) {
					break
				}
				add(s.Out1, next)
			}
		}
	}
	result.ProductStates = len(queue)
	result.Digest = hex.EncodeToString(digest.Sum(nil))
	if limited {
		result.Reason = "local product state/work budget; rule retained"
	} else if b.err == nil && b.reason == "" {
		result.Covered = true
		result.Reason = "exhausted assertion-relaxed product"
	}
	return
}

// Greedy selection maximizes graph states actually removable AFTER retaining
// the source rules needed by the sufficient-match certificate. Each candidate
// is proved with the selected union; ties prefer a shorter witness.
func blockAOTSelect(db *Database, roots []int, predicates []BlockAOTByteSet, candidates []BlockAOTWitness, o BlockAOTOptions, b *blockAOTBudget, report *BlockAOTReport) []BlockAOTWitness {
	costs := blockAOTRuleCosts(db, roots, b)
	if costs == nil {
		return nil
	}
	if !b.reserve(int64(len(roots))*8 + int64(len(candidates))*16 + int64(o.MaxWitnesses)*64) {
		return nil
	}
	var selected []BlockAOTWitness
	used := make([]bool, len(candidates))
	covered := make([]bool, len(roots))
	saved := 0
	for len(selected) < o.MaxWitnesses {
		best, bestGain, bestLength := -1, 0, 0
		var bestCovered []bool
		for i, candidate := range candidates {
			if !b.spend(1) {
				return nil
			}
			if used[i] {
				continue
			}
			live := b.bytes
			if !b.reserve(int64(len(roots))*4 + int64(len(selected)+1)*64) {
				return nil
			}
			union := append(append([]BlockAOTWitness(nil), selected...), candidate)
			witness := blockAOTBuildWitnessDFA(union, predicates, o, b)
			if witness == nil {
				if b.err == nil && b.reason == "witness automaton state budget" {
					b.reason = ""
					b.bytes = live
					report.SkippedCandidates++
					continue
				}
				return nil
			}
			gain := 0
			proven := make([]bool, len(roots))
			for pattern, start := range roots {
				if !b.spend(1) {
					return nil
				}
				if start < 0 {
					continue
				}
				if covered[pattern] {
					proven[pattern] = true
					continue
				}
				proof := blockAOTProve(db, start, pattern, predicates, witness, o, b)
				if proof.Covered {
					proven[pattern] = true
				}
				if b.err != nil || b.reason != "" {
					return nil
				}
			}
			sources := make([]bool, len(roots))
			for _, w := range union {
				if !blockAOTSources(w.Proof, report.Merges, report.Paths, db, sources, b) {
					return nil
				}
			}
			for pattern, yes := range proven {
				if !b.spend(1) {
					return nil
				}
				if yes && !sources[pattern] {
					gain += costs[pattern]
				}
			}
			gain -= saved
			b.bytes = live
			length := len(candidate.Predicates)
			if gain > bestGain || gain == bestGain && gain > 0 && length < bestLength {
				best, bestGain, bestLength, bestCovered = i, gain, length, proven
			}
		}
		if best < 0 {
			return selected
		}
		used[best] = true
		covered = bestCovered
		saved += bestGain
		selected = append(selected, candidates[best])
	}
	return selected
}
