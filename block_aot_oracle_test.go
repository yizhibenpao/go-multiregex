package acregexp

import (
	"context"
	"reflect"
	"slices"
	"sort"
	"testing"
	"unicode"
)

func blockAOTTestBudget(t testing.TB) (BlockAOTOptions, *blockAOTBudget) {
	t.Helper()
	o, err := normalizeBlockAOTOptions(BlockAOTOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return o, &blockAOTBudget{ctx: context.Background(), maxBytes: o.MaxBytes, maxWork: o.MaxWork, maxProofWork: o.MaxProofTotalWork}
}

func blockAOTTestRebuild(t testing.TB, db *Database, report *BlockAOTReport) (*blockAOTGraph, *blockAOTRawDFA, *BlockAOTPlan) {
	t.Helper()
	o, b := blockAOTTestBudget(t)
	roots, _, ok := blockAOTValidate(db, o, b)
	if !ok {
		t.Fatalf("validate: %v %s", b.err, b.reason)
	}
	covered, sources := make([]bool, len(roots)), make([]bool, len(roots))
	for i, p := range db.patterns {
		covered[i] = slices.Contains(report.CoveredIDs, p.ID)
		sources[i] = slices.Contains(report.WitnessSourceIDs, p.ID)
	}
	g := blockAOTReducedGraph(db, roots, covered, sources, o, b)
	if g == nil {
		t.Fatalf("reduce: %v %s", b.err, b.reason)
	}
	raw := blockAOTDeterminize(g, o, b)
	if raw == nil {
		t.Fatalf("determinize: %v %s", b.err, b.reason)
	}
	p, rounds := blockAOTMinimize(raw, o, b)
	if p == nil {
		t.Fatalf("minimize: %v %s", b.err, b.reason)
	}
	report.GraphStates, report.GraphStarts = len(g.states), len(g.starts)
	report.ByteClasses, report.DFAStates = len(raw.reps), len(raw.eof)
	report.MinimizedStates, report.MinimizationRounds = len(p.eof), rounds
	report.TableBytes = int64(len(p.next)) * 2
	report.PlanBytes = report.TableBytes + int64(len(p.eof)) + 352
	report.EOFStates = 0
	for _, yes := range p.eof {
		if yes {
			report.EOFStates++
		}
	}
	return g, raw, p
}

// Deliberately independent of matchesRune, foldByte and g.predicates.
func blockAOTOracleRune(s nfaState, c byte) bool {
	if s.Special == specialAnyByte || s.Any {
		return true
	}
	if s.AnyNoNL {
		return c != '\n'
	}
	contains := func(r rune) bool {
		if len(s.Ranges) == 0 {
			return r == s.Rune
		}
		for j := 0; j < len(s.Ranges); j += 2 {
			if s.Ranges[j] <= r && r <= s.Ranges[j+1] {
				return true
			}
		}
		return false
	}
	r := rune(c)
	if contains(r) {
		return true
	}
	if s.Fold {
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if contains(f) {
				return true
			}
		}
	}
	return false
}

func blockAOTOraclePredicates(t testing.TB, db *Database, g *blockAOTGraph) []BlockAOTByteSet {
	t.Helper()
	sets := make([]BlockAOTByteSet, len(g.states))
	for i, s := range g.states {
		if s.Kind != stateChar {
			continue
		}
		for c := 0; c < 256; c++ {
			if blockAOTOracleRune(s, byte(c)) {
				sets[i][c/64] |= uint64(1) << (c % 64)
			}
		}
	}
	offset := len(g.states)
	for _, p := range db.patterns {
		if p.Fast {
			offset -= len(p.Literal) + 1
		}
	}
	lower := func(c byte) byte {
		r := unicode.ToLower(rune(c))
		if r <= 255 {
			return byte(r)
		}
		return c
	}
	for _, p := range db.patterns {
		if !p.Fast {
			continue
		}
		if db.acCaseless {
			for j, literal := range p.Literal {
				sets[offset+j] = BlockAOTByteSet{}
				for c := 0; c < 256; c++ {
					if lower(byte(c)) == lower(literal) {
						sets[offset+j][c/64] |= uint64(1) << (c % 64)
					}
				}
			}
		}
		offset += len(p.Literal) + 1
	}
	if !slices.Equal(sets, g.predicates) {
		t.Fatal("predicate extraction differs from independent rune/AC folding oracle")
	}
	return sets
}

// This traversal never uses blockAOTClosure or the stored DFA classes.
func blockAOTOracleClose(g *blockAOTGraph, subset []int, bol, eol bool) ([]int, bool) {
	seen := make([]bool, len(g.states))
	queue := append(append([]int(nil), g.starts...), subset...)
	var chars []int
	hit := false
	for head := 0; head < len(queue); head++ {
		i := queue[head]
		if i < 0 || seen[i] {
			continue
		}
		seen[i] = true
		s := g.states[i]
		switch s.Kind {
		case stateEpsilon:
			queue = append(queue, s.Out1, s.Out2)
		case stateAssert:
			if s.Assert == assertBeginLine && bol || s.Assert == assertEndLine && eol {
				queue = append(queue, s.Out1)
			}
		case stateChar:
			chars = append(chars, i)
		case stateMatch:
			hit = true
		}
	}
	return chars, hit
}

func blockAOTAssertRawOracle(t testing.TB, db *Database, g *blockAOTGraph, raw *blockAOTRawDFA) {
	t.Helper()
	sets := blockAOTOraclePredicates(t, db, g)
	// First independently establish same-class equivalence for ALL bytes
	// against every real predicate and LF. Representatives can then be used.
	for c := 0; c < 256; c++ {
		class := int(raw.class[c])
		if class >= len(raw.reps) {
			t.Fatalf("invalid class for byte %d", c)
		}
		rep := int(raw.reps[class])
		if (c == '\n') != (rep == '\n') {
			t.Fatal("LF shares a class with a non-LF byte")
		}
		for i, s := range g.states {
			if s.Kind == stateChar && (sets[i][c/64]>>(c%64)&1) != (sets[i][rep/64]>>(rep%64)&1) {
				t.Fatalf("class truth differs: byte=%d representative=%d state=%d", c, rep, i)
			}
		}
	}
	for q := range raw.eof {
		if q == raw.hit {
			if !raw.eof[q] {
				t.Fatal("HIT has false EOF")
			}
			for _, target := range raw.next[q*len(raw.reps) : (q+1)*len(raw.reps)] {
				if int(target) != q {
					t.Fatal("HIT is not permanent")
				}
			}
			continue
		}
		normal, hitNormal := blockAOTOracleClose(g, raw.subsets[q], raw.bol[q], false)
		atEnd, hitEnd := blockAOTOracleClose(g, raw.subsets[q], raw.bol[q], true)
		if raw.eof[q] != hitEnd {
			t.Fatalf("EOF differs at raw state %d", q)
		}
		for class, rep := range raw.reps {
			chars, hit := normal, hitNormal
			if rep == '\n' {
				chars, hit = atEnd, hitEnd
			}
			target := int(raw.next[q*len(raw.reps)+class])
			if hit {
				if target != raw.hit {
					t.Fatalf("boundary accept does not enter HIT: q=%d byte=%d", q, rep)
				}
				continue
			}
			var want []int
			seen := make([]bool, len(g.states))
			for _, i := range chars {
				out := g.states[i].Out1
				if sets[i][int(rep)/64]>>(rep%64)&1 != 0 && out >= 0 && !seen[out] {
					want = append(want, out)
					seen[out] = true
				}
			}
			sort.Ints(want)
			if target == raw.hit || raw.bol[target] != (rep == '\n') || !slices.Equal(want, raw.subsets[target]) {
				t.Fatalf("independent transition differs: q=%d byte=%d target=%d got=%v want=%v", q, rep, target, raw.subsets[target], want)
			}
		}
	}
	t.Logf("independent oracle: predicates=%d raw_states=%d byte_edges=%d EOF=%d", len(sets), len(raw.eof), len(raw.eof)*256, len(raw.eof))
}

func blockAOTAssertEquivalent(t testing.TB, a, z *BlockAOTPlan) int {
	t.Helper()
	type pair struct{ a, z uint16 }
	queue := []pair{{a.start, z.start}}
	seen := map[pair]bool{queue[0]: true}
	for head := 0; head < len(queue); head++ {
		q := queue[head]
		if a.eof[q.a] != z.eof[q.z] {
			t.Fatalf("language equivalence: EOF differs at reachable pair %+v", q)
		}
		for c := 0; c < 256; c++ {
			next := pair{a.next[int(q.a)*a.classCount+int(a.class[c])], z.next[int(q.z)*z.classCount+int(z.class[c])]}
			if !seen[next] {
				seen[next] = true
				queue = append(queue, next)
			}
		}
	}
	t.Logf("language equivalence: reachable_pairs=%d byte_edges=%d EOF=%d", len(queue), len(queue)*256, len(queue))
	return len(queue)
}

func blockAOTAssertReverseCoverage(t testing.TB, db *Database, report *BlockAOTReport) {
	t.Helper()
	if len(report.Witnesses) == 0 {
		return
	}
	o, b := blockAOTTestBudget(t)
	roots, predicates, ok := blockAOTValidate(db, o, b)
	if !ok {
		t.Fatal("reverse proof: invalid source")
	}
	reversed := make([]BlockAOTWitness, len(report.Witnesses))
	for i, w := range report.Witnesses {
		reversed[i].Predicates = slices.Clone(w.Predicates)
		slices.Reverse(reversed[i].Predicates)
	}
	w := blockAOTBuildWitnessDFA(reversed, predicates, o, b)
	if w == nil {
		t.Fatalf("reverse history: %v %s", b.err, b.reason)
	}
	type edge struct{ from, predicate int }
	incoming := make([][]edge, len(db.states))
	for i, s := range db.states {
		switch s.Kind {
		case stateEpsilon:
			for _, next := range []int{s.Out1, s.Out2} {
				if next >= 0 {
					incoming[next] = append(incoming[next], edge{i, -1})
				}
			}
		case stateAssert:
			incoming[s.Out1] = append(incoming[s.Out1], edge{i, -1})
		case stateChar:
			incoming[s.Out1] = append(incoming[s.Out1], edge{i, i})
		}
	}
	var covered []uint32
	for pattern, root := range roots {
		if root < 0 {
			continue
		}
		if w.always {
			covered = append(covered, db.patterns[pattern].ID)
			continue
		}
		type pair struct{ state, history int }
		queue := []pair{{db.patterns[pattern].Accept, 0}}
		seen := map[pair]bool{queue[0]: true}
		counterexample := false
		for head := 0; head < len(queue); head++ {
			q := queue[head]
			if q.state == root {
				counterexample = true
				break
			}
			for _, e := range incoming[q.state] {
				histories := []int{q.history}
				if e.predicate >= 0 {
					if predicates[e.predicate] == (BlockAOTByteSet{}) {
						continue
					}
					histories = w.moves[predicates[e.predicate]][q.history]
				}
				for _, h := range histories {
					p := pair{e.from, h}
					if !seen[p] {
						seen[p] = true
						queue = append(queue, p)
					}
				}
			}
		}
		if !counterexample {
			covered = append(covered, db.patterns[pattern].ID)
		}
	}
	if !slices.Equal(covered, report.CoveredIDs) {
		t.Fatalf("reverse coverage differs: got=%v want=%v", covered, report.CoveredIDs)
	}
	t.Logf("reverse coverage: %d exact IDs agree", len(covered))
}

func blockAOTPrefixes(p *BlockAOTPlan) []string {
	prefix := make([]string, len(p.eof))
	seen := make([]bool, len(p.eof))
	queue := []uint16{p.start}
	seen[p.start] = true
	for head := 0; head < len(queue); head++ {
		q := queue[head]
		for c := 0; c < 256; c++ {
			target := p.next[int(q)*p.classCount+int(p.class[c])]
			if !seen[target] {
				seen[target] = true
				prefix[target] = prefix[q] + string([]byte{byte(c)})
				queue = append(queue, target)
			}
		}
	}
	return prefix
}

func blockAOTDistinguish(t testing.TB, p *BlockAOTPlan, a, z uint16) string {
	t.Helper()
	type node struct {
		a, z   uint16
		parent int
		c      byte
	}
	queue := []node{{a: a, z: z, parent: -1}}
	key := func(a, z uint16) uint32 { return uint32(a)<<16 | uint32(z) }
	seen := map[uint32]bool{key(a, z): true}
	var reps []byte
	for c := 0; c < 256; c++ {
		if !slices.ContainsFunc(reps, func(rep byte) bool { return p.class[rep] == p.class[c] }) {
			reps = append(reps, byte(c))
		}
	}
	for head := 0; head < len(queue); head++ {
		q := queue[head]
		if p.eof[q.a] != p.eof[q.z] {
			var suffix []byte
			for q.parent >= 0 {
				suffix = append(suffix, q.c)
				q = queue[q.parent]
			}
			slices.Reverse(suffix)
			return string(suffix)
		}
		for _, c := range reps {
			nextA := p.next[int(q.a)*p.classCount+int(p.class[c])]
			nextZ := p.next[int(q.z)*p.classCount+int(p.class[c])]
			k := key(nextA, nextZ)
			if !seen[k] {
				seen[k] = true
				queue = append(queue, node{nextA, nextZ, head, c})
			}
		}
	}
	t.Fatalf("different minimized states %d and %d are equivalent", a, z)
	return ""
}

func blockAOTCheckStateInputs(t testing.TB, db *Database, p *BlockAOTPlan) int {
	t.Helper()
	prefix := blockAOTPrefixes(p)
	var inputs []string
	for q, s := range prefix {
		inputs = append(inputs, s, s+"\n", s+"\r", s+"\x00", s+"\xff")
		if q > 0 {
			suffix := blockAOTDistinguish(t, p, uint16(q-1), uint16(q))
			a, z := prefix[q-1]+suffix, s+suffix
			if p.AnyString(a) == p.AnyString(z) {
				t.Fatalf("shortest prefixes plus distinguishing suffix do not distinguish %d/%d", q-1, q)
			}
			inputs = append(inputs, a, z)
		}
	}
	blockAOTCheck(t, db, p, inputs, true)
	t.Logf("shortest-prefix/EOF/LF/binary/suffix differential inputs=%d", len(inputs))
	return len(inputs)
}

func TestBlockAOTIndependentOracle(t *testing.T) {
	for _, expressions := range [][]Expression{
		{{ID: 8, Pattern: `(?m)^a$`}, {ID: 9, Pattern: `a[bc]*`}},
		{{ID: 7, Pattern: `(?i:[k-m]+)`}, {ID: 6, Pattern: `\C\Cz`}},
		{{ID: 1, Pattern: "K\xC0\xB5", Flags: FlagLiteral | FlagCaseless}},
		{{ID: 1, Pattern: `a~[b-c]+`}, {ID: 2, Pattern: `xa~b.*`}, {ID: 3, Pattern: `q{3,}`}},
	} {
		db := blockAOTTestDatabase(t, expressions)
		p, r := blockAOTTestPlan(t, db, BlockAOTOptions{})
		g, raw, rebuilt := blockAOTTestRebuild(t, db, &r)
		table := *p
		table.source, table.sourcePattern, table.sourcePatterns = nil, nil, 0
		if !reflect.DeepEqual(&table, rebuilt) {
			t.Fatal("rebuild differs")
		}
		blockAOTAssertRawOracle(t, db, g, raw)
		blockAOTAssertReverseCoverage(t, db, &r)
		blockAOTCheckStateInputs(t, db, p)
	}
}
