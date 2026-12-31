package acregexp

import (
	"context"
	"os"
	"reflect"
	"sort"
	"testing"
)

func compileBlockGateTest(t *testing.T, patterns ...string) (*Database, *blockGate) {
	t.Helper()
	expressions := make([]Expression, len(patterns))
	for i, pattern := range patterns {
		expressions[i] = Expression{ID: uint32(i + 1), Pattern: pattern}
	}
	db, err := Compile(expressions, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	gate, err := buildBlockGate(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	return db, gate
}

func TestBlockGateRequiredLiteralSemantics(t *testing.T) {
	db, gate := compileBlockGateTest(t,
		`foo.*bar`, `(?:foo)?bar`, `foo|bar`, `.*foo.*bar`,
		`a(b|c)d`, `(?:foo|far)x`, `xfoo|ybar`, `x?bar`)
	if gate == nil {
		t.Fatal("expected useful gate")
	}
	if len(gate.ac.nodes) == 0 {
		t.Fatal("missing shared AC")
	}

	startForPattern := blockGateTestStartByPattern(db)
	startOf := func(pattern int) int { return startForPattern[pattern] }

	check := func(input string, want ...int) {
		t.Helper()
		var scratch blockGateScratch
		got := blockCandidates(gate, &scratch, input)
		if !equalIntSets(got, want) {
			t.Fatalf("input %q candidates=%v want=%v", input, got, want)
		}
	}
	check("bar", startOf(1), startOf(2), startOf(6), startOf(7))
	check("foo", startOf(2), startOf(6))
	check("foobar", startOf(0), startOf(1), startOf(2), startOf(3),
		startOf(6), startOf(7))
	check("farx", startOf(2), startOf(5), startOf(6))
	check("nothing", startOf(2), startOf(6))
	// Repeated hits for foo cannot satisfy foo AND bar.
	check("foofoo", startOf(2), startOf(6))

	// The multi-literal rules are whole-input AND gates, not ordering claims:
	// barfoo passes the gate; the exact verifier decides it does not match.
	check("barfoo", startOf(0), startOf(1), startOf(2), startOf(3),
		startOf(6), startOf(7))
}

func equalIntSets(left, right []int) bool {
	if len(left) != len(right) {
		return false
	}
	leftCopy := append([]int(nil), left...)
	rightCopy := append([]int(nil), right...)
	sort.Ints(leftCopy)
	sort.Ints(rightCopy)
	return reflect.DeepEqual(leftCopy, rightCopy)
}

func TestBlockGateRequiredLiteralBitmasksOneToFour(t *testing.T) {
	db, gate := compileBlockGateTest(t,
		`a.+`,
		`a.*b`,
		`a.*b.*c`,
		`a.*b.*c.*d`)
	if gate == nil {
		t.Fatal("expected useful gate")
	}

	startForPattern := blockGateTestStartByPattern(db)
	wantLiterals := []int{1, 2, 3, 4}
	for patternIndex, want := range wantLiterals {
		start, ok := startForPattern[patternIndex]
		if !ok {
			t.Fatalf("pattern %d has no NFA start", patternIndex)
		}
		rule := -1
		for i, candidateStart := range gate.starts {
			if candidateStart == start {
				rule = i
				break
			}
		}
		if rule < 0 {
			t.Fatalf("pattern %d start %d is not gated", patternIndex, start)
		}
		wantMask := uint8((1 << uint(want)) - 1)
		if got := gate.requiredMask[rule]; got != wantMask {
			t.Fatalf("pattern %d required mask=%#02x, want %#02x",
				patternIndex, got, wantMask)
		}
		var linkedMask uint8
		for _, links := range gate.byLiteral {
			for _, link := range links {
				if link.rule != rule {
					continue
				}
				if linkedMask&link.bit != 0 {
					t.Fatalf("pattern %d has duplicate bit %#02x", patternIndex, link.bit)
				}
				linkedMask |= link.bit
			}
		}
		if linkedMask != wantMask {
			t.Fatalf("pattern %d linked mask=%#02x, want %#02x",
				patternIndex, linkedMask, wantMask)
		}
	}

	var scratch blockGateScratch
	all := blockCandidates(gate, &scratch, "abcd")
	if len(all) != len(gate.ungated)+len(gate.starts) {
		t.Fatalf("all-literal input candidates=%v, want all %d starts",
			all, len(gate.ungated)+len(gate.starts))
	}
	missingLast := blockCandidates(gate, &scratch, "abc")
	lastStart := startForPattern[3]
	if containsInt(missingLast, lastStart) {
		t.Fatalf("missing literal input retained four-literal rule start %d: %v",
			lastStart, missingLast)
	}
}

func blockGateTestStartByPattern(db *Database) map[int]int {
	result := make(map[int]int, len(db.byteStarts))
	for _, start := range db.byteStarts {
		seen := make([]bool, len(db.states))
		stack := []int{start}
		for len(stack) != 0 {
			index := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if index < 0 || index >= len(db.states) || seen[index] {
				continue
			}
			seen[index] = true
			state := &db.states[index]
			if state.Kind == stateMatch {
				result[state.Pattern] = start
				break
			}
			one, two := blockGateEdges(state)
			stack = append(stack, one, two)
		}
	}
	return result
}

func TestBlockGateIsConservativeForEveryMatch(t *testing.T) {
	db, gate := compileBlockGateTest(t,
		`foo.*bar`, `(?:foo)?bar`, `foo|bar`, `.*foo.*bar`,
		`a(b|c)d`, `(?:foo|far)x`, `xfoo|ybar`, `x?bar`,
		`(?:a|ab)c`, `foo(?:x|y)bar`, `.*(red|blue).*tail`)
	if gate == nil {
		t.Fatal("expected useful gate")
	}
	inputs := []string{
		"bar", "foo", "foobar", "barfoo", "fooxbar", "abc", "abd",
		"farx", "xfoo", "ybar", "xcbar", "ac", "abc", "fooxybar",
		"redtail", "bluetaily", "not a match",
	}
	scratch, err := AllocateScratch(db)
	if err != nil {
		t.Fatal(err)
	}
	startForPattern := blockGateTestStartByPattern(db)
	for _, input := range inputs {
		gotStarts := blockCandidates(gate, &blockGateScratch{}, []byte(input))
		available := make(map[int]bool, len(gotStarts))
		for _, start := range gotStarts {
			available[start] = true
		}
		if err := db.ScanWithScratch(scratch, []byte(input), func(match Match) error {
			for patternIndex, pattern := range db.patterns {
				if pattern.ID != match.ID || pattern.Fast || pattern.Combination {
					continue
				}
				start, exists := startForPattern[patternIndex]
				if !exists {
					t.Errorf("input %q matching rule %d has no NFA start", input, match.ID)
					continue
				}
				if !available[start] {
					t.Errorf("input %q matching rule %d was excluded at NFA start %d",
						input, match.ID, start)
				}
			}
			return nil
		}); err != nil {
			t.Fatalf("Scan(%q): %v", input, err)
		}
	}
}

func TestBlockGateCompileDeserializeAndStringBytes(t *testing.T) {
	db, gate := compileBlockGateTest(t, `foo.*bar`, `(?:foo)?bar`, `foo|bar`)
	if gate == nil {
		t.Fatal("expected gate")
	}
	encoded, err := db.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := Deserialize(encoded)
	if err != nil {
		t.Fatal(err)
	}
	loadedGate, err := buildBlockGate(context.Background(), loaded)
	if err != nil {
		t.Fatal(err)
	}
	var byteScratch, stringScratch blockGateScratch
	for _, input := range []string{"foo", "bar", "foobar", "barfoo", "other"} {
		byteCandidates := blockCandidates(gate, &byteScratch, []byte(input))
		stringCandidates := blockCandidates(loadedGate, &stringScratch, input)
		if !equalIntSets(byteCandidates, stringCandidates) {
			t.Fatalf("Compile/Deserialize candidate mismatch for %q: %v != %v",
				input, byteCandidates, stringCandidates)
		}
	}
}

func TestBlockGateScratchReusesWorkspace(t *testing.T) {
	_, gate := compileBlockGateTest(t, `foo.*bar`, `(?:foo)?bar`, `z+`)
	if gate == nil {
		t.Fatal("expected gate")
	}
	var scratch blockGateScratch
	data := []byte("barfoo")
	blockCandidates(gate, &scratch, data)
	allocs := testing.AllocsPerRun(100, func() {
		blockCandidates(gate, &scratch, data)
	})
	if allocs != 0 {
		t.Fatalf("warm blockCandidates allocations=%v, want zero", allocs)
	}
	first := append([]int(nil), blockCandidates(gate, &scratch, data)...)
	second := append([]int(nil), blockCandidates(gate, &scratch, data)...)
	if !equalIntSets(first, second) {
		t.Fatalf("candidate set changed across identical scans: %v != %v", first, second)
	}
}

func TestBlockGateScratchGenerationResetsRuleMasks(t *testing.T) {
	db, gate := compileBlockGateTest(t, `foo.*bar`, `(?:foo)?bar`)
	if gate == nil {
		t.Fatal("expected gate")
	}
	startForPattern := blockGateTestStartByPattern(db)
	multiLiteralStart := startForPattern[0]

	var scratch blockGateScratch
	if got := blockCandidates(gate, &scratch, "foobar"); !containsInt(got, multiLiteralStart) {
		t.Fatalf("initial complete input candidates=%v, missing start %d",
			got, multiLiteralStart)
	}
	if got := blockCandidates(gate, &scratch, "foo"); containsInt(got, multiLiteralStart) {
		t.Fatalf("next generation retained complete rule after partial input: %v", got)
	}
	if got := blockCandidates(gate, &scratch, "bar"); containsInt(got, multiLiteralStart) {
		t.Fatalf("next generation retained stale foo bit: %v", got)
	}
}

func TestBlockGateCancellationAndResourceFallback(t *testing.T) {
	db, _ := compileBlockGateTest(t, `foo.*bar`)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if gate, err := buildBlockGate(ctx, db); err == nil || gate != nil {
		t.Fatalf("canceled build=(%v, %v), want (nil, error)", gate, err)
	}
	if gate, err := buildBlockGate(context.Background(), nil); err != nil || gate != nil {
		t.Fatalf("nil database build=(%v, %v), want (nil, nil)", gate, err)
	}
	oversized := *db
	oversized.states = make([]nfaState, blockGateMaxStates+1)
	oversized.byteStarts = []int{0}
	if gate, err := buildBlockGate(context.Background(), &oversized); err != nil || gate != nil {
		t.Fatalf("over-budget build=(%v, %v), want (nil, nil)", gate, err)
	}
}

func TestBlockGatePerexCoverage(t *testing.T) {
	data, err := os.ReadFile("../generatedb/perex.db")
	if err != nil {
		t.Skipf("local perex.db is unavailable: %v", err)
	}
	db, err := Deserialize(data)
	if err != nil {
		t.Fatalf("Deserialize perex.db: %v", err)
	}
	gate, err := buildBlockGate(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	if gate == nil {
		t.Fatalf("perex.db produced no usable gate (byte starts=%d states=%d)",
			len(db.byteStarts), len(db.states))
	}
	covered := len(gate.starts)
	total := len(db.byteStarts)
	if covered == 0 || total != covered+len(gate.ungated) {
		t.Fatalf("perex coverage inconsistent: covered=%d ungated=%d total=%d",
			covered, len(gate.ungated), total)
	}
	t.Logf("perex gate: %d/%d NFA starts covered, %d ungated; AC nodes=%d literals=%d",
		covered, total, len(gate.ungated), len(gate.ac.nodes), len(gate.literals))

	// Known public version samples exercise misses and hits without relying on
	// source-order assumptions or treating any AC result as a final match.
	startForPattern := blockGateTestStartByPattern(db)
	startForID := make(map[uint32]int, len(startForPattern))
	for patternIndex, start := range startForPattern {
		startForID[db.patterns[patternIndex].ID] = start
	}
	scanScratch, err := AllocateScratch(db)
	if err != nil {
		t.Fatal(err)
	}
	matches := 0
	var gateScratch blockGateScratch
	for _, input := range [][]byte{
		[]byte("OpenJDK Server VM (17.0.9+9)"),
		[]byte("libfoo version 1.2.3"),
		[]byte("no version string present"),
	} {
		available := make(map[int]bool)
		for _, start := range blockCandidates(gate, &gateScratch, input) {
			available[start] = true
		}
		if err := db.ScanWithScratch(scanScratch, input, func(match Match) error {
			start, ok := startForID[match.ID]
			if !ok {
				return nil // Pure literal matches are handled outside byteStarts.
			}
			matches++
			if !available[start] {
				t.Errorf("perex input %q matched rule %d excluded at NFA start %d",
					input, match.ID, start)
			}
			return nil
		}); err != nil {
			t.Fatalf("perex Scan(%q): %v", input, err)
		}
	}
	if matches == 0 {
		t.Fatal("perex sample inputs produced no real NFA matches")
	}
	t.Logf("perex sample matches retained by gate: %d", matches)
}

func TestBlockGateCandidateByteEquality(t *testing.T) {
	_, gate := compileBlockGateTest(t, `foo.*bar`)
	if gate == nil {
		t.Fatal("expected gate")
	}
	var stringScratch, byteScratch blockGateScratch
	if got, want := blockCandidates(gate, &stringScratch, "foo"), blockCandidates(gate, &byteScratch, []byte("foo")); !equalIntSets(got, want) {
		t.Fatalf("string candidates=%v byte candidates=%v", got, want)
	}
}

func BenchmarkBlockCandidatesPerex(b *testing.B) {
	encoded, err := os.ReadFile("../generatedb/perex.db")
	if err != nil {
		b.Skipf("local perex.db is unavailable: %v", err)
	}
	db, err := Deserialize(encoded)
	if err != nil {
		b.Fatal(err)
	}
	gate, err := buildBlockGate(context.Background(), db)
	if err != nil {
		b.Fatal(err)
	}
	if gate == nil {
		b.Fatal("perex.db produced no block gate")
	}

	var noHit []byte
	for value := 0; value <= 255 && noHit == nil; value++ {
		input := make([]byte, 64)
		for i := range input {
			input[i] = byte(value)
		}
		var scratch blockGateScratch
		if len(blockCandidates(gate, &scratch, input)) == len(gate.ungated) {
			noHit = input
		}
	}
	if noHit == nil {
		b.Fatal("could not find a perex block-gate no-hit input")
	}

	var hit []byte
	for _, input := range [][]byte{
		[]byte("OpenJDK Server VM (17.0.9+9)"),
		[]byte("libfoo version 1.2.3"),
		[]byte("OpenSSL 1.1.1w"),
	} {
		var scratch blockGateScratch
		if len(blockCandidates(gate, &scratch, input)) > len(gate.ungated) {
			hit = input
			break
		}
	}
	if hit == nil {
		b.Fatal("could not find a perex block-gate hit input")
	}

	run := func(name string, input []byte) {
		b.Run(name, func(b *testing.B) {
			var scratch blockGateScratch
			blockCandidates(gate, &scratch, input)
			b.Run("no-sort", func(b *testing.B) {
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					blockCandidates(gate, &scratch, input)
				}
			})
			b.Run("with-sort", func(b *testing.B) {
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					sort.Ints(blockCandidates(gate, &scratch, input))
				}
			})
		})
	}
	run("no-hit", noHit)
	run("hit", hit)
}
