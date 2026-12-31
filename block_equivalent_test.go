package acregexp

import (
	"bytes"
	"context"
	"errors"
	"math/rand"
	"reflect"
	"sort"
	"testing"
)

func equivalentFixture(t *testing.T) *Database {
	t.Helper()
	return compileBlockVerifyTest(t,
		Expression{ID: 11, Pattern: `ab+c`, Flags: FlagSOMLeftmost},
		Expression{ID: 22, Pattern: `ab+c`, Flags: FlagSOMLeftmost},
		Expression{ID: 33, Pattern: `x\b`, Flags: FlagSOMLeftmost},
		Expression{ID: 44, Pattern: `x\b`, Flags: FlagSOMLeftmost},
	)
}

func equivalentUnshared(db *Database) *Database {
	copyDB := *db
	if db.blockGate != nil {
		gate := *db.blockGate
		gate.representatives = nil
		copyDB.blockGate = &gate
	}
	return &copyDB
}

func TestBlockEquivalentCompileDeserialize(t *testing.T) {
	db := equivalentFixture(t)
	encoded, err := db.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := Deserialize(encoded)
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []*Database{db, loaded} {
		if candidate.blockGate == nil || len(candidate.blockGate.representatives) != 2 {
			t.Fatal("loading did not derive the two exact duplicate graphs")
		}
		if candidate.blockGate.representatives[candidate.byteStarts[1]] != candidate.byteStarts[0] ||
			candidate.blockGate.representatives[candidate.byteStarts[3]] != candidate.byteStarts[2] {
			t.Fatal("fixed representatives differ from graph/metadata order")
		}
		binary, err := candidate.MarshalBinary()
		if err != nil || !bytes.Equal(binary, encoded) {
			t.Fatal("derived sharing changed serialization")
		}
	}
	if !reflect.DeepEqual(db.blockGate.representatives, loaded.blockGate.representatives) {
		t.Fatal("Compile and Deserialize derived different representatives")
	}
}

func TestBlockEquivalentCandidateMembershipAndFilters(t *testing.T) {
	db := equivalentFixture(t)
	a, b, x, y := db.byteStarts[0], db.byteStarts[1], db.byteStarts[2], db.byteStarts[3]
	w := blockVerifier{}
	w.prepare(db)
	for _, test := range []struct {
		starts, all, dfa, nfa []int
	}{
		{[]int{y, b, x, a, b, -1, len(db.states)}, []int{y, b, x, a}, []int{a}, []int{x}},
		{[]int{b, y}, []int{b, y}, []int{b}, []int{y}}, // Both representatives absent.
		{[]int{y, x, b}, []int{y, x, b}, []int{b}, []int{x}},
		{[]int{a, b}, []int{a, b}, []int{a}, nil},
		{nil, nil, nil, nil},
	} {
		w.collectStarts(db, test.starts)
		if !equalBlockStarts(w.allStarts, test.all) || !equalBlockStarts(w.dfaStarts, test.dfa) ||
			!equalBlockStarts(w.nfaStarts, test.nfa) || !sort.IntsAreSorted(w.dfaStarts) {
			t.Fatalf("candidate sharing changed membership: all=%v dfa=%v nfa=%v", w.allStarts, w.dfaStarts, w.nfaStarts)
		}
		for i, start := range w.allStarts {
			ordinal := w.byteStartOrdinal[start] - 1
			if !reflect.DeepEqual(w.allFilters[i], db.byteStartFilters[ordinal]) {
				t.Fatal("full original filter pairing changed")
			}
		}
		for i, start := range w.nfaStarts {
			ordinal := w.byteStartOrdinal[start] - 1
			if !reflect.DeepEqual(w.nfaFilters[i], db.byteStartFilters[ordinal]) {
				t.Fatal("shared NFA filter pairing changed")
			}
		}
	}
	w.startGeneration = ^uint32(0)
	w.collectStarts(db, []int{b, a, b})
	if w.startGeneration != 1 || len(w.allStarts) != 2 || !equalBlockStarts(w.dfaStarts, []int{a}) {
		t.Fatal("generation wrap lost the actual representative")
	}
	noGate := *db
	noGate.blockGate = nil
	w.prepare(&noGate)
	w.collectStarts(&noGate, db.byteStarts)
	if len(w.dfaStarts)+len(w.nfaStarts) != len(w.allStarts) {
		t.Fatal("sharing was used without a gate")
	}
	// NFA-only exact execution may share; this is not a frozen DFA fallback.
	if !verifyBlock(db, &w, "x ", []int{y, x}) || len(w.rt.nfaStarts) != 1 {
		t.Fatal("NFA-only execution did not use its proven representative")
	}
}

func TestBlockEquivalentRequiresCompleteOrderedGraph(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*Database)
	}{
		{"rune", func(d *Database) { d.states[d.byteStarts[1]].Rune++ }},
		{"any", func(d *Database) { s := &d.states[d.byteStarts[1]]; s.Any = !s.Any }},
		{"any-no-NL", func(d *Database) { s := &d.states[d.byteStarts[1]]; s.AnyNoNL = !s.AnyNoNL }},
		{"fold", func(d *Database) { s := &d.states[d.byteStarts[1]]; s.Fold = !s.Fold }},
		{"ranges", func(d *Database) { d.states[d.byteStarts[1]].Ranges = []rune{'a', 'b'} }},
		{"special", func(d *Database) { d.states[d.byteStarts[1]].Special = specialHorizontal }},
		{"assertion", func(d *Database) {
			s := &d.states[d.byteStarts[1]]
			s.Kind, s.Assert = stateAssert, assertEndText
		}},
		{"assertion-field", func(d *Database) { d.states[d.byteStarts[1]].Assert++ }},
		{"flags", func(d *Database) { d.patterns[1].Flags |= FlagMultiline }},
		{"non-accept-owner", func(d *Database) { d.states[d.byteStarts[1]].Pattern++ }},
		{"relative-start", func(d *Database) { d.byteStarts[1]++ }},
		{"ordered-edges", func(d *Database) {
			for i := d.patterns[0].Accept + 1; i < d.patterns[1].Accept; i++ {
				s := &d.states[i]
				if s.Kind == stateEpsilon && s.Out1 != s.Out2 && s.Out1 >= 0 && s.Out2 >= 0 {
					s.Out1, s.Out2 = s.Out2, s.Out1
					return
				}
			}
			t.Fatal("fixture has no ordered branch")
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			db := compileBlockVerifyTest(t, Expression{ID: 1, Pattern: `ab+c`}, Expression{ID: 2, Pattern: `ab+c`})
			if len(db.blockGate.representatives) != 1 {
				t.Fatal("fixture is not initially shared")
			}
			test.edit(db)
			budget := literalProofBudget{left: blockGateMaxWork}
			if got := buildBlockStartRepresentatives(db, &budget); len(got) != 0 {
				t.Fatalf("different complete graph/metadata was shared: %v", got)
			}
			// The full comparator must reject these differences independently
			// of the fingerprint, i.e. even if its bucket collides.
			a := blockRuleSegment{0, db.patterns[0].Accept + 1, db.byteStarts[0], 0}
			b := blockRuleSegment{a.end, db.patterns[1].Accept + 1, db.byteStarts[1], 1}
			equal, complete := equalBlockRuleSegments(db, a, b, &budget)
			if !complete || equal {
				t.Fatal("full comparison treated a fingerprint as equality proof")
			}
		})
	}
	// Identical selected literal and flags are not sufficient either.
	db := compileBlockVerifyTest(t,
		Expression{ID: 1, Pattern: `token[a-z]+`},
		Expression{ID: 2, Pattern: `token[0-9]+`},
		Expression{ID: 3, Pattern: `token[a-z]+$`},
	)
	if db.blockGate == nil || len(db.blockGate.representatives) != 0 {
		t.Fatal("same required literal hid different predicates/assertions")
	}
}

func TestBlockEquivalentRejectsAmbiguousLayoutAndLimits(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*Database)
	}{
		{"cross-edge", func(d *Database) { d.states[0].Out1 = d.byteStarts[1] }},
		{"unused-cross-edge", func(d *Database) { d.states[0].Out2 = d.byteStarts[1] }},
		{"bad-negative-edge", func(d *Database) { d.states[0].Out2 = -2 }},
		{"start-owner", func(d *Database) { d.byteStarts[1] = d.byteStarts[0] }},
		{"extra-accept", func(d *Database) { d.states[0].Kind = stateMatch }},
		{"accept-owner", func(d *Database) { d.states[d.patterns[1].Accept].Pattern = 0 }},
		{"accept-edge", func(d *Database) { d.states[d.patterns[0].Accept].Out2 = 0 }},
		{"unordered-accepts", func(d *Database) { d.patterns[1].Accept = d.patterns[0].Accept }},
		{"incomplete-tail", func(d *Database) { d.states = append(d.states, nfaState{}) }},
		{"missing-start", func(d *Database) { d.byteStarts = d.byteStarts[:1] }},
		{"extra-start", func(d *Database) { d.byteStarts = append(d.byteStarts, 0) }},
		{"unsupported-kind", func(d *Database) { d.states[0].Kind = stateFail }},
		{"quiet", func(d *Database) { d.patterns[1].Quiet = true }},
		{"single", func(d *Database) { d.patterns[1].Single = true }},
		{"extension", func(d *Database) { d.patterns[1].Ext.MinOffset = 1 }},
		{"track-all", func(d *Database) { d.trackAllStarts = true }},
		{"report-all", func(d *Database) { d.reportAllStarts = true }},
		{"unsupported-flags", func(d *Database) { d.patterns[1].Flags |= FlagQuiet }},
	} {
		t.Run(test.name, func(t *testing.T) {
			db := compileBlockVerifyTest(t, Expression{ID: 1, Pattern: `ab+c`}, Expression{ID: 2, Pattern: `ab+c`})
			test.edit(db)
			budget := literalProofBudget{left: blockGateMaxWork}
			if got := buildBlockStartRepresentatives(db, &budget); len(got) != 0 {
				t.Fatalf("ambiguous/unsupported graph was shared: %v", got)
			}
		})
	}
	db := equivalentFixture(t)
	for _, limit := range []int{0, 1, len(db.states) + len(db.patterns), 100} {
		work := literalProofBudget{left: limit}
		if got := buildBlockStartRepresentatives(db, &work); len(got) != 0 || work.left < 0 {
			t.Fatalf("partial proof survived exhaustion: limit=%d left=%d", limit, work.left)
		}
	}
	full := literalProofBudget{left: blockGateMaxWork}
	if len(buildBlockStartRepresentatives(db, &full)) != 2 {
		t.Fatal("full-budget fixture did not share")
	}
	// Exhaust after the first group was already proved: no partial map may
	// escape when later validation/comparison cannot be completed.
	partial := literalProofBudget{left: blockGateMaxWork - full.left - 1}
	if got := buildBlockStartRepresentatives(db, &partial); got != nil {
		t.Fatal("a partial representative map survived late exhaustion")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	work := literalProofBudget{left: blockGateMaxWork, ctx: ctx}
	if got := buildBlockStartRepresentatives(db, &work); got != nil || !work.canceled {
		t.Fatal("canceled sharing derivation was retained")
	}
	if gate, err := buildBlockGate(ctx, db); gate != nil || !errors.Is(err, ErrCompileCanceled) {
		t.Fatalf("gate cancellation behavior changed: %v", err)
	}
}

func TestBlockEquivalentFrozenAndLiveSubsetFallback(t *testing.T) {
	db := equivalentFixture(t)
	for _, test := range []struct {
		name   string
		config lazyDFAConfig
		live   bool
	}{
		{"initial-freeze", lazyDFAConfig{maxStates: 8, maxBytes: 1}, false},
		{"live-state-limit", lazyDFAConfig{maxStates: 2, maxBytes: 1 << 20}, true},
		{"live-byte-limit", lazyDFAConfig{maxStates: 100, maxBytes: 2900}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, disableFilters := range []bool{false, true} {
				w := blockVerifier{config: test.config, disableStartFilters: disableFilters}
				if got := verifyBlock(db, &w, "abbbc", db.byteStarts); !got {
					t.Fatal("fallback lost a live match")
				}
				if !w.dfa.frozen || !equalBlockStarts(w.rt.nfaStarts, w.allStarts) {
					t.Fatal("fallback did not restore complete original candidates")
				}
				if !disableFilters && !reflect.DeepEqual(w.rt.nfaStartFilters, w.allFilters) {
					t.Fatal("fallback did not restore complete original filters")
				}
				if test.live && (w.dfa.current == 0 || len(w.dfa.states[w.dfa.current].subset) == 0) {
					t.Fatal("exhaustion did not occur with a nonempty live subset")
				}
				if w.rt.pos != uint64(len("abbbc")) {
					t.Fatalf("fallback replayed/skipped bytes: pos=%d", w.rt.pos)
				}
				for _, data := range []string{"abbb", "x", "noise", "abbbc"} {
					if got, want := verifyBlock(db, &w, data, db.byteStarts), scanBlockVisible(t, db, []byte(data)); got != want {
						t.Fatal("frozen scratch reuse or EOF result differs")
					}
				}
			}
		})
	}
}

func TestBlockEquivalentAnyAndFullScanDifferential(t *testing.T) {
	db := equivalentFixture(t)
	encoded, _ := db.MarshalBinary()
	loaded, err := Deserialize(encoded)
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []*Database{db, loaded} {
		original := equivalentUnshared(candidate)
		sharedScratch, _ := AllocateScratch(candidate)
		plainScratch, _ := AllocateScratch(original)
		sharedScan, _ := AllocateScratch(candidate)
		plainScan, _ := AllocateScratch(original)
		inputs := []string{"", "a", "abbbc", "abbb", "x", "x ", "xx", "\nx", "\x00abbbc", "\xffx "}
		random := rand.New(rand.NewSource(20261230))
		const alphabet = "abcx \n\x00\xff"
		for i := 0; i < 200; i++ {
			value := make([]byte, random.Intn(50))
			for j := range value {
				value[j] = alphabet[random.Intn(len(alphabet))]
			}
			inputs = append(inputs, string(value))
		}
		for index, input := range inputs {
			var matches, expected []Match
			e1 := candidate.ScanWithScratch(sharedScan, []byte(input), func(m Match) error { matches = append(matches, m); return nil })
			e2 := original.ScanWithScratch(plainScan, []byte(input), func(m Match) error { expected = append(expected, m); return nil })
			if e1 != e2 || !reflect.DeepEqual(matches, expected) {
				t.Fatalf("full Scan IDs/spans/flags/order differ at input %d", index)
			}
			a, ea := candidate.Any([]byte(input), sharedScratch)
			b, eb := original.Any([]byte(input), plainScratch)
			c, ec := candidate.AnyString(input, sharedScratch)
			d, ed := original.AnyString(input, plainScratch)
			if ea != eb || ec != ed || ea != ec || a != b || a != c || c != d || a != (len(expected) != 0) {
				t.Fatalf("Any/AnyString results or errors differ at input %d", index)
			}
		}
		if got, err := candidate.AnyString("x", plainScratch); got || err == nil {
			t.Fatal("foreign scratch error was lost")
		}
		if got, err := candidate.Any([]byte("x"), plainScratch); got || err == nil {
			t.Fatal("foreign scratch byte API error was lost")
		}
	}
	eofOnly := compileBlockVerifyTest(t,
		Expression{ID: 1, Pattern: `token.+\z`, Flags: FlagSOMLeftmost},
		Expression{ID: 2, Pattern: `token.+\z`, Flags: FlagSOMLeftmost},
	)
	if eofOnly.blockGate == nil || len(eofOnly.blockGate.representatives) != 1 {
		t.Fatal("EOF assertion fixture did not derive sharing")
	}
	for _, input := range []string{"", "token", "tokenx", "tokenx\n", "xx tokenx"} {
		want := scanBlockVisible(t, eofOnly, []byte(input))
		if got, err := eofOnly.AnyString(input, nil); got != want || err != nil {
			t.Fatal("shared EOF assertion changed acceptance")
		}
	}
	// EOF assertions and nullable rules stay in NFA, including an empty block.
	eof := compileBlockVerifyTest(t,
		Expression{ID: 1, Pattern: `a*$`, Flags: FlagAllowEmpty | FlagSOMLeftmost},
		Expression{ID: 2, Pattern: `a*$`, Flags: FlagAllowEmpty | FlagSOMLeftmost},
		Expression{ID: 3, Pattern: `token.+z`},
	)
	if eof.blockGate == nil || len(eof.blockGate.representatives) != 1 {
		t.Fatal("nullable fixture did not derive sharing")
	}
	for _, input := range []string{"", "aaa", "b", "b\n"} {
		want := scanBlockVisible(t, eof, []byte(input))
		if got, err := eof.AnyString(input, nil); got != want || err != nil {
			t.Fatal("nullable/EOF sharing changed acceptance")
		}
	}
}
