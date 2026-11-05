package acregexp

import (
	"bytes"
	"fmt"
	"reflect"
	"testing"
)

// Negative width uses a separate empty final call; other widths mark the
// last data chunk final. Both are valid APIs with different gate horizons.
func scanGateChunks(t testing.TB, p *Program, data []byte, width int) ([]Match, *Scanner) {
	t.Helper()
	if width < 0 {
		return scanPlanChunks(t, p, data, 0)
	}
	s := p.NewScanner()
	var matches []Match
	emit := func(m Match) bool { matches = append(matches, m); return true }
	if width == 0 {
		width = len(data) + 1
	}
	for start := 0; start < len(data); start += width {
		end := start + width
		if end > len(data) {
			end = len(data)
		}
		if err := s.ScanBytes(data[start:end], end == len(data), emit); err != nil {
			t.Fatal(err)
		}
	}
	if len(data) == 0 {
		if err := s.ScanBytes(nil, true, emit); err != nil {
			t.Fatal(err)
		}
	}
	return matches, s
}

func TestGateUnionProof(t *testing.T) {
	for _, tc := range []struct {
		expr        string
		mode        InputMode
		left, right string
		want        LiteralProofStatus
	}{
		{`.*(foo|bar)`, ByteMode, "foo", "bar", LiteralProven},
		{`a.*b|c.*d`, ByteMode, "b", "d", LiteralProven},
		{`.*aba|.*b`, ByteMode, "aba", "b", LiteralProven},
		{`(foo|bar)?`, ByteMode, "foo", "bar", LiteralUnproven},
		{`.*(foo|bar|baz)`, ByteMode, "foo", "bar", LiteralUnproven},
		{`.*a\Kfoo|.*b\Kbar`, ByteMode, "foo", "bar", LiteralProven},
		{`.*(éx|界q)`, UTF8Mode, "éx", "界q", LiteralProven},
		{`.*(?i:foo)|.*bar`, ByteMode, "foo", "bar", LiteralUnproven},
	} {
		states, start, mode, err := proofNFA(tc.expr, tc.mode)
		if err != nil {
			t.Fatal(err)
		}
		literals := []Literal{[]byte(tc.left), []byte(tc.right)}
		budget := literalProofBudget{left: defaultMaxProofStates}
		proof := proveGuardUnion(states, start, []uint32{0, 1}, literals, mode, &budget, 0)
		if proof.Status != tc.want || proof.MaxEnd != 0 || proof.Work+budget.left != defaultMaxProofStates {
			t.Fatalf("expr=%q got=%+v want=%v", tc.expr, proof, tc.want)
		}
	}
	states, start, mode, err := proofNFA(`.*(foo|bar)`, ByteMode)
	if err != nil {
		t.Fatal(err)
	}
	for _, limit := range []int{0, 1, 4, 16, 64} {
		budget := literalProofBudget{left: limit}
		proof := proveGuardUnion(states, start, []uint32{0, 1}, []Literal{[]byte("foo"), []byte("bar")}, mode, &budget, 0)
		if proof.Work > limit || proof.States > proof.Work || budget.left < 0 {
			t.Fatalf("unbounded gate proof: %+v", proof)
		}
	}
}

func TestGateDifferential(t *testing.T) {
	for _, tc := range []struct {
		rules []Rule
		data  string
		mode  InputMode
	}{
		{[]Rule{{Expr: `.*foo`}}, "no required word", ByteMode},
		{[]Rule{{Expr: `.*foo`}}, "xxfoo xfoo tail", ByteMode},
		{[]Rule{{Expr: `a.*b`}}, "aaaacccaaaa", ByteMode},
		{[]Rule{{Expr: `a.*b`}}, "aaabaaab", ByteMode},
		{[]Rule{{Expr: `.*(foo|bar)`}}, "no union member", ByteMode},
		{[]Rule{{Expr: `.*(foo|bar)`}}, "foobarbazfoo", ByteMode},
		{[]Rule{{Expr: `(foo|bar).*z`}}, "foobarfoobar", ByteMode},
		{[]Rule{{Expr: `.*ab|.*cdefgh`}}, "cdefgh abab cdefgh", ByteMode},
		{[]Rule{{Expr: `.*aba|.*b|.*zz`}}, "abababzzabazz", ByteMode},
		{[]Rule{{Expr: `.*a\Kfoo|.*b\Kbar`}}, "afoobbarabar", ByteMode},
		{[]Rule{{Expr: `.*foo\K`}}, "foofoofoo", ByteMode},
		{[]Rule{{ID: 9, Expr: `.*missing`, Priority: -1}, {ID: 1, Expr: `a+?`}}, "aaaa aa", ByteMode},
		{[]Rule{{ID: 9, Expr: `.*missing`}, {ID: 1, Expr: `.*foo`, Priority: 1}}, "xfoofoox", ByteMode},
		{[]Rule{{Expr: `(?m:^[a-z]*foo$)`}}, "xxfoo\nbar\nfoo\n", ByteMode},
		{[]Rule{{Expr: `.*\bfoo\b`}}, "a foo bar foo!", ByteMode},
		{[]Rule{{Expr: `.*\Rfoo|.*bar`}}, "\r\nfoo xxbar\nfoo", ByteMode},
		{[]Rule{{Expr: `.*(éx|界q)`}}, "éxzz界qéx", UTF8Mode},
		{[]Rule{{Expr: `.*(?i:k)foo`}}, "Kfoo kfoo", UTF8Mode},
		{[]Rule{{ID: 1, Expr: `\xA9.*z`}, {ID: 2, Expr: `(*UTF8).*(éx|界q)`}}, "éxéz界q", ByteMode},
		{[]Rule{{Expr: `.*\xFFx`}}, "a\xffx\xffx", ByteMode},
		{[]Rule{{ID: 1, Expr: `.*missing`}, {ID: 2, Expr: `x*?`, Priority: 1}}, "xxx", ByteMode},
	} {
		for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			for _, dfa := range []bool{false, true} {
				options := Options{InputMode: tc.mode, MatchMode: mode, EnableDFA: dfa}
				on, err := CompileSet(tc.rules, options)
				if err != nil {
					t.Fatal(err)
				}
				active := false
				for _, a := range on.Explain() {
					active = active || a.GateActive
				}
				if !active {
					t.Fatalf("fixture has no gate: %+v", on.Explain())
				}
				options.DisablePrefilter = true
				off, err := CompileSet(tc.rules, options)
				if err != nil {
					t.Fatal(err)
				}
				want, _ := scanPlanChunks(t, off, []byte(tc.data), 0)
				for _, width := range []int{-1, 0, 1, 2, 3, 7, 31} {
					got, _ := scanGateChunks(t, on, []byte(tc.data), width)
					if !reflect.DeepEqual(got, want) {
						t.Fatalf("rules=%+v mode=%d dfa=%t width=%d got=%v want=%v", tc.rules, mode, dfa, width, got, want)
					}
				}
			}
		}
	}
}

func TestGateStreamingHistoryAndCache(t *testing.T) {
	for _, dfa := range []bool{false, true} {
		p, err := CompileSet([]Rule{{Expr: `.*foo`}}, Options{EnableDFA: dfa})
		if err != nil {
			t.Fatal(err)
		}
		s := p.NewScanner()
		var got []Match
		emit := func(m Match) bool { got = append(got, m); return true }
		for _, chunk := range []string{"aaaa", "f", "o"} {
			if err := s.ScanBytes([]byte(chunk), false, emit); err != nil {
				t.Fatal(err)
			}
			stats := s.Stats()
			if !stats.GateActive || stats.GateFinal || stats.GateRejected != 0 || s.ordered.gate.rejects(0) || len(s.ordered.raw) == 0 {
				t.Fatalf("a missing chunk literal discarded live history: %+v", stats)
			}
		}
		if err := s.ScanBytes([]byte("o"), true, emit); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, []Match{{RuleID: 0, Start: 0, End: 7}}) || s.Stats().GateRejected != 0 {
			t.Fatalf("cross-chunk history lost: %v %+v", got, s.Stats())
		}
		s.Reset()
		if stats := s.Stats(); stats.GateScanned != 0 || stats.GateFinal || stats.GateRejected != 0 {
			t.Fatalf("Reset retained gate state: %+v", stats)
		}
		if err := s.ScanBytes([]byte("absent"), true, nil); err != nil {
			t.Fatal(err)
		}
		if stats := s.Stats(); stats.GateRejected != 1 || stats.NFAStateVisits != 0 {
			t.Fatalf("missing final rejection: %+v", stats)
		}
	}
	// A higher-priority failing rule may already have delayed a lower
	// result and populated the cache. Final rejection must preserve that
	// pending match, invalidating old transitions before caching steps
	// under the now-fixed final gate.
	rules := []Rule{{ID: 9, Expr: `.*missing`, Priority: -1}, {ID: 1, Expr: `a+?`}}
	p, err := CompileSet(rules, Options{EnableDFA: true, MatchMode: FindAllNonOverlapping})
	if err != nil {
		t.Fatal(err)
	}
	s := p.NewScanner()
	var got []Match
	emit := func(m Match) bool { got = append(got, m); return true }
	data := bytes.Repeat([]byte("a"), 128)
	if err := s.ScanBytes(data, false, emit); err != nil {
		t.Fatal(err)
	}
	before := s.Stats()
	if !s.ordered.haveMatch || before.DFAHits == 0 {
		t.Fatalf("cache/pending fixture inactive: %+v", before)
	}
	if err := s.ScanBytes(nil, true, emit); err != nil {
		t.Fatal(err)
	}
	off, err := CompileSet(rules, Options{DisablePrefilter: true, MatchMode: FindAllNonOverlapping})
	if err != nil {
		t.Fatal(err)
	}
	want, _ := scanPlanChunks(t, off, data, 0)
	after := s.Stats()
	if !reflect.DeepEqual(got, want) || after.GateRejected != 1 || after.DFAMisses <= before.DFAMisses || after.DFABytes > defaultMaxDFABytes {
		t.Fatalf("unsafe final/cache pruning: got=%v want=%v before=%+v after=%+v", got, want, before, after)
	}
}

func TestGateCacheInvalidationCharges(t *testing.T) {
	p, err := CompileSet([]Rule{{Expr: `.*missing`}, {ID: 1, Expr: `a+?`}}, Options{EnableDFA: true})
	if err != nil {
		t.Fatal(err)
	}
	s := p.NewScanner()
	if err := s.ScanBytes(bytes.Repeat([]byte("a"), 64), false, nil); err != nil {
		t.Fatal(err)
	}
	cache := s.ordered.cache
	before, hits, states := cache.bytes, cache.hits, len(cache.states)
	charged := int64(0)
	for _, state := range cache.states {
		for _, transition := range state.transitions {
			if transition != nil {
				charged += int64(96 + 4*len(transition.sources))
			}
		}
	}
	if charged == 0 {
		t.Fatal("fixture has no cached transitions")
	}
	cache.invalidateTransitions()
	if cache.bytes != before-charged || cache.hits != hits || len(cache.states) != states || cache.frozen {
		t.Fatalf("invalidation changed state/counter charges: %+v", cache)
	}
	cache.invalidateTransitions()
	if cache.bytes != before-charged {
		t.Fatal("transition refund applied twice")
	}
	cache.frozen = true
	cache.invalidateTransitions()
	if !cache.frozen || cache.bytes != before-charged {
		t.Fatal("invalidation resurrected a frozen cache")
	}
}

func TestGateBudgetsHistoryAndValidation(t *testing.T) {
	rules := []Rule{{Expr: `.*(foo|bar)`}}
	p, err := CompileSet(rules, Options{})
	if err != nil || !p.Explain()[0].GateActive {
		t.Fatalf("union gate: %v %v", p, err)
	}
	stats := p.NewScanner().Stats()
	for _, limits := range []Limits{{MaxACBytes: stats.GateBytes - 1}, {MaxACBytes: 4096}, {MaxProofStates: 1}, {MaxLiteralsPerClause: 1}} {
		q, err := CompileSet(rules, Options{Limits: limits})
		if err != nil {
			t.Fatal(err)
		}
		if q.Explain()[0].GateActive || q.NewScanner().Stats().GateActive {
			t.Fatalf("gate exceeded limits %+v", limits)
		}
		got, _ := scanPlanChunks(t, q, []byte("xxxfoo"), 1)
		if len(got) != 1 || got[0].Start != 0 {
			t.Fatalf("budget changed matches: %v", got)
		}
	}
	// The total AC allowance covers both indexes; a gate cannot consume
	// the positional index's already-charged storage a second time.
	both, err := CompileSet([]Rule{{Expr: `a.*b`}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	bothStats := both.NewScanner().Stats()
	if !bothStats.GateActive || !bothStats.PrefilterActive {
		t.Fatalf("complementary gate fixture inactive: %+v", bothStats)
	}
	limit := bothStats.GateBytes + prefixBytesWithoutRootOrder(both.ordered.prefix) - 1
	bounded, err := CompileSet([]Rule{{Expr: `a.*b`}}, Options{Limits: Limits{MaxACBytes: limit}})
	if err != nil {
		t.Fatal(err)
	}
	if bounded.NewScanner().Stats().GateActive || !bounded.NewScanner().Stats().PrefilterActive {
		t.Fatalf("combined budget not enforced: %+v", bounded.NewScanner().Stats())
	}
	longUnion := []Rule{{Expr: `.*(abcdefghijklmnopqrst|uvwxyz0123456789)`}}
	long, err := CompileSet(longUnion, Options{})
	if err != nil {
		t.Fatal(err)
	}
	partial, err := CompileSet(longUnion, Options{Limits: Limits{MaxACBytes: long.NewScanner().Stats().GateBytes - 1}})
	if err != nil {
		t.Fatal(err)
	}
	match, _ := scanGateChunks(t, partial, []byte("xxuvwxyz0123456789"), 0)
	if partial.Explain()[0].GateActive || len(match) != 1 || match[0].Start != 0 {
		t.Fatalf("partial OR index lost its later member: %+v matches=%v", partial.Explain(), match)
	}
	snapshot := p.Explain()
	snapshot[0].GateProof.Atoms[0] ^= 1
	if reflect.DeepEqual(snapshot[0].GateProof, p.Explain()[0].GateProof) {
		t.Fatal("GateProof aliases Explain")
	}
	// Seeing a condition before a non-overlap cursor must remain remembered.
	p, err = CompileSet([]Rule{{Expr: `[^!]*foo`}}, Options{MatchMode: FindAllNonOverlapping})
	if err != nil {
		t.Fatal(err)
	}
	s := p.NewScanner()
	if err := s.ScanBytes([]byte("foo!"), false, nil); err != nil {
		t.Fatal(err)
	}
	scanned := s.Stats().GateScanned
	if err := s.ScanBytes(bytes.Repeat([]byte("!"), 1024), true, nil); err != nil {
		t.Fatal(err)
	}
	if s.Stats().GateRejected != 0 || s.Stats().GateScanned != scanned {
		t.Fatalf("seen history reset or needless AC work: %+v", s.Stats())
	}
	p, err = CompileSet([]Rule{{Expr: `.*(éx|界q)`}}, Options{InputMode: UTF8Mode})
	if err != nil {
		t.Fatal(err)
	}
	s = p.NewScanner()
	if err := s.ScanBytes([]byte{0xff}, true, nil); err == nil || s.Stats().GateRejected != 1 {
		t.Fatalf("all-rejected gate skipped UTF-8 validation: %+v err=%v", s.Stats(), err)
	}
	s.Reset()
	if err := s.ScanBytes([]byte("éx"), false, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.ScanBytes([]byte{0xff}, true, nil); err == nil {
		t.Fatal("gate hit skipped UTF-8 validation after FindAny")
	}
}

func TestGateWorkAndBoundedStorage(t *testing.T) {
	rules := make([]Rule, 16)
	for i := range rules {
		rules[i] = Rule{ID: uint32(i), Expr: fmt.Sprintf(".*keyword%02d", i)}
	}
	data := bytes.Repeat([]byte("x"), 4096)
	on, err := CompileSet(rules, Options{})
	if err != nil {
		t.Fatal(err)
	}
	off, err := CompileSet(rules, Options{DisablePrefilter: true})
	if err != nil {
		t.Fatal(err)
	}
	a, s := scanGateChunks(t, on, data, 0)
	b, baseline := scanGateChunks(t, off, data, 0)
	if !reflect.DeepEqual(a, b) || s.Stats().GateRejected != 16 || s.Stats().NFAStateVisits != 0 || baseline.Stats().NFAStateVisits == 0 {
		t.Fatalf("gate did not remove proved failures: on=%+v off=%+v", s.Stats(), baseline.Stats())
	}
	t.Logf("on=%+v off=%+v", s.Stats(), baseline.Stats())
	p, err := CompileSet(rules, Options{EnableDFA: true, Limits: Limits{MaxBufferedBytes: 256}})
	if err != nil {
		t.Fatal(err)
	}
	s = p.NewScanner()
	chunk := data[:128]
	for i := 0; i < 64; i++ {
		if err := s.ScanBytes(chunk, false, nil); err != nil {
			t.Fatal(err)
		}
		if s.Stats().GateRejected != 0 || s.Stats().BufferedBytes != 0 {
			t.Fatalf("stream lost histories or retained input: %+v", s.Stats())
		}
	}
	if allocs := testing.AllocsPerRun(100, func() {
		if err := s.ScanBytes(chunk, false, nil); err != nil {
			t.Fatal(err)
		}
	}); allocs != 0 {
		t.Fatalf("warm gate allocates %f", allocs)
	}
	if err := s.ScanBytes(nil, true, nil); err != nil {
		t.Fatal(err)
	}
	if stats := s.Stats(); stats.GateRejected != 16 || stats.PeakBufferedBytes > 256 || stats.GateScanned != uint64(128*(64+101)) {
		t.Fatalf("storage/work not bounded: %+v", stats)
	}
}

func TestGateBitmapBoundaries(t *testing.T) {
	rules := make([]Rule, 129)
	for i := range rules {
		rules[i] = Rule{ID: uint32(len(rules) - i), Expr: fmt.Sprintf(".*word%03d", i)}
	}
	p, err := CompileSet(rules, Options{EnableDFA: true})
	if err != nil {
		t.Fatal(err)
	}
	s := p.NewScanner()
	if err := s.ScanBytes([]byte("word0"), false, nil); err != nil {
		t.Fatal(err)
	}
	tail := []byte("00 word063 word064 word127 word128")
	var matches []Match
	if err := s.ScanBytes(tail, true, func(m Match) bool {
		matches = append(matches, m)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	seen := map[int]bool{0: true, 63: true, 64: true, 127: true, 128: true}
	for rule := range rules {
		if s.ordered.gate.rejects(rule) == seen[rule] {
			t.Fatalf("wrong seen bit at rule %d", rule)
		}
	}
	if s.Stats().GateRejected != 124 || len(matches) != 1 ||
		matches[0].RuleID != 1 || matches[0].Start != 0 || matches[0].End != int64(5+len(tail)) {
		t.Fatalf("bitmap or original/sorted rule mapping changed: matches=%v stats=%+v", matches, s.Stats())
	}
	s.Reset()
	if err := s.ScanBytes([]byte("absent"), true, nil); err != nil {
		t.Fatal(err)
	}
	if s.Stats().GateRejected != len(rules) || s.Stats().NFAStateVisits != 0 {
		t.Fatalf("Reset left high seen bits behind: %+v", s.Stats())
	}
}

func TestGateCompactedRootOrderAndCounters(t *testing.T) {
	rules := make([]Rule, 6)
	for i := range rules {
		expr := fmt.Sprintf(".*word%02d", i)
		if i%2 == 0 {
			expr = "(*UTF8)" + expr
		}
		rules[i] = Rule{ID: uint32(6 - i), Expr: expr, Priority: i % 3}
	}
	p, err := CompileSet(rules, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for mask := 0; mask < 1<<len(rules); mask++ {
		var data []byte
		for rule := range rules {
			if mask&(1<<rule) != 0 {
				data = append(data, fmt.Sprintf("word%02d ", rule)...)
			}
		}
		for _, runeBoundary := range []bool{false, true} {
			for stop := 0; stop <= len(rules); stop++ {
				m := newOrderedMachine(p.ordered, p.options)
				m.pos = 7
				m.gate.scan(data, true)
				if m.gate.rejected != 0 {
					m.compactGateRoots()
					if len(m.gatedRoots) != len(rules)-m.gate.rejected ||
						int64(cap(m.gatedRoots))*24 > int64(len(rules))*24 {
						t.Fatal("compacted roots exceeded their charged workspace")
					}
				}
				// Reference the original ordered loop, including its
				// mixed-rune eligibility check before gate rejection.
				var want []orderedThread
				var skipped uint64
				for index, state := range m.program.starts {
					if !runeBoundary && m.program.stateUTF8[state] {
						continue
					}
					if m.gate.rejects(m.program.startRules[index]) {
						skipped++
						continue
					}
					want = append(want, orderedThread{state: state, start: m.pos, source: 9})
					if stop != 0 && len(want) == stop {
						break
					}
				}
				var got []orderedThread
				m.seedRoots(func(seed orderedThread) bool {
					got = append(got, seed)
					return stop == 0 || len(got) != stop
				}, runeBoundary, 9, 'w', true)
				if !reflect.DeepEqual(got, want) || m.gate.skipped != skipped {
					t.Fatalf("mask=%06b runeBoundary=%t stop=%d got=%v want=%v skipped=%d want=%d",
						mask, runeBoundary, stop, got, want, m.gate.skipped, skipped)
				}
			}
		}
	}
}

func TestGateRootWorkspaceAndReuse(t *testing.T) {
	rules := []Rule{{Expr: `.*missing`}, {ID: 1, Expr: `.*foo`}, {ID: 2, Expr: `.*bar`}}
	p, err := CompileSet(rules, Options{})
	if err != nil {
		t.Fatal(err)
	}
	oldAllowance := p.NewScanner().Stats().GateBytes - int64(len(rules))*24
	bounded, err := CompileSet(rules, Options{Limits: Limits{MaxACBytes: oldAllowance}})
	if err != nil {
		t.Fatal(err)
	}
	if bounded.NewScanner().Stats().GateActive {
		t.Fatal("root workspace was omitted from the shared AC budget")
	}
	got, _ := scanGateChunks(t, bounded, []byte("foo bar"), 0)
	want, _ := scanGateChunks(t, p, []byte("foo bar"), 0)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("root workspace fallback changed matches: got=%v want=%v", got, want)
	}
	m := newOrderedMachine(p.ordered, p.options)
	m.gate.scan([]byte("foo"), false)
	if m.gatedRoots != nil {
		t.Fatal("streaming input prematurely allocated a filtered root list")
	}
	m.gate.scan([]byte("bar"), true)
	m.compactGateRoots()
	root := &m.gatedRoots[0]
	if allocs := testing.AllocsPerRun(100, func() {
		m.seedRoots(func(orderedThread) bool { return true }, true, 0, 'f', true)
	}); allocs != 0 {
		t.Fatalf("compacted root iteration allocates: %f", allocs)
	}
	if &m.gatedRoots[0] != root {
		t.Fatal("root iteration rebuilt the fixed final list")
	}
	s := p.NewScanner()
	if err := s.ScanBytes([]byte("foo bar"), true, nil); err != nil {
		t.Fatal(err)
	}
	s.Reset()
	if s.ordered.gatedRoots != nil || s.ordered.gateTail != 0 || s.ordered.gateByteTail != 0 {
		t.Fatal("Reset retained a final root list or gap counters")
	}
}

func FuzzGateDifferential(f *testing.F) {
	f.Add([]byte{0, 0, 1, 1, 2, 2}, []byte("foo bar"), uint8(1), false, false)
	f.Add([]byte{3, 1, 4, 2, 5, 0}, []byte("éx界q"), uint8(2), true, false)
	f.Add([]byte{1, 0, 3, 1, 4, 2}, []byte("éxz"), uint8(3), false, true)
	f.Fuzz(func(t *testing.T, choices, input []byte, width uint8, utf, mixed bool) {
		if len(choices) < 6 || len(choices) > 24 || len(input) > 128 {
			return
		}
		catalog := []string{`.*foo`, `.*(foo|bar)`, `a.*b`, `.*ab|.*cdefgh`, `.*foo\K`,
			`.*a\Kfoo|.*b\Kbar`, `[^!]*foo`, `(?m:^[a-z]*foo$)`, `.*\bfoo\b`, `a+?`, `x*?`, `(foo|bar).*z`}
		mode := ByteMode
		if utf && !mixed {
			mode = UTF8Mode
			catalog = []string{`.*(éx|界q)`, `é.*界`, `.*éx\K`, `.*(?i:k)foo`, `x*?`}
		}
		alphabet := []rune("aabbccddeefghimnorsxyz! \né界")
		var text []rune
		for _, value := range input {
			text = append(text, alphabet[int(value)%len(alphabet)])
		}
		data := []byte(string(text))
		rules := make([]Rule, 3)
		for i := range rules {
			rules[i] = Rule{ID: uint32(3 - i), Expr: catalog[int(choices[2*i])%len(catalog)], Priority: int(int8(choices[2*i+1])) % 3}
		}
		if mixed {
			rules[0].Expr = `\xA9.*z`
			rules[2].Expr = `(*UTF8).*(éx|界q)`
		}
		var limits Limits
		switch choices[0] % 5 {
		case 1:
			limits.MaxACBytes = 6000
		case 2:
			limits.MaxProofStates = 96
		case 3:
			limits.MaxLiteralsPerClause = 1
		case 4:
			limits.MaxGuardClauses = 1
		}
		for _, modeMatch := range []MatchMode{FindAny, FindAllNonOverlapping} {
			off, err := CompileSet(rules, Options{InputMode: mode, MatchMode: modeMatch, DisablePrefilter: true})
			if err != nil {
				t.Fatal(err)
			}
			want, _ := scanPlanChunks(t, off, data, 0)
			for _, dfa := range []bool{false, true} {
				p, err := CompileSet(rules, Options{InputMode: mode, MatchMode: modeMatch, EnableDFA: dfa, Limits: limits})
				if err != nil {
					t.Fatal(err)
				}
				for _, a := range p.Explain() {
					limit := limits.MaxProofStates
					if limit == 0 {
						limit = defaultMaxProofStates
					}
					if clauseWork(a) > limit {
						t.Fatalf("proof budget exceeded: %+v", a)
					}
				}
				for _, chunk := range []int{-1, 0, int(width)%17 + 1} {
					got, _ := scanGateChunks(t, p, data, chunk)
					if !reflect.DeepEqual(got, want) {
						t.Fatalf("rules=%+v dfa=%t chunk=%d data=%q got=%v want=%v", rules, dfa, chunk, data, got, want)
					}
				}
			}
		}
	})
}

func BenchmarkRuleGate(b *testing.B) {
	rules := make([]Rule, 16)
	for i := range rules {
		rules[i] = Rule{ID: uint32(i), Expr: fmt.Sprintf(".*keyword%02d", i)}
	}
	data := bytes.Repeat([]byte("x"), 4096)
	for _, stream := range []bool{false, true} {
		for _, disabled := range []bool{false, true} {
			for _, dfa := range []bool{false, true} {
				b.Run(fmt.Sprintf("stream=%t/disabled=%t/dfa=%t", stream, disabled, dfa), func(b *testing.B) {
					p, err := CompileSet(rules, Options{DisablePrefilter: disabled, EnableDFA: dfa})
					if err != nil {
						b.Fatal(err)
					}
					s := p.NewScanner()
					if stream {
						if err := s.ScanBytes(data, false, nil); err != nil {
							b.Fatal(err)
						}
					}
					b.SetBytes(int64(len(data)))
					b.ReportAllocs()
					b.ResetTimer()
					for i := 0; i < b.N; i++ {
						if !stream {
							s = p.NewScanner()
						}
						if err := s.ScanBytes(data, !stream, nil); err != nil {
							b.Fatal(err)
						}
					}
				})
			}
		}
	}
}

func BenchmarkRuleGateDenseConditions(b *testing.B) {
	rules := make([]Rule, 16)
	data := bytes.Repeat([]byte("x"), 4096)
	for i := range rules {
		word := fmt.Sprintf("keyword%02d", i)
		rules[i] = Rule{ID: uint32(i), Expr: ".*" + word}
		if i < len(rules)-1 {
			data = append(data, word...)
		}
	}
	for _, disabled := range []bool{false, true} {
		for _, dfa := range []bool{false, true} {
			b.Run(fmt.Sprintf("disabled=%t/dfa=%t", disabled, dfa), func(b *testing.B) {
				p, err := CompileSet(rules, Options{DisablePrefilter: disabled, EnableDFA: dfa})
				if err != nil {
					b.Fatal(err)
				}
				b.SetBytes(int64(len(data)))
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if err := p.NewScanner().ScanBytes(data, true, nil); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
