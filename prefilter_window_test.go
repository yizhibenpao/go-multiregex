package acregexp

import (
	"bytes"
	"fmt"
	"reflect"
	"testing"
)

func TestLiteralWindowDistance(t *testing.T) {
	for _, tc := range []struct {
		expr, literal string
		mode          InputMode
		window, end   int
		want          LiteralProofStatus
	}{
		{`a?bc`, "bc", ByteMode, 3, 3, LiteralProven},
		{`a?bc`, "bc", ByteMode, 2, 0, LiteralUnproven},
		{`a?bc`, "bc", ByteMode, 1, 0, LiteralUnproven},
		{`a?bc`, "bc", ByteMode, 0, 0, LiteralUnproven},
		{`a?bc`, "bc", ByteMode, -1, 0, LiteralUnproven},
		{`(?:a|aba)bc`, "bc", ByteMode, 5, 5, LiteralProven},
		{`(?:a?|b?){0,6}c`, "c", ByteMode, 13, 7, LiteralProven},
		{`(?:a?b?){0,6}c`, "c", ByteMode, 13, 13, LiteralProven},
		{`[0-9]{0,4}foo.*bar`, "foo", ByteMode, 7, 7, LiteralProven},
		{`[0-9]{0,4}foo.*bar`, "bar", ByteMode, 4096, 0, LiteralUnproven},
		{`foo.*bar`, "foo", ByteMode, 3, 3, LiteralProven},
		{`.*foo`, "foo", ByteMode, 4096, 0, LiteralUnproven},
		{`(?:a|b)*abb`, "abb", ByteMode, 4096, 0, LiteralUnproven},
		{`(?:a?)*a`, "a", ByteMode, 1, 1, LiteralProven},
		{`a?bc|x`, "bc", ByteMode, 4096, 0, LiteralUnproven},
		{`a?\Kbc`, "bc", ByteMode, 3, 3, LiteralProven},
		{`\ba?bc\b`, "bc", ByteMode, 3, 3, LiteralProven},
		{`\Rfoo`, "foo", ByteMode, 5, 5, LiteralProven},
		{`\xA9?b+`, "b", ByteMode, 2, 2, LiteralProven},
		{`.{0,2}é`, "é", UTF8Mode, 10, 10, LiteralProven},
		{`é?界`, "界", UTF8Mode, 7, 7, LiteralProven},
		{`(?i:k){0,3}foo`, "foo", UTF8Mode, 15, 15, LiteralProven},
		{`é?界`, "\xa9", UTF8Mode, 4096, 0, LiteralUnproven},
		{`a`, "", ByteMode, 4096, 0, LiteralUnproven},
	} {
		states, start, mode, err := proofNFA(tc.expr, tc.mode)
		if err != nil {
			t.Fatal(err)
		}
		budget := literalProofBudget{left: defaultMaxProofStates}
		proof := proveWindowLiteral(states, start, Literal(tc.literal), mode, &budget, tc.window)
		if proof.Status != tc.want || proof.MaxEnd != tc.end ||
			proof.Work > defaultMaxProofStates || proof.States > proof.Work || budget.left < 0 {
			t.Fatalf("expr=%q literal=%q window=%d proof=%+v want=%v,%d",
				tc.expr, tc.literal, tc.window, proof, tc.want, tc.end)
		}
	}
	// A zero-width cycle is not an unbounded consumed-distance cycle.
	states := []nfaState{
		{Kind: stateEpsilon, Out1: 0, Out2: 1},
		{Kind: stateChar, Rune: 'b', Out1: 2},
		{Kind: stateChar, Rune: 'c', Out1: 3},
		{Kind: stateMatch},
	}
	budget := literalProofBudget{left: 100}
	proof := proveWindowLiteral(states, 0, Literal("bc"), false, &budget, 2)
	if proof.Status != LiteralProven || proof.MaxEnd != 2 {
		t.Fatalf("zero cycle: %+v", proof)
	}
	for _, limit := range []int{0, 1, 2, 4, 16, 64, 256} {
		budget.left = limit
		proof = proveWindowLiteral(states, 0, Literal("bc"), false, &budget, 2)
		if proof.Work > limit || proof.States > proof.Work || budget.left < 0 {
			t.Fatalf("work exceeded %d: %+v", limit, proof)
		}
	}
}

func TestWindowPrefilterDifferential(t *testing.T) {
	for _, tc := range []struct {
		rules []Rule
		data  string
		mode  InputMode
	}{
		{[]Rule{{ID: 3, Expr: `a?bc`}}, "xbc abc bcbc ababc", ByteMode},
		{[]Rule{{ID: 3, Expr: `a?bc`}, {ID: 1, Expr: `x{0,7}bc+`}}, "abc xxxx bcbc xxxxxxxbc", ByteMode},
		{[]Rule{{ID: 3, Expr: `a?bc`, Priority: -1}, {ID: 1, Expr: `bc+`}}, "abc bccc", ByteMode},
		{[]Rule{{ID: 9, Expr: `(?:a|xb)bc`}, {ID: 1, Expr: `a?bc`, Priority: -1}}, "xbbc abcc bc", ByteMode},
		{[]Rule{{ID: 2, Expr: `.{0,3}aba`}}, "xxabaabababa zzaba", ByteMode},
		{[]Rule{{ID: 1, Expr: `[0-9]{0,4}foo.*bar`}}, "x12fooAbarBbar 1fooCbar", ByteMode},
		{[]Rule{{ID: 1, Expr: `a?\Kbc`}, {ID: 2, Expr: `abc`, Priority: -1}}, "abcabcbc", ByteMode},
		{[]Rule{{ID: 1, Expr: `a?\Kbc\K`}}, "abcbcbc abc", ByteMode},
		{[]Rule{{ID: 1, Expr: `(?m:^[ab]{0,2}c$)`}}, "ac\nbc\nabc\nxxc\nc\n", ByteMode},
		{[]Rule{{ID: 1, Expr: `\b[ab]{0,3}c\b`}, {ID: 3, Expr: `a*?`}}, "ac xbc abc c ", ByteMode},
		{[]Rule{{ID: 1, Expr: `é?界+?`}, {ID: 2, Expr: `.{0,2}é`}}, "aé界界 éé界 é", UTF8Mode},
		{[]Rule{{ID: 1, Expr: `\xA9?b+c`}, {ID: 2, Expr: `(*UTF8)é?b+c`, Priority: -1}}, "ébbc bbc ébc", ByteMode},
		{[]Rule{{ID: 1, Expr: `\xA9?b+c`}, {ID: 2, Expr: `(*UTF8).{0,2}éz`}}, "ébbc ézébbc", ByteMode},
		{[]Rule{{ID: 1, Expr: `a?bc`}, {ID: 2, Expr: `.*z`, Priority: -1}}, "xxxxabc bcbc", ByteMode},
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
					active = active || a.WindowActive
				}
				if !active {
					t.Fatalf("fixture has no active window: %+v", on.Explain())
				}
				options.DisablePrefilter = true
				off, err := CompileSet(tc.rules, options)
				if err != nil {
					t.Fatal(err)
				}
				want, _ := scanPlanChunks(t, off, []byte(tc.data), 0)
				for _, width := range []int{0, 1, 2, 3, 7, 31} {
					got, _ := scanPlanChunks(t, on, []byte(tc.data), width)
					if !reflect.DeepEqual(got, want) {
						t.Fatalf("rules=%+v mode=%d dfa=%t width=%d got=%v want=%v",
							tc.rules, mode, dfa, width, got, want)
					}
				}
			}
		}
	}
}

func TestWindowPrefilterWorkAndBudgets(t *testing.T) {
	rules := make([]Rule, 32)
	for i := range rules {
		rules[i] = Rule{ID: uint32(32 - i), Expr: fmt.Sprintf("[0-9]{0,3}keyword%02d[a-z]+", i), Priority: i % 3}
	}
	data := append(bytes.Repeat([]byte("x"), 4096), []byte(" 12keyword07tail keyword19word ")...)
	options := Options{MatchMode: FindAllNonOverlapping}
	on, err := CompileSet(rules, options)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range on.Explain() {
		if !a.WindowActive || a.PrefixActive || a.WindowReason == "" {
			t.Fatalf("missing finite activation: %+v", a)
		}
	}
	options.DisablePrefilter = true
	off, err := CompileSet(rules, options)
	if err != nil {
		t.Fatal(err)
	}
	want, baseline := scanPlanChunks(t, off, data, 0)
	got, active := scanPlanChunks(t, on, data, 0)
	stats := active.Stats()
	if !reflect.DeepEqual(got, want) || !stats.PrefilterActive || stats.PrefilterSkipped == 0 ||
		stats.NFAStateVisits*10 > baseline.Stats().NFAStateVisits {
		t.Fatalf("window work on=%+v off=%+v got=%v want=%v", stats, baseline.Stats(), got, want)
	}
	t.Logf("on=%+v off=%+v", stats, baseline.Stats())
	for _, limits := range []Limits{
		{MaxACBytes: prefixBytesWithoutRootOrder(on.ordered.prefix) - 1},
		{MaxACBytes: 4096}, {MaxACBytes: 6000},
		{MaxActivationWindow: 2}, {MaxBufferedBytes: 2}, {MaxProofStates: 1},
	} {
		p, err := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping, Limits: limits})
		if err != nil {
			t.Fatal(err)
		}
		result, scanner := scanPlanChunks(t, p, data, 1)
		stats := scanner.Stats()
		if !reflect.DeepEqual(result, want) {
			t.Fatalf("unsafe fallback limits=%+v result=%v stats=%+v", limits, result, scanner.Stats())
		}
		if limits.MaxACBytes > 0 {
			if estimateACBytes(p.db.ac)+stats.PrefilterBytes+stats.FirstSetBytes > int64(limits.MaxACBytes) {
				t.Fatalf("AC budget exceeded limits=%+v stats=%+v", limits, stats)
			}
		} else if stats.PrefilterActive {
			t.Fatalf("unsafe fallback limits=%+v result=%v stats=%+v", limits, result, stats)
		}
	}
	snapshot := on.Explain()
	snapshot[0].WindowProofs[0].Literal[0] ^= 1
	snapshot[0].WindowProofs[0].MaxEnd++
	if reflect.DeepEqual(snapshot[0].WindowProofs, on.Explain()[0].WindowProofs) {
		t.Fatal("Explain exposed mutable window proof storage")
	}
}

func TestWindowIntervalsMergeAndReplay(t *testing.T) {
	p, err := CompileSet([]Rule{{Expr: `a{0,63}b+`}}, Options{})
	if err != nil || p.ordered == nil || p.ordered.prefix == nil || !p.Explain()[0].WindowActive {
		t.Fatalf("window setup: %v %v", p, err)
	}
	data := bytes.Repeat([]byte("b"), 16384)
	m := newOrderedMachine(p.ordered, p.options)
	m.buffer = data
	for at := 0; at < len(data); at++ {
		m.pos = uint64(at)
		m.prefix.prepare(m, true)
		if !m.prefix.allows(0, m.pos) {
			t.Fatalf("lost dense candidate at %d", at)
		}
	}
	if m.prefix.hits != uint64(len(data)) || m.prefix.marked != uint64(len(data)) {
		t.Fatalf("overlapping hits multiplied window work: hits=%d writes=%d", m.prefix.hits, m.prefix.marked)
	}
	m.prefix.reset(8192)
	for at := 8192; at < len(data); at++ {
		m.pos = uint64(at)
		m.prefix.prepare(m, true)
		if !m.prefix.allows(0, m.pos) {
			t.Fatalf("lost replay candidate at %d", at)
		}
	}
	if m.prefix.marked != uint64(len(data)+8192) {
		t.Fatalf("replay interval frontier was stale: %d", m.prefix.marked)
	}
}

func TestWindowPartialFallbackAndWarmAllocations(t *testing.T) {
	p, err := CompileSet([]Rule{{Expr: `a{0,63}bc+`}}, Options{EnableDFA: true, MatchMode: FindAllNonOverlapping})
	if err != nil {
		t.Fatal(err)
	}
	s := p.NewScanner()
	if err := s.ScanBytes([]byte("a"), false, nil); err != nil {
		t.Fatal(err)
	}
	if s.Stats().PrefilterFallbacks == 0 || s.Stats().BufferedBytes != 0 {
		t.Fatalf("partial window waited or retained extra input: %+v", s.Stats())
	}
	data := []byte("bc abcc xxbc ")
	for i := 0; i < 10; i++ {
		if err := s.ScanBytes(data, false, nil); err != nil {
			t.Fatal(err)
		}
	}
	allocations := testing.AllocsPerRun(100, func() {
		if err := s.ScanBytes(data, false, nil); err != nil {
			t.Fatal(err)
		}
	})
	if allocations != 0 {
		t.Fatalf("warm window scan allocates: %f", allocations)
	}
	s.Reset()
	if s.Stats().PrefilterCandidates != 0 || s.Stats().PrefilterFallbacks != 0 {
		t.Fatalf("Reset retained counters: %+v", s.Stats())
	}
}

func TestWindowBatchMisses(t *testing.T) {
	p, err := CompileSet([]Rule{{Expr: `[ab]{0,63}bc`}}, Options{})
	if err != nil || !p.Explain()[0].WindowActive {
		t.Fatalf("setup: %v %v", p, err)
	}
	m := newOrderedMachine(p.ordered, p.options)
	m.buffer = bytes.Repeat([]byte("x"), 10000)
	skipped, err := m.skipLiteralMisses(FindAny, true)
	if err != nil || !skipped || m.pos != 10000-63 || m.prev != 'x' || !m.hasPrev {
		t.Fatalf("lost bounded gap/context: pos=%d prev=%v", m.pos, m.prev)
	}
	scanned := m.prefix.scanned
	for m.pos < uint64(len(m.buffer)) {
		skipped, err := m.skipLiteralMisses(FindAny, true)
		if err != nil || skipped || m.prefix.scanned != scanned {
			t.Fatalf("rescanned retained root misses at %d", m.pos)
		}
		m.pos++
	}
	for _, expr := range []string{`(?m:^[ab]{0,2}c$)`, `\ba?bc\b`, `\Ba?bc`, `a?\Kbc`, `a?bc\z`} {
		data := append(bytes.Repeat([]byte("x"), 257), []byte("\nabc\n abc xabc abc")...)
		rules := []Rule{{ID: 1, Expr: expr}}
		for _, dfa := range []bool{false, true} {
			options := Options{MatchMode: FindAllNonOverlapping, EnableDFA: dfa}
			on, err := CompileSet(rules, options)
			if err != nil {
				t.Fatal(err)
			}
			options.DisablePrefilter = true
			off, err := CompileSet(rules, options)
			if err != nil {
				t.Fatal(err)
			}
			want, _ := scanPlanChunks(t, off, data, 0)
			for _, width := range []int{0, 1, 7, 128} {
				got, _ := scanPlanChunks(t, on, data, width)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("batch context expr=%q dfa=%t width=%d got=%v want=%v", expr, dfa, width, got, want)
				}
			}
		}
	}
}

func TestUTF8WindowBatchSkipAndValidation(t *testing.T) {
	rules := []Rule{{ID: 1, Expr: `x{0,3}é`}}
	on, err := CompileSet(rules, Options{
		InputMode: UTF8Mode, MatchMode: FindAllNonOverlapping,
	})
	if err != nil {
		t.Fatal(err)
	}
	off, err := CompileSet(rules, Options{
		InputMode: UTF8Mode, MatchMode: FindAllNonOverlapping,
		DisablePrefilter: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	data := append(bytes.Repeat([]byte("x"), 512), []byte("é")...)
	want, _ := scanPlanChunks(t, off, data, 0)
	for _, width := range []int{0, 1, 2, 3, 7, 31} {
		got, scanner := scanPlanChunks(t, on, data, width)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("width=%d got=%v want=%v", width, got, want)
		}
		if scanner.Stats().PrefilterSkipped == 0 {
			t.Fatalf("UTF-8 window did not skip proven misses: width=%d stats=%+v",
				width, scanner.Stats())
		}
	}

	direct, err := CompileSet([]Rule{{ID: 1, Expr: `é+`}}, Options{
		InputMode: UTF8Mode, MatchMode: FindAllNonOverlapping,
	})
	if err != nil {
		t.Fatal(err)
	}
	if direct.ordered == nil {
		t.Fatal("UTF-8 validation fixture did not use ordered execution")
	}
	invalid := append(bytes.Repeat([]byte("x"), 512), 0xff)
	if err := direct.NewScanner().ScanBytes(invalid, true, nil); err == nil {
		t.Fatal("UTF-8 skip accepted malformed input")
	}
	partial := direct.NewScanner()
	if err := partial.ScanBytes(append(bytes.Repeat([]byte("x"), 512), 0xc3), false, nil); err != nil {
		t.Fatalf("incomplete UTF-8 chunk failed early: %v", err)
	}
	if err := partial.ScanBytes(nil, true, nil); err == nil {
		t.Fatal("final incomplete UTF-8 sequence was accepted")
	}

	machine := newOrderedMachine(on.ordered, on.options)
	machine.buffer = bytes.Repeat([]byte("界"), 10)
	skipped, err := machine.skipLiteralMisses(FindAny, true)
	if err != nil || !skipped || machine.prev != '界' {
		t.Fatalf("UTF-8 previous rune was not preserved: skipped=%t err=%v prev=%q",
			skipped, err, machine.prev)
	}
}

func TestWindowDenseResultsReuseLookahead(t *testing.T) {
	data := bytes.Repeat([]byte("b"), 4096)
	for _, dfa := range []bool{false, true} {
		p, err := CompileSet([]Rule{{Expr: `a{0,63}b`}}, Options{
			EnableDFA: dfa, MatchMode: FindAllNonOverlapping,
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, width := range []int{0, 7} {
			matches, scanner := scanPlanChunks(t, p, data, width)
			if len(matches) != len(data) {
				t.Fatalf("dense results dfa=%t width=%d count=%d", dfa, width, len(matches))
			}
			for i, match := range matches {
				if match.Start != int64(i) || match.End != int64(i+1) {
					t.Fatalf("dense span %d: %+v", i, match)
				}
			}
			stats := scanner.Stats()
			if stats.PrefilterScanned > uint64(len(data)*3) || stats.PrefilterCandidates > uint64(len(data)*3) {
				t.Fatalf("each short result rescanned its lookahead: dfa=%t width=%d stats=%+v", dfa, width, stats)
			}
			t.Logf("dfa=%t width=%d scanned=%d candidates=%d", dfa, width, stats.PrefilterScanned, stats.PrefilterCandidates)
		}
	}
}

func BenchmarkWindowPrefilter(b *testing.B) {
	rules := make([]Rule, 32)
	for i := range rules {
		rules[i] = Rule{ID: uint32(i), Expr: fmt.Sprintf("[0-9]{0,3}keyword%02d[a-z]+", i)}
	}
	data := append(bytes.Repeat([]byte("x"), 4096), []byte(" 12keyword07tail keyword19word ")...)
	for _, disabled := range []bool{false, true} {
		for _, dfa := range []bool{false, true} {
			b.Run(fmt.Sprintf("disabled=%t/dfa=%t", disabled, dfa), func(b *testing.B) {
				p, err := CompileSet(rules, Options{
					DisablePrefilter: disabled, EnableDFA: dfa, MatchMode: FindAllNonOverlapping,
				})
				if err != nil {
					b.Fatal(err)
				}
				s := p.NewScanner()
				if err := s.ScanBytes(data, false, nil); err != nil {
					b.Fatal(err)
				}
				b.SetBytes(int64(len(data)))
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if err := s.ScanBytes(data, false, nil); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

func FuzzWindowPrefilterDifferential(f *testing.F) {
	f.Add([]byte{0, 0, 1, 0, 2, 0}, []byte("abcbccababc"), uint8(1), false, false)
	f.Add([]byte{3, 2, 4, 1, 7, 0}, []byte("é界é"), uint8(2), true, false)
	f.Add([]byte{1, 1, 2, 0, 3, 0}, []byte("ébbc"), uint8(3), false, true)
	f.Add([]byte{0, 0, 1, 0, 2, 0}, bytes.Repeat([]byte{6}, 128), uint8(10), false, false)
	f.Add([]byte{25, 0, 12, 0, 12, 0}, bytes.Repeat([]byte{2}, 128), uint8(7), false, false)
	f.Fuzz(func(t *testing.T, choices, input []byte, width uint8, utf, mixed bool) {
		if len(choices) < 6 || len(choices) > 24 || len(input) > 256 {
			return
		}
		mode := ByteMode
		catalog := []string{`a?bc`, `[ab]{0,3}bc+?`, `(?:a|xb)bc`, `.{0,3}aba`,
			`(?:a?b?){0,3}c`, `(?:a|aa){0,4}z`, `.{0,2}\Kbc`, `\b[ab]{0,2}c\b`,
			`[0-9]{0,2}key.*z`, `.*bc`, `[ab]+`, `a*?`, `a{0,63}b`}
		if utf && !mixed {
			mode = UTF8Mode
			catalog = []string{`é?界`, `.{0,2}é`, `(?:a|é)界+?`, `.{0,2}\Ké`,
				`[aé]{0,2}界`, `é{0,3}界`, `é*?`, `.*é`}
		}
		alphabet := []rune("aabbcxyz09 \né界")
		var text []rune
		for _, value := range input {
			text = append(text, alphabet[int(value)%len(alphabet)])
		}
		data := []byte(string(text))
		rules := make([]Rule, 3)
		for i := range rules {
			rules[i] = Rule{ID: uint32(3 - i), Expr: catalog[int(choices[2*i])%len(catalog)],
				Priority: int(int8(choices[2*i+1])) % 3}
		}
		if mixed {
			rules[0].Expr = `\xA9?bc`
			rules[2].Expr = `(*UTF8).{0,2}é`
		}
		var limits Limits
		switch choices[0] % 5 {
		case 1:
			limits.MaxProofStates = 96
		case 2:
			limits.MaxActivationWindow = 3
		case 3:
			limits.MaxACBytes = 5000
		}
		for _, matchMode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			base, err := CompileSet(rules, Options{
				InputMode: mode, MatchMode: matchMode, DisablePrefilter: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			want, _ := scanPlanChunks(t, base, data, 0)
			for _, dfa := range []bool{false, true} {
				p, err := CompileSet(rules, Options{
					InputMode: mode, MatchMode: matchMode, EnableDFA: dfa, Limits: limits,
				})
				if err != nil {
					t.Fatal(err)
				}
				for _, chunk := range []int{0, int(width)%17 + 1} {
					got, _ := scanPlanChunks(t, p, data, chunk)
					if !reflect.DeepEqual(got, want) {
						t.Fatalf("rules=%+v mode=%d dfa=%t chunk=%d data=%q got=%v want=%v",
							rules, matchMode, dfa, chunk, data, got, want)
					}
				}
			}
		}
	})
}
