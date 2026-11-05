package acregexp

import (
	"bytes"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestFirstSetPredicateProof(t *testing.T) {
	predicates := []nfaState{
		{Rune: 'a'}, {Rune: 'K', Fold: true}, {Rune: 'ſ', Fold: true},
		{Ranges: []rune{'a', 'z'}, Fold: true},
		{Ranges: []rune{0, 31, 128, 255}}, {Any: true}, {AnyNoNL: true},
		{Special: specialHorizontal}, {Special: specialNotHorizontal},
		{Special: specialVertical}, {Special: specialNotVertical}, {Special: specialAnyByte},
	}
	for i := range predicates {
		state := &predicates[i]
		var exact CharSet
		for value := rune(0); value <= 255; value++ {
			if matchesRune(state, value) {
				exact.Ranges = append(exact.Ranges, RuneRange{Lo: value, Hi: value})
			}
		}
		exact = normalizeCharSet(exact)
		budget := literalProofBudget{left: defaultMaxProofStates}
		if status := firstPredicateSubset(state, exact, false, &budget); status != LiteralProven {
			t.Fatalf("byte predicate %d exact set was not certified: %v", i, status)
		}
		missing := CharSet{Ranges: append([]RuneRange(nil), exact.Ranges...)}
		missing.Ranges[0].Lo++
		missing = normalizeCharSet(missing)
		budget.left = defaultMaxProofStates
		if status := firstPredicateSubset(state, missing, false, &budget); status != LiteralUnproven {
			t.Fatalf("byte predicate %d omitted a matching byte without rejection: %v", i, status)
		}
	}
	scalars := CharSet{Ranges: []RuneRange{{Lo: 0, Hi: 0xd7ff}, {Lo: 0xe000, Hi: utf8.MaxRune}}}
	budget := literalProofBudget{left: 128}
	if firstPredicateSubset(&nfaState{Any: true}, scalars, true, &budget) != LiteralProven {
		t.Fatal("scalar interval coverage wrongly requires surrogate code points")
	}
	budget.left = 32
	if firstPredicateSubset(&nfaState{Ranges: []rune{0, utf8.MaxRune}, Fold: true},
		CharSet{Any: true}, true, &budget) != LiteralProofLimit || budget.left < 0 {
		t.Fatal("large folded predicates bypassed the proof budget")
	}
}

func TestFirstSetNFAProof(t *testing.T) {
	for _, tc := range []struct {
		expr, set string
		mode      InputMode
		want      LiteralProofStatus
	}{
		{`[0-9][A-Za-z]+`, `[0-9]`, ByteMode, LiteralProven},
		{`[0-9][A-Za-z]+`, `[0-8]`, ByteMode, LiteralUnproven},
		{`a?b+`, `[ab]`, ByteMode, LiteralProven},
		{`a?b+`, `a`, ByteMode, LiteralUnproven},
		{`a*`, `a`, ByteMode, LiteralUnproven},
		{`^a+`, `a`, ByteMode, LiteralProven},
		{`\Ka+`, `a`, ByteMode, LiteralProven},
		{`(?i:k)+`, `[Kk]`, ByteMode, LiteralProven},
		{`(?i:k)+`, `[Kk]`, UTF8Mode, LiteralUnproven},
		{`(?i:k)+`, `[KkK]`, UTF8Mode, LiteralProven},
		{`[\p{Han}]+`, `[\p{Han}]`, UTF8Mode, LiteralProven},
		{`[^\x00-\xff]`, `[^\x00-\xff]`, ByteMode, LiteralProven},
	} {
		states, start, utfMode, err := proofNFA(tc.expr, tc.mode)
		if err != nil {
			t.Fatal(err)
		}
		a, err := AnalyzeRule(Rule{Expr: tc.set}, tc.mode)
		if err != nil {
			t.Fatal(err)
		}
		budget := literalProofBudget{left: defaultMaxProofStates}
		got := proveFirstSet(states, start, a.FirstSet, utfMode, &budget)
		if got.Status != tc.want || got.States > got.Work || got.Work+budget.left != defaultMaxProofStates {
			t.Fatalf("expr=%s set=%s mode=%d proof=%+v want=%v", tc.expr, tc.set, tc.mode, got, tc.want)
		}
		for _, limit := range []int{0, 1, 2, 4, 16} {
			budget.left = limit
			proof := proveFirstSet(states, start, a.FirstSet, utfMode, &budget)
			if proof.Work > limit || proof.States > proof.Work || proof.Work+budget.left != limit {
				t.Fatalf("unbounded first-set proof: %+v limit=%d", proof, limit)
			}
		}
	}
}

func TestFirstSetDifferential(t *testing.T) {
	for _, tc := range []struct {
		rules []Rule
		data  string
		mode  InputMode
	}{
		{[]Rule{{Expr: `[0-9][A-Za-z]+`}}, "xx7Hello 8Z9abc tail", ByteMode},
		{[]Rule{{Expr: `[a-c]{1,3}?`}}, "xabccabbx", ByteMode},
		{[]Rule{{Expr: `[a-c]+\K[d-f]+`}}, "xxabdef cabef xx", ByteMode},
		{[]Rule{{Expr: `\b[a-z]+\b`}}, "xx abc 7x a!", ByteMode},
		{[]Rule{{Expr: `(?m:^[a-z]+$)`}}, "abc\n9x\nab\n", ByteMode},
		{[]Rule{{Expr: `a?b+`}}, "xb abbb abxb", ByteMode},
		{[]Rule{{ID: 8, Expr: `[a-c]+`, Priority: 1}, {ID: 1, Expr: `[ab]+`}}, "abc abcc", ByteMode},
		{[]Rule{{ID: 1, Expr: `[0-9]+`}, {ID: 2, Expr: `x*?`, Priority: 1}}, "12xx3", ByteMode},
		{[]Rule{{Expr: `(?i:k)+[0-9]+`}}, "xKk12 k3 K4", ByteMode},
		{[]Rule{{Expr: `(?i:k)+[0-9]+`}}, "xKKk12 k3 K4", UTF8Mode},
		{[]Rule{{Expr: `[\p{Han}]+`}}, "x界汉y界z", UTF8Mode},
		{[]Rule{{Expr: `[éê]+[a-z]`}}, "xéêa éb êz", UTF8Mode},
		{[]Rule{{Expr: `[\x00\xff]+`}}, "\x00\xffx\x00\xff", ByteMode},
		{[]Rule{{Expr: `[0-9]+`}}, "", ByteMode},
		{[]Rule{{Expr: `[^\x00-\xff]`}}, "abc\xff", ByteMode},
		{[]Rule{{Expr: `.+`}}, "abc\nxy", ByteMode},
		{[]Rule{{Expr: `^$`}}, "", ByteMode},
		{[]Rule{{Expr: `\h+[a-z]`}}, "\t a xx\r\n b", ByteMode},
		{[]Rule{{ID: 1, Expr: `[\xC2-\xC3]+`, Priority: -2},
			{ID: 2, Expr: `[\xA8-\xA9]+[a-z]`},
			{ID: 3, Expr: `(*UTF8)[éê]+`},
			{ID: 4, Expr: `(*UTF8)[界汉]+`}}, "éx界汉q", ByteMode},
		{[]Rule{{ID: 1, Expr: `[0-9].*end`}, {ID: 2, Expr: `[a-c]+`}}, "xx7missingabc", ByteMode},
	} {
		for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			off, err := CompileSet(tc.rules, Options{InputMode: tc.mode, MatchMode: mode, DisablePrefilter: true})
			if err != nil {
				t.Fatal(err)
			}
			want, _ := scanPlanChunks(t, off, []byte(tc.data), 0)
			for _, dfa := range []bool{false, true} {
				p, err := CompileSet(tc.rules, Options{InputMode: tc.mode, MatchMode: mode, EnableDFA: dfa})
				if err != nil {
					t.Fatal(err)
				}
				for _, width := range []int{-1, 0, 1, 2, 3, 7} {
					got, _ := scanGateChunks(t, p, []byte(tc.data), width)
					if !reflect.DeepEqual(got, want) {
						t.Fatalf("rules=%v mode=%d dfa=%t width=%d data=%x got=%v want=%v",
							tc.rules, mode, dfa, width, tc.data, got, want)
					}
				}
			}
		}
	}
}

func TestFirstSetActivationBudgetsAndStorage(t *testing.T) {
	rules := []Rule{{Expr: `[0-9][A-Z]+`}, {ID: 1, Expr: `[\p{Han}]+`}}
	p, err := CompileSet(rules, Options{InputMode: UTF8Mode})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range p.Explain() {
		if !a.FirstSetActive || a.FirstSetProof.Status != LiteralProven || clauseWork(a) > defaultMaxProofStates {
			t.Fatalf("sparse first set not active or proof work escaped budget: %+v", a)
		}
	}
	snapshot := p.Explain()
	snapshot[0].FirstSet.Ranges[0].Lo = 'x'
	snapshot[0].FirstSetProof.Status = LiteralUnproven
	got, _ := scanPlanChunks(t, p, []byte("9AZ界汉"), 1)
	if len(got) != 1 || got[0].Start != 0 || got[0].End != 3 {
		t.Fatalf("Explain mutated the runtime first set: %v", got)
	}
	charge := p.NewScanner().Stats().FirstSetBytes
	for _, limits := range []Limits{{MaxACBytes: charge - 1}, {MaxProofStates: 1}} {
		bounded, err := CompileSet(rules, Options{InputMode: UTF8Mode, Limits: limits})
		if err != nil {
			t.Fatal(err)
		}
		if bounded.NewScanner().Stats().FirstSetActive {
			t.Fatal("first set bypassed shared proof or AC storage limit")
		}
		actual, _ := scanPlanChunks(t, bounded, []byte("9AZ界汉"), 1)
		if !reflect.DeepEqual(actual, got) {
			t.Fatal("first-set budget fallback changed matches")
		}
	}
	for _, expr := range []string{`a*`, `.+`, `[^\x00]`, `foo+`} {
		x, err := CompileSet([]Rule{{Expr: expr}}, Options{})
		if err != nil {
			t.Fatal(err)
		}
		if x.Explain()[0].FirstSetActive || x.Explain()[0].FirstSetReason == "" {
			t.Fatalf("nullable/dense/literal selection lost its fallback: %s", expr)
		}
	}
	for _, dfa := range []bool{false, true} {
		x, err := CompileSet([]Rule{{Expr: `[0-9][A-Z]+`}}, Options{EnableDFA: dfa})
		if err != nil {
			t.Fatal(err)
		}
		s := x.NewScanner()
		data := bytes.Repeat([]byte("x"), 4096)
		if err := s.ScanBytes(data, false, nil); err != nil {
			t.Fatal(err)
		}
		warm := s.Stats()
		if !warm.FirstSetActive || warm.FirstSetSkipped == 0 || warm.NFAStateVisits != 0 {
			t.Fatalf("nonstarter roots reached the NFA: %+v", warm)
		}
		if allocs := testing.AllocsPerRun(50, func() {
			if err := s.ScanBytes(data, false, nil); err != nil {
				t.Fatal(err)
			}
		}); allocs != 0 {
			t.Fatalf("first-set warm scan allocates: %f", allocs)
		}
		if hot := s.Stats(); hot.FirstSetBytes != warm.FirstSetBytes || hot.DFABytes != warm.DFABytes {
			t.Fatal("first-character filtering grows with input")
		}
		s.Reset()
		if s.Stats().FirstSetSkipped != 0 || !s.Stats().FirstSetActive {
			t.Fatal("Reset retained mutable counts or discarded the immutable index")
		}
	}
}

func TestFirstSetInputValidationAndTermination(t *testing.T) {
	p, err := CompileSet([]Rule{{Expr: `[a-c]+?`}}, Options{InputMode: UTF8Mode})
	if err != nil {
		t.Fatal(err)
	}
	s := p.NewScanner()
	hits := 0
	err = s.ScanBytes([]byte("ax\xff"), true, func(Match) bool { hits++; return true })
	if err == nil || !strings.Contains(err.Error(), "UTF-8") || hits != 1 {
		t.Fatalf("first-set/find-any bypassed UTF-8 validation: hits=%d err=%v", hits, err)
	}
	s.Reset()
	if err := s.ScanBytes([]byte{0xc3}, false, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.ScanBytes(nil, true, nil); err == nil {
		t.Fatal("first set hid a truncated final rune")
	}
	s.Reset()
	if err := s.ScanBytes([]byte("xa"), true, func(Match) bool { return false }); err != ErrScanTerminated {
		t.Fatalf("callback stop changed: %v", err)
	}
}

func TestFirstSetConcurrentScanners(t *testing.T) {
	rules := []Rule{{Expr: `[0-9][A-Z]+`}, {ID: 1, Expr: `(*UTF8)[éê界汉]+`}}
	p, err := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping})
	if err != nil {
		t.Fatal(err)
	}
	off, err := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping, DisablePrefilter: true})
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("x7AZé界汉 9Bêx")
	want, _ := scanPlanChunks(t, off, data, 0)
	for width := 1; width <= 8; width++ {
		width := width
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			t.Parallel()
			for round := 0; round < 16; round++ {
				got, scanner := scanGateChunks(t, p, data, width)
				stats := scanner.Stats()
				if !stats.FirstSetActive || !reflect.DeepEqual(got, want) {
					t.Fatalf("independent scanner changed matches: got=%v want=%v stats=%+v", got, want, stats)
				}
			}
		})
	}
}

func FuzzFirstSetDifferential(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 4, 5}, []byte("x7AZabc"), uint8(1), uint8(0))
	f.Add([]byte{6, 1, 7, 2, 8, 0}, []byte("é界kK"), uint8(2), uint8(1))
	f.Add([]byte{3, 1, 4, 0, 5, 2}, []byte("éx界汉q"), uint8(1), uint8(2))
	f.Fuzz(func(t *testing.T, choices, input []byte, width, kind uint8) {
		if len(choices) < 6 || len(choices) > 24 || len(input) > 128 {
			return
		}
		catalog := []string{`[0-9][A-Z]+`, `[a-c]+?`, `[a-c]+\K[d-f]+`, `\b[a-z]+\b`,
			`a?b+`, `a*?`, `[^\x00]`, `(?i:k)+[0-9]+`, `[0-9].*end`, `foo+`}
		runes := []rune("abcdfxyz 79AZ\néê界汉K")
		var text []rune
		for _, value := range input {
			text = append(text, runes[int(value)%len(runes)])
		}
		data := []byte(string(text))
		mode := ByteMode
		if kind%3 == 1 {
			mode = UTF8Mode
			catalog = append(catalog, `[éê]+`, `[\p{Han}]+`)
		}
		rules := make([]Rule, 3)
		for i := range rules {
			expr := catalog[int(choices[2*i])%len(catalog)]
			if kind%3 == 2 && i == 2 {
				expr = `(*UTF8)[éê界汉]+`
			}
			rules[i] = Rule{ID: uint32(3 - i), Expr: expr, Priority: int(int8(choices[2*i+1])) % 3}
		}
		var limits Limits
		switch choices[0] % 5 {
		case 1:
			limits.MaxProofStates = 1
		case 2:
			limits.MaxProofStates = 96
		case 3:
			limits.MaxACBytes = 64
		case 4:
			limits.MaxACBytes = 512
		}
		limit := limits.MaxProofStates
		if limit == 0 {
			limit = defaultMaxProofStates
		}
		for _, matchMode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			off, err := CompileSet(rules, Options{InputMode: mode, MatchMode: matchMode, DisablePrefilter: true})
			if err != nil {
				t.Fatal(err)
			}
			want, _ := scanPlanChunks(t, off, data, 0)
			for _, dfa := range []bool{false, true} {
				limits.MaxDFAStates = 1 + int(width%16)
				p, err := CompileSet(rules, Options{InputMode: mode, MatchMode: matchMode, EnableDFA: dfa,
					Limits: limits})
				if err != nil {
					t.Fatal(err)
				}
				for _, a := range p.Explain() {
					if clauseWork(a) > limit {
						t.Fatal("first-set proof escaped the shared budget")
					}
				}
				got, _ := scanGateChunks(t, p, data, int(width%13)-1)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("rules=%v data=%x mode=%d dfa=%t got=%v want=%v", rules, data, matchMode, dfa, got, want)
				}
			}
		}
	})
}

func BenchmarkFirstSetPrefilter(b *testing.B) {
	rules := make([]Rule, 16)
	for i := range rules {
		rules[i] = Rule{ID: uint32(i), Expr: `[0-9][A-Z]+`}
	}
	for _, dense := range []bool{false, true} {
		data := bytes.Repeat([]byte("x"), 4096)
		if dense {
			data = bytes.Repeat([]byte("7HELLO "), 512)
		}
		for _, disabled := range []bool{false, true} {
			for _, dfa := range []bool{false, true} {
				b.Run(fmt.Sprintf("dense=%t/disabled=%t/dfa=%t", dense, disabled, dfa), func(b *testing.B) {
					p, err := CompileSet(rules, Options{DisablePrefilter: disabled, EnableDFA: dfa, MatchMode: FindAllNonOverlapping})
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
}
