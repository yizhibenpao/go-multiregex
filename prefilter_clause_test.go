package acregexp

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"testing"
)

func TestClausePrefilterDifferential(t *testing.T) {
	for _, tc := range []struct {
		rules []Rule
		data  string
		mode  InputMode
	}{
		{[]Rule{{ID: 1, Expr: `foo|bar`}}, "xxfoo bar foobar", ByteMode},
		{[]Rule{{ID: 1, Expr: `(foo|bar).*z`}}, "xxfoo1zbar2z xxbar3z", ByteMode},
		{[]Rule{{ID: 1, Expr: `foo.*bar|baz.*qux`}}, "baz12qux foo3bar4bar", ByteMode},
		{[]Rule{{ID: 1, Expr: `a?bc|x?de`}}, "abc xde bc de xxabcde", ByteMode},
		{[]Rule{{ID: 1, Expr: `ab|cdefgh`}}, "cdefgh ab cdefghab", ByteMode},
		{[]Rule{{ID: 1, Expr: `aba|b|zz`}}, "abababzzbabazz", ByteMode},
		{[]Rule{{ID: 9, Expr: `a?bc|x?de`, Priority: -1}, {ID: 1, Expr: `abc|xde`}}, "abc xde bc de", ByteMode},
		{[]Rule{{ID: 9, Expr: `a?\Kbc|x\Kde`}, {ID: 1, Expr: `abc|xde`, Priority: 1}}, "abcxdebcdexde", ByteMode},
		{[]Rule{{ID: 1, Expr: `ab\K|cdef\K`}}, "abcdefabcdef", ByteMode},
		{[]Rule{{ID: 1, Expr: `(?m:^(ab|cd)+$)`}}, "ab\ncdab\nxab\ncd\n", ByteMode},
		{[]Rule{{ID: 1, Expr: `\b(ab|cd)+\b`}, {ID: 3, Expr: `x*?`}}, " abcd xabcd cd ", ByteMode},
		{[]Rule{{ID: 1, Expr: `\Rfoo|bar+`}}, "\r\nfoo barrr \nfoo", ByteMode},
		{[]Rule{{ID: 1, Expr: `éx|界q+`}}, "xéx界qqéx界q", UTF8Mode},
		{[]Rule{{ID: 1, Expr: `éx|êq+`}}, "éxêqqéxêq", UTF8Mode},
		{[]Rule{{ID: 1, Expr: `(?i:k)foo|bar`}}, "Kfoo Kfoo bar kfoo", UTF8Mode},
		{[]Rule{{ID: 1, Expr: `\xA9x|zz`}, {ID: 2, Expr: `(*UTF8)(éx|界q+)`, Priority: -1}}, "éxzz界qqéx", ByteMode},
		{[]Rule{{ID: 1, Expr: `foo|bar`}, {ID: 2, Expr: `.*end`, Priority: -1}}, "xxxfoo bar", ByteMode},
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
					active = active || a.ClauseActive
				}
				if !active {
					t.Fatalf("fixture has no active clause: %+v", on.Explain())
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

func clauseWork(a RuleAnalysis) int {
	work := a.PrefixProof.Work + a.GuardCNFWork + a.GateProof.Work + a.FirstSetProof.Work + a.PlanWork
	for _, proof := range a.LiteralProofs {
		work += proof.Work
	}
	for _, proof := range a.WindowProofs {
		work += proof.Work
	}
	for _, proof := range a.ClauseProofs {
		work += proof.Work
	}
	return work
}

func TestClausePrefilterWorkAndBudgets(t *testing.T) {
	rules := make([]Rule, 16)
	for i := range rules {
		rules[i] = Rule{ID: uint32(16 - i), Expr: fmt.Sprintf("[0-9]{0,2}(north%02d[a-z]+|south%02d[a-z]+)", i, i), Priority: i % 3}
	}
	data := append(bytes.Repeat([]byte("x"), 4096), []byte(" 12north07tail south11word ")...)
	options := Options{MatchMode: FindAllNonOverlapping}
	on, err := CompileSet(rules, options)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range on.Explain() {
		if !a.ClauseActive || a.PrefixActive || a.WindowActive || a.ClauseReason == "" || clauseWork(a) > defaultMaxProofStates {
			t.Fatalf("missing/unbounded clause: %+v work=%d", a, clauseWork(a))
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
		t.Fatalf("clause work on=%+v off=%+v got=%v want=%v", stats, baseline.Stats(), got, want)
	}
	t.Logf("on=%+v off=%+v", stats, baseline.Stats())
	for _, limits := range []Limits{
		{MaxACBytes: prefixBytesWithoutRootOrder(on.ordered.prefix) - 1}, {MaxACBytes: 4096}, {MaxACBytes: 6000}, {MaxACBytes: 7000},
		{MaxLiteralsPerClause: 1}, {MaxActivationWindow: 2}, {MaxBufferedBytes: 2}, {MaxProofStates: 1},
	} {
		p, err := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping, Limits: limits})
		if err != nil {
			t.Fatal(err)
		}
		result, scanner := scanPlanChunks(t, p, data, 1)
		if !reflect.DeepEqual(result, want) || scanner.Stats().PrefilterActive {
			t.Fatalf("unsafe fallback limits=%+v result=%v stats=%+v", limits, result, scanner.Stats())
		}
		for _, a := range p.Explain() {
			if limits.MaxProofStates > 0 && clauseWork(a) > limits.MaxProofStates {
				t.Fatalf("shared budget exceeded: %+v", a)
			}
		}
	}
	snapshot := on.Explain()
	snapshot[0].GuardClauses[0][0] ^= 1
	snapshot[0].ClauseProofs[0].Atoms[0] ^= 1
	snapshot[0].GuardAtoms[0][0] ^= 1
	snapshot[0].ClauseProofs[0].MaxEnd++
	if reflect.DeepEqual(snapshot[0], on.Explain()[0]) {
		t.Fatal("Explain did not copy clause metadata")
	}
	again := on.Explain()[0]
	if again.GuardClauses[0][0] != again.ClauseProofs[0].Atoms[0] ||
		bytes.Equal(again.GuardAtoms[0], snapshot[0].GuardAtoms[0]) {
		t.Fatal("Explain exposed internal clause/atom storage")
	}
	for _, limits := range []Limits{{MaxGuardClauses: -1}, {MaxLiteralsPerClause: -1}} {
		if _, err := CompileSet(rules, Options{Limits: limits}); !errors.Is(err, ErrInvalidProgram) {
			t.Fatalf("negative CNF limits: %v", err)
		}
	}
	unbounded, err := CompileSet([]Rule{{Expr: `.*(foo|bar)`}}, Options{})
	if err != nil || unbounded.Explain()[0].ClauseActive {
		t.Fatalf("unbounded union became a finite window: %v %v", unbounded, err)
	}
	weakened, err := CompileSet([]Rule{{Expr: `a.*b|c.*d`}}, Options{Limits: Limits{MaxGuardClauses: 1}})
	if err != nil || !weakened.Explain()[0].GuardCNFLimited || !weakened.Explain()[0].ClauseActive {
		t.Fatalf("dropping excess conjuncts lost a usable first clause: %v %v", weakened, err)
	}
}

func TestClauseVariableLengthIntervals(t *testing.T) {
	p, err := CompileSet([]Rule{{Expr: `aba|b|zz`}}, Options{})
	if err != nil || !p.Explain()[0].ClauseActive {
		t.Fatalf("setup: %v %v", p, err)
	}
	data := bytes.Repeat([]byte("abababzz"), 512)
	m := newOrderedMachine(p.ordered, p.options)
	m.buffer = data
	m.prefix.prepare(m, true)
	// b ends at 2, then aba ends at 3 but starts earlier. Its covered
	// interval must not move the rule's already-marked frontier backward.
	if m.prefix.markEnds[0] != 2 || m.prefix.marked != 2 {
		t.Fatalf("contained later interval changed frontier: end=%d writes=%d", m.prefix.markEnds[0], m.prefix.marked)
	}
	for at := 1; at < len(data); at++ {
		before := m.prefix.markEnds[0]
		m.pos = uint64(at)
		m.prefix.prepare(m, true)
		if m.prefix.markEnds[0] < before {
			t.Fatalf("interval frontier moved back at %d", at)
		}
	}
	if m.prefix.marked > uint64(len(data)) || m.prefix.scanned != uint64(len(data)) {
		t.Fatalf("variable-length hits multiplied interval work: scanned=%d writes=%d", m.prefix.scanned, m.prefix.marked)
	}
}

func TestClauseWarmAllocationsAndInvalidUTF8(t *testing.T) {
	p, err := CompileSet([]Rule{{Expr: `a?bc|x?de`}}, Options{EnableDFA: true, MatchMode: FindAllNonOverlapping})
	if err != nil {
		t.Fatal(err)
	}
	s := p.NewScanner()
	data := []byte("abc xde bc de ")
	for i := 0; i < 10; i++ {
		if err := s.ScanBytes(data, false, nil); err != nil {
			t.Fatal(err)
		}
	}
	if got := testing.AllocsPerRun(100, func() {
		if err := s.ScanBytes(data, false, nil); err != nil {
			t.Fatal(err)
		}
	}); got != 0 {
		t.Fatalf("warm clause scan allocates: %f", got)
	}
	p, err = CompileSet([]Rule{{Expr: `éx|界q+`}}, Options{InputMode: UTF8Mode})
	if err != nil || !p.Explain()[0].ClauseActive {
		t.Fatalf("UTF-8 setup: %v %v", p, err)
	}
	s = p.NewScanner()
	if err := s.ScanBytes(append([]byte("éx"), 0xff), true, nil); err == nil {
		t.Fatal("FindAny skipped validation after a clause match")
	}
	s.Reset()
	if s.Stats().PrefilterCandidates != 0 {
		t.Fatal("Reset retained clause counters")
	}
	count := 0
	if err := s.ScanBytes([]byte("界qq"), true, func(Match) bool { count++; return true }); err != nil || count != 1 {
		t.Fatalf("Reset after invalid input: count=%d err=%v", count, err)
	}
}

func BenchmarkClausePrefilter(b *testing.B) {
	rules := make([]Rule, 16)
	for i := range rules {
		rules[i] = Rule{ID: uint32(i), Expr: fmt.Sprintf("[0-9]{0,2}(north%02d[a-z]+|south%02d[a-z]+)", i, i)}
	}
	data := append(bytes.Repeat([]byte("x"), 4096), []byte(" 12north07tail south11word ")...)
	for _, disabled := range []bool{false, true} {
		for _, dfa := range []bool{false, true} {
			b.Run(fmt.Sprintf("disabled=%t/dfa=%t", disabled, dfa), func(b *testing.B) {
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

func FuzzClausePrefilterDifferential(f *testing.F) {
	f.Add([]byte{0, 0, 1, 0, 2, 0}, []byte("abbccd"), uint8(1), false, false)
	f.Add([]byte{3, 2, 4, 1, 5, 0}, []byte("éx界q"), uint8(2), true, false)
	f.Add([]byte{1, 1, 2, 0, 3, 0}, []byte("éxzz"), uint8(3), false, true)
	f.Add([]byte{3, 0, 3, 0, 3, 0}, bytes.Repeat([]byte{1, 2, 1}, 32), uint8(7), false, false)
	f.Fuzz(func(t *testing.T, choices, input []byte, width uint8, utf, mixed bool) {
		if len(choices) < 6 || len(choices) > 24 || len(input) > 128 {
			return
		}
		mode := ByteMode
		catalog := []string{`ab|cd`, `a?bc|x?de`, `ab.*c|xy.*z`, `aba|b|zz`,
			`(ab|cd)(ef|gh)`, `\b(ab|cd)+\b`, `.{0,3}(ab|cd)`, `a?\Kbc|x\Kde`,
			`.*(ab|cd)`, `(ab|cd)?`, `(ab.*c|de.*f)`, `(bc|cde)+?`}
		if utf && !mixed {
			mode = UTF8Mode
			catalog = []string{`éx|界q+`, `é?ab|界?cd`, `.{0,2}(éx|界q)`,
				`b?é|\K界`, `éx\K|界q\K`, `(é|界)?`}
		}
		alphabet := []rune("abbccddeefghxyz \né界")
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
			rules[0].Expr = `\xA9x|zz`
			rules[2].Expr = `(*UTF8)(éx|界q+)`
		}
		var limits Limits
		switch choices[0] % 6 {
		case 1:
			limits.MaxGuardClauses = 1
		case 2:
			limits.MaxLiteralsPerClause = 1
		case 3:
			limits.MaxProofStates = 96
		case 4:
			limits.MaxACBytes = 6000
		case 5:
			limits.MaxActivationWindow = 3
		}
		for _, matchMode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			base, err := CompileSet(rules, Options{InputMode: mode, MatchMode: matchMode, DisablePrefilter: true})
			if err != nil {
				t.Fatal(err)
			}
			want, _ := scanPlanChunks(t, base, data, 0)
			for _, dfa := range []bool{false, true} {
				p, err := CompileSet(rules, Options{InputMode: mode, MatchMode: matchMode, EnableDFA: dfa, Limits: limits})
				if err != nil {
					t.Fatal(err)
				}
				for _, a := range p.Explain() {
					limit := limits.MaxProofStates
					if limit == 0 {
						limit = defaultMaxProofStates
					}
					if clauseWork(a) > limit {
						t.Fatalf("shared proof work exceeded %d: %+v", limit, a)
					}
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
