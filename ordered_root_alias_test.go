package acregexp

import (
	"bytes"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"
)

// Keep the old, independent per-rule entry points as a differential executor.
// No compiler/proof/optimizer settings are relaxed in this reference.
func withoutRootAliases(p *Program) *Program {
	copyProgram := *p
	if p.ordered != nil {
		copyOrdered := *p.ordered
		copyOrdered.starts = make([]int, len(p.ordered.starts))
		for rank, rule := range p.ordered.startRules {
			copyOrdered.starts[rank] = p.ordered.ruleStarts[rule]
		}
		copyProgram.ordered = &copyOrdered
	}
	return &copyProgram
}

func TestOrderedRootAliasConstruction(t *testing.T) {
	rules := []Rule{
		{ID: 9, Expr: `q+`, Priority: 3},
		{ID: 8, Expr: `q+`, Priority: -2},
		{ID: 3, Expr: `q+`, Priority: -2},
		{ID: 1, Expr: `q|qq`, Priority: -3},
		{ID: 7, Expr: `q|qq`, Priority: 0},
		{ID: 2, Expr: `(?:q)+`, Priority: -4}, // Not textually identical.
	}
	p, err := CompileSet(rules, Options{})
	if err != nil {
		t.Fatal(err)
	}
	original := p.ordered.ruleStarts
	winners := map[string]int{`q+`: 2, `q|qq`: 3, `(?:q)+`: 5}
	for rank, rule := range p.ordered.startRules {
		if p.ordered.starts[rank] != original[winners[rules[rule].Expr]] {
			t.Fatalf("rank=%d did not select the priority/ID winner's root", rank)
		}
		if p.ordered.states[original[rule]].Pattern != rule {
			t.Fatal("original per-rule graph/proof entry was discarded")
		}
	}
	if len(p.rules) != len(rules) || len(p.analyses) != len(rules) ||
		len(p.db.patterns) != len(rules) || len(p.ordered.starts) != len(rules) {
		t.Fatal("aliasing must not remove rule metadata or change root ranks")
	}
}

func rootAliasScan(p *Program, input []byte, width, stop int) ([]Match, string, ScannerStats) {
	s := p.NewScanner()
	var matches []Match
	emit := func(m Match) bool {
		matches = append(matches, m)
		return stop == 0 || len(matches) < stop
	}
	scan := func() error {
		if width < 0 {
			return s.ScanReader(iotest.OneByteReader(bytes.NewReader(input)), emit)
		}
		if err := s.ScanBytes(nil, false, emit); err != nil {
			return err
		}
		if width == 0 {
			return s.ScanBytes(input, true, emit)
		}
		for at := 0; at < len(input); at += width {
			if err := s.ScanBytes(input[at:min(at+width, len(input))], false, emit); err != nil {
				return err
			}
		}
		return s.ScanBytes(nil, true, emit)
	}
	// Reset must not change the aliased immutable program or keep live tags.
	err := scan()
	first := append([]Match(nil), matches...)
	firstErr := fmt.Sprint(err)
	s.Reset()
	matches = nil
	err = scan()
	if !reflect.DeepEqual(first, matches) || firstErr != fmt.Sprint(err) {
		return matches, "Reset changed matches or errors", s.Stats()
	}
	return matches, fmt.Sprint(err), s.Stats()
}

func TestOrderedRootAliasDifferential(t *testing.T) {
	cases := []struct {
		expr, other, input string
		mode               InputMode
	}{
		{`a|ab`, `ab+`, "ababXaa", ByteMode},
		{`ab|a`, `a+?`, "ababXaaa", ByteMode},
		{`(?:a?)*`, `b+`, "abaa", ByteMode},
		{`(?:a*?)+`, `a+`, "aaaXaa", ByteMode},
		{``, `a+`, "aa", ByteMode},
		{`\B`, `a+`, "", ByteMode},
		{`(?m:^a+?$)`, `a+`, "aa\na\n", ByteMode},
		{`\Aa.*?\z`, `a+`, "aaa", ByteMode},
		{`a.*z|a`, `a+`, "aaXaaaz", ByteMode},
		{`\b(?i:k)+?\b`, `x+`, "Kk x kk", ByteMode},
		{`é|é界`, `界+`, "é界é", UTF8Mode},
		{`(?i:k)+?`, `K+`, "KkK", UTF8Mode},
		{`(*UTF8)[é中]+`, `[a-z]+`, "xé中y", ByteMode},
		{`[a-z]+`, `(*UTF8)[é中]+`, "xé中y", ByteMode},
		{`[a-z]+`, `(*UTF8)[é中]+`, string([]byte{'x', 255, 'y'}), ByteMode},
		{`é+`, `.+`, string([]byte{0xc3, 0xa9, 0xff}), UTF8Mode},
		{`a+\K(?:b|bc)`, `ab+`, "aaabcaab", ByteMode},
		{`a\Kb*?`, `a+`, "aabaa", ByteMode},
		{`(?<left>a+)\K(?<right>b+)`, `ab+`, "aabbXaab", ByteMode},
		{`(?|(a)|(b))\Kc?`, `a+`, "acbbc", ByteMode},
		{`\R|\h`, `x+`, "\r\n x\t", ByteMode},
		{`\R|\h`, `x+`, "\u2028x\u2000", UTF8Mode},
		{`[ab]{1,3}needle`, `n+`, "n abneedle X bneedle", ByteMode},
		{`(?:foo|bar).*[xz]`, `q+`, "foo--x\nbar-z", ByteMode},
		{`exact`, `other`, "exact other", ByteMode}, // Pure literal AC is unchanged.
	}
	for caseIndex, tc := range cases {
		for _, matchMode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			for priority := 0; priority < 2; priority++ {
				otherPriority := -3
				if priority != 0 {
					otherPriority = 3
				}
				rules := []Rule{
					{ID: 90, Expr: tc.expr, Priority: 5},
					{ID: 8, Expr: tc.expr, Priority: -2},
					{ID: 3, Expr: tc.expr, Priority: -2},
					{ID: 1, Expr: tc.other, Priority: otherPriority},
					{ID: 4, Expr: tc.other, Priority: otherPriority + 1},
				}
				for _, config := range []string{"full-nfa", "auto-nfa", "full-dfa", "auto-dfa"} {
					options := workloadOptions(config)
					options.InputMode, options.MatchMode = tc.mode, matchMode
					p, err := CompileSet(rules, options)
					if err != nil {
						t.Fatalf("case=%d: %v", caseIndex, err)
					}
					reference := withoutRootAliases(p)
					for _, width := range []int{0, 1, 2, 7, 65, -1} {
						for _, stop := range []int{0, 1, 2} {
							got, gotErr, _ := rootAliasScan(p, []byte(tc.input), width, stop)
							want, wantErr, _ := rootAliasScan(reference, []byte(tc.input), width, stop)
							if !reflect.DeepEqual(got, want) || gotErr != wantErr {
								t.Fatalf("case=%d mode=%d priority=%d config=%s width=%d stop=%d: got=%v/%s want=%v/%s",
									caseIndex, matchMode, priority, config, width, stop, got, gotErr, want, wantErr)
							}
						}
					}
					var gotCaptures, wantCaptures []CaptureMatch
					gotErr := p.ScanCaptures([]byte(tc.input), func(m CaptureMatch) bool {
						gotCaptures = append(gotCaptures, m)
						return true
					})
					wantErr := reference.ScanCaptures([]byte(tc.input), func(m CaptureMatch) bool {
						wantCaptures = append(wantCaptures, m)
						return true
					})
					if !reflect.DeepEqual(gotCaptures, wantCaptures) || fmt.Sprint(gotErr) != fmt.Sprint(wantErr) {
						t.Fatalf("case=%d capture vectors/errors changed", caseIndex)
					}
				}
				// Independent engine for the shared Go syntax on valid UTF-8.
				if caseIndex < 12 {
					want, err := orderedGoOracle(rules, []byte(tc.input), matchMode)
					if err != nil {
						t.Fatal(err)
					}
					p, err := CompileSet(rules, Options{InputMode: tc.mode, MatchMode: matchMode})
					if err != nil {
						t.Fatal(err)
					}
					got, gotErr, _ := rootAliasScan(p, []byte(tc.input), 1, 0)
					if gotErr != "<nil>" || !reflect.DeepEqual(got, want) {
						t.Fatalf("case=%d independent Go vector got=%v/%s want=%v", caseIndex, got, gotErr, want)
					}
				}
			}
		}
	}
}

func TestOrderedRootAliasWork(t *testing.T) {
	input := []byte(strings.Repeat("K", 64) + "q\n")
	var singleVisits uint64
	for _, count := range []int{1, 100, 1000} {
		p, err := CompileSet(workloadRules(count, 64, "prefix"), Options{DisablePrefilter: true})
		if err != nil {
			t.Fatal(err)
		}
		got, gotErr, stats := rootAliasScan(p, input, 0, 0)
		if gotErr != "<nil>" || len(got) != 0 {
			t.Fatal("invalid negative workload")
		}
		if count == 1 {
			singleVisits = stats.NFAStateVisits
		}
		if stats.NFAStateVisits != singleVisits {
			t.Fatalf("rules=%d still visit duplicate expression graphs: visits=%d limit=%d",
				count, stats.NFAStateVisits, singleVisits)
		}
		_, wantErr, oldStats := rootAliasScan(withoutRootAliases(p), input, 0, 0)
		if wantErr != gotErr || oldStats.NFAStateVisits != stats.NFAStateVisits*uint64(count) {
			t.Fatal("independent per-rule execution no longer accounts for every duplicate")
		}
		t.Logf("rules=%d visits=%d unaliased=%d retainedStates=%d",
			count, stats.NFAStateVisits, oldStats.NFAStateVisits, len(p.ordered.states))
	}
}

func TestOrderedRootAliasLegacyIsolation(t *testing.T) {
	rules := []Rule{{ID: 9, Expr: `q+`}, {ID: 3, Expr: `q+`}, {ID: 7, Expr: `q+`}}
	p, err := CompileSet(rules, Options{})
	if err != nil {
		t.Fatal(err)
	}
	expressions := make([]Expression, len(rules))
	for i, rule := range rules {
		expressions[i] = Expression{ID: rule.ID, Pattern: rule.Expr, Flags: FlagAllowEmpty}
	}
	d, err := Compile(expressions, CompileOptions{Mode: ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := p.db.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	reference, err := d.MarshalBinary()
	if err != nil || !bytes.Equal(encoded, reference) {
		t.Fatal("ordered aliases changed the legacy database's serialized bytes")
	}
	stream, err := p.db.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	var got []Match
	emit := func(m Match) error { got = append(got, m); return nil }
	if err := stream.Scan([]byte("qq"), emit); err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(emit); err != nil {
		t.Fatal(err)
	}
	var want []Match
	for _, end := range []uint64{1, 2} {
		for _, id := range []uint32{9, 3, 7} {
			want = append(want, Match{ID: id, From: 0, To: end})
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("legacy all-ID/end-point vectors changed: got=%v want=%v", got, want)
	}
}

func FuzzOrderedRootAliases(f *testing.F) {
	for _, seed := range [][]byte{{0}, {1, 255, 0, 128}, {2, 3, 'a', 'b'}, {3, 4, 'K', 'q'}, {5, 8, 0xc3, 0xa9}} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) == 0 || len(raw) > 128 {
			return
		}
		expressions := []string{`a|ab`, `ab|a`, `a+?`, `(?:a?)*`, `a+\Kb*`, `(*UTF8)[é中]+`, `K[ab]{1,3}`, `(?i:k)+`, `\R|\h`, ``, `(?:foo|bar).*?[xz]`}
		rules := make([]Rule, 1+int(raw[0]%12))
		for i := range rules {
			value := raw[i%len(raw)]
			rules[i] = Rule{ID: uint32(len(rules) - i), Priority: int(value%5) - 2,
				Expr: expressions[int(value)%len(expressions)]}
		}
		options := workloadOptions([]string{"full-nfa", "auto-nfa", "full-dfa", "auto-dfa"}[raw[0]%4])
		options.InputMode = InputMode(raw[0] >> 2 & 1)
		options.MatchMode = MatchMode(raw[0] >> 3 & 1)
		p, err := CompileSet(rules, options)
		if err != nil {
			t.Fatal(err)
		}
		reference := withoutRootAliases(p)
		for _, width := range []int{0, 1, 7} {
			for _, stop := range []int{0, 1} {
				got, gotErr, _ := rootAliasScan(p, raw[1:], width, stop)
				want, wantErr, _ := rootAliasScan(reference, raw[1:], width, stop)
				if !reflect.DeepEqual(got, want) || gotErr != wantErr {
					t.Fatalf("width=%d stop=%d got=%v/%s want=%v/%s rules=%v",
						width, stop, got, gotErr, want, wantErr, rules)
				}
			}
		}
	})
}

func BenchmarkOrderedRootAliases(b *testing.B) {
	for _, distinct := range []bool{false, true} {
		for _, count := range []int{1, 1000, 10000} {
			if distinct && count == 10000 {
				continue
			}
			b.Run(fmt.Sprintf("distinct=%t/rules=%d", distinct, count), func(b *testing.B) {
				rules := workloadRules(count, 64, "prefix")
				if distinct {
					for i := range rules {
						rules[i].Expr += fmt.Sprintf("%05dZ", i)
					}
				}
				for _, config := range []string{"full-nfa", "auto-dfa"} {
					b.Run(config, func(b *testing.B) {
						p, err := CompileSet(rules, workloadOptions(config))
						if err != nil {
							b.Fatal(err)
						}
						input, want := workloadInput(64, "prefix", "atoms", workloadBackground("binary"), 4, count)
						if len(want) != 0 {
							b.Fatal("fixture is not a negative")
						}
						s := p.NewScanner()
						scan := func() {
							s.Reset()
							if err := s.ScanBytes(input, true, func(Match) bool { b.Fatal("unexpected match"); return false }); err != nil {
								b.Fatal(err)
							}
							checkWorkloadStats(b, s)
						}
						scan()
						b.SetBytes(int64(len(input)))
						b.ReportAllocs()
						b.ResetTimer()
						for i := 0; i < b.N; i++ {
							scan()
						}
						b.StopTimer()
						b.ReportMetric(float64(s.Stats().NFAStateVisits), "visits/op")
					})
				}
			})
		}
	}
}
