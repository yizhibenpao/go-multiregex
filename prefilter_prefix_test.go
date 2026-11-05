package acregexp

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"testing"
)

func TestPrefixPositionProof(t *testing.T) {
	for _, tc := range []struct {
		expr, prefix string
		mode         InputMode
		want         LiteralProofStatus
	}{
		{`foo.*bar`, "foo", ByteMode, LiteralProven},
		{`.*foo`, "foo", ByteMode, LiteralUnproven},
		{`(ab|a)b`, "ab", ByteMode, LiteralProven},
		{`a*ab`, "ab", ByteMode, LiteralUnproven},
		{`a{2,4}x`, "aa", ByteMode, LiteralProven},
		{`a{2,4}x`, "aax", ByteMode, LiteralUnproven},
		{`é+界`, "é", UTF8Mode, LiteralProven},
		{`é+界`, "é界", UTF8Mode, LiteralUnproven},
		{`(?i:k)foo`, "k", UTF8Mode, LiteralUnproven},
		{`foo\Kbar`, "foo", ByteMode, LiteralProven},
		{`foo\Kbar`, "bar", ByteMode, LiteralUnproven},
	} {
		states, start, mode, err := proofNFA(tc.expr, tc.mode)
		if err != nil {
			t.Fatal(err)
		}
		budget := literalProofBudget{left: defaultMaxProofStates}
		got := proveLiteral(states, start, Literal(tc.prefix), mode, &budget, true)
		if got.Status != tc.want {
			t.Fatalf("expr=%q prefix=%q got=%+v want=%v", tc.expr, tc.prefix, got, tc.want)
		}
	}
}

func TestPrefixPrefilterDifferential(t *testing.T) {
	for _, tc := range []struct {
		rules []Rule
		data  string
		mode  InputMode
	}{
		{[]Rule{{ID: 1, Expr: `foo.*bar`}}, "xxfoo1bar foo2barX", ByteMode},
		{[]Rule{{ID: 1, Expr: `.*foo`}, {ID: 2, Expr: `bar+`}}, "xxxbarfoo", ByteMode},
		{[]Rule{{ID: 1, Expr: `abab+c`}, {ID: 2, Expr: `bab+c`}}, "abababc babbc ababc", ByteMode},
		{[]Rule{{ID: 1, Expr: `ab+c`}, {ID: 2, Expr: `xb+c`}}, "xbbc abbbc xbbc abbc", ByteMode},
		{[]Rule{{ID: 1, Expr: `a{2,4}x`}, {ID: 2, Expr: `aa+?`, Priority: 1}}, "aaax aaaaaaax", ByteMode},
		{[]Rule{{ID: 9, Expr: `a+?`, Priority: 1}, {ID: 3, Expr: `aaaaab+c`}}, "aaaaaaaaabcc", ByteMode},
		{[]Rule{{ID: 9, Expr: `(?:ab){2}c`}, {ID: 3, Expr: `b+c`, Priority: -1}}, "ababcabbc", ByteMode},
		{[]Rule{{ID: 1, Expr: `PREFIX[a-z]+`}, {ID: 2, Expr: `a*?`}}, "PRE PREFIXabc Xa", ByteMode},
		{[]Rule{{ID: 1, Expr: `(?m:^foo+?$)`}, {ID: 2, Expr: `\bbar+\b`}}, "foo\nXfoo\nbarrr ", ByteMode},
		{[]Rule{{ID: 1, Expr: `a\Kbc`}, {ID: 2, Expr: `abc`, Priority: 1}}, "abcabc", ByteMode},
		{[]Rule{{ID: 1, Expr: `foo\K`}, {ID: 2, Expr: `fo+`, Priority: 1}}, "foofoofoo", ByteMode},
		{[]Rule{{ID: 1, Expr: `é+界`}, {ID: 2, Expr: `界+?`}}, "éé界界é界", UTF8Mode},
		{[]Rule{{ID: 1, Expr: `\xA9b+`}, {ID: 2, Expr: `(*UTF8)é.*z`, Priority: -1}}, "ébbébb", ByteMode},
		{[]Rule{{ID: 1, Expr: `\xA9+`}, {ID: 2, Expr: `(*UTF8)é+?`}}, "ééé", ByteMode},
	} {
		for _, matchMode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			for _, dfa := range []bool{false, true} {
				options := Options{InputMode: tc.mode, MatchMode: matchMode, EnableDFA: dfa}
				on, err := CompileSet(tc.rules, options)
				if err != nil {
					t.Fatal(err)
				}
				options.DisablePrefilter = true
				off, err := CompileSet(tc.rules, options)
				if err != nil {
					t.Fatal(err)
				}
				want, _ := scanPlanChunks(t, off, []byte(tc.data), 0)
				for _, width := range []int{0, 1, 2, 3, 7} {
					got, _ := scanPlanChunks(t, on, []byte(tc.data), width)
					if !reflect.DeepEqual(got, want) {
						t.Fatalf("rules=%+v mode=%d dfa=%t width=%d data=%q got=%v want=%v",
							tc.rules, matchMode, dfa, width, tc.data, got, want)
					}
				}
			}
		}
	}
}

func TestPrefixPrefilterWorkAndBudgets(t *testing.T) {
	rules := make([]Rule, 32)
	for i := range rules {
		rules[i] = Rule{ID: uint32(32 - i), Expr: fmt.Sprintf("keyword%02d[a-z]+", i), Priority: i % 3}
	}
	data := append(bytes.Repeat([]byte("x"), 4096), []byte(" keyword07tail keyword19word ")...)
	options := Options{MatchMode: FindAllNonOverlapping}
	on, err := CompileSet(rules, options)
	if err != nil {
		t.Fatal(err)
	}
	options.DisablePrefilter = true
	off, err := CompileSet(rules, options)
	if err != nil {
		t.Fatal(err)
	}
	want, baseline := scanPlanChunks(t, off, data, 1)
	got, active := scanPlanChunks(t, on, data, 1)
	stats := active.Stats()
	if !reflect.DeepEqual(got, want) || !stats.PrefilterActive ||
		stats.PrefilterSkipped == 0 || stats.NFAStateVisits*10 > baseline.Stats().NFAStateVisits {
		t.Fatalf("prefilter did not reduce NFA work: on=%+v off=%+v got=%v want=%v", stats, baseline.Stats(), got, want)
	}
	t.Logf("on=%+v off=%+v", stats, baseline.Stats())
	for _, a := range on.Explain() {
		if !a.PrefixActive || a.PrefixProof.Status != LiteralProven || a.PrefixReason == "" {
			t.Fatalf("missing activation evidence: %+v", a)
		}
	}
	for _, limits := range []Limits{
		{MaxACBytes: 4096},
		{MaxACBytes: 5000},
		{MaxACBytes: 5500},
		{MaxACBytes: 6000},
		{MaxACBytes: 7000},
		{MaxACBytes: 7071},
		{MaxActivationWindow: 1},
		{MaxBufferedBytes: 2},
		{MaxProofStates: 1},
	} {
		p, err := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping, Limits: limits})
		if err != nil {
			t.Fatal(err)
		}
		result, scanner := scanPlanChunks(t, p, data, 1)
		stats := scanner.Stats()
		if !reflect.DeepEqual(result, want) {
			t.Fatalf("unsafe budget fallback limits=%+v stats=%+v result=%v", limits, stats, result)
		}
		if limits.MaxACBytes > 0 &&
			estimateACBytes(p.db.ac)+stats.PrefilterBytes+stats.FirstSetBytes >
				limits.MaxACBytes {
			t.Fatalf("optional indexes exceeded AC budget limits=%+v stats=%+v", limits, stats)
		}
	}
	for _, limits := range []Limits{{MaxACBytes: -1}, {MaxActivationWindow: -1}} {
		if _, err := CompileSet(rules, Options{Limits: limits}); !errors.Is(err, ErrInvalidProgram) {
			t.Fatalf("negative prefix limit: %v", err)
		}
	}
	// The charged retained footprint includes index capacities and the ring,
	// rather than only logical AC node counts.
	options = Options{Limits: Limits{MaxACBytes: 1 << 20}}
	p, err := CompileSet(rules, options)
	if err != nil || p.ordered.prefix == nil || p.NewScanner().Stats().PrefilterBytes > options.Limits.MaxACBytes {
		t.Fatalf("prefix memory bound program=%v err=%v", p, err)
	}
}

func TestPrefixPrefilterStreamingLifecycle(t *testing.T) {
	early, err := CompileSet([]Rule{
		{ID: 1, Expr: `a??`}, {ID: 2, Expr: `abcdef+`, Priority: 1},
	}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	var immediate []Match
	if err := early.NewScanner().ScanBytes([]byte("a"), false, func(m Match) bool {
		immediate = append(immediate, m)
		return true
	}); err != nil || !reflect.DeepEqual(immediate, []Match{{RuleID: 1, Start: 0, End: 0}}) {
		t.Fatalf("lower-priority partial prefix delayed a ready result: matches=%v err=%v", immediate, err)
	}
	p, err := CompileSet([]Rule{{ID: 1, Expr: `abcdef+`}}, Options{MatchMode: FindAllNonOverlapping, EnableDFA: true})
	if err != nil {
		t.Fatal(err)
	}
	s := p.NewScanner()
	if err := s.ScanBytes([]byte("abc"), false, nil); err != nil {
		t.Fatal(err)
	}
	if stats := s.Stats(); stats.BufferedBytes != 0 || !stats.PrefilterActive || stats.PrefilterFallbacks == 0 {
		t.Fatalf("partial prefix should use live NFA without holding input: %+v", stats)
	}
	var got []Match
	if err := s.ScanBytes([]byte("deffX"), true, func(m Match) bool { got = append(got, m); return true }); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, []Match{{RuleID: 1, Start: 0, End: 7}}) {
		t.Fatal(got)
	}
	s.Reset()
	if stats := s.Stats(); stats.PrefilterHits != 0 || stats.PrefilterScanned != 0 || stats.NFAStateVisits != 0 {
		t.Fatalf("Reset retained prefix state: %+v", stats)
	}
	input := bytes.Repeat([]byte("abcdeffX"), 64)
	if err := s.ScanBytes(input, false, nil); err != nil {
		t.Fatal(err)
	}
	allocs := testing.AllocsPerRun(10, func() {
		if err := s.ScanBytes(input, false, nil); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Fatalf("warm prefix scanning allocates: %v", allocs)
	}
	for _, mode := range []InputMode{ByteMode, UTF8Mode} {
		for _, disabled := range []bool{false, true} {
			p, err := CompileSet([]Rule{{ID: 1, Expr: `ab+?`}}, Options{InputMode: mode, DisablePrefilter: disabled})
			if err != nil {
				t.Fatal(err)
			}
			s := p.NewScanner()
			err = s.ScanBytes([]byte{'a', 'b', 0xff}, true, nil)
			if (mode == UTF8Mode) != (err != nil) {
				t.Fatalf("prefix filter changed input validation: mode=%d disabled=%t err=%v", mode, disabled, err)
			}
		}
	}
}

func TestPrefixBatchMissContext(t *testing.T) {
	for _, expr := range []string{`(?m:^ab+)`, `\bab+`, `\Bab+`, `ab+\z`, `ab+\Kc`, `\xFF+a`} {
		rules := []Rule{{ID: 1, Expr: expr}}
		data := []byte("xx\nabbb abc xabbbc \xff\xffa")
		for _, dfa := range []bool{false, true} {
			on, err := CompileSet(rules, Options{EnableDFA: dfa, MatchMode: FindAllNonOverlapping})
			if err != nil {
				t.Fatal(err)
			}
			off, err := CompileSet(rules, Options{EnableDFA: dfa, MatchMode: FindAllNonOverlapping, DisablePrefilter: true})
			if err != nil {
				t.Fatal(err)
			}
			want, _ := scanPlanChunks(t, off, data, 0)
			for _, width := range []int{0, 1, 7} {
				got, _ := scanPlanChunks(t, on, data, width)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("batch skip changed context expr=%q dfa=%t width=%d got=%v want=%v", expr, dfa, width, got, want)
				}
			}
		}
	}
}

func BenchmarkPrefixPrefilter(b *testing.B) {
	rules := make([]Rule, 32)
	for i := range rules {
		rules[i] = Rule{ID: uint32(i), Expr: fmt.Sprintf("keyword%02d[a-z]+", i)}
	}
	data := append(bytes.Repeat([]byte("x"), 4096), []byte(" keyword07tail keyword19word ")...)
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

func FuzzPrefixPrefilterDifferential(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 4, 5}, []byte("ababcabc"), uint8(1), false)
	f.Add([]byte{8, 2, 6, 1, 3, 0}, []byte("é界é"), uint8(2), true)
	f.Add([]byte{0, 0, 1, 0, 2, 0}, bytes.Repeat([]byte{6}, 128), uint8(10), false)
	f.Fuzz(func(t *testing.T, choices, input []byte, width uint8, unicode bool) {
		if len(choices) < 6 || len(choices) > 32 || len(input) > 256 {
			return
		}
		catalog := []string{`ab+c`, `xb+c`, `abab+c`, `a+?`, `a{2,4}b`, `.*ab`,
			`(?:ab|a)b`, `a*?`, `a.*z|a`, `abc+?`, `\babc+\b`, `(?m:^ab+$)`}
		alphabet := []rune("aabbcxyz \n")
		mode := ByteMode
		if unicode {
			mode = UTF8Mode
			catalog = []string{`é+界`, `界+?`, `é.*z|é`, `.*é`, `é*?`, `(?i:k)é`,
				`é界+`, `(?:é界|é)界`, `é界+?`, `(?m:^é+$)`}
			alphabet = []rune("éé界abKz \n")
		}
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
		for _, matchMode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			for _, dfa := range []bool{false, true} {
				var want []Match
				for _, disabled := range []bool{true, false} {
					p, err := CompileSet(rules, Options{InputMode: mode, MatchMode: matchMode, EnableDFA: dfa,
						DisablePrefilter: disabled, Limits: Limits{MaxDFAStates: 1 + int(width%16)}})
					if err != nil {
						t.Fatal(err)
					}
					got, _ := scanPlanChunks(t, p, data, 1+int(width%11))
					if disabled {
						want = got
					} else if !reflect.DeepEqual(got, want) {
						t.Fatalf("rules=%+v data=%q mode=%d dfa=%t got=%v want=%v", rules, data, matchMode, dfa, got, want)
					}
				}
			}
		}
	})
}
