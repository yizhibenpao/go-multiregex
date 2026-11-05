package acregexp

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// Only real escape tokens become markers; escaped backslashes and quoted
// literals must keep their original Go regexp meaning.
func referenceResetMarkers(expr string) (string, []string) {
	if !strings.Contains(expr, `\K`) {
		return expr, nil
	}
	var result strings.Builder
	var names []string
	quoted := false
	for pos := 0; pos < len(expr); pos++ {
		if expr[pos] != '\\' || pos+1 == len(expr) {
			result.WriteByte(expr[pos])
			continue
		}
		next := expr[pos+1]
		if next == 'K' && !quoted {
			name := fmt.Sprintf("__ac_reference_reset_%d", len(names))
			names = append(names, name)
			result.WriteString("(?P<" + name + ">)")
		} else {
			result.WriteString(expr[pos : pos+2])
			if next == 'Q' && !quoted {
				quoted = true
			} else if next == 'E' && quoted {
				quoted = false
			}
		}
		pos++
	}
	return result.String(), names
}

func TestOrderedResetLazyRegression(t *testing.T) {
	for _, rules := range [][]Rule{
		{{ID: 1, Expr: `a\Kb+?`}},
		{{ID: 1, Expr: `a\Kb+?`}, {ID: 2, Expr: `ab`, Priority: 1}},
	} {
		p, err := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping, EnableDFA: true})
		if err != nil {
			t.Fatal(err)
		}
		want := []Match{{RuleID: 1, Start: 1, End: 2}}
		for _, width := range []int{0, 1, 2} {
			got, _ := scanPlanChunks(t, p, []byte("abbb"), width)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("reset lost ordered precedence: rules=%v width=%d got=%v want=%v", rules, width, got, want)
			}
		}
	}
}

func TestOrderedResetGoDifferential(t *testing.T) {
	sets := [][]Rule{
		{{ID: 1, Expr: `a\Kb+?`}},
		{{ID: 1, Expr: `a\Kb+`}},
		{{ID: 1, Expr: `(?:a\K|ab)c`}},
		{{ID: 1, Expr: `(?:ab\K|a)b?`}},
		{{ID: 1, Expr: `a\Kb\Kc`}},
		{{ID: 1, Expr: `(?:a\Kb)+?`}},
		{{ID: 1, Expr: `(?:a\Kb)+`}},
		{{ID: 1, Expr: `(?:a\Kb|c)+`}},
		{{ID: 1, Expr: `a(?:\K|b\K)c`}},
		{{ID: 1, Expr: `a(?:\Kb|b\K)c`}},
		{{ID: 1, Expr: `(?:a?\K)*a`}},
		{{ID: 1, Expr: `(?:a\K)?b`}},
		{{ID: 1, Expr: `(a\K)*?`}},
		{{ID: 1, Expr: `a\K`}},
		{{ID: 1, Expr: `\K`}},
		{{ID: 1, Expr: `\K\K`}},
		{{ID: 1, Expr: `(?:\K)*`}},
		{{ID: 1, Expr: `a\K|b`}},
		{{ID: 1, Expr: `\Aa\Kb\z`}},
		{{ID: 1, Expr: `a\K\bb`}},
		{{ID: 1, Expr: `a\K\Bb`}},
		{{ID: 1, Expr: `a\K\Ab`}},
		{{ID: 1, Expr: `a\\Kb+?`}},
		{{ID: 1, Expr: `\Qa\K\Eb+?`}},
		{{ID: 1, Expr: `(*UTF8)é\K界+?`}},
		{{ID: 1, Expr: `(*UTF8)(?:🙂\Ké|🙂é\K界)`}},
		{{ID: 1, Expr: `a\Kb+?`}, {ID: 2, Expr: `ab`, Priority: 1}},
		{{ID: 1, Expr: `a\Kb+?`, Priority: 1}, {ID: 2, Expr: `ab`}},
		{{ID: 2, Expr: `a\Kb+?`}, {ID: 1, Expr: `ab`}},
		{{ID: 1, Expr: `a\Kb+?`, Priority: 1}, {ID: 2, Expr: `b+?`, Priority: -1}},
		{{ID: 1, Expr: `\xF0\K\x9F`}, {ID: 2, Expr: `(*UTF8).`, Priority: 1}},
		{{ID: 1, Expr: `\xF0\K`}, {ID: 2, Expr: `(*UTF8).`, Priority: 1}},
		{{ID: 1, Expr: `(*UTF8)🙂\K`}, {ID: 2, Expr: `\xC3`}},
		{{ID: 1, Expr: `a\Kx+?`, Priority: 1}, {ID: 2, Expr: `(*UTF8)é\Ka+?`}},
	}
	inputs := []string{
		"", "a", "aaa", "ab", "abbb", "abab", "abc", "abcc", "bab",
		"aabacaaab", "🙂é", "🙂é界", "🙂éé", "é界界", "éaaéa", `a\Kbbb`,
	}
	for set, rules := range sets {
		for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			for _, enabled := range []bool{false, true} {
				p, err := CompileSet(rules, Options{MatchMode: mode, EnableDFA: enabled})
				if err != nil {
					t.Fatal(err)
				}
				if p.ordered == nil {
					t.Fatalf("reset group retained legacy span selection: %v", rules)
				}
				for _, input := range inputs {
					want, err := mixedGoOracle(rules, []byte(input), mode)
					if err != nil {
						t.Fatal(err)
					}
					for _, width := range []int{0, 1, 2, 3, 7} {
						got, _ := scanPlanChunks(t, p, []byte(input), width)
						if !reflect.DeepEqual(got, want) {
							t.Fatalf("set=%d mode=%d width=%d input=%q got=%v want=%v", set, mode, width, input, got, want)
						}
					}
					var direct []Match
					if err := p.NewScanner().ScanBytes([]byte(input), true, func(m Match) bool {
						direct = append(direct, m)
						return true
					}); err != nil || !reflect.DeepEqual(direct, want) {
						t.Fatalf("set=%d direct input=%q got=%v want=%v err=%v", set, input, direct, want, err)
					}
				}
			}
		}
	}
}

func TestOrderedResetPortableContracts(t *testing.T) {
	for _, tc := range []struct {
		expr, input string
		mode        InputMode
		want        []Match
	}{
		{`a\K`, "aaa", ByteMode, []Match{{RuleID: 1, Start: 1, End: 1}, {RuleID: 1, Start: 3, End: 3}}},
		{`a+\Kb+?`, "aaabbb", ByteMode, []Match{{RuleID: 1, Start: 3, End: 4}}},
		{`a(?:\Kb|b\K)c`, "abc", ByteMode, []Match{{RuleID: 1, Start: 1, End: 3}}},
		{`(?:a\K|ab)c`, "abc", ByteMode, []Match{{RuleID: 1, Start: 0, End: 3}}},
		{`a\Kb$`, "ab\n", ByteMode, []Match{{RuleID: 1, Start: 1, End: 2}}},
		{`(*UCP)\w+\K\b`, "é界 x", ByteMode, []Match{{RuleID: 1, Start: 5, End: 5}, {RuleID: 1, Start: 7, End: 7}}},
		{`.\K.`, "🙂é", UTF8Mode, []Match{{RuleID: 1, Start: 4, End: 6}}},
	} {
		p, err := CompileSet([]Rule{{ID: 1, Expr: tc.expr}}, Options{InputMode: tc.mode, MatchMode: FindAllNonOverlapping, EnableDFA: true})
		if err != nil {
			t.Fatal(err)
		}
		if p.NewScanner().Stats().DFAEligible {
			t.Fatal("start reset entered the ordinary byte transition cache")
		}
		for _, width := range []int{0, 1, 2, 3} {
			got, _ := scanPlanChunks(t, p, []byte(tc.input), width)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("expr=%q input=%q width=%d got=%v want=%v", tc.expr, tc.input, width, got, tc.want)
			}
		}
	}
}

func TestOrderedResetReplayAndLimits(t *testing.T) {
	for _, tc := range []struct {
		expr, input string
		mixed       bool
	}{
		{`a\K.*z|a\K`, strings.Repeat("a", 512), false},
		{`a.*\Kz|a\K`, strings.Repeat("a", 512), true},
		{`(?:a\K)*b|a\K`, strings.Repeat("a", 512), false},
		{`(*UTF8)é\K.*z|é\K`, strings.Repeat("é", 256), true},
	} {
		rules := []Rule{{ID: 1, Expr: tc.expr}}
		if tc.mixed {
			expr := "x+"
			if !strings.HasPrefix(tc.expr, "(*UTF8)") {
				expr = "(*UTF8)x+"
			}
			rules = append(rules, Rule{ID: 2, Expr: expr})
		}
		p, err := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping, EnableDFA: true})
		if err != nil {
			t.Fatal(err)
		}
		want, err := mixedGoOracle(rules, []byte(tc.input), FindAllNonOverlapping)
		if err != nil {
			t.Fatal(err)
		}
		got, s := scanPlanChunks(t, p, []byte(tc.input), 1)
		stats := s.Stats()
		if !reflect.DeepEqual(got, want) || stats.ScanSteps > uint64(8*len(tc.input)+32) || stats.ReplayHits == 0 {
			t.Fatalf("reset proof regression expr=%q got=%d want=%d stats=%+v", tc.expr, len(got), len(want), stats)
		}
	}
	for _, limits := range []Limits{{MaxBufferedBytes: 8}, {MaxReplayBytes: 576}} {
		p, err := CompileSet([]Rule{{ID: 1, Expr: `a\K.*z|a\K`}}, Options{MatchMode: FindAllNonOverlapping, Limits: limits})
		if err != nil {
			t.Fatal(err)
		}
		s := p.NewScanner()
		err = s.ScanBytes(bytes.Repeat([]byte("a"), 128), true, nil)
		if !errors.Is(err, ErrResourceLimit) || s.ScanBytes(nil, true, nil) != err {
			t.Fatalf("missing sticky reset limit: %+v err=%v", limits, err)
		}
	}
}

func TestOrderedResetGreedyProofBudget(t *testing.T) {
	for _, expr := range []string{`a+\K`, `(*UTF8)a+\K`} {
		p, err := CompileSet([]Rule{{ID: 1, Expr: expr}}, Options{
			MatchMode: FindAllNonOverlapping, Limits: Limits{MaxReplayBytes: 1},
		})
		if err != nil {
			t.Fatal(err)
		}
		got, s := scanPlanChunks(t, p, []byte(strings.Repeat("a", 128)), 1)
		if want := []Match{{RuleID: 1, Start: 128, End: 128}}; !reflect.DeepEqual(got, want) || s.Stats().ReplayBytes != 0 {
			t.Fatalf("unconditional reset acceptance recorded pointless failure evidence: got=%v stats=%+v", got, s.Stats())
		}
	}
}

func TestResetParserBranchRoundTrip(t *testing.T) {
	db, err := Compile([]Expression{{ID: 1, Pattern: `(?:a\K|ab)c`}}, CompileOptions{Mode: ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := db.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := DeserializeDatabase(encoded)
	if err != nil {
		t.Fatal(err)
	}
	want := []Match{{ID: 1, From: 1, To: 2}, {ID: 1, From: 2, To: 5}}
	for _, compiled := range []*Database{db, restored} {
		stream, err := compiled.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		var got []Match
		emit := func(m Match) error { got = append(got, m); return nil }
		for _, value := range []byte("acabc") {
			if err := stream.Scan([]byte{value}, emit); err != nil {
				t.Fatal(err)
			}
		}
		if err := stream.Close(emit); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("parser merged reset into a consuming character class: got=%v want=%v", got, want)
		}
	}
}

func TestOrderedResetLifecycleAndMalformed(t *testing.T) {
	for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
		p, err := CompileSet([]Rule{{ID: 1, Expr: `.\K`}, {ID: 2, Expr: `(*UTF8).+?\K`}}, Options{MatchMode: mode})
		if err != nil {
			t.Fatal(err)
		}
		s := p.NewScanner()
		if err := s.ScanBytes([]byte("é"), true, func(Match) bool { return false }); !errors.Is(err, ErrScanTerminated) {
			t.Fatal(err)
		}
		if err := s.ScanBytes(nil, true, nil); !errors.Is(err, ErrScanTerminated) {
			t.Fatal("reset callback error not sticky")
		}
		s.Reset()
		if err := s.ScanReader(strings.NewReader("🙂é"), nil); err != nil {
			t.Fatal(err)
		}
		if err := s.ScanBytes(nil, true, nil); !errors.Is(err, ErrClosedStream) {
			t.Fatal("reset final did not close scanner")
		}
		s.Reset()
		if err := s.ScanBytes([]byte{'a', 0xc3}, false, nil); err != nil {
			t.Fatal(err)
		}
		invalid := s.ScanBytes(nil, true, nil)
		if invalid == nil || s.ScanBytes([]byte{0xa9}, true, nil) != invalid {
			t.Fatal("reset path skipped UTF-8 validation or lost sticky error")
		}
		s.Reset()
		if err := s.ScanBytes([]byte("aé"), true, nil); err != nil {
			t.Fatal(err)
		}
	}
	for _, expr := range []string{`[\K]`, `(\K`, `\K\1`, `(?=a)\K`, `(?:\K){100000000}`, `(*UTF8)\C\K`} {
		if _, err := CompileSet([]Rule{{ID: 1, Expr: expr}}, Options{}); err == nil {
			t.Fatalf("malformed/unsupported reset syntax accepted: %q", expr)
		}
	}
}

func TestOrderedResetEpochWrap(t *testing.T) {
	for _, rules := range [][]Rule{
		{{ID: 1, Expr: `.\K`}},
		{{ID: 1, Expr: `(*UTF8).\K`}},
		{{ID: 1, Expr: `.\K`}, {ID: 2, Expr: `(*UTF8).\K`, Priority: -1}},
	} {
		p, err := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping})
		if err != nil {
			t.Fatal(err)
		}
		s := p.NewScanner()
		s.ordered.stamp = ^uint32(0)
		for index := range s.ordered.seen {
			s.ordered.seen[index] = 1
		}
		var got []Match
		input := []byte("🙂éab")
		want, err := mixedGoOracle(rules, input, FindAllNonOverlapping)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.ScanBytes(input, true, func(m Match) bool { got = append(got, m); return true }); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("reset epoch wrap lost paths: rules=%v got=%v want=%v err=%v", rules, got, want, err)
		}
	}
}

func BenchmarkOrderedReset(b *testing.B) {
	for _, mixed := range []bool{false, true} {
		b.Run(fmt.Sprintf("mixed=%t", mixed), func(b *testing.B) {
			rules := []Rule{{ID: 1, Expr: `a\Kb+?`}}
			if mixed {
				rules = append(rules, Rule{ID: 2, Expr: `(*UTF8)é\K界+?`})
			}
			p, err := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping, EnableDFA: true})
			if err != nil {
				b.Fatal(err)
			}
			s := p.NewScanner()
			data := bytes.Repeat([]byte("abbé界 "), 128)
			if err := s.ScanBytes(data, false, nil); err != nil {
				b.Fatal(err)
			}
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()
			b.ResetTimer()
			for index := 0; index < b.N; index++ {
				if err := s.ScanBytes(data, false, nil); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func FuzzOrderedResetDifferential(f *testing.F) {
	f.Add(uint8(0), uint8(0), []byte{0, 0, 1, 1}, uint8(1), int8(0))
	f.Add(uint8(5), uint8(4), []byte{0, 0, 0}, uint8(2), int8(-1))
	f.Add(uint8(7), uint8(5), []byte{}, uint8(0), int8(1))
	f.Fuzz(func(t *testing.T, byteChoice, runeChoice uint8, input []byte, width uint8, priority int8) {
		if len(input) > 32 {
			return
		}
		bytePatterns := []string{
			`a\Kb+?`, `a\Kb+`, `a\K.*z|a\K`, `(?:a\Kb|c)+?`, `a\Kb\Kc`,
			`(?:a?\K)*a`, `a\K|b`, `\K`, `(?:a\Kb)?`, `(?:a\K|ab)c`,
			`a\K\Bb`, `\xF0\K\x9F`, `\xC3\K`, `(?:a\K)*b|a\K`, `\K\K`,
			`(?:\K)*`, `(?:a?\K)*?`, `(?:ab\K|a)b?`,
		}
		runePatterns := []string{
			`é\K.+?`, `é\K界*`, `(?:é\K|é界)a`, `(?:.\K)*?`, `(?:é?\K)*a`,
			`\K`, `🙂\Ké|.`, `é\K.*z|é\K`, `(?:é\K界)+`, `\A.\K.\z`, `(?:\K)*`,
		}
		alphabet := []rune("abcé界🙂z\n ")
		text := make([]rune, len(input))
		for index, value := range input {
			text[index] = alphabet[int(value)%len(alphabet)]
		}
		data := []byte(string(text))
		rules := []Rule{
			{ID: 1, Expr: bytePatterns[int(byteChoice)%len(bytePatterns)], Priority: int(priority % 3)},
			{ID: 2, Expr: "(*UTF8)" + runePatterns[int(runeChoice)%len(runePatterns)]},
		}
		switch (width >> 5) % 3 {
		case 1:
			rules = rules[:1]
		case 2:
			rules = rules[1:]
		}
		for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			want, err := mixedGoOracle(rules, data, mode)
			if err != nil {
				t.Fatal(err)
			}
			p, err := CompileSet(rules, Options{MatchMode: mode, EnableDFA: true})
			if err != nil {
				t.Fatal(err)
			}
			got, _ := scanPlanChunks(t, p, data, 1+int(width%7))
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("rules=%v input=%q mode=%d got=%v want=%v", rules, text, mode, got, want)
			}
		}
	})
}
