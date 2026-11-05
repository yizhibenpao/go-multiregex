package acregexp

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestOrderedMixedLazyRegression(t *testing.T) {
	p, err := CompileSet([]Rule{
		{ID: 1, Expr: `a+?`},
		{ID: 2, Expr: `(*UTF8)z+`, Priority: 1},
	}, Options{MatchMode: FindAllNonOverlapping, EnableDFA: true})
	if err != nil {
		t.Fatal(err)
	}
	want := []Match{
		{RuleID: 1, Start: 0, End: 1},
		{RuleID: 1, Start: 1, End: 2},
		{RuleID: 1, Start: 2, End: 3},
	}
	for _, width := range []int{0, 1, 2} {
		got, _ := scanPlanChunks(t, p, []byte("aaa"), width)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("mixed group lost lazy order: width=%d got=%v want=%v", width, got, want)
		}
	}
}

// Reference execution uses Go on two independent input representations:
// Unicode input and one Latin-1 rune per original byte. Anchoring with the
// actual prefix preserves global anchors and look-behind boundary context.
// Reset markers are empty Go captures: the last executed reset is the
// rightmost participating marker because this reference uses no lookaround.
// It never sorts all accepted spans or uses the production NFA/normalizer.
func mixedGoOracle(rules []Rule, input []byte, mode MatchMode) ([]Match, error) {
	order := append([]Rule(nil), rules...)
	sort.Slice(order, func(i, j int) bool {
		if order[i].Priority != order[j].Priority {
			return order[i].Priority < order[j].Priority
		}
		return order[i].ID < order[j].ID
	})
	latin := make([]rune, len(input))
	for index, value := range input {
		latin[index] = rune(value)
	}
	byteText := string(latin)
	var got []Match
	cursor, lastEnd := 0, -1
	for cursor <= len(input) {
		found := false
		for start := cursor; start <= len(input) && !found; start++ {
			for _, rule := range order {
				unicode := strings.HasPrefix(rule.Expr, "(*UTF8)")
				if unicode && start < len(input) && !utf8.RuneStart(input[start]) {
					continue
				}
				expr, text, prefix := rule.Expr, byteText, string(latin[:start])
				if unicode {
					expr = strings.TrimPrefix(expr, "(*UTF8)")
					text, prefix = string(input), string(input[:start])
				}
				expr, resets := referenceResetMarkers(expr)
				re, err := regexp.Compile(`\A(?:` + regexp.QuoteMeta(prefix) + `)(` + expr + `)`)
				if err != nil {
					return nil, err
				}
				index := re.FindStringSubmatchIndex(text)
				if index == nil {
					continue
				}
				end := index[3]
				if !unicode {
					end = utf8.RuneCountInString(text[:end])
				}
				report := start
				for _, name := range resets {
					at := index[2*re.SubexpIndex(name)]
					if at >= 0 {
						if !unicode {
							at = utf8.RuneCountInString(text[:at])
						}
						if at > report {
							report = at
						}
					}
				}
				match := Match{RuleID: rule.ID, Start: int64(report), End: int64(end)}
				if report != end || end != lastEnd {
					got = append(got, match)
					lastEnd = end
				}
				if mode == FindAny {
					return got, nil
				}
				cursor = end
				if report == end {
					if end == len(input) {
						return got, nil
					}
					width := 1
					if unicode {
						_, width = utf8.DecodeRune(input[end:])
					}
					cursor += width
				}
				found = true
				break
			}
		}
		if !found {
			break
		}
	}
	return got, nil
}

func TestOrderedMixedGoDifferential(t *testing.T) {
	sets := [][]Rule{
		{{ID: 1, Expr: `a+?`}, {ID: 2, Expr: `(*UTF8)z+`}},
		{{ID: 1, Expr: `(*UTF8)é|é界`}, {ID: 2, Expr: `x`}},
		{{ID: 1, Expr: `\xC3`}, {ID: 2, Expr: `(*UTF8)é`}},
		{{ID: 2, Expr: `\xC3`}, {ID: 1, Expr: `(*UTF8)é`}},
		{{ID: 1, Expr: `\xA9`}, {ID: 2, Expr: `(*UTF8)é`}},
		{{ID: 1, Expr: `\xC3\xA9`, Priority: 1}, {ID: 2, Expr: `(*UTF8)é`, Priority: -1}},
		{{ID: 1, Expr: `.*?a`}, {ID: 2, Expr: `(*UTF8)é.*?a`, Priority: -1}},
		{{ID: 1, Expr: `\B`}, {ID: 2, Expr: `(*UTF8)`}},
		{{ID: 2, Expr: `\B`}, {ID: 1, Expr: `(*UTF8)`}},
		{{ID: 1, Expr: `\xC3`}, {ID: 2, Expr: `(*UTF8)`}},
		{{ID: 1, Expr: `a.*z|a`}, {ID: 2, Expr: `(*UTF8)é.*z|é`}},
		{{ID: 1, Expr: `a*?`}, {ID: 2, Expr: `(*UTF8)(?:é?)*`}},
		{{ID: 1, Expr: `\b[a-z]+?\b`}, {ID: 2, Expr: `(*UTF8)\b[a-z]+?\b`}},
		{{ID: 1, Expr: `(?m:^.+?$)`}, {ID: 2, Expr: `(*UTF8)(?m:^.+?$)`, Priority: -1}},
		{{ID: 1, Expr: `\xF0`}, {ID: 2, Expr: `(*UTF8).`, Priority: 1}},
		{{ID: 1, Expr: `\x9F`}, {ID: 2, Expr: `(*UTF8)é|界`}},
		{{ID: 1, Expr: `\xE7\x95`}, {ID: 2, Expr: `(*UTF8).`, Priority: 1}},
		{{ID: 1, Expr: `\A.a|\b[a-z]+`}, {ID: 2, Expr: `(*UTF8)\A.a|\b[a-z]+`}},
		{{ID: 1, Expr: `.*?a`}, {ID: 2, Expr: `(*UTF8).+?a`, Priority: -1}},
		{
			{ID: 1, Expr: `(*UTF8)é.*z|é`, Priority: 2}, {ID: 2, Expr: `\xC3`},
			{ID: 3, Expr: `(*UTF8).`, Priority: 1}, {ID: 4, Expr: `\xA9`, Priority: -1},
		},
		{
			{ID: 1, Expr: `a.*z|a`}, {ID: 2, Expr: `(*UTF8)é.*z|é`},
			{ID: 3, Expr: `(*UTF8)é+?`, Priority: -1},
		},
	}
	inputs := []string{"", "aaa", "é", "é界é", "éaaé", "é aa é", "aéa", "aaaa\naaz", "界a\nééz\né", "🙂é界aa!", "🙂é", "界é"}
	for set, rules := range sets {
		for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			for _, enabled := range []bool{false, true} {
				p, err := CompileSet(rules, Options{MatchMode: mode, EnableDFA: enabled})
				if err != nil {
					t.Fatal(err)
				}
				allLiterals := true
				for _, pattern := range p.db.patterns {
					allLiterals = allLiterals && pattern.Fast
				}
				if !allLiterals && (p.ordered == nil || !p.ordered.mixed || p.NewScanner().Stats().DFAEligible) {
					t.Fatalf("mixed group did not use uncached ordered execution: %v", rules)
				}
				for _, input := range inputs {
					want, err := mixedGoOracle(rules, []byte(input), mode)
					if err != nil {
						t.Fatal(err)
					}
					for _, width := range []int{0, 1, 2, 3, 5} {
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

func TestOrderedMixedDelayedPriority(t *testing.T) {
	for _, tail := range []string{"x", "z"} {
		// Include a quantified UTF-8 branch so the set exercises the mixed VM,
		// not the exact-literal AC path.
		p, err := CompileSet([]Rule{
			{ID: 1, Expr: `(*UTF8)éz+?`}, {ID: 2, Expr: `\xC3`, Priority: 1},
		}, Options{MatchMode: FindAllNonOverlapping})
		if err != nil {
			t.Fatal(err)
		}
		s := p.NewScanner()
		var got []Match
		emit := func(m Match) bool { got = append(got, m); return true }
		for _, value := range []byte("é") {
			if err := s.ScanBytes([]byte{value}, false, emit); err != nil || len(got) != 0 {
				t.Fatalf("lower-priority byte match escaped delayed UTF-8 path: got=%v err=%v", got, err)
			}
		}
		if err := s.ScanBytes([]byte(tail), true, emit); err != nil {
			t.Fatal(err)
		}
		want := []Match{{RuleID: 2, Start: 0, End: 1}}
		if tail == "z" {
			want = []Match{{RuleID: 1, Start: 0, End: 3}}
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("tail=%q got=%v want=%v", tail, got, want)
		}
	}
}

func TestOrderedMixedMalformedInput(t *testing.T) {
	for _, data := range [][]byte{
		{0xff}, {0x80}, {0xc0, 0xaf}, {0xe0, 0x80, 0xaf}, {0xed, 0xa0, 0x80},
		{0xf4, 0x90, 0x80, 0x80}, {0xf0, 0x9f, 0x99}, {0xc3, 'a'}, []byte("🙂\uFFFDé"),
	} {
		for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			p, err := CompileSet([]Rule{{ID: 1, Expr: `.`}, {ID: 2, Expr: `(*UTF8).+?`}}, Options{MatchMode: mode})
			if err != nil {
				t.Fatal(err)
			}
			for _, width := range []int{1, 2, 7} {
				s := p.NewScanner()
				var scanErr error
				for pos := 0; pos < len(data) && scanErr == nil; pos += width {
					end := pos + width
					if end > len(data) {
						end = len(data)
					}
					scanErr = s.ScanBytes(data[pos:end], false, nil)
				}
				if scanErr == nil {
					scanErr = s.ScanBytes(nil, true, nil)
				}
				if (scanErr == nil) != utf8.Valid(data) {
					t.Fatalf("data=%x mode=%d width=%d err=%v", data, mode, width, scanErr)
				}
				if scanErr != nil && s.ScanBytes(nil, true, nil) != scanErr {
					t.Fatal("malformed-input error is not sticky")
				}
			}
		}
	}
}

func TestOrderedMixedUCPAndPortableAssertions(t *testing.T) {
	cases := []struct {
		rules []Rule
		input string
		want  []Match
	}{
		{[]Rule{{ID: 1, Expr: `(*UCP)\b\w+?\b`}, {ID: 2, Expr: `\xA9`, Priority: -1}}, "éa!", []Match{
			{RuleID: 1, Start: 0, End: 3},
		}},
		{[]Rule{{ID: 1, Expr: `(*UCP)\b\w+?\b`}, {ID: 2, Expr: `a`, Priority: -1}}, "é aa é", []Match{
			{RuleID: 1, Start: 0, End: 2}, {RuleID: 2, Start: 3, End: 4},
			{RuleID: 2, Start: 4, End: 5}, {RuleID: 1, Start: 6, End: 8},
		}},
		{[]Rule{{ID: 1, Expr: `\xC3`}, {ID: 2, Expr: `(*UCP)\b\w+?\b`}}, "é界 x", []Match{
			{RuleID: 1, Start: 0, End: 1}, {RuleID: 2, Start: 6, End: 7},
		}},
		{[]Rule{{ID: 1, Expr: `(*UTF8)é\Z`}, {ID: 2, Expr: `\xA9$`}}, "é\n", []Match{
			{RuleID: 1, Start: 0, End: 2},
		}},
		{[]Rule{{ID: 1, Expr: `(*UTF8)\R`}, {ID: 2, Expr: `\R`, Priority: -1}}, "\r\n\u2028", []Match{
			{RuleID: 2, Start: 0, End: 2}, {RuleID: 1, Start: 2, End: 5},
		}},
	}
	for _, tc := range cases {
		p, err := CompileSet(tc.rules, Options{MatchMode: FindAllNonOverlapping, EnableDFA: true})
		if err != nil {
			t.Fatal(err)
		}
		for _, width := range []int{0, 1, 2} {
			got, _ := scanPlanChunks(t, p, []byte(tc.input), width)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("rules=%v width=%d got=%v want=%v", tc.rules, width, got, tc.want)
			}
		}
	}
}

func TestOrderedMixedResetValidationAndBudgets(t *testing.T) {
	rules := []Rule{{ID: 1, Expr: `\xC3`}, {ID: 2, Expr: `(*UTF8)é+?`}}
	p, err := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping})
	if err != nil {
		t.Fatal(err)
	}
	s := p.NewScanner()
	if err := s.ScanBytes([]byte{0xc3}, false, nil); err != nil {
		t.Fatal(err)
	}
	invalid := s.ScanBytes(nil, true, nil)
	if invalid == nil || s.ScanBytes([]byte{0xa9}, true, nil) != invalid {
		t.Fatal("mixed invalid UTF-8 is not sticky")
	}
	s.Reset()
	if err := s.ScanBytes([]byte("é"), true, func(Match) bool { return false }); !errors.Is(err, ErrScanTerminated) {
		t.Fatalf("callback did not terminate mixed scanner: %v", err)
	}
	if err := s.ScanBytes(nil, true, nil); !errors.Is(err, ErrScanTerminated) {
		t.Fatal("mixed callback termination not sticky")
	}
	s.Reset()
	if err := s.ScanBytes([]byte("é"), true, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.ScanBytes(nil, true, nil); !errors.Is(err, ErrClosedStream) {
		t.Fatal("mixed final did not close scanner")
	}
	find, err := CompileSet(rules, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := find.NewScanner().ScanBytes([]byte{'a', 0xc3, 0xa9, 0xff}, true, nil); err == nil {
		t.Fatal("FindAny stopped validating mixed input")
	}
	for _, limits := range []Limits{
		{MaxBufferedBytes: 8}, {MaxReplayBytes: 576},
	} {
		p, err := CompileSet([]Rule{
			{ID: 1, Expr: `(*UTF8)é.*z|é`}, {ID: 2, Expr: `x`},
		}, Options{MatchMode: FindAllNonOverlapping, Limits: limits})
		if err != nil {
			t.Fatal(err)
		}
		s := p.NewScanner()
		err = s.ScanBytes(bytes.Repeat([]byte("é"), 128), true, nil)
		if !errors.Is(err, ErrResourceLimit) || s.ScanBytes(nil, true, nil) != err {
			t.Fatalf("missing sticky mixed limit %+v: %v", limits, err)
		}
	}
}

func TestOrderedMixedReplayWork(t *testing.T) {
	for _, text := range []string{strings.Repeat("é", 256), strings.Repeat("a", 512)} {
		p, err := CompileSet([]Rule{
			{ID: 1, Expr: `(*UTF8)é.*z|é`}, {ID: 2, Expr: `a.*z|a`},
		}, Options{MatchMode: FindAllNonOverlapping, EnableDFA: true})
		if err != nil {
			t.Fatal(err)
		}
		want, err := mixedGoOracle([]Rule{
			{ID: 1, Expr: `(*UTF8)é.*z|é`}, {ID: 2, Expr: `a.*z|a`},
		}, []byte(text), FindAllNonOverlapping)
		if err != nil {
			t.Fatal(err)
		}
		got, s := scanPlanChunks(t, p, []byte(text), 1)
		if !reflect.DeepEqual(got, want) || s.Stats().ScanSteps > uint64(8*len(text)+32) || s.Stats().ReplayHits == 0 {
			t.Fatalf("mixed replay regressed: got=%d want=%d stats=%+v", len(got), len(want), s.Stats())
		}
	}
	memo := newReplayMemo(4096)
	if err := memo.record(63, []orderedThread{{state: 1, delay: 2}}); err != nil {
		t.Fatal(err)
	}
	if err := memo.confirm(); err != nil || memo.at(63) != nil || !memo.at(65).contains(1, 65) {
		t.Fatal("delayed proof was stored at the current, not future, position")
	}
}

func FuzzOrderedMixedDifferential(f *testing.F) {
	f.Add(uint8(0), uint8(0), []byte{0, 1, 2, 0}, uint8(1), int8(0))
	f.Add(uint8(2), uint8(2), []byte{1, 1, 3, 0}, uint8(2), int8(-1))
	f.Add(uint8(5), uint8(4), []byte{}, uint8(0), int8(1))
	f.Fuzz(func(t *testing.T, byteChoice, runeChoice uint8, input []byte, width uint8, priority int8) {
		if len(input) > 48 {
			return
		}
		bytePatterns := []string{
			`a+?`, `\xC3`, `\xA9`, `a.*z|a`, `.*?a`, `\B`, ``, `[a-z]+`, `(?:a?)*`,
			`\xF0`, `\x9F`, `\xE7\x95`, `\A.a|\b[a-z]+`, `(?m:^.+?$)`, `a\z`,
		}
		runePatterns := []string{
			`é+?`, `é|é界`, `.`, `é.*z|é`, ``, `(?:é?)*`, `\b[a-z]+?\b`, `(?m:^.+?$)`,
			`\A.a|\b[a-z]+`, `é(?:a|界)*?`, `(?:.|éa)+?`, `\B`, `é\z`,
		}
		alphabet := []rune("aé界🙂z\n ")
		text := make([]rune, len(input))
		for i, value := range input {
			text[i] = alphabet[int(value)%len(alphabet)]
		}
		data := []byte(string(text))
		rules := []Rule{
			{ID: 1, Expr: bytePatterns[int(byteChoice)%len(bytePatterns)], Priority: int(priority % 3)},
			{ID: 2, Expr: "(*UTF8)" + runePatterns[int(runeChoice)%len(runePatterns)]},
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
			got, _ := scanPlanChunks(t, p, data, 1+int(width%9))
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("rules=%v text=%q mode=%d got=%v want=%v", rules, text, mode, got, want)
			}
		}
	})
}

func FuzzOrderedMixedInputValidation(f *testing.F) {
	f.Add([]byte("a🙂é"), uint8(1), false)
	f.Add([]byte{0xed, 0xa0, 0x80}, uint8(2), true)
	f.Add([]byte{0xf0, 0x9f, 0x99}, uint8(3), false)
	f.Fuzz(func(t *testing.T, data []byte, width uint8, all bool) {
		if len(data) > 256 {
			return
		}
		mode := FindAny
		if all {
			mode = FindAllNonOverlapping
		}
		p, err := CompileSet([]Rule{{ID: 1, Expr: `.`}, {ID: 2, Expr: `(*UTF8).+?`}}, Options{MatchMode: mode})
		if err != nil {
			t.Fatal(err)
		}
		s := p.NewScanner()
		step := 1 + int(width%13)
		for pos := 0; pos < len(data) && err == nil; pos += step {
			end := pos + step
			if end > len(data) {
				end = len(data)
			}
			err = s.ScanBytes(data[pos:end], false, nil)
		}
		if err == nil {
			err = s.ScanBytes(nil, true, nil)
		}
		if (err == nil) != utf8.Valid(data) {
			t.Fatalf("data=%x width=%d mode=%d err=%v", data, step, mode, err)
		}
	})
}

func BenchmarkOrderedMixed(b *testing.B) {
	rules := []Rule{{ID: 1, Expr: `a+?`}, {ID: 2, Expr: `(*UTF8)é+?`}}
	data := bytes.Repeat([]byte("aaéé界 "), 128)
	for _, width := range []int{0, 1, 3} {
		b.Run(fmt.Sprintf("width=%d", width), func(b *testing.B) {
			p, err := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping})
			if err != nil {
				b.Fatal(err)
			}
			scan := func(s *Scanner) {
				if width == 0 {
					if err := s.ScanBytes(data, false, nil); err != nil {
						b.Fatal(err)
					}
				} else {
					for offset := 0; offset < len(data); offset += width {
						end := offset + width
						if end > len(data) {
							end = len(data)
						}
						if err := s.ScanBytes(data[offset:end], false, nil); err != nil {
							b.Fatal(err)
						}
					}
				}
			}
			s := p.NewScanner()
			scan(s)
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				scan(s)
			}
		})
	}
}
