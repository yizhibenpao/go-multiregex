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

func TestPlanOrderedGoDifferential(t *testing.T) {
	cases := []struct {
		expr, input string
		mode        InputMode
	}{
		{`a|ab`, "abab", ByteMode},
		{`ab|a`, "abab", ByteMode},
		{`a+?`, "aaabaaa", ByteMode},
		{`a+`, "aaabaaa", ByteMode},
		{`(a|ab)+`, "ababaa", ByteMode},
		{`(?:ab|a)+?`, "ababaa", ByteMode},
		{`a.*z|a`, "aaaa", ByteMode},
		{`a.*z|a`, "aazaaazaa", ByteMode},
		{`[a-c]{1,3}`, "abbbcXacbd", ByteMode},
		{`(?:a?)*`, "abaa", ByteMode},
		{`(?:a?)*?`, "abaa", ByteMode},
		{`(?:a*?)+`, "abaa", ByteMode},
		{`(a*?)*`, "a", ByteMode},
		{`(a*?)*b`, "aaab", ByteMode},
		{`((a??)*)+`, "abaa", ByteMode},
		{`a*`, "aa", ByteMode},
		{`a*?`, "abaa", ByteMode},
		{`(?:|a)`, "aa", ByteMode},
		{`(?:a|)`, "abaa", ByteMode},
		{`\b[a-z]+?\b`, "foo bar", ByteMode},
		{`\Aa.*?\z`, "abc", ByteMode},
		{`(?m:^a+?$)`, "aaa\naa", ByteMode},
		{`\B`, "", ByteMode},
		{`\b`, "", ByteMode},
		{``, "é界", UTF8Mode},
		{`.*?`, "é界", UTF8Mode},
		{`é|é界`, "é界é", UTF8Mode},
		{`(?i:k)+?`, "KkK", UTF8Mode},
	}
	for _, tc := range cases {
		for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			for _, enabled := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%d/dfa=%t", tc.expr, mode, enabled), func(t *testing.T) {
					p, err := CompileSet([]Rule{{ID: 7, Expr: tc.expr}}, Options{
						InputMode: tc.mode, MatchMode: mode, EnableDFA: enabled,
					})
					if err != nil {
						t.Fatal(err)
					}
					ref := regexp.MustCompile(tc.expr)
					var indices [][]int
					if mode == FindAny {
						if index := ref.FindIndex([]byte(tc.input)); index != nil {
							indices = append(indices, index)
						}
					} else {
						indices = ref.FindAllIndex([]byte(tc.input), -1)
					}
					var want []Match
					for _, index := range indices {
						want = append(want, Match{RuleID: 7, Start: int64(index[0]), End: int64(index[1])})
					}
					for _, width := range []int{0, 1, 2, 3} {
						got, _ := scanPlanChunks(t, p, []byte(tc.input), width)
						if !reflect.DeepEqual(got, want) {
							t.Fatalf("input=%q width=%d got=%v want=%v", tc.input, width, got, want)
						}
					}
					var direct []Match
					if err := p.NewScanner().ScanBytes([]byte(tc.input), true, func(m Match) bool {
						direct = append(direct, m)
						return true
					}); err != nil || !reflect.DeepEqual(direct, want) {
						t.Fatalf("final chunk: got=%v want=%v err=%v", direct, want, err)
					}
				})
			}
		}
	}
}

// The oracle is one ordered Go alternation, not an independent scan/sort of
// each rule: sorting loses both path precedence and adjacent-empty behavior.
func orderedGoOracle(rules []Rule, input []byte, mode MatchMode) ([]Match, error) {
	order := append([]Rule(nil), rules...)
	sort.Slice(order, func(i, j int) bool {
		if order[i].Priority != order[j].Priority {
			return order[i].Priority < order[j].Priority
		}
		return order[i].ID < order[j].ID
	})
	var parts []string
	var groups []int
	group := 1
	for _, rule := range order {
		re, err := regexp.Compile(rule.Expr)
		if err != nil {
			return nil, err
		}
		parts = append(parts, "("+rule.Expr+")")
		groups = append(groups, group)
		group += re.NumSubexp() + 1
	}
	re, err := regexp.Compile(strings.Join(parts, "|"))
	if err != nil {
		return nil, err
	}
	var indices [][]int
	if mode == FindAny {
		if index := re.FindSubmatchIndex(input); index != nil {
			indices = append(indices, index)
		}
	} else {
		indices = re.FindAllSubmatchIndex(input, -1)
	}
	var matches []Match
	for _, index := range indices {
		for rule, group := range groups {
			if index[2*group] >= 0 {
				matches = append(matches, Match{RuleID: order[rule].ID, Start: int64(index[0]), End: int64(index[1])})
				break
			}
		}
	}
	return matches, nil
}

func TestPlanOrderedMultiRuleGoDifferential(t *testing.T) {
	sets := [][]Rule{
		{{ID: 2, Expr: `a|ab`}, {ID: 1, Expr: `ab+`, Priority: 1}},
		{{ID: 2, Expr: `a+?`, Priority: -1}, {ID: 1, Expr: `aa`}},
		{{ID: 2, Expr: `ab`, Priority: -1}, {ID: 1, Expr: `a`}},
		{{ID: 8, Expr: `x.*z`}, {ID: 3, Expr: `a`}},
		{{ID: 9, Expr: `a.*z|a`}, {ID: 7, Expr: `ab|b`}},
		{{ID: 4, Expr: `a*?`}, {ID: 5, Expr: `[a-c]+`}},
		{{ID: 5, Expr: `(?:a?)*`}, {ID: 4, Expr: `b+`}},
		{{ID: 3, Expr: `a*`}, {ID: 2, Expr: `b*`}},
		{{ID: 3, Expr: `\b(a+?)\b`}, {ID: 2, Expr: `\Aa+b\z`}},
		{{ID: 1, Expr: `é|é界`}, {ID: 2, Expr: `界+`}},
	}
	for index, rules := range sets {
		for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			for _, enabled := range []bool{false, true} {
				p, err := CompileSet(rules, Options{InputMode: UTF8Mode, MatchMode: mode, EnableDFA: enabled})
				if err != nil {
					t.Fatal(err)
				}
				for _, input := range []string{"", "ababa", "aaa ab", "xaaaa", "aazaa", "aabbxxa", "é界界é"} {
					want, err := orderedGoOracle(rules, []byte(input), mode)
					if err != nil {
						t.Fatal(err)
					}
					for _, width := range []int{0, 1, 2, 7} {
						got, _ := scanPlanChunks(t, p, []byte(input), width)
						if !reflect.DeepEqual(got, want) {
							t.Fatalf("set=%d mode=%d dfa=%t input=%q width=%d got=%v want=%v",
								index, mode, enabled, input, width, got, want)
						}
					}
				}
			}
		}
	}
}

func TestPlanOrderedBufferLimitAndReset(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		p, err := CompileSet([]Rule{{ID: 1, Expr: `a.*z|a`}}, Options{
			MatchMode: FindAllNonOverlapping, EnableDFA: enabled,
			Limits: Limits{MaxBufferedBytes: 16},
		})
		if err != nil {
			t.Fatal(err)
		}
		s := p.NewScanner()
		var scanErr error
		for i := 0; i < 20; i++ {
			if scanErr = s.ScanBytes([]byte("a"), false, nil); scanErr != nil {
				break
			}
		}
		if !errors.Is(scanErr, ErrResourceLimit) {
			t.Fatalf("missing replay limit error: %v", scanErr)
		}
		if s.Stats().PeakBufferedBytes > 16 || cap(s.ordered.buffer) > 16 {
			t.Fatalf("buffer exceeded limit: %+v", s.Stats())
		}
		if err := s.ScanBytes(nil, true, nil); err != scanErr {
			t.Fatalf("resource error is not sticky: %v != %v", err, scanErr)
		}
		s.Reset()
		var got []Match
		if err := s.ScanBytes([]byte("az"), true, func(m Match) bool {
			got = append(got, m)
			return true
		}); err != nil || !reflect.DeepEqual(got, []Match{{RuleID: 1, Start: 0, End: 2}}) {
			t.Fatalf("reset after error: %v %v", got, err)
		}
	}
	// Large input with no replay requirement is consumed in bounded windows.
	p, err := CompileSet([]Rule{{ID: 1, Expr: `ab+c`}}, Options{
		MatchMode: FindAllNonOverlapping, Limits: Limits{MaxBufferedBytes: 32},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := p.NewScanner()
	if err := s.ScanBytes(bytes.Repeat([]byte("x"), 100_000), true, nil); err != nil {
		t.Fatal(err)
	}
	if s.Stats().PeakBufferedBytes > 32 || s.Stats().BufferedBytes != 0 {
		t.Fatalf("consumed input retained: %+v", s.Stats())
	}
}

func TestPlanOrderedUTF8AndTermination(t *testing.T) {
	p, err := CompileSet([]Rule{{ID: 1, Expr: `.+?`}}, Options{
		InputMode: UTF8Mode, MatchMode: FindAllNonOverlapping, EnableDFA: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	s := p.NewScanner()
	if err := s.ScanBytes([]byte("ab"), false, func(Match) bool { return false }); !errors.Is(err, ErrScanTerminated) {
		t.Fatalf("callback did not terminate: %v", err)
	}
	if err := s.ScanBytes(nil, true, nil); !errors.Is(err, ErrScanTerminated) {
		t.Fatalf("callback termination not sticky: %v", err)
	}
	s.Reset()
	if err := s.ScanBytes([]byte{0xe7, 0x95}, false, nil); err != nil {
		t.Fatal(err)
	}
	invalid := s.ScanBytes(nil, true, nil)
	if invalid == nil || s.ScanBytes([]byte{0x8c}, true, nil) != invalid {
		t.Fatalf("invalid UTF-8 error is not sticky: %v", invalid)
	}
	// Finding the answer early must not exempt later bytes from validation.
	p, err = CompileSet([]Rule{{ID: 1, Expr: `a+?`}}, Options{InputMode: UTF8Mode})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.NewScanner().ScanBytes([]byte{'a', 'b', 0xff}, true, nil); err == nil {
		t.Fatal("FindAny stopped validating input")
	}
}

func TestPlanOrderedPortableSyntax(t *testing.T) {
	for _, tc := range []struct {
		expr, input string
		want        []Match
	}{
		{`a\Z`, "a\n", []Match{{RuleID: 1, Start: 0, End: 1}}},
		{`a$`, "aa\n", []Match{{RuleID: 1, Start: 1, End: 2}}},
		{`\v`, "\n\v\r", []Match{
			{RuleID: 1, Start: 0, End: 1}, {RuleID: 1, Start: 1, End: 2}, {RuleID: 1, Start: 2, End: 3},
		}},
		{`\R`, "\r\n\r\n\n\r", []Match{
			{RuleID: 1, Start: 0, End: 2}, {RuleID: 1, Start: 2, End: 4},
			{RuleID: 1, Start: 4, End: 5}, {RuleID: 1, Start: 5, End: 6},
		}},
		{`(*UCP)\b\w+?\b`, "é界 ab", []Match{
			{RuleID: 1, Start: 0, End: 5}, {RuleID: 1, Start: 6, End: 8},
		}},
		{`(?x:a +? # ignored
		)`, "aaa", []Match{
			{RuleID: 1, Start: 0, End: 1}, {RuleID: 1, Start: 1, End: 2}, {RuleID: 1, Start: 2, End: 3},
		}},
		{`a\Kbc`, "abc", []Match{{RuleID: 1, Start: 1, End: 3}}},
	} {
		p, err := CompileSet([]Rule{{ID: 1, Expr: tc.expr}}, Options{
			MatchMode: FindAllNonOverlapping, EnableDFA: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		if !p.NewScanner().Stats().Ordered {
			t.Fatalf("portable expression bypassed ordered engine: %q", tc.expr)
		}
		for _, width := range []int{0, 1, 2} {
			got, _ := scanPlanChunks(t, p, []byte(tc.input), width)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("expr=%q width=%d got=%v want=%v", tc.expr, width, got, tc.want)
			}
		}
	}
	for _, limits := range []Limits{{MaxNFAStates: 4}, {MaxBufferedBytes: -1}} {
		if _, err := CompileSet([]Rule{{ID: 1, Expr: `(a*?)*`}}, Options{Limits: limits}); err == nil {
			t.Fatalf("invalid/insufficient ordered limit accepted: %+v", limits)
		}
	}
	// The ordered merge also compiles literals. Its actual state count must
	// be checked, even if the legacy compiler's separate AC path fits.
	if _, err := CompileSet([]Rule{
		{ID: 1, Expr: `x`}, {ID: 2, Expr: `aa|bb|cc|dd`},
	}, Options{Limits: Limits{MaxNFAStates: 12}}); err == nil {
		t.Fatal("ordered merge exceeded its NFA state budget")
	}
}

func FuzzPlanOrderedGoDifferential(f *testing.F) {
	for _, expr := range []string{`a|ab`, `a.*z|a`, `a*?`, `(?:a?)*`, `(?:a*?)+`, `[a-c]{1,3}?`, `(?U)(ab|a)+`} {
		f.Add(expr, []byte("abaaaabaz"), uint8(3), false)
	}
	f.Add(`é|é界`, []byte("é界é"), uint8(1), true)
	f.Fuzz(func(t *testing.T, expression string, data []byte, width uint8, unicode bool) {
		if len(expression) > 96 || len(data) > 256 || !utf8.Valid(data) {
			return
		}
		// PCRE final-newline $ and vertical-space \v intentionally differ
		// from Go. Their semantics have separate portable-syntax tests.
		if strings.Contains(expression, "$") || strings.Contains(expression, `\v`) {
			return
		}
		if !unicode {
			for _, value := range append([]byte(expression), data...) {
				if value >= utf8.RuneSelf {
					return
				}
			}
		}
		rules := []Rule{{ID: 1, Expr: expression}}
		for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			want, err := orderedGoOracle(rules, data, mode)
			if err != nil {
				return
			}
			inputMode := ByteMode
			if unicode {
				inputMode = UTF8Mode
			}
			for _, enabled := range []bool{false, true} {
				p, err := CompileSet(rules, Options{
					InputMode: inputMode, MatchMode: mode, EnableDFA: enabled,
					Limits: Limits{MaxNFAStates: 1024, MaxDFAStates: 32},
				})
				if err != nil {
					return
				}
				got, _ := scanPlanChunks(t, p, data, 1+int(width%16))
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("expr=%q input=%x mode=%d dfa=%t got=%v want=%v",
						expression, data, mode, enabled, got, want)
				}
			}
		}
	})
}

func FuzzPlanOrderedMultiRule(f *testing.F) {
	f.Add([]byte{0, 3, 5, 1, 2, 0}, []byte("abazaaa"), uint8(1))
	f.Add([]byte{7, 0, 8, 0, 9, 0}, []byte("ababa"), uint8(2))
	f.Fuzz(func(t *testing.T, choices, input []byte, width uint8) {
		if len(choices) < 6 || len(choices) > 32 || len(input) > 128 {
			return
		}
		catalog := []string{
			`a|ab`, `ab|a`, `a+?`, `a+`, `a.*z|a`, `x.*z`, `(a*?)*`,
			`a*?`, `ab`, `a`, `b*`, `(?:a?)*`, `[a-c]{1,3}?`, `(?:ab|a)+?`,
			`\b[a-c]+?\b`, `\A[a-c]*\z`, `(?m:^a+?$)`,
		}
		data := make([]byte, len(input))
		alphabet := "abcxz\n "
		for index, value := range input {
			data[index] = alphabet[int(value)%len(alphabet)]
		}
		rules := make([]Rule, 3)
		for index := range rules {
			rules[index] = Rule{
				ID: uint32(3 - index), Expr: catalog[int(choices[2*index])%len(catalog)],
				Priority: int(int8(choices[2*index+1])) % 3,
			}
		}
		for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			want, err := orderedGoOracle(rules, data, mode)
			if err != nil {
				t.Fatal(err)
			}
			for _, enabled := range []bool{false, true} {
				p, err := CompileSet(rules, Options{
					MatchMode: mode, EnableDFA: enabled,
					Limits: Limits{MaxDFAStates: 1 + int(width%32)},
				})
				if err != nil {
					t.Fatal(err)
				}
				got, _ := scanPlanChunks(t, p, data, 1+int(width%8))
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("rules=%v input=%q mode=%d dfa=%t got=%v want=%v", rules, data, mode, enabled, got, want)
				}
			}
		}
	})
}

func BenchmarkOrderedScanner(b *testing.B) {
	rules := []Rule{
		{ID: 1, Expr: `https?://[a-z0-9./_-]+`},
		{ID: 2, Expr: `[a-z_][a-z0-9_]{2,16}`},
		{ID: 3, Expr: `[0-9]{1,4}(?:-[0-9]{1,4}){2}`},
	}
	data := bytes.Repeat([]byte("visit https://example.com/path user_name 2026-10-24 "), 128)
	for _, enabled := range []bool{false, true} {
		b.Run(fmt.Sprintf("dfa=%t", enabled), func(b *testing.B) {
			p, err := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping, EnableDFA: enabled})
			if err != nil {
				b.Fatal(err)
			}
			s := p.NewScanner()
			for warm := 0; warm <= defaultDFAPromoteAfter; warm++ {
				if err := s.ScanBytes(data, false, nil); err != nil {
					b.Fatal(err)
				}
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
