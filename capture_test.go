package acregexp

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
)

func TestCaptureAPIExists(t *testing.T) {
	if _, ok := reflect.TypeOf((*Program)(nil)).MethodByName("ScanCaptures"); !ok {
		t.Fatal("Program has no explicit capture-confirmation API")
	}
}

func captureResults(t *testing.T, p *Program, data []byte) []CaptureMatch {
	t.Helper()
	var result []CaptureMatch
	if err := p.ScanCaptures(data, func(match CaptureMatch) bool {
		result = append(result, match)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestCaptureGoDifferential(t *testing.T) {
	cases := []struct {
		expr, data string
		mode       InputMode
	}{
		{`(a)(b?)`, "abbaba", ByteMode},
		{`((a)?)+`, "aab", ByteMode},
		{`((a)?)+`, "", ByteMode},
		{`(a|ab)(b?)`, "ab abab", ByteMode},
		{`(a(b)?)+`, "abaa", ByteMode},
		{`((a|b)*)`, "abba!", ByteMode},
		{`(?P<head>a+)(b)?`, "aa!aab", ByteMode},
		{`(x){0}(?<kept>y)`, "y", ByteMode},
		{`((a*)*)`, "aa!", ByteMode},
		{`(a?)*`, "aa!", ByteMode},
		{`(a?)*?`, "aa!", ByteMode},
		{`(?:(a)|(b))*`, "aba!", ByteMode},
		{`(\b)(a+)(\b)`, "aa aa!", ByteMode},
		{`(\B)`, "", ByteMode},
		{`(?m:(^)(a+)(\n?))`, "a\naa", ByteMode},
		{`\A(a|b)+(\z)`, "aba", ByteMode},
		{`(?:(a)|(bc)|(def)|(ghij))`, "def bc ghij a", ByteMode},
		{`(é+)(界|x)?`, "éé界 x é", UTF8Mode},
		{`(\pL+)([0-9]*)`, "界é12 !a3", UTF8Mode},
		{`(?i:(k+))(é?)`, "KKké", UTF8Mode},
		{`((é?)*)(界?)`, "éé界x", UTF8Mode},
	}
	for _, tc := range cases {
		for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			for _, optimized := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%d/%t", tc.expr, mode, optimized), func(t *testing.T) {
					p, err := CompileSet([]Rule{{ID: 17, Expr: tc.expr}}, Options{
						InputMode: tc.mode, MatchMode: mode, EnableDFA: optimized, EnableWM: optimized,
						DisablePrefilter: !optimized,
					})
					if err != nil {
						t.Fatal(err)
					}
					ref := regexp.MustCompile(strings.ReplaceAll(tc.expr, "(?<", "(?P<"))
					limit := -1
					if mode == FindAny {
						limit = 1
					}
					indices := ref.FindAllSubmatchIndex([]byte(tc.data), limit)
					got := captureResults(t, p, []byte(tc.data))
					if len(got) != len(indices) {
						t.Fatalf("matches got=%v want=%v", got, indices)
					}
					for i, match := range got {
						if match.RuleID != 17 || match.Start != int64(indices[i][0]) || match.End != int64(indices[i][1]) ||
							len(match.Captures) != len(indices[i])/2 {
							t.Fatalf("match got=%v want=%v", match, indices[i])
						}
						for group, capture := range match.Captures {
							want := Capture{Name: ref.SubexpNames()[group], Start: int64(indices[i][group*2]), End: int64(indices[i][group*2+1])}
							if capture != want {
								t.Fatalf("group %d got=%v want=%v all=%v", group, capture, want, match.Captures)
							}
						}
					}
				})
			}
		}
	}
}

func TestCaptureStartResetAndPortableSyntax(t *testing.T) {
	cases := []struct {
		expr, data string
		want       [][]Capture
	}{
		{`(?P<left>a)\K(?P<right>b)`, "ab ab", [][]Capture{
			{{"", 1, 2}, {"left", 0, 1}, {"right", 1, 2}},
			{{"", 4, 5}, {"left", 3, 4}, {"right", 4, 5}},
		}},
		{`((a)\K)(b)`, "ab", [][]Capture{{{"", 1, 2}, {"", 0, 1}, {"", 0, 1}, {"", 1, 2}}}},
		{`(\K|b)`, "b", [][]Capture{
			{{"", 0, 0}, {"", 0, 0}}, {{"", 1, 1}, {"", 1, 1}},
		}},
		{`(a)\K`, "aaa", [][]Capture{
			{{"", 1, 1}, {"", 0, 1}}, {{"", 3, 3}, {"", 2, 3}},
		}},
		{`(?P<gone>x){0}\K(?P<kept>y)`, "y", [][]Capture{
			{{"", 0, 1}, {"gone", -1, -1}, {"kept", 0, 1}},
		}},
		{`(\R)(\h*)`, "\r\n \t", [][]Capture{
			{{"", 0, 4}, {"", 0, 2}, {"", 2, 4}},
		}},
		{`(\xff)(\x00)`, "\xff\x00", [][]Capture{
			{{"", 0, 2}, {"", 0, 1}, {"", 1, 2}},
		}},
		{`(a)($)`, "a\n", [][]Capture{{{"", 0, 1}, {"", 0, 1}, {"", 1, 1}}}},
		{`(*UCP)(\w+)(\b)`, "é界!", [][]Capture{
			{{"", 0, 5}, {"", 0, 5}, {"", 5, 5}},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.expr, func(t *testing.T) {
			p, err := CompileSet([]Rule{{ID: 1, Expr: tc.expr}}, Options{MatchMode: FindAllNonOverlapping, EnableDFA: true, EnableWM: true})
			if err != nil {
				t.Fatal(err)
			}
			got := captureResults(t, p, []byte(tc.data))
			if len(got) != len(tc.want) {
				t.Fatalf("got=%v want=%v", got, tc.want)
			}
			for index, match := range got {
				if !reflect.DeepEqual(match.Captures, tc.want[index]) ||
					match.Start != tc.want[index][0].Start || match.End != tc.want[index][0].End {
					t.Fatalf("got=%v want=%v", match, tc.want[index])
				}
			}
		})
	}
	p, err := CompileSet([]Rule{{ID: 1, Expr: `(?|(?<first>a)|(?<second>b))`}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	called := false
	err = p.ScanCaptures([]byte("a"), func(CaptureMatch) bool { called = true; return true })
	if err == nil || called {
		t.Fatalf("conflicting names on one numbered slot were silently misreported: err=%v called=%t", err, called)
	}
}

func TestCaptureSuppressedEmptySearchCursor(t *testing.T) {
	rules := []Rule{
		{ID: 1, Priority: -10, Expr: `(a)`},
		{ID: 2, Priority: -5, Expr: `(?m:$)`},
		{ID: 3, Expr: `(?s:(?P<prefix>.*))\K(?P<last>c)`},
	}
	for _, optimized := range []bool{false, true} {
		p, err := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping, DisablePrefilter: !optimized, EnableDFA: optimized})
		if err != nil {
			t.Fatal(err)
		}
		got := captureResults(t, p, []byte("a\nbc"))
		if len(got) != 2 || got[0].RuleID != 1 || got[1].RuleID != 3 {
			t.Fatalf("wrong selection: %v", got)
		}
		want := []Capture{{"", 3, 4}, {"prefix", 2, 3}, {"last", 3, 4}}
		if !reflect.DeepEqual(got[1].Captures, want) {
			t.Fatalf("suppressed empty did not resume the capture cursor: got=%v want=%v", got[1], want)
		}
	}
}

func TestCaptureCursorOnlySuppressedCommits(t *testing.T) {
	const untouched = uint64(1 << 40)
	for _, tc := range []struct {
		name, expr, data string
		input            InputMode
		count            int
		cursor           uint64
	}{
		{"nonempty", `(a+)`, "aa aa", ByteMode, 2, untouched},
		{"reported-empty", `(a?)`, "b", ByteMode, 2, untouched},
		{"suppressed-byte", `(a?)`, "aX", ByteMode, 2, 2},
		{"suppressed-rune", `(é?)`, "é界", UTF8Mode, 2, 5},
	} {
		for _, optimized := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/%t", tc.name, optimized), func(t *testing.T) {
				p, err := CompileSet([]Rule{{ID: 1, Expr: tc.expr}}, Options{
					InputMode: tc.input, MatchMode: FindAllNonOverlapping,
					EnableDFA: optimized, DisablePrefilter: !optimized,
				})
				if err != nil {
					t.Fatal(err)
				}
				s := p.NewScanner()
				if s.ordered == nil {
					t.Fatal("cursor regression did not exercise the ordered machine")
				}
				cursor, count := untouched, 0
				s.ordered.captureCursor = &cursor
				err = s.ScanBytes([]byte(tc.data), true, func(Match) bool { count++; return true })
				if err != nil || count != tc.count || cursor != tc.cursor {
					t.Fatalf("ordinary commit notified capture cursor: err=%v count=%d cursor=%d want=%d",
						err, count, cursor, tc.cursor)
				}
			})
		}
	}
}

func TestCaptureReportedAndSuppressedRuneAdvance(t *testing.T) {
	expr, data := `(é)|(?P<empty>)`, []byte("é界x")
	ref := regexp.MustCompile(expr).FindAllSubmatchIndex(data, -1)
	for _, optimized := range []bool{false, true} {
		p, err := CompileSet([]Rule{{ID: 1, Expr: expr}}, Options{
			InputMode: UTF8Mode, MatchMode: FindAllNonOverlapping,
			EnableDFA: optimized, DisablePrefilter: !optimized,
		})
		if err != nil {
			t.Fatal(err)
		}
		got := captureResults(t, p, data)
		if len(got) != len(ref) {
			t.Fatalf("UTF-8 advance: got=%v want=%v", got, ref)
		}
		for index, match := range got {
			for group, capture := range match.Captures {
				if capture.Start != int64(ref[index][group*2]) || capture.End != int64(ref[index][group*2+1]) {
					t.Fatalf("UTF-8 cursor lost original boundaries: got=%v want=%v", got, ref)
				}
			}
		}
	}
}

func TestCaptureEmptyResetAdvanceMode(t *testing.T) {
	for _, tc := range []struct {
		name, data string
		rules      []Rule
		want       [][]Capture
	}{
		{
			name: "byte-empty-advances-inside-rune", data: "aéx",
			rules: []Rule{
				{ID: 1, Priority: -10, Expr: `(a)\K`},
				{ID: 2, Expr: `(?P<prefix>.*)\K(?P<last>x)`},
				{ID: 3, Expr: `(*UTF8)(z)`},
			},
			want: [][]Capture{
				{{"", 1, 1}, {"", 0, 1}},
				{{"", 3, 4}, {"prefix", 2, 3}, {"last", 3, 4}},
			},
		},
		{
			name: "rune-empty-skips-whole-rune", data: "é界c",
			rules: []Rule{
				{ID: 1, Priority: -10, Expr: `(*UTF8)(é)\K`},
				{ID: 2, Expr: `(?P<prefix>.*)\K(?P<last>c)`},
			},
			want: [][]Capture{
				{{"", 2, 2}, {"", 0, 2}},
				{{"", 5, 6}, {"prefix", 5, 5}, {"last", 5, 6}},
			},
		},
	} {
		for _, optimized := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/%t", tc.name, optimized), func(t *testing.T) {
				p, err := CompileSet(tc.rules, Options{
					MatchMode: FindAllNonOverlapping, EnableDFA: optimized, DisablePrefilter: !optimized,
				})
				if err != nil {
					t.Fatal(err)
				}
				got := captureResults(t, p, []byte(tc.data))
				if len(got) != len(tc.want) {
					t.Fatalf("got=%v want=%v", got, tc.want)
				}
				for index, match := range got {
					if match.RuleID != uint32(index+1) || !reflect.DeepEqual(match.Captures, tc.want[index]) ||
						match.Start != tc.want[index][0].Start || match.End != tc.want[index][0].End {
						t.Fatalf("empty result used another rule's byte/rune mode: got=%v want=%v", got, tc.want)
					}
				}
			})
		}
	}
}

func TestCaptureNumberingControls(t *testing.T) {
	cases := []struct {
		expr, data string
		want       []Capture
	}{
		{`(?|(a)|(b)(c))(d)`, "bcd", []Capture{{"", 0, 3}, {"", 0, 1}, {"", 1, 2}, {"", 2, 3}}},
		{`(?|(a)|(b)(c))(d)`, "ad", []Capture{{"", 0, 2}, {"", 0, 1}, {"", -1, -1}, {"", 1, 2}}},
		{`(?|(a)(?|(b)|(c)(d))|(e))(f)`, "acdf",
			[]Capture{{"", 0, 4}, {"", 0, 1}, {"", 1, 2}, {"", 2, 3}, {"", 3, 4}}},
		{`(?|(?<letter>a)|(b))(?P<tail>c)`, "bc",
			[]Capture{{"", 0, 2}, {"letter", 0, 1}, {"tail", 1, 2}}},
		{`(?|(?<letter>a)|(?P<letter>b))`, "b", []Capture{{"", 0, 1}, {"letter", 0, 1}}},
		{`(?'word'a+)b`, "aaab",
			[]Capture{{"", 0, 4}, {"word", 0, 3}}},
		{`(?n)(a)(?<named>b)(?-n)(c)`, "abc",
			[]Capture{{"", 0, 3}, {"named", 1, 2}, {"", 2, 3}}},
		{`(?n:(a)(?<named>b))(c)`, "abc", []Capture{{"", 0, 3}, {"named", 1, 2}, {"", 2, 3}}},
		{`((?n)(a))|(b)`, "b", []Capture{{"", 0, 1}, {"", -1, -1}, {"", 0, 1}}},
		{`(?n)(?:a|(?-n)(b))(c)`, "bc", []Capture{{"", 0, 2}, {"", 0, 1}}},
		{`(?J)(?<same>a)(?<same>b)(?-J)(c)`, "abc",
			[]Capture{{"", 0, 3}, {"same", 0, 1}, {"same", 1, 2}, {"", 2, 3}}},
		{`(?|(x){0}|(a))(b)\K(c)`, "abc",
			[]Capture{{"", 2, 3}, {"", 0, 1}, {"", 1, 2}, {"", 2, 3}}},
		{`(?#ignored(foo)(?|(a)|(b))(?<tail>c)`, "bc",
			[]Capture{{"", 0, 2}, {"", 0, 1}, {"tail", 1, 2}}},
		{`(?x) (?| (a) | (b) ) # (fake)
			(?<tail>c)`, "bc", []Capture{{"", 0, 2}, {"", 0, 1}, {"tail", 1, 2}}},
		{`\Q(?|(fake))\E([()|[:alpha:]])`, "(?|(fake))a",
			[]Capture{{"", 0, 11}, {"", 10, 11}}},
	}
	for _, tc := range cases {
		t.Run(tc.expr+"/"+tc.data, func(t *testing.T) {
			p, err := CompileSet([]Rule{{ID: 1, Expr: tc.expr}}, Options{EnableDFA: true})
			if err != nil {
				t.Fatal(err)
			}
			got := captureResults(t, p, []byte(tc.data))
			if len(got) != 1 || !reflect.DeepEqual(got[0].Captures, tc.want) {
				t.Fatalf("got=%v want=%v", got, tc.want)
			}
		})
	}
}

func TestCaptureMixedOriginalContext(t *testing.T) {
	rules := []Rule{
		{ID: 1, Expr: `(\xc3)`},
		{ID: 2, Expr: `(*UCP)(\B)(x)`},
		{ID: 3, Expr: `(\xa9)`},
	}
	p, err := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping, EnableDFA: true})
	if err != nil {
		t.Fatal(err)
	}
	got := captureResults(t, p, []byte("éx"))
	if len(got) != 3 || got[0].RuleID != 1 || got[1].RuleID != 3 || got[2].RuleID != 2 {
		t.Fatalf("wrong mixed selection: %v", got)
	}
	want := []Capture{{"", 2, 3}, {"", 2, 2}, {"", 2, 3}}
	if !reflect.DeepEqual(got[2].Captures, want) {
		t.Fatalf("lost global UTF-8 context: got=%v want=%v", got[2], want)
	}
	if err := p.ScanCaptures([]byte{'x', 255}, nil); err == nil {
		t.Fatal("capture scan accepted invalid UTF-8")
	}
}

func TestCaptureRuleSelectionAndOrdinaryHotPath(t *testing.T) {
	for _, rules := range [][]Rule{
		{{ID: 9, Expr: `(ab)`}, {ID: 2, Expr: `(a)(b)`}},
		{{ID: 9, Expr: `(a)\K(b)`}, {ID: 2, Priority: 1, Expr: `(ab)`}},
	} {
		p, err := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping, EnableDFA: true})
		if err != nil {
			t.Fatal(err)
		}
		want, _ := scanPlanChunks(t, p, []byte("ab ab"), 0)
		got := captureResults(t, p, []byte("ab ab"))
		if len(got) != len(want) || len(got) != 2 {
			t.Fatalf("wrong rule selection: %v %v", got, want)
		}
		for index := range want {
			if got[index].Match != want[index] || len(got[index].Captures) != 3 {
				t.Fatalf("capture changed rule priority or whole-match offsets: %v %v", got, want)
			}
		}
	}
	rules := scaleMatrixRules(1)
	rules[0].Expr = "(" + rules[0].Expr + ")"
	p, err := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping, EnableDFA: true, DisablePrefilter: true})
	if err != nil {
		t.Fatal(err)
	}
	s := p.NewScanner()
	data, _ := scaleMatrixInput(1, 128, "dense")
	for i := 0; i < 4; i++ {
		if err := s.ScanBytes(data, false, nil); err != nil {
			t.Fatal(err)
		}
	}
	if s.ordered.captureCursor != nil {
		t.Fatal("ordinary scanner installed capture state")
	}
	if allocs := testing.AllocsPerRun(10, func() {
		if err := s.ScanBytes(data, false, nil); err != nil {
			panic(err)
		}
	}); allocs != 0 {
		t.Fatalf("ordinary warm scanning allocated capture state: %v", allocs)
	}
}

func TestCaptureBudgetsAndLifecycle(t *testing.T) {
	rule := Rule{ID: 1, Expr: `(a)`}
	_, charge, err := compileCapture(rule, Options{}, defaultMaxCaptureBytes)
	if err != nil {
		t.Fatal(err)
	}
	total := charge + 64 + 128 // One rule-index entry and fixed map headers.
	for _, limit := range []int64{1, total - 1, total} {
		p, err := CompileSet([]Rule{rule}, Options{Limits: Limits{MaxCaptureBytes: limit}})
		if err != nil {
			t.Fatal(err)
		}
		calls := 0
		err = p.ScanCaptures([]byte("a"), func(CaptureMatch) bool { calls++; return true })
		if limit < total {
			if !errors.Is(err, ErrResourceLimit) || calls != 0 {
				t.Fatalf("limit=%d err=%v calls=%d", limit, err, calls)
			}
		} else if err != nil || calls != 1 {
			t.Fatalf("exact capture budget failed: %v calls=%d", err, calls)
		}
		if err := p.ScanCaptures([]byte("a"), nil); err != nil {
			t.Fatal("nil handler constructed capture state:", err)
		}
		if err := p.NewScanner().ScanBytes([]byte("a"), true, nil); err != nil {
			t.Fatal("capture budget changed ordinary scanning:", err)
		}
	}
	p, err := CompileSet([]Rule{rule, {ID: 2, Expr: `(b)`}}, Options{
		MatchMode: FindAllNonOverlapping, Limits: Limits{MaxCaptureBytes: charge*2 + 64*2 + 128 - 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	if err := p.ScanCaptures([]byte("ab"), func(CaptureMatch) bool { calls++; return true }); !errors.Is(err, ErrResourceLimit) || calls != 1 {
		t.Fatalf("capture programs did not share the call budget: err=%v calls=%d", err, calls)
	}
	p, err = CompileSet([]Rule{rule}, Options{Limits: Limits{MaxNFAStates: 3}})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.ScanCaptures([]byte("a"), func(CaptureMatch) bool { return true }); !errors.Is(err, ErrResourceLimit) {
		t.Fatal("capture state budget was not applied:", err)
	}
	if _, err := CompileSet([]Rule{rule}, Options{Limits: Limits{MaxCaptureBytes: -1}}); !errors.Is(err, ErrInvalidProgram) {
		t.Fatal("negative capture budget accepted:", err)
	}
	if err := (*Program)(nil).ScanCaptures(nil, nil); !errors.Is(err, ErrInvalidProgram) {
		t.Fatal("nil capture program:", err)
	}
	p, err = CompileSet([]Rule{rule}, Options{MatchMode: FindAllNonOverlapping})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.ScanCaptures([]byte("aaa"), func(CaptureMatch) bool { return false }); !errors.Is(err, ErrScanTerminated) {
		t.Fatal("capture callback could not stop scanning:", err)
	}
	got := captureResults(t, p, []byte("aaa"))
	got[0].Captures[1].Start = 999
	if got[1].Captures[1].Start != 1 || captureResults(t, p, []byte("a"))[0].Captures[1].Start != 0 {
		t.Fatal("capture results or calls alias mutable tag buffers")
	}
}

func TestCaptureConfirmationEndpointWork(t *testing.T) {
	v, _, err := compileCapture(Rule{ID: 1, Expr: `(a.*z)|(a)`}, Options{}, defaultMaxCaptureBytes)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte(strings.Repeat("a", 2048))
	for i := range data {
		match := Match{RuleID: 1, Start: int64(i), End: int64(i + 1)}
		captures, err := v.confirm(data, uint64(i), match)
		if err != nil || captures[1].Start != -1 || captures[2].Start != int64(i) {
			t.Fatalf("wrong greedy fallback confirmation: %v %v", captures, err)
		}
	}
	if v.visits > uint64(len(data)*2*len(v.states)) {
		t.Fatal("capture confirmation re-scanned the failed suffix")
	}
	v.stamp = ^uint32(0)
	match := Match{RuleID: 1, Start: 0, End: 1}
	if _, err := v.confirm(data, 0, match); err != nil {
		t.Fatal("capture visit-stamp wrap:", err)
	}
	if allocs := testing.AllocsPerRun(20, func() {
		if _, err := v.confirm(data, 0, match); err != nil {
			panic(err)
		}
	}); allocs != 1 {
		t.Fatalf("confirmation allocated beyond its one owned result: %v", allocs)
	}
}

func TestCaptureIndependentCalls(t *testing.T) {
	p, err := CompileSet([]Rule{{ID: 1, Expr: `(*UCP)(?<word>\w+)\K(!?)`}},
		Options{MatchMode: FindAllNonOverlapping, EnableDFA: true})
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("é界! ab?")
	want := captureResults(t, p, data)
	var wg sync.WaitGroup
	failures := make(chan error, 8)
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for iteration := 0; iteration < 6; iteration++ {
				var got []CaptureMatch
				err := p.ScanCaptures(data, func(match CaptureMatch) bool { got = append(got, match); return true })
				if err != nil || !reflect.DeepEqual(got, want) {
					failures <- fmt.Errorf("independent capture scan: got=%v want=%v err=%v", got, want, err)
					return
				}
				got[0].Captures[1].Start = 999
			}
		}()
	}
	wg.Wait()
	close(failures)
	for err := range failures {
		t.Error(err)
	}
}

func FuzzCaptureDifferential(f *testing.F) {
	f.Add([]byte("aa!abba"), uint8(1), uint8(0))
	f.Add([]byte{0, 255, 'q', 'a', 'b'}, uint8(128), uint8(0))
	f.Add([]byte("é界ab"), uint8(23), uint8(1))
	f.Add([]byte{}, uint8(7), uint8(2))
	for policy := uint8(0); policy < 4; policy++ {
		f.Add([]byte("abq abba"), policy, uint8(18))
	}
	patterns := []string{
		`(a)(b?)`, `((a)?)+`, `(a|ab)(b?)`, `(a(b)?)+`, `((a|b)*)`,
		`(?P<head>a+)(b)?`, `(x){0}(?<kept>b)`, `((a*)*)`, `(a?)*`, `(a?)*?`,
		`(?:(a)|(b))*`, `(\b)(a+)(\b)`, `(\B)`, `(?m:(^)(a+)(\n?))`,
		`\A(a|b)+(\z)`, `(?:(a)|(bc)|(def)|(ghij))`, `(?i:(a+))(b?)`,
		`(.)`, `(.+?)(.*)`, `([^\x00]*)(\x00?)`, `((a.*z)|(a))`,
		`((a|)*)`, `((a*)+?)`, `(\pL+)([0-9]*)`, `((a)?)(b|)`,
	}
	f.Fuzz(func(t *testing.T, data []byte, policy, control uint8) {
		if len(data) > 128 {
			return
		}
		extended := policy&128 != 0
		expr := patterns[int(policy&127)%len(patterns)]
		refExpr := expr
		var groupMap [][]int
		if !extended && control&16 != 0 {
			switch policy % 4 {
			case 0:
				expr, refExpr = `(?|(a)|(b)(q))(a?)`, `(?:(a)|(b)(q))(a?)`
				groupMap = [][]int{{0}, {1, 2}, {3}, {4}}
			case 1:
				expr, refExpr = `(?n)(a?)(?<named>b+)(?-n)(q?)`, `(?:a?)(?<named>b+)(q?)`
			case 2:
				expr, refExpr = `(?n:(a?)(?<named>b+))(q?)`, `(?:a?)(?<named>b+)(q?)`
			case 3:
				expr, refExpr = `(?J)(?<same>a?)(?<same>b+)(?-J)(q?)`, `(?<same>a?)(?<same>b+)(q?)`
			}
		}
		options := Options{EnableDFA: policy&32 != 0, EnableWM: policy&64 != 0,
			DisablePrefilter: policy&16 == 0, DFAPromoteAfter: uint32(1 + policy%7)}
		if control&2 != 0 {
			options.MatchMode = FindAllNonOverlapping
		}
		if extended {
			expr = `(q|\xff|\x00)\K([ab]*)`
		} else if control&1 != 0 {
			options.InputMode = UTF8Mode
			alphabet := []rune("abqé界0 !\n\t")
			runes := make([]rune, len(data))
			for i, value := range data {
				runes[i] = alphabet[int(value)%len(alphabet)]
			}
			data = []byte(string(runes))
		} else {
			alphabet := "abq0 !\x00\n\t"
			ascii := make([]byte, len(data))
			for i, value := range data {
				ascii[i] = alphabet[int(value)%len(alphabet)]
			}
			data = ascii
		}
		if control&4 != 0 {
			options.Limits.MaxCaptureBytes = 1
		}
		p, err := CompileSet([]Rule{{ID: 7, Expr: expr}}, options)
		if err != nil {
			t.Fatal(err)
		}
		want, _ := scanPlanChunks(t, p, data, 0)
		var got []CaptureMatch
		err = p.ScanCaptures(data, func(match CaptureMatch) bool { got = append(got, match); return true })
		if control&4 != 0 && len(want) != 0 {
			if !errors.Is(err, ErrResourceLimit) || len(got) != 0 {
				t.Fatalf("capture budget err=%v callbacks=%d", err, len(got))
			}
			return
		}
		if err != nil || len(got) != len(want) {
			t.Fatalf("expr=%s got=%v want=%v err=%v", expr, got, want, err)
		}
		var reference [][]int
		var names []string
		if !extended {
			ref := regexp.MustCompile(strings.ReplaceAll(refExpr, "(?<", "(?P<"))
			limit := 1
			if options.MatchMode == FindAllNonOverlapping {
				limit = -1
			}
			reference, names = ref.FindAllSubmatchIndex(data, limit), ref.SubexpNames()
			if groupMap != nil {
				names = make([]string, len(groupMap))
				for i, original := range reference {
					mapped := make([]int, len(groupMap)*2)
					for group, alternatives := range groupMap {
						mapped[group*2], mapped[group*2+1] = -1, -1
						for _, source := range alternatives {
							if original[source*2] >= 0 {
								mapped[group*2], mapped[group*2+1] = original[source*2], original[source*2+1]
							}
						}
					}
					reference[i] = mapped
				}
			}
			if len(reference) != len(got) {
				t.Fatalf("Go match selection differs: expr=%s got=%v ref=%v", expr, got, reference)
			}
		}
		for i, match := range got {
			if match.Match != want[i] || match.Captures[0].Start != match.Start || match.Captures[0].End != match.End {
				t.Fatalf("whole match changed: got=%v want=%v", match, want[i])
			}
			if extended {
				if len(match.Captures) != 3 || match.Captures[1].End-match.Captures[1].Start != 1 ||
					match.Captures[1].End != match.Start || match.Captures[2].Start != match.Start || match.Captures[2].End != match.End {
					t.Fatalf("reset capture tags differ: %v", match)
				}
				continue
			}
			if len(match.Captures) != len(names) {
				t.Fatalf("capture count differs: %v names=%v", match, names)
			}
			for group, capture := range match.Captures {
				want := Capture{Name: names[group], Start: int64(reference[i][group*2]), End: int64(reference[i][group*2+1])}
				if capture != want {
					t.Fatalf("expr=%s input=%q group=%d got=%v want=%v", expr, data, group, capture, want)
				}
			}
		}
		if control&8 != 0 {
			calls := 0
			err := p.ScanCaptures(data, func(CaptureMatch) bool { calls++; return false })
			if len(want) == 0 {
				if err != nil || calls != 0 {
					t.Fatalf("stopped absent result: %v calls=%d", err, calls)
				}
			} else if !errors.Is(err, ErrScanTerminated) || calls != 1 {
				t.Fatalf("callback stop changed: %v calls=%d", err, calls)
			}
		}
	})
}

func BenchmarkCaptureConfirmation(b *testing.B) {
	cases := []struct {
		name, expr, data string
		mode             InputMode
	}{
		{"ascii", `(?P<letters>a+)(b?)`, strings.Repeat("xxaaab!", 32), ByteMode},
		{"failed-suffix", `(a.*z)|(a)`, strings.Repeat("a", 1024), ByteMode},
		{"utf8", `(é+)(界?)`, strings.Repeat("éé界!", 32), UTF8Mode},
	}
	for _, tc := range cases {
		for _, captured := range []bool{false, true} {
			b.Run(fmt.Sprintf("%s/captured=%t", tc.name, captured), func(b *testing.B) {
				p, err := CompileSet([]Rule{{ID: 1, Expr: tc.expr}}, Options{
					InputMode: tc.mode, MatchMode: FindAllNonOverlapping, EnableDFA: true,
				})
				if err != nil {
					b.Fatal(err)
				}
				data := []byte(tc.data)
				want := regexp.MustCompile(tc.expr).FindAllSubmatchIndex(data, -1)
				b.SetBytes(int64(len(data)))
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					count := 0
					check := func(match Match) bool {
						if count >= len(want) || match.RuleID != 1 ||
							match.Start != int64(want[count][0]) || match.End != int64(want[count][1]) {
							b.Fatalf("wrong whole match: %v", match)
						}
						count++
						return true
					}
					if captured {
						err = p.ScanCaptures(data, func(match CaptureMatch) bool {
							if count >= len(want) || len(match.Captures) != len(want[count])/2 {
								b.Fatalf("wrong captures: %v", match)
							}
							for group, capture := range match.Captures {
								if capture.Start != int64(want[count][group*2]) || capture.End != int64(want[count][group*2+1]) {
									b.Fatalf("wrong group %d: %v", group, capture)
								}
							}
							return check(match.Match)
						})
					} else {
						err = p.NewScanner().ScanBytes(data, true, check)
					}
					if err != nil || count != len(want) {
						b.Fatalf("count=%d want=%d err=%v", count, len(want), err)
					}
				}
			})
		}
	}
}

func TestCaptureOrdinarySerialization(t *testing.T) {
	cases := []struct {
		expr  string
		flags Flags
		want  string
	}{
		{`(a)(b?)`, 0, "76c838b438e076c8285b9c2bbcbb1f97bb564a099d415aeff87e33486e99c4ff"},
		{`(?P<head>ab)(?:c|d)+`, 0, "e3bdac0906085b884c025dd9d0992d8963f6182530407648c7c6efa12e8658ac"},
		{`(?m:^(a+))`, 0, "63108cb49322b5fcc8ef7af0dace4875785db4e780c285c37fbc9992be2bbe27"},
		{`(a\K)(b)`, 0, "5493e5efefc96f108c5c172e719eee30fd0b4304e11e9fec22ed6627cbbd2ee7"},
		{`((a)?)+`, 0, "72c8fb34d535b9fecf237afe097730ff3a42028b4e65562732a7e49d9f14f357"},
		{`(é|界)([[:alpha:]]+)`, FlagUTF8, "37f6edd27ddda0c6cf2188b2c2a474feef45eb384d95bce2857f9b4bde6f757b"},
		{`(\w+)(\b)`, FlagUTF8 | FlagUCP, "422b52ad0100d735d49fc9ea73b1194a0813afe21a3afcc096c62d5ba8e422fd"},
		{`(\R)(\h*)`, 0, "085558c4082e3d03bcb17a077a6dd7eebdb57f0a6a32578e316aefa325613178"},
		{`(x){0}(?<a>y)`, 0, "25ee9722f4b7d1458ecba4fb4fcb6449d3712fc1b582ff0d33fdf1b7d6e08793"},
		{`(?i:(é))`, FlagUTF8, "139682df4daa7fc89e6ec71e1049152c0d977c2a71598a41aec7fc57ec28a8e1"},
		{`(\xff)(\x00)`, 0, "d0a7daaa74e8d75e5cfbd0492c684a1ce71c0185327487bae3b0fcb80d58a7db"},
		{`(a)$`, 0, "05a1274e10525b93c100fbf784465e008649f78a50220b6f4e609d41dfc64e24"},
	}
	for _, tc := range cases {
		db, err := Compile([]Expression{{ID: 7, Pattern: tc.expr, Flags: tc.flags | FlagAllowEmpty}},
			CompileOptions{Mode: ModeBlock})
		if err != nil {
			t.Fatalf("%s: %v", tc.expr, err)
		}
		data, err := db.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		got := fmt.Sprintf("%x", sha256.Sum256(data))
		if got != tc.want {
			t.Fatalf("%s: ordinary database format changed: got=%s want=%s", tc.expr, got, tc.want)
		}
	}
}
