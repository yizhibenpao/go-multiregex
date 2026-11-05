package acregexp

import (
	"bytes"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

func TestSkipPrefilterBatchesRetainedLookahead(t *testing.T) {
	for _, expr := range []string{`q[ab]{0,2}longneedle`,
		`aa[0-9]{0,2}longnorth|bb[0-9]{0,2}longsouth`} {
		p, err := CompileSet([]Rule{{Expr: expr}}, Options{EnableWM: true})
		if err != nil {
			t.Fatal(err)
		}
		m := newOrderedMachine(p.ordered, p.options)
		m.buffer = []byte(strings.Repeat("qalongneedle aa12longnorth bb3longsouth ", 128))
		m.prefix.prepare(m, false)
		scanned := m.prefix.scanned
		if scanned < uint64(m.prefix.index.maxLen+32) {
			t.Fatalf("skip search still scans one boundary at a time: expr=%s scanned=%d bound=%d",
				expr, scanned, m.prefix.index.maxLen)
		}
		generation := m.prefix.generation
		m.prefix.resume(1)
		if m.prefix.generation != generation || m.prefix.pos != scanned {
			t.Fatal("commit inside the retained batch restarted the search")
		}
		ref := regexp.MustCompile(`\A(?:` + expr + `)`)
		for at := 1; at < 32; at++ {
			m.pos = uint64(at)
			m.prefix.prepare(m, false)
			if m.prefix.scanned != scanned {
				t.Fatal("available batched lookahead was rescanned")
			}
			if ref.Match(m.buffer[at:]) && !m.prefix.allows(0, uint64(at)) {
				t.Fatal("batch omitted a real origin")
			}
		}
		m.pos = 65
		m.prefix.prepare(m, false)
		if m.prefix.pos == scanned {
			t.Fatal("exhausted batch was not refilled")
		}
		m.prefix.resume(0)
		if m.prefix.pos != 0 || m.prefix.generation == generation {
			t.Fatal("deep replay retained an overwritten ring")
		}
	}
}

func TestSkipPrefilterBatchBudget(t *testing.T) {
	rules := []Rule{{Expr: `q[ab]{0,2}longneedle`}}
	p, err := CompileSet(rules, Options{})
	if err != nil {
		t.Fatal(err)
	}
	small, err := CompileSet(rules, Options{Limits: Limits{MaxActivationWindow: 13, MaxBufferedBytes: 13}})
	if err != nil {
		t.Fatal(err)
	}
	s := small.NewScanner()
	part := []byte("qalong")
	if err := s.ScanBytes(part, false, nil); err != nil || s.Stats().ScanSteps != uint64(len(part)) {
		t.Fatal("batching waited for extra input or exceeded the original buffer limit")
	}
	count := 0
	if err := s.ScanBytes([]byte("needle"), true, func(Match) bool { count++; return true }); err != nil || count != 1 {
		t.Fatal("incomplete lookahead did not retain live NFA matching")
	}
	index := p.ordered.prefix
	extra := int64(literalPrefetchBytes) * (int64(index.words) + 1) * 8
	base := prefixBytesWithoutRootOrder(index) - extra
	data := []byte(strings.Repeat("qalongneedle qqlongneedle ", 64))
	want, _ := scanPlanChunks(t, p, data, 0)
	for _, slack := range []int64{0, extra - 1, extra, extra + 1} {
		limit := base + slack
		bounded, err := CompileSet(rules, Options{Limits: Limits{MaxACBytes: limit}})
		if err != nil {
			t.Fatal(err)
		}
		index := bounded.ordered.prefix
		if index == nil || index.search == nil || index.bytes > limit {
			t.Fatal("optional batching removed an otherwise fitting skip index")
		}
		if (index.prefetch != 0) != (slack >= extra) {
			t.Fatal("extra candidate slots were not charged before allocation")
		}
		s := bounded.NewScanner()
		if len(s.ordered.prefix.epochs) != index.maxLen+index.prefetch+1 ||
			len(s.ordered.prefix.bits) != len(s.ordered.prefix.epochs)*index.words {
			t.Fatal("allocated candidate slots differ from the budgeted capacity")
		}
		got, _ := scanGateChunks(t, bounded, data, 7)
		if !reflect.DeepEqual(got, want) {
			t.Fatal("batch budget changed matches")
		}
	}
}

func TestSkipPrefilterBatchDifferential(t *testing.T) {
	cases := []struct {
		rules []Rule
		text  string
	}{
		{[]Rule{{Expr: `longneedle[ab]+`}}, "xxlongneedleabb longneedlea "},
		{[]Rule{{Expr: `q[ab]{0,2}longneedle`}}, "qalongneedle qqlongneedle qablongneedle "},
		{[]Rule{{Expr: `aa[0-9]{0,2}longnorth|bb[0-9]{0,2}longsouth`}},
			"aa12longnorth bb3longsouth aabb xx"},
		{[]Rule{{Expr: `northernlong|southlongtail[0-9]*`}}, "northernlong southlongtail123 xx"},
		{[]Rule{{ID: 1, Expr: `q[ab]{0,2}longneedle.*?END`}, {ID: 2, Expr: `x*?`, Priority: 1}},
			"qalongneedle END xx qablongneedle xxEND "},
		{[]Rule{{Expr: `q[ab]{0,2}\Klongneedle`}}, "qlongneedle qalongneedle "},
		{[]Rule{{Expr: `(?m:^q[ab]{0,2}longneedle$)`}}, "qalongneedle\nqq\nqablongneedle\n"},
		{[]Rule{{Expr: `longneedle\x00[ab]+`}}, "longneedle\x00ab longneedle\x00b "},
		{[]Rule{{ID: 1, Expr: `(*UTF8)é[界]{0,2}longneedle`},
			{ID: 2, Expr: `\xA9[ab]{0,2}longneedle`}},
			"é界longneedle éalongneedle élongneedle "},
	}
	many := make([]Rule, 70)
	for i := range many {
		many[i] = Rule{ID: uint32(i + 1), Expr: `q[ab]{0,2}longneedle`, Priority: -i}
	}
	cases = append(cases, struct {
		rules []Rule
		text  string
	}{many, "qalongneedle qblongneedle x "})
	for _, tc := range cases {
		data := []byte(strings.Repeat(tc.text, 8))
		for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			off, err := CompileSet(tc.rules, Options{DisablePrefilter: true, MatchMode: mode})
			if err != nil {
				t.Fatal(err)
			}
			want, _ := scanPlanChunks(t, off, data, 0)
			for _, dfa := range []bool{false, true} {
				on, err := CompileSet(tc.rules, Options{EnableWM: true, EnableDFA: dfa, MatchMode: mode})
				if err != nil {
					t.Fatal(err)
				}
				if on.ordered.prefix == nil || on.ordered.prefix.prefetch == 0 {
					t.Fatalf("fixture has no batched index: rules=%v", tc.rules)
				}
				for _, width := range []int{-1, 0, 1, 2, 3, 7, 63, 64, 65, 127} {
					got, _ := scanGateChunks(t, on, data, width)
					if !reflect.DeepEqual(got, want) {
						t.Fatalf("rules=%v mode=%d dfa=%t width=%d got=%v want=%v",
							tc.rules, mode, dfa, width, got, want)
					}
				}
			}
		}
	}
}

func TestSkipPrefilterBatchMalformedAndWarm(t *testing.T) {
	for _, expr := range []string{`q[ab]{0,2}longneedle`, `(*UTF8)é[界]{0,2}longneedle`} {
		p, err := CompileSet([]Rule{{Expr: expr}}, Options{EnableDFA: true, MatchMode: FindAllNonOverlapping})
		if err != nil {
			t.Fatal(err)
		}
		data := []byte(strings.Repeat("qalongneedle é界longneedle xx ", 8))
		s := p.NewScanner()
		for warm := 0; warm < 4; warm++ {
			if err := s.ScanBytes(data, false, nil); err != nil {
				t.Fatal(err)
			}
		}
		before := s.Stats()
		if got := testing.AllocsPerRun(20, func() {
			if err := s.ScanBytes(data, false, nil); err != nil {
				t.Fatal(err)
			}
		}); got != 0 {
			t.Fatalf("batch scanning allocates: %f", got)
		}
		after := s.Stats()
		if after.ScanSteps <= before.ScanSteps || after.PrefilterScanned <= before.PrefilterScanned {
			t.Fatal("warm allocation check did not continue scanning")
		}
		invalid := strings.HasPrefix(expr, "(*UTF8)")
		if err := s.ScanBytes([]byte{255}, true, nil); (err != nil) != invalid {
			t.Fatal("batched lookahead changed malformed UTF-8 validation")
		}
		if invalid && s.ScanBytes(nil, true, nil) == nil {
			t.Fatal("malformed input error did not remain sticky")
		}
		s.Reset()
		if s.Stats().PrefilterScanned != 0 || s.ordered.prefix.generation != 1 {
			t.Fatal("Reset kept a prior batch")
		}
		if err := s.ScanBytes(data, true, nil); err != nil {
			t.Fatal(err)
		}
		any, err := CompileSet([]Rule{{Expr: expr}}, Options{})
		if err != nil {
			t.Fatal(err)
		}
		one := any.NewScanner()
		count := 0
		err = one.ScanBytes(append(append([]byte(nil), data...), 255), true,
			func(Match) bool { count++; return true })
		if (err != nil) != invalid || count > 1 || !invalid && count != 1 {
			t.Fatal("FindAny skipped validation after batched lookahead or emitted multiple results")
		}
	}
}

func FuzzBatchedPrefilterDifferential(f *testing.F) {
	f.Add([]byte{0, 1, 2}, []byte("qalongneedle aa12longnorth bb3longsouth"), uint8(64), false)
	f.Add([]byte{5, 6, 7}, []byte{255, 0, 'q', 'a'}, uint8(65), true)
	f.Fuzz(func(t *testing.T, choices, input []byte, width uint8, utf bool) {
		if len(choices) < 3 || len(input) > 512 {
			return
		}
		catalog := []string{`q[ab]{0,2}longneedle`, `aa[0-9]{0,2}longnorth|bb[0-9]{0,2}longsouth`,
			`longneedle[ab]+`, `northernlong|southlongtail[0-9]*`, `q[ab]{0,2}\Klongneedle`,
			`q[ab]{0,2}longneedle.*END`, `(?m:^q[ab]{0,2}longneedle$)`, `x*?`}
		rules := make([]Rule, 3)
		for i := range rules {
			rules[i] = Rule{ID: uint32(i + 1), Expr: catalog[int(choices[i])%len(catalog)],
				Priority: int(int8(choices[i])) % 3}
		}
		inputMode := ByteMode
		data := append([]byte(nil), input...)
		if utf {
			inputMode = UTF8Mode
			alphabet := []rune("qablone12 thuxEND \né界")
			var text strings.Builder
			for _, value := range input {
				text.WriteRune(alphabet[int(value)%len(alphabet)])
			}
			data = []byte(text.String())
		}
		data = append(data, bytes.Repeat([]byte("qalongneedle aa12longnorth bb3longsouth END\n"), 3)...)
		for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			off, err := CompileSet(rules, Options{InputMode: inputMode, MatchMode: mode, DisablePrefilter: true})
			if err != nil {
				t.Fatal(err)
			}
			want, _ := scanPlanChunks(t, off, data, 0)
			options := Options{InputMode: inputMode, MatchMode: mode, EnableDFA: true, EnableWM: true,
				Limits: Limits{MaxACBytes: 4096 + int64(width%16)*1024, MaxDFAStates: 1 + int(width%16)}}
			on, err := CompileSet(rules, options)
			if err != nil {
				t.Fatal(err)
			}
			got, s := scanGateChunks(t, on, data, int(width%128)-1)
			if !reflect.DeepEqual(got, want) || s.Stats().PrefilterBytes > options.Limits.MaxACBytes {
				t.Fatalf("rules=%v data=%x got=%v want=%v", rules, data, got, want)
			}
		}
	})
}
