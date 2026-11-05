package acregexp

import (
	"bytes"
	"fmt"
	"reflect"
	"testing"
)

func orderedCommonPrefixRules(count int) []Rule {
	rules := make([]Rule, count)
	for i := range rules {
		rules[i] = Rule{
			ID:       uint32(i + 1),
			Priority: i%7 - 3,
			Expr:     fmt.Sprintf(`shared-literal-prefix-%05dZ[ab]?`, i),
		}
	}
	return rules
}

func scanOrderedPrefixShare(t testing.TB, p *Program, data []byte) ([]Match, ScannerStats) {
	t.Helper()
	s := p.NewScanner()
	var got []Match
	if err := s.ScanBytes(data, true, func(match Match) bool {
		got = append(got, match)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	return got, s.Stats()
}

func TestOrderedCommonPrefixShareWork(t *testing.T) {
	for _, count := range []int{2, 100, 1000} {
		rules := orderedCommonPrefixRules(count)
		p, err := CompileSet(rules, Options{DisablePrefilter: true})
		if err != nil {
			t.Fatal(err)
		}
		data := bytes.Repeat([]byte("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"), 4)
		got, stats := scanOrderedPrefixShare(t, p, data)
		if len(got) != 0 {
			t.Fatal("negative common-prefix fixture unexpectedly matched")
		}
		// The old graph visits each rule's first literal at every origin.
		// The production implementation must make the shared leading chain
		// observable in work, not merely retain a duplicate graph.
		if count >= 100 && stats.NFAStateVisits >= uint64(count*len(data))/2 {
			t.Fatalf("count=%d did not reduce shared-prefix work: visits=%d", count, stats.NFAStateVisits)
		}
		t.Logf("count=%d visits=%d", count, stats.NFAStateVisits)
	}
}

func TestOrderedCommonPrefixShareDifferential(t *testing.T) {
	cases := []struct {
		rules []Rule
		data  []byte
	}{
		{
			rules: orderedCommonPrefixRules(17),
			data:  []byte("x shared-literal-prefix-00003Z y shared-literal-prefix-00016Z"),
		},
		{
			rules: []Rule{
				{ID: 4, Priority: 2, Expr: `commonprefix\Kx+`},
				{ID: 2, Priority: -1, Expr: `commonprefix\Ky+`},
				{ID: 9, Priority: -1, Expr: `commonprefix\Kz+`},
			},
			data: []byte("commonprefixxx commonprefixyy commonprefixzz"),
		},
		{
			rules: []Rule{
				{ID: 4, Priority: 2, Expr: `commonprefix(?<left>x+)`},
				{ID: 2, Priority: -1, Expr: `commonprefix(?<right>y+)`},
			},
			data: []byte("commonprefixxx commonprefixyyy"),
		},
		{
			rules: []Rule{
				{ID: 4, Priority: 2, Expr: `common(?:x+|x?z)`},
				{ID: 2, Priority: -1, Expr: `common(?:y+|y?z)`},
				{ID: 9, Priority: -1, Expr: `common(?:w+|w?q)`},
			},
			data: []byte("commonxx commonyz commonwq"),
		},
	}
	for caseIndex, tc := range cases {
		for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			for _, dfa := range []bool{false, true} {
				options := Options{
					DisablePrefilter: true,
					EnableDFA:        dfa,
					MatchMode:        mode,
				}
				p, err := CompileSet(tc.rules, options)
				if err != nil {
					t.Fatal(err)
				}
				reference := withoutRootAliases(p)
				got, gotStats := scanOrderedPrefixShare(t, p, tc.data)
				want, wantStats := scanOrderedPrefixShare(t, reference, tc.data)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("case=%d mode=%d dfa=%t got=%v want=%v",
						caseIndex, mode, dfa, got, want)
				}
				if gotStats.ScanSteps != wantStats.ScanSteps {
					t.Fatalf("case=%d mode=%d dfa=%t scan steps changed: got=%d want=%d",
						caseIndex, mode, dfa, gotStats.ScanSteps, wantStats.ScanSteps)
				}
				var gotCaptures, wantCaptures []CaptureMatch
				gotCaptureErr := p.ScanCaptures(tc.data, func(match CaptureMatch) bool {
					gotCaptures = append(gotCaptures, match)
					return true
				})
				wantCaptureErr := reference.ScanCaptures(tc.data, func(match CaptureMatch) bool {
					wantCaptures = append(wantCaptures, match)
					return true
				})
				if !reflect.DeepEqual(gotCaptures, wantCaptures) ||
					fmt.Sprint(gotCaptureErr) != fmt.Sprint(wantCaptureErr) {
					t.Fatalf("case=%d mode=%d dfa=%t capture vectors/errors changed",
						caseIndex, mode, dfa)
				}
			}
		}
	}
}

func TestOrderedCommonPrefixShareBoundaries(t *testing.T) {
	rules := orderedCommonPrefixRules(11)
	for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
		for _, width := range []int{0, 1, 3, 7, 19} {
			options := Options{
				DisablePrefilter: true,
				EnableDFA:        true,
				MatchMode:        mode,
			}
			p, err := CompileSet(rules, options)
			if err != nil {
				t.Fatal(err)
			}
			reference := withoutRootAliases(p)
			data := bytes.Repeat([]byte("shared-literal-prefix-00001Z\n"), 2)
			got, _ := scanPlanChunks(t, p, data, width)
			want, _ := scanPlanChunks(t, reference, data, width)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("mode=%d width=%d got=%v want=%v", mode, width, got, want)
			}
		}
	}
}

func TestOrderedCommonPrefixShareGuards(t *testing.T) {
	rules := orderedCommonPrefixRules(9)
	full, err := CompileSet(rules, Options{DisablePrefilter: true})
	if err != nil {
		t.Fatal(err)
	}
	prefiltered, err := CompileSet(rules, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(full.ordered.states) != len(prefiltered.ordered.states)+len(rules)-1 {
		t.Fatalf("unexpected shared-prefix state accounting: shared=%d unshared=%d",
			len(full.ordered.states), len(prefiltered.ordered.states))
	}
	unique := make(map[int]struct{}, len(full.ordered.starts))
	for _, start := range full.ordered.starts {
		unique[start] = struct{}{}
	}
	if len(unique) != 1 {
		t.Fatalf("byte full-NFA did not share one root: %d", len(unique))
	}
	utf8Program, err := CompileSet(rules, Options{
		InputMode: UTF8Mode, DisablePrefilter: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	unique = make(map[int]struct{}, len(utf8Program.ordered.starts))
	for _, start := range utf8Program.ordered.starts {
		unique[start] = struct{}{}
	}
	if len(unique) != len(rules) {
		t.Fatalf("UTF-8 guard unexpectedly shared roots: %d", len(unique))
	}
}

func FuzzOrderedCommonPrefixShare(f *testing.F) {
	for _, seed := range [][]byte{
		{0, 1, 2, 3},
		{1, 255, 0, 128, 'x'},
		{7, 's', 'h', 'a', 'r', 'e', 'd'},
		{31, '\n', '\r', ' ', '\t'},
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) < 2 || len(raw) > 256 {
			return
		}
		count := 2 + int(raw[0]%9)
		rules := make([]Rule, count)
		for index := range rules {
			suffix := fmt.Sprintf("%02x", raw[(index+1)%len(raw)])
			rules[index] = Rule{
				ID:       uint32(index + 1),
				Priority: int(raw[index%len(raw)]%7) - 3,
				Expr:     `shared-fuzz-prefix-` + suffix + `[ab]?`,
			}
		}
		p, err := CompileSet(rules, Options{DisablePrefilter: true})
		if err != nil {
			t.Fatal(err)
		}
		reference := withoutRootAliases(p)
		for _, width := range []int{0, 1, 3, 7} {
			got, _ := scanPlanChunks(t, p, raw[1:], width)
			want, _ := scanPlanChunks(t, reference, raw[1:], width)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("width=%d got=%v want=%v rules=%v", width, got, want, rules)
			}
		}
	})
}

func BenchmarkOrderedCommonPrefixShare(b *testing.B) {
	for _, count := range []int{1, 1000, 10000} {
		b.Run(fmt.Sprintf("rules=%d", count), func(b *testing.B) {
			rules := orderedCommonPrefixRules(count)
			input := bytes.Repeat([]byte("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"), 4)
			for _, dfa := range []bool{false, true} {
				b.Run(fmt.Sprintf("dfa=%t", dfa), func(b *testing.B) {
					p, err := CompileSet(rules, Options{
						DisablePrefilter: true,
						EnableDFA:        dfa,
					})
					if err != nil {
						b.Fatal(err)
					}
					s := p.NewScanner()
					scan := func() {
						s.Reset()
						if err := s.ScanBytes(input, true, nil); err != nil {
							b.Fatal(err)
						}
					}
					scan()
					b.ReportAllocs()
					b.SetBytes(int64(len(input)))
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
