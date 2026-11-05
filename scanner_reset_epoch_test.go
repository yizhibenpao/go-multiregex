package acregexp

import (
	"bytes"
	"fmt"
	"reflect"
	"testing"
	"unicode/utf8"
)

func assertScannerEpochReset(t testing.TB, s *Scanner) {
	t.Helper()
	epoch := s.ordered.stamp
	seen := append([]uint32(nil), s.ordered.seen...)
	base := &s.ordered.seen[0]
	s.Reset()
	if s.ordered.stamp != epoch || &s.ordered.seen[0] != base || !reflect.DeepEqual(s.ordered.seen, seen) {
		t.Fatal("Reset discarded the private deduplication epoch or cleared its table")
	}
}

func TestScannerResetEpochIsolation(t *testing.T) {
	for kind := 0; kind < 3; kind++ {
		for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			for _, off := range []bool{false, true} {
				for _, epoch := range []uint32{0, 1, ^uint32(0) - 1, ^uint32(0)} {
					t.Run(fmt.Sprintf("kind=%d/mode=%d/off=%t/epoch=%d", kind, mode, off, epoch), func(t *testing.T) {
						rules := []Rule{{ID: 1, Expr: `a{0,64}b|a`}, {ID: 2, Expr: `c+`, Priority: 1}}
						opts := Options{MatchMode: mode, DisablePrefilter: off, EnableDFA: true,
							DFAPromoteAfter: 1, Limits: Limits{MaxDFAStates: 2, MaxDFABytes: 8192}}
						if kind == 1 {
							opts.InputMode = UTF8Mode
						} else if kind == 2 {
							rules[1].Expr = `(*UTF8)é+c`
						}
						p, err := CompileSet(rules, opts)
						if err != nil {
							t.Fatal(err)
						}
						s := p.NewScanner()
						if err := s.ScanBytes([]byte("aaaa"), false, nil); err != nil {
							t.Fatal(err)
						}
						s.ordered.stamp = epoch
						for i := range s.ordered.seen {
							s.ordered.seen[i] = epoch
							if epoch != 0 && i%2 == 0 {
								// Include ancient generation 1: wrap must clear
								// it before reusing that generation.
								s.ordered.seen[i] = 1
							}
						}
						freshStats := p.NewScanner().Stats()
						ref := append([]Rule(nil), rules...)
						if opts.InputMode == UTF8Mode {
							for i := range ref {
								ref[i].Expr = "(*UTF8)" + ref[i].Expr
							}
						}
						for i, input := range []string{"abcc", "", "xxééc aaab", "a"} {
							// Repeated Reset without an intervening closure must
							// not reuse a visited generation or consume an epoch.
							assertScannerEpochReset(t, s)
							assertScannerEpochReset(t, s)
							if !reflect.DeepEqual(s.Stats(), freshStats) {
								t.Fatal("private epoch retention changed fresh-input Stats")
							}
							want, err := mixedGoOracle(ref, []byte(input), mode)
							if err != nil {
								t.Fatal(err)
							}
							got, err := scanResetReuseInput(s, []byte(input), []int{1, 0, 7, -1}[i])
							if err != nil || !reflect.DeepEqual(got, want) {
								t.Fatalf("input=%q got=%v want=%v err=%v", input, got, want, err)
							}
						}
					})
				}
			}
		}
	}
}

func TestScannerResetEpochAfterPrefixSkip(t *testing.T) {
	t.Run("byte-batch-skip", func(t *testing.T) {
		rules := []Rule{{ID: 1, Expr: `needle[a-z]+`}}
		p, err := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping})
		if err != nil {
			t.Fatal(err)
		}
		s := p.NewScanner()
		if s.ordered.prefix == nil || !s.ordered.prefix.index.allAnchored {
			t.Fatal("fixture does not exercise certified prefix skipping")
		}
		s.ordered.stamp = ^uint32(0)
		for i := range s.ordered.seen {
			s.ordered.seen[i] = 1
		}
		if err := s.ScanBytes(bytes.Repeat([]byte("x"), 128), false, nil); err != nil {
			t.Fatal(err)
		}
		if s.ordered.stamp != ^uint32(0) {
			t.Fatal("prefix fixture unexpectedly expanded a closure before Reset")
		}
		assertScannerEpochReset(t, s)
		got, err := scanResetReuseInput(s, []byte("needleabc"), -1)
		want := []Match{{RuleID: 1, Start: 0, End: 9}}
		if err != nil || !reflect.DeepEqual(got, want) || s.ordered.stamp == ^uint32(0) {
			t.Fatalf("prefix skip hid rollover or a new-input match: got=%v want=%v epoch=%d err=%v",
				got, want, s.ordered.stamp, err)
		}
	})
}

func FuzzScannerResetEpoch(f *testing.F) {
	f.Add([]byte("aaaa"), []byte("aaab"), uint32(0), uint8(0))
	f.Add([]byte("a"), []byte("abcc"), ^uint32(0), uint8(7))
	f.Add([]byte{0xc3}, []byte("éécaab"), ^uint32(0)-1, uint8(11))
	f.Add([]byte{0xff}, []byte("ab"), uint32(1), uint8(19))
	f.Add([]byte("aaaaaz"), []byte{}, uint32(17), uint8(255))
	f.Fuzz(func(t *testing.T, history, input []byte, epoch uint32, control uint8) {
		if len(history) > 96 || len(input) > 96 {
			t.Skip()
		}
		families := [][]Rule{
			{{ID: 1, Expr: `a{0,64}b|a`}, {ID: 2, Expr: `c+?`, Priority: 1}},
			{{ID: 1, Expr: `a.*z|a`}, {ID: 2, Expr: `b?`, Priority: 1}},
			{{ID: 1, Expr: `\ba+\b`}, {ID: 2, Expr: `(?:ab|a)*?`, Priority: 1}},
			{{ID: 1, Expr: `a\Kb+?`}, {ID: 2, Expr: `(?:b?|c)`, Priority: 1}},
		}
		rules := families[int(control/8)%len(families)]
		opts := Options{EnableDFA: control&1 != 0, DisablePrefilter: control&2 != 0,
			DFAPromoteAfter: uint32(1 + control%3),
			Limits:          Limits{MaxBufferedBytes: 256, MaxReplayBytes: 1 << 20, MaxDFAStates: 2, MaxDFABytes: 8192}}
		if control&4 != 0 {
			opts.MatchMode = FindAllNonOverlapping
		}
		switch control / 4 % 3 {
		case 1:
			opts.InputMode = UTF8Mode
		case 2:
			rules = append(rules, Rule{ID: 3, Expr: `(*UTF8)é+?`, Priority: -1})
		}
		p, err := CompileSet(rules, opts)
		if err != nil {
			t.Fatal(err)
		}
		s := p.NewScanner()
		_ = s.ScanBytes(history, control&16 != 0, func(Match) bool { return control&32 == 0 })
		s.ordered.stamp = epoch
		for i := range s.ordered.seen {
			s.ordered.seen[i] = epoch
			if epoch != 0 && i%2 == 0 {
				s.ordered.seen[i] = 1
			}
		}
		ref := append([]Rule(nil), rules...)
		if opts.InputMode == UTF8Mode {
			for i := range ref {
				ref[i].Expr = "(*UTF8)" + ref[i].Expr
			}
		}
		freshStats := p.NewScanner().Stats()
		for i, data := range [][]byte{input, input, []byte("ab")} {
			assertScannerEpochReset(t, s)
			if control&64 != 0 {
				assertScannerEpochReset(t, s)
			}
			if !reflect.DeepEqual(s.Stats(), freshStats) {
				t.Fatal("epoch retention carried input or optimizer counters")
			}
			got, err := scanResetReuseInput(s, data, []int{int(control%9) - 1, 0, 1}[i])
			if p.ordered.utf8 && !utf8.Valid(data) {
				if err == nil {
					t.Fatal("epoch retention hid invalid UTF-8")
				}
				continue
			}
			want, oracleErr := mixedGoOracle(ref, data, opts.MatchMode)
			if oracleErr != nil || err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("epoch=%d input=%q got=%v want=%v err=%v oracle=%v", epoch, data, got, want, err, oracleErr)
			}
		}
	})
}

func BenchmarkUAPCoreResetOnly(b *testing.B) {
	c := loadUAPCore(b)
	for _, g := range c.Groups {
		for _, cfg := range uapCoreConfigurations() {
			b.Run(g.Name+"/"+cfg.name, func(b *testing.B) {
				p := compileUAPCore(b, uapCoreRules(g), cfg.opts)
				s := p.NewScanner()
				sample := g.Cases[0]
				if !asciiUAPCore(sample.Input) {
					b.Fatal("Reset-only precheck requires the defined ASCII input")
				}
				want := sample.Want
				if len(want) > 1 {
					want = want[:1]
				}
				got, err := scanResetReuseInput(s, []byte(sample.Input), 0)
				if err != nil || !reflect.DeepEqual(got, want) {
					b.Fatalf("Reset-only precheck got=%v want=%v err=%v", got, want, err)
				}
				s.Reset()
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					s.Reset()
				}
			})
		}
	}
}
