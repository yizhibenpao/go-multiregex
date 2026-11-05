package acregexp

import (
	"bytes"
	"fmt"
	"reflect"
	"testing"
	"unicode/utf8"
)

func TestOrderedWorkspaceInitialCapacity(t *testing.T) {
	rules := []Rule{{ID: 1, Expr: `a{0,512}b`}, {ID: 2, Expr: `c+`, Priority: 1}}
	for _, inputMode := range []InputMode{ByteMode, UTF8Mode} {
		for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			p, err := CompileSet(rules, Options{
				InputMode: inputMode, MatchMode: mode, EnableDFA: true,
				disableExecutionShards: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			m := p.NewScanner().ordered
			roots := len(p.ordered.starts)
			slots := cap(m.raw) + cap(m.next) + cap(m.closure) + cap(m.stack)
			if slots > 6*roots {
				t.Fatalf("empty workspace scales with expanded states: mode=%d input=%d states=%d roots=%d thread_slots=%d",
					mode, inputMode, len(p.ordered.states), roots, slots)
			}
			if len(m.seen) != len(p.ordered.states) {
				t.Fatal("state deduplication no longer covers the complete NFA")
			}
		}
	}
}

func TestOrderedWorkspaceGrowth(t *testing.T) {
	for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
		rules := []Rule{{ID: 1, Expr: `a{0,512}b`}}
		p, err := CompileSet(rules, Options{MatchMode: mode, DisablePrefilter: true})
		if err != nil {
			t.Fatal(err)
		}
		data := append(bytes.Repeat([]byte("a"), 512), []byte("baaab")...)
		want, err := orderedGoOracle(rules, data, mode)
		if err != nil {
			t.Fatal(err)
		}
		s := p.NewScanner()
		initial := cap(s.ordered.raw) + cap(s.ordered.next) + cap(s.ordered.closure)
		var got []Match
		emit := func(m Match) bool { got = append(got, m); return true }
		if err := s.ScanBytes(data[:512], false, emit); err != nil {
			t.Fatal(err)
		}
		grown := cap(s.ordered.raw) + cap(s.ordered.next) + cap(s.ordered.closure)
		if grown <= initial {
			t.Fatal("wide live frontier did not exercise workspace growth")
		}
		if err := s.ScanBytes(data[512:], true, emit); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("growing workspace lost threads: mode=%d got=%v want=%v err=%v", mode, got, want, err)
		}
		for _, width := range []int{1, 7, -1} {
			got, _ := scanUAPCore(t, p, data, width)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("mode=%d width=%d got=%v want=%v", mode, width, got, want)
			}
		}
		s.Reset()
		got = nil
		if err := s.ScanBytes(data, true, emit); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("reset after growth: got=%v want=%v err=%v", got, want, err)
		}
		other := p.NewScanner()
		var independent []Match
		if err := other.ScanBytes([]byte("b"), true, func(m Match) bool {
			independent = append(independent, m)
			return true
		}); err != nil || !reflect.DeepEqual(independent, []Match{{RuleID: 1, Start: 0, End: 1}}) {
			t.Fatalf("scanner workspace leaked across inputs: %v err=%v", independent, err)
		}
	}
}

func TestOrderedWorkspaceCachedGrowth(t *testing.T) {
	program := &orderedProgram{states: make([]nfaState, 16), starts: []int{0}, ids: []uint32{1}}
	m := newOrderedMachine(program, Options{EnableDFA: true})
	m.pos = 99
	m.raw = []orderedThread{{state: 0, start: 7}}
	m.next = make([]orderedThread, 0, 1)
	target := &orderedCacheState{raw: []int{3, 4, 5, 6}}
	transition := &orderedTransition{target: target, sources: []uint32{0, 1, 0, 1}, pattern: -1}
	m.applyCached(transition, 'a')
	want := []orderedThread{{state: 3, start: 7}, {state: 4, start: 99}, {state: 5, start: 7}, {state: 6, start: 99}}
	if !reflect.DeepEqual(m.raw, want) || m.cache.current != target || m.pos != 100 || m.steps != 1 {
		t.Fatalf("growing cached target changed register order or origins: got=%v want=%v", m.raw, want)
	}
	// Once both buffers have covered the target, this remains a zero-allocation
	// register transfer, rather than allocating on every cached hit.
	m.next = make([]orderedThread, len(want))
	if allocs := testing.AllocsPerRun(20, func() { m.applyCached(transition, 'a') }); allocs != 0 {
		t.Fatal("warm cached transfers allocate after workspace growth")
	}
}

func FuzzOrderedWorkspaceGrowth(f *testing.F) {
	f.Add([]byte("baaab"), uint8(127), uint8(3))
	f.Add([]byte("界b"), uint8(32), uint8(0))
	f.Add([]byte{255}, uint8(8), uint8(1))
	f.Add([]byte{}, uint8(64), uint8(7))
	f.Fuzz(func(t *testing.T, input []byte, repeat, control uint8) {
		if len(input) > 128 {
			t.Skip()
		}
		n := 1 + int(repeat%128)
		rules := []Rule{
			{ID: 1, Expr: fmt.Sprintf(`a{0,%d}b`, n)},
			{ID: 2, Expr: fmt.Sprintf(`(?:a?){%d}c`, n), Priority: 1},
		}
		data := append(bytes.Repeat([]byte("a"), n), input...)
		opts := Options{InputMode: UTF8Mode, MatchMode: FindAllNonOverlapping,
			EnableWM: true, EnableDFA: control&1 != 0, DFAPromoteAfter: uint32(1 + repeat%3),
			Limits: Limits{MaxDFAStates: 1 + int(control%8), MaxDFABytes: 32 << 10}}
		if control&4 != 0 {
			opts.MatchMode = FindAny
		}
		if !utf8.Valid(data) {
			p, err := CompileSet(rules, opts)
			if err != nil {
				t.Fatal(err)
			}
			if err := p.NewScanner().ScanBytes(data, true, nil); err == nil {
				t.Fatal("workspace growth hid invalid UTF-8")
			}
			return
		}
		if asciiUAPCore(string(data)) {
			opts.InputMode = ByteMode
		}
		want, err := orderedGoOracle(rules, data, opts.MatchMode)
		if err != nil {
			t.Fatal(err)
		}
		for _, off := range []bool{true, false} {
			opts.DisablePrefilter = off
			p, err := CompileSet(rules, opts)
			if err != nil {
				t.Fatal(err)
			}
			got, s := scanUAPCore(t, p, data, int(control%17)-1)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("off=%t got=%v want=%v", off, got, want)
			}
			s.Reset()
			got = nil
			err = s.ScanBytes(data, true, func(m Match) bool { got = append(got, m); return true })
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("reset off=%t got=%v want=%v err=%v", off, got, want, err)
			}
			stats := s.Stats()
			if stats.DFAStates+stats.DFAColdStates > opts.Limits.MaxDFAStates || stats.DFABytes > opts.Limits.MaxDFABytes {
				t.Fatal("workspace growth bypassed the DFA budget")
			}
		}
	})
}

func BenchmarkUAPCoreResetScan(b *testing.B) {
	c := loadUAPCore(b)
	for _, g := range c.Groups {
		var samples []uapCoreCase
		inputBytes, matches := 0, 0
		for i := 0; i < 16; i++ {
			sample := g.Cases[i*(len(g.Cases)-1)/15]
			if !asciiUAPCore(sample.Input) {
				b.Fatal("defined byte benchmark input is not ASCII")
			}
			samples = append(samples, sample)
			inputBytes += len(sample.Input)
			matches += len(sample.Want)
		}
		for _, cfg := range uapCoreConfigurations() {
			b.Run(g.Name+"/"+cfg.name, func(b *testing.B) {
				opts := cfg.opts
				opts.MatchMode = FindAllNonOverlapping
				p := compileUAPCore(b, uapCoreRules(g), opts)
				scanner := p.NewScanner()
				for _, sample := range samples {
					scanner.Reset()
					var got []Match
					err := scanner.ScanBytes([]byte(sample.Input), true, func(m Match) bool {
						got = append(got, m)
						return true
					})
					if err != nil || !reflect.DeepEqual(got, sample.Want) {
						b.Fatalf("reset benchmark vectors differ: got=%v want=%v err=%v", got, sample.Want, err)
					}
				}
				b.SetBytes(int64(inputBytes))
				b.ReportAllocs()
				b.ResetTimer()
				for n := 0; n < b.N; n++ {
					got := 0
					for _, sample := range samples {
						scanner.Reset()
						if err := scanner.ScanBytes([]byte(sample.Input), true, func(Match) bool { got++; return true }); err != nil {
							b.Fatal(err)
						}
					}
					if got != matches {
						b.Fatal("timed reset scan did not perform matching work")
					}
				}
			})
		}
	}
}

func BenchmarkOrderedWorkspaceDense(b *testing.B) {
	for _, tc := range []struct{ name, expr, input string }{
		{"tiny", `a+`, string(bytes.Repeat([]byte("a"), 512))},
		{"wide", `a{0,512}b`, string(bytes.Repeat([]byte("a"), 512)) + "b"},
		{"epsilon", `(?:a?){128}b`, string(bytes.Repeat([]byte("a"), 128)) + "b"},
	} {
		b.Run(tc.name, func(b *testing.B) {
			rules := []Rule{{ID: 1, Expr: tc.expr}}
			data := []byte(tc.input)
			p, err := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping, DisablePrefilter: true})
			if err != nil {
				b.Fatal(err)
			}
			want, err := orderedGoOracle(rules, data, FindAllNonOverlapping)
			if err != nil {
				b.Fatal(err)
			}
			got, _ := scanUAPCore(b, p, data, 0)
			if !reflect.DeepEqual(got, want) {
				b.Fatal("dense control vector differs")
			}
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()
			b.ResetTimer()
			for n := 0; n < b.N; n++ {
				count := 0
				if err := p.NewScanner().ScanBytes(data, true, func(Match) bool { count++; return true }); err != nil || count != len(want) {
					b.Fatalf("dense control failed: matches=%d want=%d err=%v", count, len(want), err)
				}
			}
		})
	}
}
