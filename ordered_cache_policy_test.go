package acregexp

import (
	"bytes"
	"fmt"
	"math"
	"math/rand"
	"reflect"
	"testing"
)

func TestOrderedCacheDefersColdSubsets(t *testing.T) {
	m := newOrderedMachine(&orderedProgram{states: make([]nfaState, 4)}, Options{EnableDFA: true})
	c := m.cache
	raw := []orderedThread{{state: 1}}
	if got := c.intern(raw, false); got != nil || c.frozen {
		t.Fatal("a first-seen subset was promoted instead of remaining a live NFA subset")
	}
	if got := c.intern(raw, false); got != nil || c.frozen {
		t.Fatal("a second-seen subset was promoted before the default threshold")
	}
	if got := c.intern(raw, false); got == nil || c.frozen {
		t.Fatal("a repeatedly seen subset did not become a DFA state")
	}
}

func TestOrderedCachePromotionKeysAndThresholds(t *testing.T) {
	for _, threshold := range []uint32{1, 2, 3, 7, math.MaxUint32} {
		m := newOrderedMachine(&orderedProgram{states: make([]nfaState, 8)},
			Options{EnableDFA: true, DFAPromoteAfter: threshold})
		c := m.cache
		raw := []orderedThread{{state: 1, start: 99}, {state: 2, source: 88}}
		for visit := uint32(1); visit <= 7; visit++ {
			got := c.intern(raw, false)
			if c.frozen || (got != nil) != (visit >= threshold) {
				t.Fatalf("threshold=%d visit=%d promoted=%t frozen=%t", threshold, visit, got != nil, c.frozen)
			}
		}
		if threshold > 1 {
			if got := c.intern(raw, true); got != nil {
				t.Fatal("pending bit shared heat with a different subset")
			}
			raw[0], raw[1] = raw[1], raw[0]
			if got := c.intern(raw, false); got != nil {
				t.Fatal("different thread order shared heat")
			}
		}
		if threshold == math.MaxUint32 {
			c.cold[string(c.key)] = math.MaxUint32 - 1
			if c.intern(raw, false) == nil || c.frozen {
				t.Fatal("maximum threshold overflowed instead of promoting")
			}
		}
	}
}

func TestOrderedCacheColdAndByteBudgets(t *testing.T) {
	for _, threshold := range []uint32{1, 3, math.MaxUint32} {
		for _, budget := range []int64{1, 768, 3345, 3500, 4096, 8192, 1 << 20} {
			m := newOrderedMachine(&orderedProgram{states: make([]nfaState, 128)}, Options{
				EnableDFA: true, DFAPromoteAfter: threshold,
				Limits: Limits{MaxDFAStates: 64, MaxDFABytes: budget},
			})
			c := m.cache
			for state := 1; state <= 64; state++ {
				c.intern([]orderedThread{{state: state}}, false)
				if c.bytes > budget || len(c.states)+len(c.cold) > 64 {
					t.Fatalf("threshold=%d budget=%d bytes=%d states=%d cold=%d",
						threshold, budget, c.bytes, len(c.states), len(c.cold))
				}
			}
			if !c.frozen || c.freezeReason == "" {
				t.Fatal("exhausted cache did not explain its freeze")
			}
			beforeBytes, beforeStates, beforeCold := c.bytes, len(c.states), len(c.cold)
			if allocs := testing.AllocsPerRun(20, func() {
				c.intern([]orderedThread{{state: 99}}, true)
			}); allocs != 0 {
				t.Fatal("frozen subset lookup still allocates")
			}
			if c.bytes != beforeBytes || len(c.states) != beforeStates || len(c.cold) != beforeCold {
				t.Fatal("frozen cache continued growing")
			}
		}
	}
	m := newOrderedMachine(&orderedProgram{states: make([]nfaState, 128)}, Options{EnableDFA: true})
	for state := 1; state <= 64; state++ {
		m.cache.intern([]orderedThread{{state: state}}, false)
	}
	if len(m.cache.states) != 1 || len(m.cache.cold) != 64 || m.cache.bytes >= 16<<10 {
		t.Fatal("one-off subsets allocated dense DFA states")
	}
}

func TestOrderedCacheReuseSamples(t *testing.T) {
	m := newOrderedMachine(&orderedProgram{states: make([]nfaState, 4)}, Options{EnableDFA: true})
	c := m.cache
	for i := 0; i < 1024; i++ {
		c.observe(i < 16)
	}
	if c.frozen || c.sample != 0 || c.reused != 0 || c.hits != 16 || c.misses != 1008 {
		t.Fatal("sample boundary or minimum-hit threshold changed")
	}
	for i := 0; i < 1023; i++ {
		c.observe(false)
	}
	if c.frozen {
		t.Fatal("low reuse froze before the complete sample")
	}
	c.observe(false)
	if !c.frozen || c.freezeReason != "low reuse" {
		t.Fatal("persistent low reuse did not freeze growth")
	}
	m = newOrderedMachine(&orderedProgram{states: make([]nfaState, 4)}, Options{EnableDFA: true})
	m.cache.observe(false)
	m.cache.invalidateTransitions()
	if m.cache.sample != 0 || m.cache.misses != 1 {
		t.Fatal("root-set invalidation failed to restart sampling or erased cumulative counters")
	}
}

func lowReusePolicyInput() []byte {
	rng := rand.New(rand.NewSource(57))
	data := make([]byte, 4096)
	for i := range data {
		data[i] = byte('0' + rng.Intn(2))
	}
	return data
}

func TestOrderedCacheLowReusePipeline(t *testing.T) {
	rules := []Rule{{ID: 1, Expr: `[01]*1[01]{18}z`}}
	data := lowReusePolicyInput()
	off, err := CompileSet(rules, Options{DisablePrefilter: true, MatchMode: FindAllNonOverlapping})
	if err != nil {
		t.Fatal(err)
	}
	want, _ := scanPlanChunks(t, off, append(append([]byte(nil), data...), 'z'), 0)
	var immediate ScannerStats
	for _, threshold := range []uint32{1, 3, 7, math.MaxUint32} {
		for _, width := range []int{0, 1, 7, 128} {
			p, err := CompileSet(rules, Options{
				DisablePrefilter: true, EnableDFA: true, DFAPromoteAfter: threshold,
				MatchMode: FindAllNonOverlapping,
			})
			if err != nil {
				t.Fatal(err)
			}
			s := p.NewScanner()
			chunk := width
			if chunk == 0 {
				chunk = len(data)
			}
			for at := 0; at < len(data); at += chunk {
				end := at + chunk
				if end > len(data) {
					end = len(data)
				}
				if err := s.ScanBytes(data[at:end], false, nil); err != nil {
					t.Fatal(err)
				}
			}
			before := s.Stats()
			if !before.DFAFrozen || before.DFAFreezeReason != "low reuse" ||
				before.DFAHits+before.DFAMisses != 1024 {
				t.Fatalf("threshold=%d width=%d low-reuse policy inactive: %+v", threshold, width, before)
			}
			if threshold == 1 {
				immediate = before
			} else if before.DFAStates >= immediate.DFAStates/4 || before.DFABytes >= immediate.DFABytes/4 {
				t.Fatalf("one-off states not reduced: immediate=%+v delayed=%+v", immediate, before)
			}
			var got []Match
			if err := s.ScanBytes([]byte("z"), true, func(m Match) bool { got = append(got, m); return true }); err != nil {
				t.Fatal(err)
			}
			after := s.Stats()
			if !reflect.DeepEqual(got, want) || after.DFABytes != before.DFABytes ||
				after.DFAStates != before.DFAStates || after.DFAHits != before.DFAHits ||
				after.DFAMisses != before.DFAMisses || after.DFAColdStates != before.DFAColdStates {
				t.Fatalf("frozen live NFA changed: threshold=%d width=%d got=%v want=%v", threshold, width, got, want)
			}
			s.Reset()
			if stats := s.Stats(); stats.DFAFrozen || stats.DFAFreezeReason != "" ||
				stats.DFADeferred != 0 || stats.DFAColdStates != 0 || stats.DFAHits != 0 || stats.DFAMisses != 0 {
				t.Fatal("Reset retained policy state")
			}
			t.Logf("threshold=%d width=%d states=%d cold=%d bytes=%d hits=%d misses=%d",
				threshold, width, before.DFAStates, before.DFAColdStates, before.DFABytes, before.DFAHits, before.DFAMisses)
		}
	}
}

func TestOrderedCachePromotionDifferentialAndParallel(t *testing.T) {
	for _, threshold := range []uint32{1, 2, 3, 7, math.MaxUint32} {
		for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			t.Run(fmt.Sprintf("threshold=%d/mode=%d", threshold, mode), func(t *testing.T) {
				rules := []Rule{{ID: 9, Expr: `ab+?c|a+`, Priority: 1}, {ID: 2, Expr: `(ab|a)*?`, Priority: 2},
					{ID: 5, Expr: `.*longkeyword00`}}
				off, err := CompileSet(rules, Options{DisablePrefilter: true, MatchMode: mode})
				if err != nil {
					t.Fatal(err)
				}
				p, err := CompileSet(rules, Options{EnableDFA: true, DFAPromoteAfter: threshold,
					EnableWM: true, MatchMode: mode})
				if err != nil {
					t.Fatal(err)
				}
				for worker := 0; worker < 4; worker++ {
					t.Run(fmt.Sprint(worker), func(t *testing.T) {
						t.Parallel()
						for round := 0; round < 8; round++ {
							data := bytes.Repeat([]byte("abbbc aab longkeyword00 ab "), round+1)
							want, _ := scanPlanChunks(t, off, data, 0)
							got, _ := scanPlanChunks(t, p, data, round%7+1)
							if !reflect.DeepEqual(got, want) {
								t.Fatalf("threshold=%d got=%v want=%v", threshold, got, want)
							}
						}
					})
				}
			})
		}
	}
}

func TestOrderedCacheWarmMixedCorpus(t *testing.T) {
	p, err := CompileSet([]Rule{
		{ID: 1, Expr: `https?://[a-z0-9./_-]+`},
		{ID: 2, Expr: `[a-z_][a-z0-9_]{2,16}`},
		{ID: 3, Expr: `[0-9]{1,4}(?:-[0-9]{1,4}){2}`},
	}, Options{
		EnableDFA: true, MatchMode: FindAllNonOverlapping,
		disableExecutionShards: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	s := p.NewScanner()
	data := bytes.Repeat([]byte("visit https://example.com/path user_name 2026-10-24 "), 128)
	for warm := 0; warm <= defaultDFAPromoteAfter; warm++ {
		if err := s.ScanBytes(data, false, nil); err != nil {
			t.Fatal(err)
		}
	}
	before := s.Stats()
	if before.DFAFrozen || before.DFADeferred == 0 || before.DFAHits == 0 {
		t.Fatal("mixed-corpus fixture did not exercise promotion and reuse")
	}
	if allocs := testing.AllocsPerRun(20, func() {
		if err := s.ScanBytes(data, false, nil); err != nil {
			t.Fatal(err)
		}
	}); allocs != 0 {
		t.Fatalf("steady-state mixed corpus allocates: %f", allocs)
	}
	after := s.Stats()
	if after.DFAHits <= before.DFAHits || after.DFAMisses != before.DFAMisses ||
		after.DFABytes != before.DFABytes || after.DFAColdStates != before.DFAColdStates {
		t.Fatal("warm corpus did not reach a stable, actively used cache")
	}
}

func FuzzOrderedCachePolicyDifferential(f *testing.F) {
	f.Add([]byte{0, 1, 2}, []byte("abbbc aaaa longkeyword00"), uint8(0), uint8(3))
	f.Add([]byte{3, 4, 5}, []byte{0, 255, 'a', 'b', 'c'}, uint8(4), uint8(0))
	f.Fuzz(func(t *testing.T, choices, data []byte, policy, width uint8) {
		if len(choices) < 3 || len(data) > 1024 {
			return
		}
		catalog := []string{`ab+?c|a+`, `(ab|a)*?`, `.*longkeyword00`, `[01]*1[01]{8}z`,
			`a.*z|a`, `\xFF(?:ab|a)+c`, `(?:ab|bc){1,4}`, `[0-9][A-Z]+`, `a?b?`}
		rules := make([]Rule, 3)
		for i := range rules {
			rules[i] = Rule{ID: uint32(3 - i), Expr: catalog[int(choices[i])%len(catalog)], Priority: int(choices[i] % 3)}
		}
		thresholds := []uint32{0, 1, 2, 7, math.MaxUint32}
		for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			off, err := CompileSet(rules, Options{DisablePrefilter: true, MatchMode: mode})
			if err != nil {
				t.Fatal(err)
			}
			want, _ := scanPlanChunks(t, off, data, 0)
			p, err := CompileSet(rules, Options{
				EnableDFA: true, EnableWM: true, DFAPromoteAfter: thresholds[int(policy)%len(thresholds)],
				DisablePrefilter: policy&8 != 0, MatchMode: mode,
				Limits: Limits{MaxDFAStates: 1 + int(width)%64, MaxDFABytes: 4096 << (policy % 5)},
			})
			if err != nil {
				t.Fatal(err)
			}
			got, s := scanGateChunks(t, p, data, int(width%17)-1)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("policy=%d rules=%v data=%x got=%v want=%v", policy, rules, data, got, want)
			}
			if stats := s.Stats(); stats.DFABytes > p.options.Limits.MaxDFABytes ||
				stats.DFAStates+stats.DFAColdStates > p.options.Limits.MaxDFAStates {
				t.Fatal("cache policy exceeded its shared budgets")
			}
		}
	})
}

func BenchmarkOrderedCachePolicy(b *testing.B) {
	for _, lowReuse := range []bool{false, true} {
		for _, threshold := range []uint32{1, 3} {
			b.Run(fmt.Sprintf("low-reuse=%t/threshold=%d", lowReuse, threshold), func(b *testing.B) {
				expr, data := `ab+c`, bytes.Repeat([]byte("abbbcX"), 128)
				if lowReuse {
					expr, data = `[01]*1[01]{18}z`, lowReusePolicyInput()
				}
				p, err := CompileSet([]Rule{{Expr: expr}}, Options{
					EnableDFA: true, DisablePrefilter: true, DFAPromoteAfter: threshold,
					MatchMode: FindAllNonOverlapping,
				})
				if err != nil {
					b.Fatal(err)
				}
				s := p.NewScanner()
				if !lowReuse {
					for warm := 0; warm < 4; warm++ {
						if err := s.ScanBytes(data, false, nil); err != nil {
							b.Fatal(err)
						}
					}
				}
				b.SetBytes(int64(len(data)))
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if lowReuse {
						s = p.NewScanner()
					}
					if err := s.ScanBytes(data, lowReuse, nil); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
