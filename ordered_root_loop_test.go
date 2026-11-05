package acregexp

import (
	"bytes"
	"fmt"
	"reflect"
	"testing"
)

func TestOrderedRootLoopDoesNotRewriteThreads(t *testing.T) {
	p, err := CompileSet(scaleMatrixRules(130), Options{EnableDFA: true, DisablePrefilter: true})
	if err != nil {
		t.Fatal(err)
	}
	s := p.NewScanner()
	if err := s.ScanBytes(bytes.Repeat([]byte("q"), 128), false, nil); err != nil {
		t.Fatal(err)
	}
	m := s.ordered
	transition := m.cache.current.transitions['q']
	if transition == nil || transition.target != m.cache.current || transition.pattern >= 0 ||
		transition.before || len(m.raw) != 130 {
		t.Fatal("fixture lost the root-only self-loop")
	}
	for _, source := range transition.sources {
		if int(source) != len(m.raw) {
			t.Fatal("fixture includes a surviving old source")
		}
	}
	raw, next := m.raw, m.next[:len(m.raw)]
	beforeRaw := append([]orderedThread(nil), raw...)
	beforeNext := append([]orderedThread(nil), next...)
	m.buffer = append(m.buffer, 'q')
	pos, hits, visits := m.pos, m.cache.hits, m.stateVisits
	if err := m.run(false, FindAny, nil); err != nil {
		t.Fatal(err)
	}
	if m.pos != pos+1 || m.cache.hits != hits+1 || m.stateVisits != visits {
		t.Fatal("cached self-loop changed consumption or performed NFA work")
	}
	if &m.raw[0] != &raw[0] || !reflect.DeepEqual(raw, beforeRaw) || !reflect.DeepEqual(next, beforeNext) {
		t.Fatal("cached root-only self-loop rewrote the full thread buffers")
	}
}

func TestOrderedRootLoopCertificate(t *testing.T) {
	for _, kind := range []string{"roots", "old-source", "other-state", "before", "pending", "empty"} {
		m := newOrderedMachine(&orderedProgram{states: make([]nfaState, 4), ids: []uint32{1}},
			Options{EnableDFA: true, DFAPromoteAfter: 1})
		m.raw = append(m.raw, orderedThread{state: 1}, orderedThread{state: 2})
		c := m.cache
		source := c.intern(m.raw, false)
		c.current = source
		next := []orderedThread{{state: 1, source: 2}, {state: 2, source: 2}}
		switch kind {
		case "old-source":
			next[0].source = 0
		case "other-state":
			next[0].state = 3
		case "pending":
			m.haveMatch, m.updated, m.matchPattern = true, true, 0
		case "empty":
			next = nil
		}
		c.record(m, 'q', next, kind == "before")
		if transition := source.transitions['q']; transition == nil || transition.rootLoop != (kind == "roots") {
			t.Fatalf("invalid root-loop certificate for %s", kind)
		}
	}
	// The new flag fits the existing transition allowance; the scalar cache
	// header still fits its conservative bootstrap allowance on 32/64-bit Go.
	if reflect.TypeOf(orderedTransition{}).Size() > 96 || reflect.TypeOf(orderedCache{}).Size() > 512 {
		t.Fatal("root-loop metadata exceeded the existing fixed allowances")
	}
}

func TestOrderedRootLoopMaterializationAndTransfer(t *testing.T) {
	for _, count := range []int{1, 10, 130} {
		for _, origin := range []uint64{1000, 1<<40 + 17} {
			p, err := CompileSet(scaleMatrixRules(count), Options{EnableDFA: true, DisablePrefilter: true})
			if err != nil {
				t.Fatal(err)
			}
			s := p.NewScanner()
			if err := s.ScanBytes(bytes.Repeat([]byte("q"), 128), false, nil); err != nil {
				t.Fatal(err)
			}
			m, c := s.ordered, s.ordered.cache
			loop := c.current.transitions['q']
			if loop == nil || !loop.rootLoop {
				t.Fatal("fixture did not certify the self-loop")
			}
			m.pos = origin
			retained, states, cold := c.bytes, len(c.states), len(c.cold)
			if allocs := testing.AllocsPerRun(20, func() {
				m.applyCached(loop, 'q')
			}); allocs != 0 {
				t.Fatal("deferred root self-loop allocates")
			}
			start := m.pos - 1
			if !c.rootsDeferred || c.rootStart != start || m.haveMatch ||
				c.bytes != retained || len(c.states) != states || len(c.cold) != cold {
				t.Fatal("deferred roots changed acceptance or cache resources")
			}
			m.materializeCachedRoots()
			for i, thread := range m.raw {
				if thread != (orderedThread{state: loop.target.raw[i], start: start}) {
					t.Fatal("materialization changed state order, start or auxiliary tags")
				}
			}
			if c.rootsDeferred {
				t.Fatal("materialization did not clear deferred state")
			}
			m.applyCached(loop, 'q')
			oldStart, pos := m.pos-1, m.pos
			target := &orderedCacheState{raw: []int{m.raw[0].state, m.raw[count-1].state}}
			transfer := &orderedTransition{target: target, sources: []uint32{0, uint32(count)},
				pattern: 0, matchSource: uint32(count - 1), before: true}
			m.applyCached(transfer, 'a')
			if c.rootsDeferred || m.raw[0].start != oldStart || m.raw[1].start != pos ||
				m.candidate.Start != int64(oldStart) || m.candidate.End != int64(pos) ||
				!m.haveMatch || m.pos != pos || m.cache.current != target {
				t.Fatal("ordinary register transfer used stale deferred tags")
			}
		}
	}
}

func TestOrderedRootLoopFallbackAndFreeze(t *testing.T) {
	rules := scaleMatrixRules(70)
	warm := bytes.Repeat([]byte("q"), 128)
	for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
		off, err := CompileSet(rules, Options{DisablePrefilter: true, MatchMode: mode})
		if err != nil {
			t.Fatal(err)
		}
		for _, fallback := range []string{"miss", "byte-budget", "state-budget", "low-reuse", "empty-chunk"} {
			on, err := CompileSet(rules, Options{DisablePrefilter: true, EnableDFA: true, MatchMode: mode})
			if err != nil {
				t.Fatal(err)
			}
			s := on.NewScanner()
			if err := s.ScanBytes(warm, false, nil); err != nil {
				t.Fatal(err)
			}
			m, c := s.ordered, s.ordered.cache
			if !c.rootsDeferred {
				t.Fatal("fixture did not leave deferred roots at the chunk edge")
			}
			tail := []byte("alongneedle00000Z")
			switch fallback {
			case "byte-budget":
				c.config.maxBytes = c.bytes
			case "state-budget":
				c.config.maxStates = len(c.states) + len(c.cold)
			case "low-reuse":
				c.sample, c.reused = 1023, 0
				tail = append([]byte("q"), tail...)
			case "empty-chunk":
				pos := m.pos
				if err := s.ScanBytes(nil, false, nil); err != nil || m.pos != pos || c.rootsDeferred {
					t.Fatal("empty feed failed to materialize without consuming input")
				}
			}
			var got []Match
			if err := s.ScanBytes(tail, true, func(match Match) bool {
				got = append(got, match)
				return true
			}); err != nil {
				t.Fatal(err)
			}
			want, _ := scanPlanChunks(t, off, append(append([]byte(nil), warm...), tail...), 0)
			if !reflect.DeepEqual(got, want) || c.rootsDeferred {
				t.Fatalf("mode=%d fallback=%s got=%v want=%v", mode, fallback, got, want)
			}
			if fallback == "byte-budget" || fallback == "state-budget" || fallback == "low-reuse" {
				if !c.frozen || c.freezeReason == "" {
					t.Fatal("resource/reuse fixture did not freeze the cache")
				}
			}
			s.Reset()
			if s.ordered.cache.rootsDeferred || s.Stats().DFAHits != 0 {
				t.Fatal("Reset retained deferred tags or counters")
			}
		}
	}
}

func TestOrderedRootLoopFinalGate(t *testing.T) {
	rules := []Rule{{ID: 1, Expr: `q[ab]+longneedle`}, {ID: 2, Expr: `q[ab]+otherneedle`}}
	for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
		on, err := CompileSet(rules, Options{EnableDFA: true, MatchMode: mode})
		if err != nil {
			t.Fatal(err)
		}
		off, err := CompileSet(rules, Options{DisablePrefilter: true, MatchMode: mode})
		if err != nil {
			t.Fatal(err)
		}
		s := on.NewScanner()
		warm := bytes.Repeat([]byte("q"), 128)
		if err := s.ScanBytes(warm, false, nil); err != nil {
			t.Fatal(err)
		}
		if !s.ordered.cache.rootsDeferred || !s.Stats().GateActive {
			t.Fatal("fixture did not combine deferred roots and a final gate")
		}
		tail := []byte("aotherneedle")
		var got []Match
		if err := s.ScanBytes(tail, true, func(match Match) bool {
			got = append(got, match)
			return true
		}); err != nil {
			t.Fatal(err)
		}
		want, _ := scanPlanChunks(t, off, append(append([]byte(nil), warm...), tail...), 0)
		if !reflect.DeepEqual(got, want) || s.Stats().GateRejected != 1 || s.ordered.cache.rootsDeferred {
			t.Fatalf("final gate changed materialized matches: got=%v want=%v stats=%+v", got, want, s.Stats())
		}
	}
}

func FuzzOrderedRootLoopDifferential(f *testing.F) {
	f.Add([]byte("qqqal"), uint8(0), uint8(0))
	f.Add([]byte{0, 255, 'q', 'a'}, uint8(65), uint8(7))
	f.Add([]byte("éqalongneedle"), uint8(198), uint8(1))
	f.Fuzz(func(t *testing.T, data []byte, policy, width uint8) {
		if len(data) > 128 {
			return
		}
		count := []int{1, 3, 10, 70}[policy&3]
		rules := make([]Rule, count)
		for i := range rules {
			expr := fmt.Sprintf(`q[ab]{0,2}longneedle%02dZ`, i)
			if policy&8 != 0 {
				expr = "(?m:^" + expr + ")"
			}
			if policy&16 != 0 {
				expr += `\K`
			}
			if policy&32 != 0 && i == 0 {
				expr = `q*?`
			}
			if policy&4 != 0 {
				expr = `(*UTF8)` + expr
			}
			rules[i] = Rule{ID: uint32(count - i), Priority: i*7%3 - 1, Expr: expr}
		}
		if policy&4 != 0 {
			alphabet := []rune("qaéb 界0!")
			var valid []rune
			for _, value := range data {
				valid = append(valid, alphabet[int(value)%len(alphabet)])
			}
			data = []byte(string(valid))
		}
		payload := append(bytes.Repeat([]byte("q"), 128), data...)
		payload = append(payload, []byte(" qalongneedle00Z ")...)
		payload = append(payload, bytes.Repeat([]byte("q"), 128)...)
		payload = append(payload, []byte(" qblongneedle01Z ")...)
		mode := FindAny
		if policy&64 != 0 {
			mode = FindAllNonOverlapping
		}
		off, err := CompileSet(rules, Options{DisablePrefilter: true, MatchMode: mode})
		if err != nil {
			t.Fatal(err)
		}
		want, _ := scanPlanChunks(t, off, payload, 0)
		options := Options{EnableDFA: true, EnableWM: true, DisablePrefilter: policy&128 == 0,
			MatchMode: mode, DFAPromoteAfter: uint32(1 + policy%7),
			Limits: Limits{MaxDFABytes: 8192 << (policy & 3), MaxDFAStates: 128}}
		on, err := CompileSet(rules, options)
		if err != nil {
			t.Fatal(err)
		}
		got, scanner := scanGateChunks(t, on, payload, int(width%34)-1)
		stats := scanner.Stats()
		if !reflect.DeepEqual(got, want) || stats.DFABytes > options.Limits.MaxDFABytes ||
			stats.DFAStates+stats.DFAColdStates > options.Limits.MaxDFAStates {
			t.Fatalf("policy=%d width=%d got=%v want=%v stats=%+v", policy, width, got, want, stats)
		}
	})
}

func BenchmarkOrderedRootLoopMaterialization(b *testing.B) {
	for _, count := range []int{1, 100, 1000} {
		for _, density := range []string{"none", "dense"} {
			for _, deferred := range []bool{false, true} {
				name := fmt.Sprintf("rules=%d/%s/deferred=%t", count, density, deferred)
				b.Run(name, func(b *testing.B) {
					p, err := CompileSet(scaleMatrixRules(count), Options{
						EnableDFA: true, DisablePrefilter: true, MatchMode: FindAllNonOverlapping})
					if err != nil {
						b.Fatal(err)
					}
					data, want := scaleMatrixInput(count, 128, density)
					s := p.NewScanner()
					matches := 0
					blockBase := int64(0)
					emit := func(match Match) bool {
						if matches >= len(want) || match.RuleID != want[matches].RuleID ||
							match.Start != blockBase+want[matches].Start || match.End != blockBase+want[matches].End {
							b.Fatalf("wrong match: block=%d match=%v", blockBase, match)
						}
						matches++
						return true
					}
					for warm := 0; warm < 4; warm++ {
						matches = 0
						blockBase = int64(warm * len(data))
						if err := s.ScanBytes(data, false, emit); err != nil || matches != len(want) {
							b.Fatalf("warm matches=%d want=%d err=%v", matches, len(want), err)
						}
					}
					certificates := 0
					for _, state := range s.ordered.cache.states {
						for _, transition := range state.transitions {
							if transition != nil && transition.rootLoop {
								certificates++
								if !deferred {
									transition.rootLoop = false
								}
							}
						}
					}
					if certificates == 0 {
						b.Fatal("fixture did not build a certified root self-loop")
					}
					before := s.Stats()
					b.SetBytes(int64(len(data)))
					b.ReportAllocs()
					b.ResetTimer()
					for i := 0; i < b.N; i++ {
						matches = 0
						blockBase = int64((4 + i) * len(data))
						if err := s.ScanBytes(data, false, emit); err != nil || matches != len(want) {
							b.Fatalf("matches=%d want=%d err=%v", matches, len(want), err)
						}
					}
					b.StopTimer()
					after := s.Stats()
					if after.ScanSteps-before.ScanSteps != uint64(len(data))*uint64(b.N) ||
						after.DFAMisses != before.DFAMisses || after.DFABytes != before.DFABytes {
						b.Fatal("benchmark did not consume input with the stable measured cache")
					}
					b.ReportMetric(float64(after.DFAHits-before.DFAHits)/float64(b.N), "cache-hits/op")
					b.ReportMetric(float64(after.NFAStateVisits-before.NFAStateVisits)/float64(b.N), "nfa-visits/op")
					b.ReportMetric(float64(after.DFABytes), "cache-bytes")
				})
			}
		}
	}
}
