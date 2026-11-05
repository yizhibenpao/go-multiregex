package acregexp

import (
	"bytes"
	"fmt"
	"reflect"
	"testing"
)

func prefixBytesWithoutRootOrder(index *prefixIndex) int64 {
	bytes := index.bytes
	if index.rootRanks != nil {
		bytes -= 64 + int64(len(index.rootRanks))*8 + int64(len(index.unfiltered))*8
	}
	return bytes
}

func rootOrderRules(count int, mode int, partial bool) []Rule {
	rules := make([]Rule, count)
	for i := range rules {
		expr := fmt.Sprintf(`q[ab]{0,2}longneedle%05dZ`, i)
		if partial {
			switch {
			case i%17 == 0:
				expr = `x*?`
			case i%13 == 0:
				expr = `x+`
			case i%11 == 0:
				expr = `.*tailword`
			}
		}
		if mode == 1 || mode == 2 && i%2 == 0 {
			expr = `(*UTF8)` + expr
		}
		rules[i] = Rule{ID: uint32(count - i), Priority: i*17%11 - 5, Expr: expr}
	}
	return rules
}

func TestPrefixRootOrderAndCounters(t *testing.T) {
	for _, count := range []int{70, 130} {
		for mode := 0; mode < 3; mode++ {
			for _, partial := range []bool{false, true} {
				p, err := CompileSet(rootOrderRules(count, mode, partial), Options{})
				if err != nil {
					t.Fatal(err)
				}
				if p.ordered.prefix == nil {
					t.Fatal("fixture lost positional filtering")
				}
				for _, selection := range []int{0, 7, 1} {
					for _, fallback := range []bool{false, true} {
						for _, final := range []bool{false, true} {
							m := newOrderedMachine(p.ordered, p.options)
							m.pos, m.mixedInput.value = 31, 'é'
							m.prefix.allowAll = fallback
							m.prefix.filtered = !fallback && selection != 1
							selected := make([]bool, count)
							for rule, length := range m.prefix.index.lengths {
								if length != 0 && selection != 0 && rule%selection == 0 {
									selected[rule] = true
									m.prefix.mark(rule, m.pos, m.pos)
								}
							}
							if m.gate != nil {
								m.gate.scan([]byte("absent"), final)
								if m.gate.final && m.gate.rejected != 0 {
									m.compactGateRoots()
								}
							}
							boundaries := []bool{true}
							if mode == 2 {
								boundaries = append(boundaries, false)
							}
							for _, boundary := range boundaries {
								for _, next := range []rune{'q', 'x', 'é', -1} {
									for _, stop := range []int{0, 1, 3, count} {
										var want []orderedThread
										var prefixSkipped, firstSkipped, gateSkipped uint64
										for rank, state := range m.program.starts {
											rule := m.program.startRules[rank]
											if !boundary && m.program.stateUTF8[state] {
												continue
											}
											if m.gate.rejects(rule) {
												gateSkipped++
												continue
											}
											if !fallback && m.prefix.index.lengths[rule] != 0 && !selected[rule] {
												prefixSkipped++
												continue
											}
											if first := m.program.first; first != nil && first.rules[rule] != nil {
												value := next
												if m.program.mixed && m.program.ruleUTF8[rule] {
													value = m.mixedInput.value
												}
												if next < 0 || !first.rules[rule].allows(value) {
													firstSkipped++
													continue
												}
											}
											want = append(want, orderedThread{state: state, start: m.pos, source: 9})
											if stop != 0 && len(want) == stop {
												break
											}
										}
										m.prefixSkipped, m.firstSkipped = 0, 0
										if m.gate != nil {
											m.gate.skipped = 0
										}
										var got []orderedThread
										m.seedRoots(func(seed orderedThread) bool {
											got = append(got, seed)
											return stop == 0 || len(got) != stop
										}, boundary, 9, next, next >= 0)
										var actualGate uint64
										if m.gate != nil {
											actualGate = m.gate.skipped
										}
										if !reflect.DeepEqual(got, want) || m.prefixSkipped != prefixSkipped ||
											m.firstSkipped != firstSkipped || actualGate != gateSkipped {
											t.Fatalf("count=%d mode=%d partial=%t selection=%d fallback=%t final=%t boundary=%t next=%d stop=%d: order/counters changed",
												count, mode, partial, selection, fallback, final, boundary, next, stop)
										}
									}
								}
							}
							if allocs := testing.AllocsPerRun(10, func() {
								m.seedRoots(func(orderedThread) bool { return true }, true, 9, 'q', true)
							}); allocs != 0 {
								t.Fatalf("root iteration allocates: %f", allocs)
							}
						}
					}
				}
			}
		}
	}
}

func TestPrefixRootOrderScanDifferential(t *testing.T) {
	for mode := 0; mode < 3; mode++ {
		for _, partial := range []bool{false, true} {
			rules := rootOrderRules(70, mode, partial)
			data := bytes.Repeat([]byte("qqqX qalongneedle00069Z qblongneedle00007Z éx tailword "), 2)
			for _, matchMode := range []MatchMode{FindAny, FindAllNonOverlapping} {
				off, err := CompileSet(rules, Options{DisablePrefilter: true, MatchMode: matchMode})
				if err != nil {
					t.Fatal(err)
				}
				want, _ := scanPlanChunks(t, off, data, 0)
				for _, dfa := range []bool{false, true} {
					on, err := CompileSet(rules, Options{EnableDFA: dfa, EnableWM: true, MatchMode: matchMode})
					if err != nil {
						t.Fatal(err)
					}
					for _, width := range []int{-1, 0, 1, 7, 63, 64, 65} {
						got, _ := scanGateChunks(t, on, data, width)
						if !reflect.DeepEqual(got, want) {
							t.Fatalf("mode=%d partial=%t matchMode=%d dfa=%t width=%d got=%v want=%v",
								mode, partial, matchMode, dfa, width, got, want)
						}
					}
				}
			}
		}
	}
}

func TestPrefixRootOrderBudgetAndPreparedMask(t *testing.T) {
	for mode := 0; mode < 3; mode++ {
		for _, partial := range []bool{false, true} {
			p, err := CompileSet(rootOrderRules(70, mode, partial), Options{})
			if err != nil {
				t.Fatal(err)
			}
			index := p.ordered.prefix
			if (index.rootRanks != nil) != (mode != 2) {
				t.Fatal("homogeneous/mixed root-order eligibility changed")
			}
			m := newOrderedMachine(p.ordered, p.options)
			m.buffer = []byte("qalongneedle00069Z qblongneedle00007Z é x tailword ")
			for m.pos = 0; m.pos <= uint64(len(m.buffer)); m.pos++ {
				m.prefix.prepare(m, true)
				want := false
				for rule, length := range index.lengths {
					want = want || length != 0 && !m.prefix.allows(rule, m.pos)
				}
				if m.prefix.filtered != want {
					t.Fatal("word-level completeness changed cache eligibility")
				}
			}
		}
	}
	p, err := CompileSet(rootOrderRules(70, 0, false), Options{})
	if err != nil {
		t.Fatal(err)
	}
	cost := int64(64 + 70*8 + p.ordered.prefix.words*8)
	base := p.ordered.prefix.bytes - cost
	for _, budget := range []int64{base, base + cost - 1, base + cost} {
		bounded, err := CompileSet(rootOrderRules(70, 0, false), Options{Limits: Limits{MaxACBytes: budget}})
		if err != nil {
			t.Fatal(err)
		}
		index := bounded.ordered.prefix
		if index == nil || (index.rootRanks != nil) != (budget == base+cost) ||
			index.bytes > budget {
			t.Fatalf("root-order allocation ignored remaining AC budget: budget=%d", budget)
		}
		data := []byte("qalongneedle00069Z")
		want, _ := scanGateChunks(t, p, data, 0)
		got, _ := scanGateChunks(t, bounded, data, 1)
		if !reflect.DeepEqual(got, want) {
			t.Fatal("root-order budget fallback changed matches")
		}
	}
}

func FuzzPrefixRootOrderDifferential(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3}, []byte("qalongneedle END"), uint8(0), uint8(7))
	f.Add([]byte{3, 2, 1, 0}, []byte{255, 0, 'q'}, uint8(7), uint8(64))
	f.Add([]byte{0, 1, 2, 4}, []byte("é qalongneedle END"), uint8(3), uint8(1))
	f.Fuzz(func(t *testing.T, choices, data []byte, policy, width uint8) {
		if len(choices) < 4 || len(data) > 128 {
			return
		}
		count := 3
		if policy&1 != 0 {
			count = 70
		}
		catalog := []string{`q[ab]{0,2}longneedle`, `q[ab]{0,2}longsouth`,
			`x+`, `x*?`, `q[ab]{0,2}longneedle.*?END`,
			`aa[0-9]{0,2}longnorth|bb[0-9]{0,2}longsouth`, `q[ab]{0,2}\Klongneedle`}
		rules := make([]Rule, count)
		for i := range rules {
			expr := catalog[int(choices[i%len(choices)])%len(catalog)]
			if policy&2 != 0 && (policy&4 == 0 || i%2 == 0) {
				expr = `(*UTF8)` + expr
			}
			rules[i] = Rule{ID: uint32(count - i), Priority: int(int8(choices[(i+1)%len(choices)])) % 3, Expr: expr}
		}
		if policy&2 != 0 {
			var valid []rune
			alphabet := []rune("qxab é界012! \n")
			for _, value := range data {
				valid = append(valid, alphabet[int(value)%len(alphabet)])
			}
			data = []byte(string(valid))
		}
		payload := append(append([]byte(nil), data...), []byte(" qqqlongneedlX qalongneedle qblongsouth END ")...)
		for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			off, err := CompileSet(rules, Options{DisablePrefilter: true, MatchMode: mode})
			if err != nil {
				t.Fatal(err)
			}
			want, _ := scanPlanChunks(t, off, payload, 0)
			on, err := CompileSet(rules, Options{EnableDFA: policy&8 != 0, EnableWM: true, MatchMode: mode,
				Limits: Limits{MaxACBytes: 4096 << (policy % 6)}})
			if err != nil {
				t.Fatal(err)
			}
			got, s := scanGateChunks(t, on, payload, int(width%67)-1)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("policy=%d width=%d rules=%v got=%v want=%v", policy, width, rules, got, want)
			}
			stats := s.Stats()
			if stats.PrefilterBytes+stats.GateBytes+stats.FirstSetBytes+estimateACBytes(on.db.ac) > on.options.Limits.MaxACBytes {
				t.Fatal("root metadata exceeded the shared AC budget")
			}
		}
	})
}

func BenchmarkPrefixRootCandidateDensity(b *testing.B) {
	for _, count := range []int{10, 1000} {
		for _, layout := range []string{"unique", "shared", "partial"} {
			rules := rootOrderRules(count, 0, false)
			for i := range rules {
				if layout == "shared" {
					rules[i].Expr = `q[ab]{0,2}longneedle00001Z`
				} else if layout == "partial" && i%5 == 0 {
					rules[i].Expr = `x+`
				}
			}
			data := bytes.Repeat([]byte("q"), 32*128)
			for i := 0; i < 128; i++ {
				copy(data[i*32:], "qalongneedle00001Z")
			}
			winner := rules[1]
			if layout == "shared" {
				for _, rule := range rules {
					if rule.Priority < winner.Priority || rule.Priority == winner.Priority && rule.ID < winner.ID {
						winner = rule
					}
				}
			}
			for _, dfa := range []bool{false, true} {
				for _, indexed := range []bool{false, true} {
					name := fmt.Sprintf("rules=%d/%s/dfa=%t/index=%t", count, layout, dfa, indexed)
					b.Run(name, func(b *testing.B) {
						p, err := CompileSet(rules, Options{EnableWM: true, EnableDFA: dfa, MatchMode: FindAllNonOverlapping})
						if err != nil {
							b.Fatal(err)
						}
						if p.ordered.prefix.rootRanks == nil {
							b.Fatal("fixture did not enable ranked root metadata")
						}
						if !indexed {
							// Same binary, matching, filtering and cache policies;
							// construct the scanner with original bitmap order.
							p.ordered.prefix.rootRanks, p.ordered.prefix.unfiltered = nil, nil
						}
						s := p.NewScanner()
						matches := 0
						emit := func(m Match) bool {
							if m.RuleID != winner.ID || m.End-m.Start != 18 {
								b.Fatalf("wrong match: %v", m)
							}
							matches++
							return true
						}
						for i := 0; i < 4; i++ {
							matches = 0
							if err := s.ScanBytes(data, false, emit); err != nil || matches != 128 {
								b.Fatalf("warm matches=%d err=%v", matches, err)
							}
						}
						before := s.Stats()
						b.SetBytes(int64(len(data)))
						b.ReportAllocs()
						b.ResetTimer()
						for i := 0; i < b.N; i++ {
							matches = 0
							if err := s.ScanBytes(data, false, emit); err != nil || matches != 128 {
								b.Fatalf("matches=%d err=%v", matches, err)
							}
						}
						b.StopTimer()
						after := s.Stats()
						if after.ScanSteps-before.ScanSteps != uint64(len(data))*uint64(b.N) {
							b.Fatal("benchmark did not consume the measured stream")
						}
						b.ReportMetric(float64(after.NFAStateVisits-before.NFAStateVisits)/float64(b.N), "nfa-visits/op")
						b.ReportMetric(float64(after.PrefilterSkipped-before.PrefilterSkipped)/float64(b.N), "excluded-roots/op")
						b.ReportMetric(float64(after.DFABytes), "cache-bytes")
						b.ReportMetric(float64(after.PrefilterBytes), "prefilter-bytes")
					})
				}
			}
		}
	}
}
