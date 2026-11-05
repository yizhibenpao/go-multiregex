package acregexp

import (
	"bytes"
	"fmt"
	"os"
	"reflect"
	"testing"
	"testing/iotest"
)

func scaleMatrixRules(count int) []Rule {
	rules := make([]Rule, count)
	for i := range rules {
		rules[i] = Rule{ID: uint32(i + 1), Priority: -i,
			Expr: fmt.Sprintf(`q[ab]{0,2}longneedle%05dZ`, i)}
	}
	return rules
}

// Each 32-byte cell has at most one match. Its distinct numeric literal makes
// the expected ID and span independent of either regex execution path.
// "atoms" has the required literal but not the regex prefix; it must not match.
func scaleMatrixInput(count, cells int, density string) ([]byte, []Match) {
	data := bytes.Repeat([]byte("q"), 32*cells)
	var want []Match
	for i := 0; i < cells; i++ {
		positive := density == "dense" || density == "low" && i%64 == 0
		if !positive && density != "atoms" {
			continue
		}
		rule := i * 7919 % count
		text := fmt.Sprintf("qalongneedle%05dZ", rule)
		if !positive {
			text = "x" + text[1:]
		}
		copy(data[i*32:], text)
		if positive {
			want = append(want, Match{RuleID: uint32(rule + 1),
				Start: int64(i * 32), End: int64(i*32 + len(text))})
		}
	}
	return data, want
}

func ruleScaleCounts() []int {
	counts := []int{1, 10, 100, 1000, 10000}
	if os.Getenv("ACREGEXP_RELEASE_SCALE") == "1" {
		counts = append(counts, 20000)
	}
	return counts
}

func TestRuleScaleDensityMatrix(t *testing.T) {
	for _, count := range ruleScaleCounts() {
		t.Run(fmt.Sprintf("rules=%d", count), func(t *testing.T) {
			rules := scaleMatrixRules(count)
			for _, configuration := range []struct {
				name string
				off  bool
				dfa  bool
			}{
				{"full-nfa", true, false},
				{"auto-nfa", false, false},
				{"full-dfa", true, true},
				{"auto-dfa", false, true},
			} {
				t.Run(configuration.name, func(t *testing.T) {
					p, err := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping,
						EnableWM: true, EnableDFA: configuration.dfa,
						DisablePrefilter: configuration.off})
					if err != nil {
						t.Fatal(err)
					}
					if !configuration.off {
						expected := LiteralBackendAC
						if count == 1 {
							expected = LiteralBackendBMH
						} else if count == 10 {
							expected = LiteralBackendWuManber
						}
						if p.ordered == nil || p.ordered.prefix == nil || p.ordered.prefix.backend != expected {
							t.Fatalf("matrix did not exercise automatic %s selection", expected)
						}
						for _, a := range p.Explain() {
							if !a.WindowActive {
								t.Fatal("matrix rule lost its proved finite window")
							}
						}
					}
					for _, density := range []string{"none", "low", "dense", "atoms"} {
						// Correctness uses eight cells. The benchmark separately
						// uses 128, so its low-density rate is exactly 1/64.
						data, want := scaleMatrixInput(count, 8, density)
						for _, width := range []int{0, 7, 65} {
							got, scanner := scanGateChunks(t, p, data, width)
							if !reflect.DeepEqual(got, want) {
								t.Fatalf("density=%s width=%d got=%v want=%v", density, width, got, want)
							}
							stats := scanner.Stats()
							if stats.PrefilterBytes > defaultMaxPrefixBytes ||
								stats.DFABytes > defaultMaxDFABytes ||
								stats.DFAStates+stats.DFAColdStates > defaultMaxDFAStates {
								t.Fatal("matrix exceeded optimizer resource limits")
							}
						}
						if count <= 100 {
							var got []Match
							err := p.NewScanner().ScanReader(iotest.OneByteReader(bytes.NewReader(data)),
								func(m Match) bool { got = append(got, m); return true })
							if err != nil || !reflect.DeepEqual(got, want) {
								t.Fatalf("reader density=%s got=%v want=%v err=%v", density, got, want, err)
							}
						}
					}
				})
			}
		})
	}
}

func BenchmarkRuleScaleDensityMatrix(b *testing.B) {
	for _, count := range []int{1, 10, 100, 1000, 10000} {
		b.Run(fmt.Sprintf("rules=%d", count), func(b *testing.B) {
			rules := scaleMatrixRules(count)
			for _, configuration := range []struct {
				name string
				off  bool
				dfa  bool
			}{
				{"full-nfa", true, false},
				{"auto-nfa", false, false},
				{"full-dfa", true, true},
				{"auto-dfa", false, true},
			} {
				b.Run(configuration.name, func(b *testing.B) {
					p, err := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping,
						EnableWM: true, EnableDFA: configuration.dfa,
						DisablePrefilter: configuration.off})
					if err != nil {
						b.Fatal(err)
					}
					for _, density := range []string{"none", "low", "dense", "atoms"} {
						b.Run(density, func(b *testing.B) {
							data, want := scaleMatrixInput(count, 128, density)
							s := p.NewScanner()
							matches := 0
							emit := func(Match) bool { matches++; return true }
							for warm := 0; warm < 4; warm++ {
								matches = 0
								if err := s.ScanBytes(data, false, emit); err != nil || matches != len(want) {
									b.Fatalf("warm matches=%d want=%d err=%v", matches, len(want), err)
								}
							}
							before := s.Stats()
							b.SetBytes(int64(len(data)))
							b.ReportAllocs()
							b.ResetTimer()
							for i := 0; i < b.N; i++ {
								matches = 0
								if err := s.ScanBytes(data, false, emit); err != nil || matches != len(want) {
									b.Fatalf("matches=%d want=%d err=%v", matches, len(want), err)
								}
							}
							b.StopTimer()
							after := s.Stats()
							if after.ScanSteps-before.ScanSteps != uint64(len(data))*uint64(b.N) {
								b.Fatal("benchmark did not consume the measured stream")
							}
							b.ReportMetric(float64(after.NFAStateVisits-before.NFAStateVisits)/float64(b.N), "nfa-visits/op")
							b.ReportMetric(float64(after.PrefilterCandidates-before.PrefilterCandidates)/float64(b.N), "candidates/op")
							b.ReportMetric(float64(after.DFAHits-before.DFAHits)/float64(b.N), "cache-hits/op")
							b.ReportMetric(float64(after.DFAMisses-before.DFAMisses)/float64(b.N), "cache-misses/op")
							b.ReportMetric(float64(after.DFABytes), "cache-bytes")
							b.ReportMetric(float64(after.PrefilterBytes), "prefilter-bytes")
						})
					}
				})
			}
		})
	}
}
