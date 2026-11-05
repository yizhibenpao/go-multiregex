package acregexp

import (
	"bytes"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestSingleLongLiteralUsesTwoWay(t *testing.T) {
	p, err := CompileSet([]Rule{{ID: 1, Expr: strings.Repeat("ab", 32) + `[0-9]+`}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	stats := p.NewScanner().Stats()
	if stats.PrefilterBackend.String() != "two-way" {
		t.Fatalf("planned long-literal backend is missing: got %s", stats.PrefilterBackend)
	}
}

func TestTwoWayMaximalSuffixAndPeriod(t *testing.T) {
	for size := 1; size <= 10; size++ {
		for bits := 0; bits < 1<<uint(size); bits++ {
			literal := make([]byte, size)
			for i := range literal {
				literal[i] = byte(bits>>uint(i)&1) * 255
			}
			for _, reverse := range []bool{false, true} {
				want := 0
				for candidate := 1; candidate < size; candidate++ {
					greater := size-candidate > size-want
					for i := 0; i < min(size-candidate, size-want); i++ {
						if literal[candidate+i] != literal[want+i] {
							greater = (literal[candidate+i] > literal[want+i]) != reverse
							break
						}
					}
					if greater {
						want = candidate
					}
				}
				wantPeriod := 1
				for ; wantPeriod < size-want; wantPeriod++ {
					if bytes.Equal(literal[want+wantPeriod:], literal[want:size-wantPeriod]) {
						break
					}
				}
				cut, period := twoWayMaximalSuffix(literal, reverse)
				if cut != want || period != wantPeriod {
					t.Fatalf("literal=%x reverse=%t got=%d/%d want=%d/%d", literal, reverse, cut, period, want, wantPeriod)
				}
			}
		}
	}
}

func TestTwoWayExhaustiveStreaming(t *testing.T) {
	for size := 1; size <= 5; size++ {
		for bits := 0; bits < 1<<uint(size); bits++ {
			literal := make([]byte, size)
			for i := range literal {
				literal[i] = 'a' + byte(bits>>uint(i)&1)
			}
			literals := []Literal{literal, literal} // Aliases share one atom.
			index := testLiteralIndex(t, literals, LiteralBackendTwoWay)
			for n := 0; n <= 8; n++ {
				for word := 0; word < 1<<uint(n); word++ {
					data := make([]byte, n)
					for i := range data {
						data[i] = 'a' + byte(word>>uint(i)&1)
					}
					want := referenceLiteralHits(literals, data)
					for _, width := range []int{0, 1, 2, 3, 7} {
						got, scanner := scanLiteralTest(t, index, data, width)
						if !reflect.DeepEqual(got, want) || scanner.fallback {
							t.Fatalf("literal=%q data=%q width=%d got=%v want=%v", literal, data, width, got, want)
						}
					}
				}
			}
		}
	}
}

func TestTwoWayLinearWorkAcrossChunks(t *testing.T) {
	for _, size := range []int{32, 128, 4096} {
		for _, literal := range [][]byte{
			bytes.Repeat([]byte("a"), size),
			append([]byte("b"), bytes.Repeat([]byte("a"), size-1)...),
			append(bytes.Repeat([]byte("a"), size-1), 'b'),
			bytes.Repeat([]byte("ab"), size/2),
		} {
			literals := []Literal{literal}
			index := testLiteralIndex(t, literals, LiteralBackendTwoWay)
			data := append(bytes.Repeat([]byte("a"), 16384), bytes.Repeat(literal, 3)...)
			want := referenceLiteralHits(literals, data)
			for _, width := range []int{0, 1, 7, 31, size - 1, size, size + 1} {
				got, scanner := scanLiteralTest(t, index, data, width)
				if !reflect.DeepEqual(got, want) || scanner.fallback ||
					scanner.checks > 4*uint64(len(data)+len(literal)) {
					t.Fatalf("literal=%x size=%d width=%d fallback=%t checks=%d n=%d got=%d want=%d",
						literal[:min(len(literal), 8)], size, width, scanner.fallback, scanner.checks, len(data), len(got), len(want))
				}
				if len(scanner.history) != size-1 {
					t.Fatal("history grew with input")
				}
			}
		}
	}
	index := testLiteralIndex(t, []Literal{[]byte("abcdefghijklmnopqrstuvwxyz012345")}, LiteralBackendTwoWay)
	data := bytes.Repeat([]byte("x"), 32768)
	hits, scanner := scanLiteralTest(t, index, data, 0)
	if len(hits) != 0 || scanner.checks*4 > uint64(len(data)) {
		t.Fatalf("last-byte skips lost their negative-input benefit: checks=%d", scanner.checks)
	}
}

func TestTwoWayMemoryNilStopResetAndAccounting(t *testing.T) {
	index := testLiteralIndex(t, []Literal{[]byte("aba")}, LiteralBackendTwoWay)
	scanner := newLiteralSearcher(index)
	scanner.Scan([]byte("a"), nil)
	var ends []int
	emit := func(_ uint32, end int) bool { ends = append(ends, end); return true }
	scanner.Scan([]byte("ba"), emit)
	scanner.Scan([]byte("ba"), nil)
	scanner.Scan(nil, emit)
	scanner.Scan([]byte("ba"), emit)
	if !reflect.DeepEqual(ends, []int{2, 2}) || scanner.memory == 0 {
		t.Fatalf("nil/empty calls lost cross-chunk periodic memory: ends=%v memory=%d", ends, scanner.memory)
	}
	hits := 0
	scanner.Scan([]byte("ba"), func(uint32, int) bool { hits++; return false })
	checks := scanner.checks
	scanner.Scan([]byte("baba"), func(uint32, int) bool { hits++; return true })
	if hits != 1 || !scanner.stopped || scanner.checks != checks {
		t.Fatal("stop did not remain stopped")
	}
	scanner.Reset()
	if scanner.memory != 0 || scanner.size != 0 || scanner.checks != 0 || scanner.stopped || scanner.fallback {
		t.Fatal("Reset retained Two-Way evidence")
	}
	scanner.Scan([]byte("ababa"), emit)
	if !reflect.DeepEqual(ends, []int{2, 2, 3, 5}) {
		t.Fatalf("Reset changed complete overlap outputs: %v", ends)
	}
	emitAll := func(uint32, int) bool { return true }
	data := bytes.Repeat([]byte("ab"), 1024)
	scanner.Scan(data, emitAll)
	if allocations := testing.AllocsPerRun(30, func() { scanner.Scan(data, emitAll) }); allocations != 0 {
		t.Fatalf("warm Two-Way allocation: %v", allocations)
	}
	if reflect.TypeOf(literalSearchIndex{}).Size() > 2304 ||
		reflect.TypeOf(literalSearchMachine{}).Size()+16 > 128 {
		t.Fatal("Two-Way registers exceeded the existing conservative header/scanner allowance")
	}
	// Existing metadata enum values remain stable; no wire/database format
	// is changed by appending a new prefilter backend.
	if LiteralBackendNone != 0 || LiteralBackendAC != 1 || LiteralBackendBMH != 2 || LiteralBackendWuManber != 3 || LiteralBackendTwoWay != 4 {
		t.Fatal("existing backend metadata was renumbered")
	}
	for _, backend := range []LiteralBackend{LiteralBackendTwoWay, LiteralBackend(255)} {
		p := testLiteralIndex(t, []Literal{[]byte("abcdefgh"), []byte("ijklmnop")}, LiteralBackendAC)
		memory := prefixMemory{used: p.bytes, limit: 1 << 30}
		before := memory.used
		if p.buildLiteralBackend(backend, &memory) || p.search != nil || memory.used != before {
			t.Fatal("inapplicable backend changed the canonical AC index or budget")
		}
	}
}

func TestTwoWayAutomaticSelectionBudgetAndPipeline(t *testing.T) {
	for _, size := range []int{7, 8, 31, 32, 33, 128} {
		for _, gate := range []bool{false, true} {
			literal := strings.Repeat("ab", size/2) + strings.Repeat("x", size%2)
			expr := literal + `[0-9]+`
			if gate {
				expr = `.*` + literal
			}
			rules := []Rule{{ID: 1, Expr: expr}, {ID: 2, Expr: expr, Priority: 1}}
			options := Options{MatchMode: FindAllNonOverlapping, EnableDFA: true}
			p, err := CompileSet(rules, options)
			if err != nil {
				t.Fatal(err)
			}
			wantBackend := LiteralBackendAC
			if size >= 32 {
				wantBackend = LiteralBackendTwoWay
			} else if size >= 8 {
				wantBackend = LiteralBackendBMH
			}
			analyses := p.Explain()
			gotBackend := analyses[0].PrefilterBackend
			index := p.ordered.prefix
			if gate {
				gotBackend, index = analyses[0].GateBackend, p.ordered.gate
			}
			if gotBackend != wantBackend || index == nil {
				t.Fatalf("size=%d gate=%t got=%s want=%s", size, gate, gotBackend, wantBackend)
			}
			if size >= 32 && (index.search == nil || len(index.search.atoms) != 1) {
				t.Fatal("aliases were separately indexed")
			}
			if size >= 32 {
				extra := int64(2304+128+32) + int64(2*size-1)
				budgeted := options
				budgeted.Limits.MaxACBytes = index.bytes - extra
				bounded, err := CompileSet(rules, budgeted)
				if err != nil {
					t.Fatal(err)
				}
				stats := bounded.NewScanner().Stats()
				backend := stats.PrefilterBackend
				if gate {
					backend = stats.GateBackend
				}
				if backend != LiteralBackendAC {
					t.Fatalf("optional Two-Way budget exhaustion did not retain AC: %+v", stats)
				}
			}
			data := []byte("x" + literal + "12 " + literal + "3!")
			off := options
			off.DisablePrefilter = true
			reference, err := CompileSet(rules, off)
			if err != nil {
				t.Fatal(err)
			}
			want, _ := scanPlanChunks(t, reference, data, 0)
			for _, limit := range []int64{1, index.bytes - 1, index.bytes, index.bytes + 1} {
				bounded := options
				bounded.Limits.MaxACBytes = limit
				actual, err := CompileSet(rules, bounded)
				if err != nil {
					t.Fatal(err)
				}
				for _, width := range []int{0, 1, 7} {
					got, scanner := scanGateChunks(t, actual, data, width)
					stats := scanner.Stats()
					if !reflect.DeepEqual(got, want) || stats.PrefilterBytes+stats.GateBytes+stats.FirstSetBytes > limit {
						t.Fatalf("size=%d gate=%t limit=%d width=%d got=%v want=%v stats=%+v", size, gate, limit, width, got, want, stats)
					}
				}
			}
		}
	}
	literal := strings.Repeat("界é", 8)
	rules := []Rule{{ID: 1, Expr: literal + `[a-z]+`}}
	p, err := CompileSet(rules, Options{InputMode: UTF8Mode, MatchMode: FindAllNonOverlapping})
	if err != nil || p.NewScanner().Stats().PrefilterBackend != LiteralBackendTwoWay {
		t.Fatalf("UTF-8 literal did not use Two-Way: %v", err)
	}
	data := []byte("!" + literal + "abc " + literal + "z")
	want, err := orderedGoOracle(rules, data, FindAllNonOverlapping)
	if err != nil {
		t.Fatal(err)
	}
	for _, width := range []int{-1, 0, 1, 2, 7, 31} {
		got, _ := scanGateChunks(t, p, data, width)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("UTF-8 split width=%d got=%v want=%v", width, got, want)
		}
	}
	if err := p.NewScanner().ScanBytes(append(append([]byte(nil), data...), 255), true, nil); err == nil || !strings.Contains(err.Error(), "UTF-8") {
		t.Fatalf("Two-Way filtering hid invalid UTF-8: %v", err)
	}
	if err := p.NewScanner().ScanBytes(data, true, func(Match) bool { return false }); err != ErrScanTerminated {
		t.Fatalf("Two-Way filtering changed callback termination: %v", err)
	}
}

func TestTwoWaySharedProgramAndWarmPipeline(t *testing.T) {
	literal := strings.Repeat("ab", 32)
	rules := []Rule{{ID: 1, Expr: literal + `[0-9]+`}}
	data := []byte("!" + literal + "123 ")
	p, err := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping, EnableDFA: true})
	if err != nil {
		t.Fatal(err)
	}
	want, err := orderedGoOracle(rules, data, FindAllNonOverlapping)
	if err != nil {
		t.Fatal(err)
	}
	scanner := p.NewScanner()
	for warm := 0; warm < 4; warm++ {
		if err := scanner.ScanBytes(data, false, nil); err != nil {
			t.Fatal(err)
		}
	}
	before := scanner.Stats()
	allocations := testing.AllocsPerRun(30, func() {
		if err := scanner.ScanBytes(data, false, nil); err != nil {
			t.Fatal(err)
		}
	})
	after := scanner.Stats()
	if allocations != 0 || after.PrefilterBackend != LiteralBackendTwoWay || after.PrefilterSearchChecks <= before.PrefilterSearchChecks {
		t.Fatalf("warm pipeline was not allocation-free/active: allocs=%v before=%+v after=%+v", allocations, before, after)
	}
	for _, width := range []int{1, 7, 33, 65} {
		width := width
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			t.Parallel()
			for round := 0; round < 16; round++ {
				got, _ := scanGateChunks(t, p, data, width)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("shared Two-Way index changed independent scanners: got=%v want=%v", got, want)
				}
			}
		})
	}
}

func FuzzTwoWayStreaming(f *testing.F) {
	f.Add([]byte("aba"), []byte("abababa"), uint8(1))
	f.Add(bytes.Repeat([]byte("a"), 128), bytes.Repeat([]byte("a"), 256), uint8(7))
	f.Add(append([]byte("b"), bytes.Repeat([]byte("a"), 63)...), bytes.Repeat([]byte("a"), 256), uint8(0))
	f.Add([]byte{0, 255, 0}, []byte{255, 0, 255, 0}, uint8(2))
	f.Fuzz(func(t *testing.T, literal, input []byte, width uint8) {
		if len(literal) == 0 || len(literal) > 256 || len(input) > 512 {
			t.Skip()
		}
		// Original bytes stay unchanged. Added copies guarantee real hits and
		// expose overlap/periodic memory at the input-to-needle boundary.
		data := append(append(append([]byte(nil), input...), literal...), literal...)
		literals := []Literal{literal, literal}
		index := testLiteralIndex(t, literals, LiteralBackendTwoWay)
		want := referenceLiteralHits(literals, data)
		got, scanner := scanLiteralTest(t, index, data, int(width%65))
		if !reflect.DeepEqual(got, want) || scanner.fallback || scanner.checks > 4*uint64(len(data)+len(literal)) {
			t.Fatalf("needle=%x data=%x width=%d checks=%d got=%v want=%v", literal, data, width, scanner.checks, got, want)
		}
	})
}

func BenchmarkTwoWayAdversarial(b *testing.B) {
	for _, size := range []int{32, 128, 1024} {
		for _, kind := range []string{"negative", "periodic", "failed-left"} {
			literal := bytes.Repeat([]byte("a"), size)
			data := bytes.Repeat([]byte("a"), 32768)
			if kind == "negative" {
				data = bytes.Repeat([]byte("x"), len(data))
			} else if kind == "failed-left" {
				literal[0] = 'b'
			}
			for _, backend := range []LiteralBackend{LiteralBackendAC, LiteralBackendBMH, LiteralBackendTwoWay} {
				b.Run(fmt.Sprintf("size=%d/kind=%s/backend=%s", size, kind, backend), func(b *testing.B) {
					index := testLiteralIndex(b, []Literal{literal}, backend)
					got, _ := scanLiteralTest(b, index, data, 0)
					if !reflect.DeepEqual(got, referenceLiteralHits([]Literal{literal}, data)) {
						b.Fatal("benchmark corpus has incorrect complete overlap outputs")
					}
					scanner := newLiteralSearcher(index)
					emit := func(uint32, int) bool { return true }
					scanner.Scan(data, emit)
					before := scanner.checks
					b.SetBytes(int64(len(data)))
					b.ReportAllocs()
					b.ResetTimer()
					for i := 0; i < b.N; i++ {
						scanner.Scan(data, emit)
					}
					b.StopTimer()
					b.ReportMetric(float64(scanner.checks-before)/float64(b.N), "checks/op")
					if scanner.fallback {
						b.ReportMetric(1, "ac-fallback")
					} else {
						b.ReportMetric(0, "ac-fallback")
					}
				})
			}
		}
	}
}

func BenchmarkTwoWayPipeline(b *testing.B) {
	literal := strings.Repeat("ab", 32)
	for _, gate := range []bool{false, true} {
		expr := literal + `[0-9]+`
		if gate {
			expr = `.*` + literal
		}
		for _, dense := range []bool{false, true} {
			data := bytes.Repeat([]byte("x"), 4096)
			if dense {
				data = bytes.Repeat([]byte("!"+literal+"12 "), 64)
			}
			for _, dfa := range []bool{false, true} {
				for _, backend := range []LiteralBackend{LiteralBackendAC, LiteralBackendBMH, LiteralBackendTwoWay} {
					b.Run(fmt.Sprintf("gate=%t/dense=%t/dfa=%t/backend=%s", gate, dense, dfa, backend), func(b *testing.B) {
						p, err := CompileSet([]Rule{{ID: 1, Expr: expr}}, Options{
							MatchMode: FindAllNonOverlapping, EnableDFA: dfa,
						})
						if err != nil || !forceProgramLiteralBackend(b, p, backend) {
							b.Fatalf("inapplicable backend: %v", err)
						}
						// Verify independent complete ordered spans outside
						// the timer, not only the number of output callbacks.
						want, err := orderedGoOracle([]Rule{{ID: 1, Expr: expr}}, data, FindAllNonOverlapping)
						if err != nil {
							b.Fatal(err)
						}
						got, _ := scanGateChunks(b, p, data, 0)
						if !reflect.DeepEqual(got, want) {
							b.Fatalf("benchmark corpus mismatch: got=%v want=%v", got, want)
						}
						b.SetBytes(int64(len(data)))
						b.ReportAllocs()
						b.ResetTimer()
						for i := 0; i < b.N; i++ {
							if err := p.NewScanner().ScanBytes(data, true, nil); err != nil {
								b.Fatal(err)
							}
						}
					})
				}
			}
		}
	}
}
