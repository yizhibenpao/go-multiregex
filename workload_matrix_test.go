package acregexp

import (
	"bytes"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
)

var workloadShapes = []string{"prefix", "dotstar", "alternation", "repeat", "class"}
var workloadKinds = []string{"source", "binary", "random", "log"}
var workloadDensities = []string{"none", "low", "dense", "atoms"}

func workloadExpression(length int, shape string) (expr, positive, negative string) {
	literal := strings.Repeat("K", length)
	switch shape {
	case "prefix":
		return literal + "[ab]", literal + "a", literal + "q"
	case "dotstar":
		return literal + ".*?[ab]", literal + "--a", literal + "---"
	case "alternation":
		return "(?:" + literal + "[ab]|" + literal + "[cd])", literal + "d", literal + "q"
	case "repeat":
		return literal + "[ab]{1,3}", literal + "aba", literal + "q"
	default: // class: the required literal is after a variable-width prefix.
		return "[ab]{1,3}" + literal, "aba" + literal, "qqq" + literal
	}
}

func workloadBackground(kind string) []byte {
	switch kind {
	case "source":
		return []byte("func work() { var x = 42; return value }\n")
	case "binary":
		return []byte{0, 255, 128, 192, 1, 127, 0, 254, 10, 13, 31, 240}
	case "log":
		return []byte("level=info code=200 route=/api/user\n")
	default:
		data := make([]byte, 64)
		seed := uint32(0x274ade91)
		for i := range data {
			seed ^= seed << 13
			seed ^= seed >> 17
			seed ^= seed << 5
			data[i] = byte(seed)
			if data[i] == 'K' {
				data[i] = 'M'
			}
		}
		return data
	}
}

// Only injected islands contain K. Newlines isolate dot-star failures from
// later successes; fixed-width padding keeps input length equal across densities.
// The priority winner is known independently: ID=count has Priority=1-count.
func workloadInput(length int, shape, density string, background []byte, cells, count int) ([]byte, []Match) {
	_, positive, negative := workloadExpression(length, shape)
	var data []byte
	var want []Match
	for i := 0; i < cells; i++ {
		data = append(data, background...)
		data = append(data, '\n')
		start := len(data)
		text := "-"
		hit := density == "dense" || density == "low" && i%64 == 0
		if hit {
			text = positive
		} else if density == "atoms" {
			text = negative
		}
		data = append(data, text...)
		if hit {
			want = append(want, Match{RuleID: uint32(count), Start: int64(start), End: int64(len(data))})
		}
		data = append(data, bytes.Repeat([]byte{'~'}, length+8-len(text))...)
		data = append(data, '\n')
	}
	return data, want
}

func workloadRules(count, length int, shape string) []Rule {
	expr, _, _ := workloadExpression(length, shape)
	rules := make([]Rule, count)
	for i := range rules {
		rules[i] = Rule{ID: uint32(i + 1), Priority: -i, Expr: expr}
	}
	return rules
}

func workloadOptions(name string) Options {
	return Options{
		MatchMode: FindAllNonOverlapping, EnableWM: true,
		DisablePrefilter: strings.HasPrefix(name, "full"),
		EnableDFA:        strings.HasSuffix(name, "dfa"),
		Limits:           Limits{MaxACBytes: 8 << 20, MaxDFAStates: 128, MaxDFABytes: 256 << 10},
	}
}

func checkWorkloadStats(t testing.TB, s *Scanner) {
	t.Helper()
	stats, limits := s.Stats(), s.program.options.Limits
	if stats.DFAStates+stats.DFAColdStates > limits.MaxDFAStates ||
		stats.DFABytes > limits.MaxDFABytes ||
		stats.PrefilterBytes+stats.GateBytes+stats.FirstSetBytes+estimateACBytes(s.program.db.ac) > limits.MaxACBytes {
		t.Fatalf("optimizer accounting exceeded configured limits: %+v", stats)
	}
	m := s.ordered
	if m == nil || len(m.raw) > len(m.program.states) || len(m.next) > len(m.program.states) ||
		len(m.closure) > len(m.program.states) {
		t.Fatal("workload must exercise bounded ordered-NFA frontiers")
	}
}

func workloadScan(t testing.TB, s *Scanner, data []byte, width int) []Match {
	t.Helper()
	s.Reset()
	var got []Match
	emit := func(m Match) bool { got = append(got, m); return true }
	if width < 0 {
		if err := s.ScanReader(iotest.OneByteReader(bytes.NewReader(data)), emit); err != nil {
			t.Fatal(err)
		}
	} else {
		if width == 0 {
			width = len(data)
		}
		for offset := 0; offset < len(data); offset += width {
			end := min(offset+width, len(data))
			if err := s.ScanBytes(data[offset:end], end == len(data), emit); err != nil {
				t.Fatal(err)
			}
			checkWorkloadStats(t, s)
		}
	}
	checkWorkloadStats(t, s)
	if s.inputBytes != uint64(len(data)) || !s.closed || s.Stats().ScanSteps < uint64(len(data)) {
		t.Fatal("workload was not completely consumed and finalized")
	}
	return got
}

func checkWorkloadOracle(t testing.TB, length int, shape string, data []byte, want []Match, count int) {
	t.Helper()
	expr, _, _ := workloadExpression(length, shape)
	var reference []Match
	// All possible matches are ASCII islands, even for invalid UTF-8 binary
	// surroundings. The byte/rune dot distinction cannot change their spans.
	for _, pair := range regexp.MustCompile(expr).FindAllIndex(data, -1) {
		reference = append(reference, Match{RuleID: uint32(count), Start: int64(pair[0]), End: int64(pair[1])})
	}
	if !reflect.DeepEqual(reference, want) {
		t.Fatalf("closed-form fixture disagrees with independent Go regexp: got=%v want=%v", reference, want)
	}
}

func TestWorkloadFixtureOracle(t *testing.T) {
	for _, length := range []int{1, 4, 8, 16, 32, 64} {
		for _, shape := range workloadShapes {
			for _, kind := range workloadKinds {
				background := workloadBackground(kind)
				if bytes.ContainsRune(background, 'K') {
					t.Fatal("fixture background contains a match-start marker")
				}
				var size int
				for _, density := range workloadDensities {
					data, want := workloadInput(length, shape, density, background, 128, 17)
					checkWorkloadOracle(t, length, shape, data, want, 17)
					if size != 0 && size != len(data) {
						t.Fatal("density changed fixture size")
					}
					size = len(data)
					expected := map[string]int{"none": 0, "low": 2, "dense": 128, "atoms": 0}[density]
					if len(want) != expected {
						t.Fatal("fixture density is not the declared independent rate")
					}
				}
			}
		}
	}
}

func testWorkloadConfiguration(t *testing.T, count, length int, shape string, kinds []string) {
	t.Helper()
	for _, config := range []string{"full-nfa", "auto-nfa", "full-dfa", "auto-dfa"} {
		t.Run(config, func(t *testing.T) {
			p, err := CompileSet(workloadRules(count, length, shape), workloadOptions(config))
			if err != nil {
				t.Fatal(err)
			}
			s := p.NewScanner()
			checks := 0
			for _, kind := range kinds {
				for _, density := range workloadDensities {
					data, want := workloadInput(length, shape, density, workloadBackground(kind), 4, count)
					checkWorkloadOracle(t, length, shape, data, want, count)
					for _, width := range []int{0, 7, 65, -1} {
						got := workloadScan(t, s, data, width)
						if !reflect.DeepEqual(got, want) {
							t.Fatalf("input=%s density=%s width=%d got=%v want=%v", kind, density, width, got, want)
						}
						checks++
					}
				}
			}
			if checks != len(kinds)*16 {
				t.Fatal("workload case count changed")
			}
			t.Logf("rules=%d literal=%d shape=%s states=%d checked=%d stats=%+v", count, length, shape,
				len(p.ordered.states), checks, s.Stats())
		})
	}
}

func TestWorkloadInputMatrix(t *testing.T) {
	for _, count := range []int{1, 10} {
		for _, length := range []int{1, 4, 8, 16, 32, 64} {
			for _, shape := range workloadShapes {
				t.Run(fmt.Sprintf("rules=%d/literal=%d/shape=%s", count, length, shape), func(t *testing.T) {
					testWorkloadConfiguration(t, count, length, shape, workloadKinds)
				})
			}
		}
	}
}

// Coupled representatives, not the full Cartesian product at large counts.
var workloadScaleCases = []struct {
	length      int
	shape, kind string
}{
	{1, "prefix", "source"},
	{4, "class", "binary"},
	{8, "alternation", "random"},
	{16, "repeat", "log"},
	{32, "dotstar", "random"},
	{64, "prefix", "binary"},
}

func TestWorkloadSharedLiteralScale(t *testing.T) {
	if os.Getenv("ACREGEXP_WORKLOAD_SCALE") != "1" {
		t.Skip("set ACREGEXP_WORKLOAD_SCALE=1 for 100/1000/10000-rule shared-literal representatives")
	}
	for _, count := range []int{100, 1000, 10000} {
		for _, c := range workloadScaleCases {
			t.Run(fmt.Sprintf("rules=%d/literal=%d/shape=%s/input=%s", count, c.length, c.shape, c.kind), func(t *testing.T) {
				testWorkloadConfiguration(t, count, c.length, c.shape, []string{c.kind})
			})
		}
	}
}

func mixedScaleRule(index int) Rule {
	id := uint32(index + 1)
	switch index % 5 {
	case 0:
		return Rule{ID: id, Priority: -index, Expr: fmt.Sprintf(`lit%05d`, index)}
	case 1:
		return Rule{ID: id, Priority: -index, Expr: fmt.Sprintf(`pre%05d[ab]`, index)}
	case 2:
		return Rule{ID: id, Priority: -index,
			Expr: fmt.Sprintf(`(?:alt%05d[ab]|alt%05d[cd])`, index, index)}
	case 3:
		return Rule{ID: id, Priority: -index,
			Expr: fmt.Sprintf(`[0-9]{0,3}rep%05d[a-z]+`, index)}
	default:
		return Rule{ID: id, Priority: -index,
			Expr: fmt.Sprintf(`dot%05d.*?[ab]`, index)}
	}
}

func mixedScaleRules(count int) []Rule {
	rules := make([]Rule, count)
	for index := range rules {
		rules[index] = mixedScaleRule(index)
	}
	return rules
}

func mixedScaleInput() []byte {
	return []byte("xxx lit00000 xxx pre00001a xxx alt00002d " +
		"12rep00003tail xxx dot00004--b xxx")
}

func TestMixedRuleScaleConcurrentReuse(t *testing.T) {
	if os.Getenv("ACREGEXP_MIXED_SCALE") != "1" {
		t.Skip("set ACREGEXP_MIXED_SCALE=1 for mixed 1000/10000-rule reuse gates")
	}
	counts := []int{1000, 10000}
	if os.Getenv("ACREGEXP_RELEASE_SCALE") == "1" {
		counts = append(counts, 20000)
	}
	data := mixedScaleInput()
	for _, count := range counts {
		t.Run(fmt.Sprintf("rules=%d", count), func(t *testing.T) {
			rules := mixedScaleRules(count)
			options := Options{
				MatchMode: FindAllNonOverlapping,
				EnableDFA: true,
				EnableWM:  true,
			}
			baselineOptions := options
			baselineOptions.DisablePrefilter = true
			baseline, err := CompileSet(rules, baselineOptions)
			if err != nil {
				t.Fatal(err)
			}
			optimized, err := CompileSet(rules, options)
			if err != nil {
				t.Fatal(err)
			}
			want, err := scanProgramChunks(baseline, data, 0)
			if err != nil {
				t.Fatal(err)
			}
			if len(want) == 0 {
				t.Fatal("mixed-scale fixture produced no matches")
			}
			for _, seed := range []int{0, 1, 7, 31} {
				got, err := scanProgramChunks(optimized, data, seed)
				if err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("seed=%d got=%v want=%v", seed, got, want)
				}
			}

			const workers = 8
			errCh := make(chan error, workers)
			var wg sync.WaitGroup
			wg.Add(workers)
			for worker := 0; worker < workers; worker++ {
				worker := worker
				go func() {
					defer wg.Done()
					scanner := optimized.NewScanner()
					for round := 0; round < 3; round++ {
						got, err := scanProgramScanner(scanner, data, worker+round)
						if err != nil {
							errCh <- err
							return
						}
						if !reflect.DeepEqual(got, want) {
							errCh <- fmt.Errorf("worker=%d round=%d got=%v want=%v",
								worker, round, got, want)
							return
						}
						scanner.Reset()
					}
				}()
			}
			wg.Wait()
			close(errCh)
			for err := range errCh {
				t.Fatal(err)
			}
		})
	}
}

func TestMixedRuleScaleBudgetRootPrefixOracle(t *testing.T) {
	if os.Getenv("ACREGEXP_ROOT_PREFIX_SCALE") != "1" {
		t.Skip("set ACREGEXP_ROOT_PREFIX_SCALE=1 for the 20000-rule AC-budget root-prefix oracle")
	}
	rules := mixedScaleRules(20000)
	options := Options{
		MatchMode: FindAllNonOverlapping,
		EnableDFA: true,
		EnableWM:  true,
		Limits: Limits{
			MaxACBytes:   8 << 20,
			MaxDFAStates: 128,
			MaxDFABytes:  256 << 10,
		},
	}
	optimized, err := CompileSet(rules, options)
	if err != nil {
		t.Fatal(err)
	}
	if len(optimized.orderedFallbacks) == 0 ||
		optimized.orderedFallbacks[0].rootPrefix == nil {
		t.Fatal("budget fixture did not activate the ordered root-prefix fallback")
	}
	baselineOptions := options
	baselineOptions.DisablePrefilter = true
	baseline, err := CompileSet(rules, baselineOptions)
	if err != nil {
		t.Fatal(err)
	}
	data := mixedScaleInput()
	want, err := scanProgramChunks(baseline, data, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, seed := range []int{0, 1, 7, 31} {
		got, err := scanProgramChunks(optimized, data, seed)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("seed=%d got=%v want=%v", seed, got, want)
		}
	}
	t.Logf("rules=%d matches=%d root-prefix oracle passed", len(rules), len(want))
}

func TestMixedRuleScaleLongSoak(t *testing.T) {
	if os.Getenv("ACREGEXP_MIXED_SOAK") != "1" {
		t.Skip("set ACREGEXP_MIXED_SOAK=1 for the long mixed-rule Reset/reuse gate")
	}
	count := 10000
	rounds := 1000
	if os.Getenv("ACREGEXP_RELEASE_SCALE") == "1" {
		count = 20000
		rounds = 500
	}
	if raw := os.Getenv("ACREGEXP_MIXED_SOAK_ROUNDS"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > 100000 {
			t.Fatalf("ACREGEXP_MIXED_SOAK_ROUNDS must be 1..100000, got %q", raw)
		}
		rounds = value
	}
	rules := mixedScaleRules(count)
	program, err := CompileSet(rules, Options{
		MatchMode: FindAllNonOverlapping,
		EnableDFA: true,
		EnableWM:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	baselineOptions := program.options
	baselineOptions.DisablePrefilter = true
	baseline, err := CompileSet(rules, baselineOptions)
	if err != nil {
		t.Fatal(err)
	}
	data := mixedScaleInput()
	want, err := scanProgramChunks(baseline, data, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(want) == 0 {
		t.Fatal("mixed-soak fixture produced no matches")
	}
	scanner := program.NewScanner()
	if scanner == nil {
		t.Fatal(errNilScanner)
	}
	emit := func(index *int, mismatch *error) func(Match) bool {
		return func(match Match) bool {
			if *index >= len(want) {
				*mismatch = fmt.Errorf("unexpected callback at index %d: %v", *index, match)
				return false
			}
			if match != want[*index] {
				*mismatch = fmt.Errorf("match %d got=%v want=%v", *index, match, want[*index])
				return false
			}
			*index++
			return true
		}
	}
	for round := 0; round < rounds; round++ {
		index := 0
		var mismatch error
		callback := emit(&index, &mismatch)
		for offset := 0; offset < len(data); {
			width := 1 + (round+offset)%5
			if width > len(data)-offset {
				width = len(data) - offset
			}
			final := offset+width == len(data)
			if err := scanner.ScanBytes(data[offset:offset+width], final, callback); err != nil {
				t.Fatalf("round=%d offset=%d: %v", round, offset, err)
			}
			offset += width
		}
		if mismatch != nil {
			t.Fatalf("round=%d: %v", round, mismatch)
		}
		if index != len(want) {
			t.Fatalf("round=%d matches=%d want=%d", round, index, len(want))
		}
		scanner.Reset()
	}
	stats := scanner.Stats()
	if stats.ScanSteps != 0 || stats.TerminationReason != ScanTerminationNone {
		t.Fatalf("reset did not clear soak state: %+v", stats)
	}
	t.Logf("rules=%d rounds=%d matches/round=%d reset-reuse gate passed", count, rounds, len(want))
}

// The returned callback/counters are reused, including by allocation checks.
// Every continuous-stream tuple is checked, not just its count or fingerprint.
func workloadStreamScan(t testing.TB, s *Scanner, data []byte, want []Match) func() {
	t.Helper()
	var base int64
	index := 0
	emit := func(m Match) bool {
		if index >= len(want) {
			t.Fatal("unexpected callback")
		}
		expected := want[index]
		expected.Start += base
		expected.End += base
		if m != expected {
			t.Fatalf("full stream vector got=%v want=%v", m, expected)
		}
		index++
		return true
	}
	return func() {
		base, index = int64(s.inputBytes), 0
		if err := s.ScanBytes(data, false, emit); err != nil || index != len(want) {
			t.Fatalf("matches=%d want=%d err=%v", index, len(want), err)
		}
	}
}

func TestWorkloadWarmScan(t *testing.T) {
	for _, c := range workloadScaleCases {
		for _, density := range workloadDensities {
			for _, config := range []string{"full-nfa", "auto-nfa", "full-dfa", "auto-dfa"} {
				t.Run(fmt.Sprintf("literal=%d/shape=%s/%s/%s", c.length, c.shape, density, config), func(t *testing.T) {
					p, err := CompileSet(workloadRules(10, c.length, c.shape), workloadOptions(config))
					if err != nil {
						t.Fatal(err)
					}
					data, want := workloadInput(c.length, c.shape, density, workloadBackground(c.kind), 4, 10)
					s := p.NewScanner()
					scan := workloadStreamScan(t, s, data, want)
					for warm := 0; warm < 4; warm++ {
						scan()
					}
					if allocs := testing.AllocsPerRun(3, scan); allocs != 0 {
						t.Fatalf("prewarmed continuous scan allocations=%v", allocs)
					}
					checkWorkloadStats(t, s)
				})
			}
		}
	}
}

func FuzzWorkloadMatrix(f *testing.F) {
	for i := range workloadScaleCases {
		f.Add([]byte{0, 255, 192, 'K', 'a', '\n'}, uint8(i*13), uint8(i), uint8(i), uint8(i*5), uint8(i))
	}
	f.Fuzz(func(t *testing.T, raw []byte, size, shapeIndex, rules, choice, width uint8) {
		if len(raw) > 64 {
			return
		}
		background := bytes.ReplaceAll(raw, []byte{'K'}, []byte{'M'})
		length, count := 1+int(size%64), 1+int(rules%8)
		shape := workloadShapes[int(shapeIndex)%len(workloadShapes)]
		density := workloadDensities[int(choice)%len(workloadDensities)]
		data, want := workloadInput(length, shape, density, background, 1+int(width%8), count)
		checkWorkloadOracle(t, length, shape, data, want, count)
		config := []string{"full-nfa", "auto-nfa", "full-dfa", "auto-dfa"}[int(choice/4)%4]
		p, err := CompileSet(workloadRules(count, length, shape), workloadOptions(config))
		if err != nil {
			t.Fatal(err)
		}
		for _, chunk := range []int{0, 1 + int(width%67), -1} {
			if got := workloadScan(t, p.NewScanner(), data, chunk); !reflect.DeepEqual(got, want) {
				t.Fatalf("background=%x shape=%s config=%s density=%s chunk=%d got=%v want=%v",
					raw, shape, config, density, chunk, got, want)
			}
		}
	})
}

func BenchmarkInputWorkloads(b *testing.B) {
	for _, count := range []int{1, 10, 100, 1000, 10000} {
		for _, c := range workloadScaleCases {
			b.Run(fmt.Sprintf("rules=%d/literal=%d/shape=%s/input=%s", count, c.length, c.shape, c.kind), func(b *testing.B) {
				for _, density := range workloadDensities {
					b.Run(density, func(b *testing.B) {
						for _, config := range []string{"full-nfa", "auto-nfa", "full-dfa", "auto-dfa"} {
							b.Run(config, func(b *testing.B) {
								p, err := CompileSet(workloadRules(count, c.length, c.shape), workloadOptions(config))
								if err != nil {
									b.Fatal(err)
								}
								data, want := workloadInput(c.length, c.shape, density, workloadBackground(c.kind), 128, count)
								checkWorkloadOracle(b, c.length, c.shape, data, want, count)
								s := p.NewScanner()
								scan := workloadStreamScan(b, s, data, want)
								for warm := 0; warm < 4; warm++ {
									scan()
								}
								before, beforeBytes := s.Stats(), s.inputBytes
								b.SetBytes(int64(len(data)))
								b.ReportAllocs()
								b.ResetTimer()
								for i := 0; i < b.N; i++ {
									scan()
								}
								b.StopTimer()
								checkWorkloadStats(b, s)
								after := s.Stats()
								consumed := uint64(len(data)) * uint64(b.N)
								if s.inputBytes-beforeBytes != consumed || after.ScanSteps-before.ScanSteps < consumed {
									b.Fatal("benchmark did not consume its measured input")
								}
								b.ReportMetric(float64(after.NFAStateVisits-before.NFAStateVisits)/float64(b.N), "nfa-visits/op")
								b.ReportMetric(float64(after.PrefilterCandidates-before.PrefilterCandidates)/float64(b.N), "candidates/op")
								b.ReportMetric(float64(after.PrefilterHits-before.PrefilterHits)/float64(b.N), "prefix-hits/op")
								b.ReportMetric(float64(after.DFAHits-before.DFAHits)/float64(b.N), "cache-hits/op")
								b.ReportMetric(float64(after.DFAMisses-before.DFAMisses)/float64(b.N), "cache-misses/op")
								b.ReportMetric(float64(after.DFABytes), "cache-bytes")
								b.ReportMetric(float64(after.PrefilterBytes), "prefilter-bytes")
								b.ReportMetric(float64(len(p.ordered.states)), "nfa-states")
							})
						}
					})
				}
			})
		}
	}
}
