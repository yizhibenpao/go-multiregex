package acregexp

import (
	"bytes"
	"fmt"
	"math/rand"
	"reflect"
	"sort"
	"testing"
)

func scanPlanChunks(t testing.TB, p *Program, data []byte, width int) ([]Match, *Scanner) {
	t.Helper()
	s := p.NewScanner()
	var matches []Match
	emit := func(match Match) bool {
		matches = append(matches, match)
		return true
	}
	if width <= 0 {
		width = len(data) + 1
	}
	for start := 0; start < len(data); start += width {
		end := start + width
		if end > len(data) {
			end = len(data)
		}
		if err := s.ScanBytes(data[start:end], false, emit); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.ScanBytes(nil, true, emit); err != nil {
		t.Fatal(err)
	}
	return matches, s
}

func TestDFAZeroConfigUsesDefaultLimits(t *testing.T) {
	db, err := Compile([]Expression{{ID: 1, Pattern: `a+`}}, CompileOptions{Mode: ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	lazy := newLazyDFA(db, lazyDFAConfig{})
	if lazy == nil {
		t.Fatal("eligible database did not create a lazy DFA")
	}
	assertDefaults := func(name string, config lazyDFAConfig) {
		t.Helper()
		if config.maxStates != 65_536 || config.maxBytes != int64(1)<<40 {
			t.Fatalf("%s zero-value config got limits (%d states, %d bytes), want (65536 states, 1 TiB)",
				name, config.maxStates, config.maxBytes)
		}
	}
	assertDefaults("lazy DFA", lazy.config)

	ordered := newOrderedCache(&orderedProgram{}, lazyDFAConfig{}, 0)
	if ordered == nil {
		t.Fatal("zero-value config did not create an ordered cache")
	}
	assertDefaults("ordered cache", ordered.config)

	blockDB, err := Compile([]Expression{{ID: 1, Pattern: `a+`}}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	var block blockVerifier
	verifyBlock(blockDB, &block, []byte("x"), blockDB.byteStarts)
	if !block.dfa.initialized {
		t.Fatal("zero-value config did not initialize the block verifier DFA")
	}
	assertDefaults("block verifier", block.dfa.config)
}

func TestLazyDFAPlanDifferential(t *testing.T) {
	sets := [][]Rule{
		{{ID: 1, Expr: `a+`}},
		{{ID: 1, Expr: `ab?`}},
		{{ID: 1, Expr: `a(?:b|c)*d`}},
		{{ID: 1, Expr: `(ab|a)c?`}},
		{{ID: 1, Expr: `[a-c]{1,3}`}},
		{{ID: 1, Expr: `(?i:a+b)`}},
		{{ID: 1, Expr: `(?s:.+)z?`}},
		{{ID: 1, Expr: `\xFF(?:\x00|x)+`}},
		{{ID: 20, Expr: `ab?`, Priority: 2}, {ID: 10, Expr: `[a-c]+`, Priority: 1}},
		{{ID: 1, Expr: `a+b`}, {ID: 2, Expr: `b+c`}, {ID: 3, Expr: `c+a`}},
	}
	inputs := [][]byte{
		nil, []byte("a"), []byte("aaaa"), []byte("abbbcXacbd"),
		[]byte("xxabcxxaaaaabbbbcccadxxabc"), {0xff, 0x00, 'x', 0xff, 'x'},
	}
	rng := rand.New(rand.NewSource(42))
	for i := 0; i < 32; i++ {
		data := make([]byte, rng.Intn(80))
		for j := range data {
			alphabet := []byte("aaabbccdxz\x00\xff")
			data[j] = alphabet[rng.Intn(len(alphabet))]
		}
		inputs = append(inputs, data)
	}
	for i, rules := range sets {
		for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			t.Run(fmt.Sprintf("set%d/mode%d", i, mode), func(t *testing.T) {
				baseline, err := CompileSet(rules, Options{MatchMode: mode})
				if err != nil {
					t.Fatal(err)
				}
				fast, err := CompileSet(rules, Options{MatchMode: mode, EnableDFA: true})
				if err != nil {
					t.Fatal(err)
				}
				if stats := fast.NewScanner().Stats(); !stats.DFAEligible || stats.DFAFrozen {
					t.Fatal("eligible rule set did not activate DFA")
				}
				for _, data := range inputs {
					want, _ := scanPlanChunks(t, baseline, data, 0)
					for _, width := range []int{1, 3, 0} {
						got, scanner := scanPlanChunks(t, fast, data, width)
						if !reflect.DeepEqual(got, want) {
							t.Fatalf("rules=%v data=%x width=%d got=%v want=%v stats=%+v",
								rules, data, width, got, want, scanner.Stats())
						}
					}
				}
			})
		}
	}
}

func TestLazyDFAFallbackAndLimits(t *testing.T) {
	rules := []Rule{{ID: 1, Expr: `ab+c`}, {ID: 2, Expr: `b{1,4}d?`}}
	data := bytes.Repeat([]byte("xxabbbcXbbbdxabcc"), 8)
	baseline, err := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping})
	if err != nil {
		t.Fatal(err)
	}
	want, _ := scanPlanChunks(t, baseline, data, 0)
	for _, limits := range []Limits{
		{MaxDFAStates: 1, MaxDFABytes: 1 << 20},
		{MaxDFAStates: 3, MaxDFABytes: 1 << 20},
		{MaxDFAStates: 4096, MaxDFABytes: 1},
		{MaxDFAStates: 4096, MaxDFABytes: 5000},
		{MaxDFAStates: 4096, MaxDFABytes: 15000},
	} {
		for _, width := range []int{0, 1, 7} {
			p, err := CompileSet(rules, Options{
				MatchMode: FindAllNonOverlapping, EnableDFA: true,
				disableExecutionShards: true, Limits: limits,
			})
			if err != nil {
				t.Fatal(err)
			}
			got, scanner := scanPlanChunks(t, p, data, width)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("limits=%+v width=%d got=%v want=%v", limits, width, got, want)
			}
			stats := scanner.Stats()
			if !stats.DFAFrozen || stats.DFAStates > limits.MaxDFAStates ||
				stats.DFABytes > limits.MaxDFABytes {
				t.Fatalf("cache exceeded limits or did not freeze: %+v limits=%+v", stats, limits)
			}
		}
	}
}

func TestLazyDFAEligibility(t *testing.T) {
	for _, expr := range []string{"abc", "^a+", `a\b`, `a\Kbc`, `a\Z`, `(*UTF8)a+`} {
		p, err := CompileSet([]Rule{{ID: 1, Expr: expr}}, Options{EnableDFA: true})
		if err != nil {
			t.Fatal(err)
		}
		if scanner := p.NewScanner(); scanner.Stats().DFAEligible {
			t.Fatalf("unsafe expression %q entered DFA", expr)
		}
	}
	p, err := CompileSet([]Rule{{ID: 1, Expr: "a*"}}, Options{EnableDFA: true})
	if err != nil || !p.NewScanner().Stats().DFAEligible {
		t.Fatalf("ordered nullable cache not enabled: %v", err)
	}
	for _, limits := range []Limits{{MaxDFAStates: -1}, {MaxDFABytes: -1}} {
		if _, err := CompileSet([]Rule{{ID: 1, Expr: "a+"}}, Options{
			EnableDFA: true, Limits: limits,
		}); err == nil {
			t.Fatalf("negative DFA limits accepted: %+v", limits)
		}
	}
}

func TestLazyDFABoundaryAndImmediateStarts(t *testing.T) {
	db, err := Compile([]Expression{{ID: 1, Pattern: `[a-c]{1,3}`}}, CompileOptions{Mode: ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("abbbcXacbd")
	legacy, _ := db.OpenStream()
	var want, got []Match
	collect := func(dst *[]Match) MatchHandler {
		return func(m Match) error { *dst = append(*dst, m); return nil }
	}
	if err := legacy.Scan(data, collect(&want)); err != nil {
		t.Fatal(err)
	}
	if err := legacy.Close(collect(&want)); err != nil {
		t.Fatal(err)
	}
	d := newLazyDFA(db, lazyDFAConfig{})
	if n, err := d.scan(data, collect(&got)); n != len(data) || err != nil {
		t.Fatalf("scan=%d %v", n, err)
	}
	rest, _ := db.OpenStream()
	d.transfer(rest)
	if err := rest.Close(collect(&got)); err != nil {
		t.Fatal(err)
	}
	sortLegacy := func(matches []Match) {
		sort.Slice(matches, func(i, j int) bool {
			if matches[i].To != matches[j].To {
				return matches[i].To < matches[j].To
			}
			return matches[i].From < matches[j].From
		})
	}
	sortLegacy(want)
	sortLegacy(got)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("boundary/immediate starts changed: got=%v want=%v", got, want)
	}
}

func TestLazyDFAWarmCacheAndReset(t *testing.T) {
	p, err := CompileSet([]Rule{{ID: 1, Expr: `ab+c`}}, Options{EnableDFA: true, MatchMode: FindAllNonOverlapping})
	if err != nil {
		t.Fatal(err)
	}
	s := p.NewScanner()
	data := bytes.Repeat([]byte("abbbcX"), 32)
	if err := s.ScanBytes(data, false, nil); err != nil {
		t.Fatal(err)
	}
	warm := s.Stats()
	if warm.DFAHits == 0 || warm.DFAMisses == 0 || warm.DFAFrozen {
		t.Fatalf("cache was not populated: %+v", warm)
	}
	allocs := testing.AllocsPerRun(20, func() {
		if err := s.ScanBytes(data, false, nil); err != nil {
			t.Fatalf("warm scan failed: %v", err)
		}
	})
	if allocs != 0 {
		t.Fatalf("warm DFA allocates per input: %v", allocs)
	}
	hot := s.Stats()
	if hot.DFABytes != warm.DFABytes || hot.DFAMisses != warm.DFAMisses {
		t.Fatalf("warm cache keeps growing: warm=%+v hot=%+v", warm, hot)
	}
	s.Reset()
	if stats := s.Stats(); stats.DFAHits != 0 || stats.DFAMisses != 0 || stats.DFAFrozen {
		t.Fatalf("Reset retained optimizer state: %+v", stats)
	}
}

func TestLazyDFAActiveAndFrozenTransfers(t *testing.T) {
	rules := []Rule{{ID: 1, Expr: `ab+c`}}
	for _, states := range []int{2, 4096} {
		p, err := CompileSet(rules, Options{
			// Exercise cache exhaustion itself. Prefix pruning can legitimately
			// avoid the extra states needed to reach this small cache limit.
			EnableDFA: true, DisablePrefilter: true, MatchMode: FindAllNonOverlapping,
			Limits: Limits{MaxDFAStates: states},
		})
		if err != nil {
			t.Fatal(err)
		}
		s := p.NewScanner()
		first, second := []byte("abbbcx"), []byte("xxabbc")
		var got []Match
		emit := func(m Match) bool { got = append(got, m); return true }
		if err := s.ScanBytes(first, false, emit); err != nil {
			t.Fatal(err)
		}
		before := s.Stats()
		if states == 4096 {
			if before.DFAFrozen || s.stream != nil || s.ordered.pos != uint64(len(first)) {
				t.Fatal("DFA path ran a shadow NFA")
			}
		} else if !before.DFAFrozen || s.stream != nil || s.ordered.pos != uint64(len(first)) {
			t.Fatal("frozen DFA did not transfer its live position")
		}
		if err := s.ScanBytes(second, false, emit); err != nil {
			t.Fatal(err)
		}
		after := s.Stats()
		if states == 2 && (after.DFAStates != before.DFAStates || after.DFABytes != before.DFABytes ||
			after.DFAHits != before.DFAHits || after.DFAMisses != before.DFAMisses) {
			t.Fatalf("frozen cache grew: before=%+v after=%+v", before, s.Stats())
		}
		if err := s.ScanBytes(nil, true, emit); err != nil {
			t.Fatal(err)
		}
		baseline, err := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping})
		if err != nil {
			t.Fatal(err)
		}
		data := append(append([]byte(nil), first...), second...)
		want, _ := scanPlanChunks(t, baseline, data, 0)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("live-state transfer changed matches: got=%v want=%v", got, want)
		}
	}
}

func FuzzLazyDFADifferential(f *testing.F) {
	f.Add(`ab+c`, []byte("abbbcxabbbc"), uint8(3), uint16(20))
	f.Add(`(a|b)*c`, []byte("ababcabc"), uint8(1), uint16(1))
	f.Add(`a+`, []byte("aaaaaaaa"), uint8(0), uint16(4))
	f.Fuzz(func(t *testing.T, expression string, data []byte, widthByte uint8, stateLimit uint16) {
		if len(expression) > 128 || len(data) > 512 {
			t.Skip()
		}
		rules := []Rule{{ID: 1, Expr: expression}}
		nfa, err := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping, Limits: Limits{MaxNFAStates: 1024}})
		if err != nil {
			return
		}
		dfa, err := CompileSet(rules, Options{
			MatchMode: FindAllNonOverlapping, EnableDFA: true,
			Limits: Limits{MaxNFAStates: 1024, MaxDFAStates: 1 + int(stateLimit%64), MaxDFABytes: 1 << 20},
		})
		if err != nil {
			t.Fatal(err)
		}
		// Unsupported groups use their tested NFA baseline; focus fuzz work
		// on groups that can actually enter the byte DFA.
		if stats := dfa.NewScanner().Stats(); !stats.DFAEligible || stats.DFAFrozen {
			return
		}
		want, _ := scanPlanChunks(t, nfa, data, 0)
		got, _ := scanPlanChunks(t, dfa, data, 1+int(widthByte%16))
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("expression=%q data=%x got=%v want=%v", expression, data, got, want)
		}
	})
}

func BenchmarkLazyDFA(b *testing.B) {
	expressions := []Expression{
		{ID: 1, Pattern: `https?://[a-z0-9./_-]+`},
		{ID: 2, Pattern: `[a-z_][a-z0-9_]{2,16}`},
		{ID: 3, Pattern: `[0-9]{1,4}(?:-[0-9]{1,4}){2}`},
	}
	db, err := Compile(expressions, CompileOptions{Mode: ModeStream})
	if err != nil {
		b.Fatal(err)
	}
	data := bytes.Repeat([]byte("visit https://example.com/path user_name 2026-10-24 "), 128)
	for _, enabled := range []bool{false, true} {
		b.Run(fmt.Sprintf("enabled=%t", enabled), func(b *testing.B) {
			stream, _ := db.OpenStream()
			dfa := newLazyDFA(db, lazyDFAConfig{})
			if dfa == nil || dfa.frozen {
				b.Fatal("benchmark not eligible for DFA")
			}
			if _, err := dfa.scan(data, nil); err != nil {
				b.Fatal(err)
			}
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if enabled {
					if n, err := dfa.scan(data, nil); err != nil || n != len(data) {
						b.Fatalf("DFA fallback: n=%d err=%v", n, err)
					}
				} else if err := stream.Scan(data, nil); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
