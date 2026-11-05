package acregexp

import (
	"bytes"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"
)

type literalTestHit struct {
	rule int
	end  int
}

func testLiteralIndex(t testing.TB, literals []Literal, backend LiteralBackend) *prefixIndex {
	t.Helper()
	p := &prefixIndex{backend: LiteralBackendAC}
	memory := prefixMemory{limit: 1 << 30}
	if !p.initIndex(&memory) {
		t.Fatal("cannot initialize test index")
	}
	for rule, literal := range literals {
		if !p.addLiteral(rule, literal, 0, &memory) {
			t.Fatal("cannot add test literal")
		}
	}
	p.finishFailures()
	if backend != LiteralBackendAC && !p.buildLiteralBackend(backend, &memory) {
		t.Fatalf("inapplicable forced backend %s", backend)
	}
	p.bytes = memory.used
	return p
}

func sortLiteralHits(hits []literalTestHit) {
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].end != hits[j].end {
			return hits[i].end < hits[j].end
		}
		return hits[i].rule < hits[j].rule
	})
}

func referenceLiteralHits(literals []Literal, data []byte) []literalTestHit {
	var hits []literalTestHit
	for end := 1; end <= len(data); end++ {
		for rule, literal := range literals {
			if end >= len(literal) && bytes.Equal(data[end-len(literal):end], literal) {
				hits = append(hits, literalTestHit{rule: rule, end: end})
			}
		}
	}
	return hits
}

func scanLiteralTest(t testing.TB, index *prefixIndex, data []byte, width int) ([]literalTestHit, *literalSearchMachine) {
	t.Helper()
	s := newLiteralSearcher(index)
	var protocol LiteralSearcher = s
	var hits []literalTestHit
	offset, last := 0, 0
	emit := func(node uint32, end int) bool {
		if end < 1 || end > len(data)-offset || offset+end < last {
			t.Fatalf("invalid or unordered chunk end %d, offset=%d last=%d", end, offset, last)
		}
		last = offset + end
		for out := index.nodes[node].output; out != 0; out = index.outputs[out].next {
			hits = append(hits, literalTestHit{rule: int(index.outputs[out].rule), end: last})
		}
		return true
	}
	if width == 0 {
		width = len(data) + 1
	}
	for offset < len(data) {
		end := offset + width
		if end > len(data) {
			end = len(data)
		}
		protocol.Scan(nil, emit)
		protocol.Scan(data[offset:end], emit)
		offset = end
	}
	protocol.Scan(nil, emit)
	sortLiteralHits(hits)
	return hits, s
}

func TestLiteralBackendOverlapsChunksAndAliases(t *testing.T) {
	for _, tc := range []struct {
		literals []Literal
		data     []byte
	}{
		{[]Literal{[]byte("a")}, []byte("aaaaaa")},
		{[]Literal{[]byte("aba")}, []byte("ababababa")},
		{[]Literal{[]byte{0, 255, 0}}, []byte{0, 255, 0, 255, 0, 0, 255, 0}},
		{[]Literal{[]byte("ab"), []byte("cab"), []byte("abcab"), []byte("ab")}, []byte("abcabcabcabab")},
		{[]Literal{[]byte("abcdefgh"), []byte("zabcdefgh"), []byte("abcdefgh1234")},
			[]byte("zzabcdefgh1234abcdefghzabcdefgh")},
		{[]Literal{[]byte("界汉é"), []byte("汉é"), []byte("é界")}, []byte("界汉é界汉é")},
		{[]Literal{bytes.Repeat([]byte("a"), 128)}, bytes.Repeat([]byte("a"), 2048)},
		{[]Literal{bytes.Repeat([]byte("a"), 128), append([]byte("b"), bytes.Repeat([]byte("a"), 127)...)},
			bytes.Repeat([]byte("a"), 2048)},
		{[]Literal{[]byte("abcdefghi"), []byte("xyz012345")}, nil},
	} {
		unique := make(map[string]bool)
		minLen := int(^uint(0) >> 1)
		for _, literal := range tc.literals {
			unique[string(literal)] = true
			if len(literal) < minLen {
				minLen = len(literal)
			}
		}
		want := referenceLiteralHits(tc.literals, tc.data)
		for _, backend := range []LiteralBackend{LiteralBackendAC, LiteralBackendBMH, LiteralBackendWuManber, LiteralBackendTwoWay} {
			if (backend == LiteralBackendBMH || backend == LiteralBackendTwoWay) && len(unique) != 1 || backend == LiteralBackendWuManber && minLen < 2 {
				continue
			}
			index := testLiteralIndex(t, tc.literals, backend)
			for _, width := range []int{0, 1, 2, 3, 7, 31, 129} {
				got, _ := scanLiteralTest(t, index, tc.data, width)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("backend=%s literals=%q width=%d got=%v want=%v", backend, tc.literals, width, got, want)
				}
			}
			if index.search != nil && len(index.search.atoms) != len(unique) {
				t.Fatal("duplicate literals were separately indexed")
			}
		}
	}
}

func TestLiteralBackendExhaustiveSmallAlphabet(t *testing.T) {
	for _, literals := range [][]Literal{
		{[]byte("aba")}, {[]byte("aa"), []byte("aba"), []byte("baab"), []byte("bb")},
	} {
		for _, backend := range []LiteralBackend{LiteralBackendAC, LiteralBackendBMH, LiteralBackendWuManber, LiteralBackendTwoWay} {
			if (backend == LiteralBackendBMH || backend == LiteralBackendTwoWay) && len(literals) != 1 {
				continue
			}
			index := testLiteralIndex(t, literals, backend)
			for size := 0; size <= 9; size++ {
				for word := 0; word < 1<<uint(size); word++ {
					data := make([]byte, size)
					for at := range data {
						data[at] = 'a' + byte(word>>uint(at)&1)
					}
					want := referenceLiteralHits(literals, data)
					for _, width := range []int{0, 1, 3} {
						got, _ := scanLiteralTest(t, index, data, width)
						if !reflect.DeepEqual(got, want) {
							t.Fatalf("backend=%s data=%q width=%d got=%v want=%v", backend, data, width, got, want)
						}
					}
				}
			}
		}
	}
}

func TestLiteralBackendWorkFallbackAndReset(t *testing.T) {
	for _, backend := range []LiteralBackend{LiteralBackendBMH, LiteralBackendWuManber} {
		literals := []Literal{bytes.Repeat([]byte("a"), 128)}
		if backend == LiteralBackendWuManber {
			// The first candidate in the suffix bucket matches before a
			// later candidate may exhaust verification work. The handoff
			// must neither lose nor duplicate that buffered hit.
			literals = []Literal{append([]byte("b"), bytes.Repeat([]byte("a"), 127)...), literals[0]}
		}
		index := testLiteralIndex(t, literals, backend)
		data := bytes.Repeat([]byte("a"), 8192)
		for _, width := range []int{0, 1, 7, 4096} {
			got, s := scanLiteralTest(t, index, data, width)
			if !s.fallback || !reflect.DeepEqual(got, referenceLiteralHits(literals, data)) {
				t.Fatalf("unsafe/missing bounded-work fallback: backend=%s width=%d fallback=%t", backend, width, s.fallback)
			}
			if width == 0 && s.checks > uint64(len(data))*10+512 {
				t.Fatalf("verification work is not bounded: %d", s.checks)
			}
			if len(s.history) != 127 {
				t.Fatal("history storage depends on input length")
			}
			s.Reset()
			if s.fallback || s.checks != 0 || s.size != 0 || s.stopped {
				t.Fatal("Reset retained search state")
			}
			hits := 0
			s.Scan(data, func(uint32, int) bool { hits++; return false })
			s.Scan(data, func(uint32, int) bool { hits++; return true })
			if hits != 1 || !s.stopped {
				t.Fatal("callback stop did not remain stopped")
			}
		}
		negative := bytes.Repeat([]byte("x"), 8192)
		_, s := scanLiteralTest(t, index, negative, 0)
		if s.fallback || s.checks*4 > uint64(len(negative)) {
			t.Fatalf("negative input did not skip work: backend=%s checks=%d", backend, s.checks)
		}
	}
}

func TestLiteralBackendWarmAllocationsAndNilCallback(t *testing.T) {
	for _, backend := range []LiteralBackend{LiteralBackendAC, LiteralBackendBMH, LiteralBackendWuManber, LiteralBackendTwoWay} {
		index := testLiteralIndex(t, []Literal{[]byte("abcdefghij")}, backend)
		s := newLiteralSearcher(index)
		s.Scan([]byte("abcde"), nil)
		var ends []int
		s.Scan([]byte("fghij"), func(_ uint32, end int) bool { ends = append(ends, end); return true })
		if !reflect.DeepEqual(ends, []int{5}) {
			t.Fatalf("nil callback discarded partial history: %s %v", backend, ends)
		}
		data := bytes.Repeat([]byte("xabcdefghij"), 128)
		emit := func(uint32, int) bool { return true }
		allocs := testing.AllocsPerRun(50, func() { s.Scan(data, emit) })
		if allocs != 0 {
			t.Fatalf("%s warm scan allocates: %f", backend, allocs)
		}
	}
}

func TestLiteralBackendLongNegativeProbeReduction(t *testing.T) {
	literals := make([]Literal, 16)
	for i := range literals {
		literals[i] = Literal(fmt.Sprintf("longkeyword%02d", i))
	}
	index := testLiteralIndex(t, literals, LiteralBackendWuManber)
	data := bytes.Repeat([]byte("x"), 32*1024)
	got, s := scanLiteralTest(t, index, data, 0)
	if len(got) != 0 || s.checks*4 > uint64(len(data)) {
		t.Fatalf("long-keyword negative probes failed to reduce work: hits=%d checks=%d bytes=%d", len(got), s.checks, len(data))
	}
}

func forceProgramLiteralBackend(t testing.TB, p *Program, backend LiteralBackend) bool {
	t.Helper()
	if p.ordered == nil {
		return false
	}
	for _, index := range []*prefixIndex{p.ordered.prefix, p.ordered.gate} {
		if index == nil {
			continue
		}
		index.search, index.backend = nil, LiteralBackendAC
		if backend != LiteralBackendAC {
			memory := prefixMemory{used: index.bytes, limit: 1 << 30}
			if !index.buildLiteralBackend(backend, &memory) {
				return false
			}
			index.bytes = memory.used
		}
	}
	return true
}

func TestPrefilterBackendDifferential(t *testing.T) {
	for _, tc := range []struct {
		rules []Rule
		data  string
		mode  InputMode
	}{
		{[]Rule{{Expr: `longprefix[0-9]+`}}, "xlongprefix12 longprefix3z", ByteMode},
		{[]Rule{{Expr: `[a-c]{1,4}longtoken[0-9]+`}}, "zzablongtoken12 aaalongtoken7", ByteMode},
		{[]Rule{{Expr: `.*longkeyword`}}, "xlongkeywordxlongkeyword", ByteMode},
		{[]Rule{{Expr: `longprefix.*longsuffix`}}, "xxlongprefix1longsuffix longprefix2missing", ByteMode},
		{[]Rule{{Expr: `(?:abcdefghij|uvwxyz0123).*z`}}, "xxabcdefghijqz uvwxyz0123z", ByteMode},
		{[]Rule{{Expr: `.*(?:abcdefghij|uvwxyz0123456789)`}}, "xxuvwxyz0123456789q", ByteMode},
		{[]Rule{{Expr: `longprefix[a-z]+\K[0-9]+`}}, "longprefixabc12 longprefixz3", ByteMode},
		{[]Rule{{Expr: `(?m:^longprefix[0-9]+$)`}}, "longprefix12\nxxlongprefix3\nlongprefix7\n", ByteMode},
		{[]Rule{{Expr: `longprefix[0-9]+`}, {ID: 1, Expr: `a*?`, Priority: 1}}, "alongprefix12x", ByteMode},
		{[]Rule{{Expr: `中文内容标记[a-z]+`}}, "xx中文内容标记abc 中文内容标记z", UTF8Mode},
		{[]Rule{{Expr: `\xA9abcdefghij[a-z]+`}, {ID: 1, Expr: `(*UTF8)éabcdefghij[0-9]+`}},
			"éabcdefghijzz éabcdefghij77", ByteMode},
	} {
		for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			off, err := CompileSet(tc.rules, Options{InputMode: tc.mode, MatchMode: mode, DisablePrefilter: true})
			if err != nil {
				t.Fatal(err)
			}
			want, _ := scanPlanChunks(t, off, []byte(tc.data), 0)
			for _, dfa := range []bool{false, true} {
				for _, backend := range []LiteralBackend{LiteralBackendAC, LiteralBackendBMH, LiteralBackendWuManber, LiteralBackendTwoWay} {
					p, err := CompileSet(tc.rules, Options{InputMode: tc.mode, MatchMode: mode, EnableDFA: dfa, EnableWM: true})
					if err != nil {
						t.Fatal(err)
					}
					if !forceProgramLiteralBackend(t, p, backend) {
						continue
					}
					for _, width := range []int{-1, 0, 1, 2, 3, 7, 31} {
						got, _ := scanGateChunks(t, p, []byte(tc.data), width)
						if !reflect.DeepEqual(got, want) {
							t.Fatalf("backend=%s rules=%v dfa=%t width=%d got=%v want=%v", backend, tc.rules, dfa, width, got, want)
						}
					}
				}
			}
		}
	}
}

func TestPrefilterBackendSelectionAndBudgets(t *testing.T) {
	for _, gate := range []bool{false, true} {
		for _, count := range []int{1, 8, 33} {
			rules := make([]Rule, count)
			for i := range rules {
				expr := fmt.Sprintf("longkeyword%02d[a-z]+", i)
				if gate {
					expr = fmt.Sprintf(".*longkeyword%02d", i)
				}
				rules[i] = Rule{ID: uint32(i), Expr: expr}
			}
			for _, enableWM := range []bool{false, true} {
				p, err := CompileSet(rules, Options{EnableWM: enableWM})
				if err != nil {
					t.Fatal(err)
				}
				want := LiteralBackendAC
				if count == 1 {
					want = LiteralBackendBMH
				} else if count <= 32 && enableWM {
					want = LiteralBackendWuManber
				}
				index := p.ordered.prefix
				if gate {
					index = p.ordered.gate
				}
				if index == nil || index.backend != want {
					t.Fatalf("selection gate=%t count=%d enableWM=%t index=%+v want=%s", gate, count, enableWM, index, want)
				}
				for _, a := range p.Explain() {
					got, reason := a.PrefilterBackend, a.PrefilterBackendReason
					if gate {
						got, reason = a.GateBackend, a.GateBackendReason
					}
					if got != want || reason == "" {
						t.Fatalf("Explain did not report actual backend: %+v", a)
					}
				}
				data := []byte("xxlongkeyword00abc longkeyword07tail")
				ref, _ := scanPlanChunks(t, p, data, 1)
				for _, limit := range []int64{1, 4096, index.bytes - 1, index.bytes, index.bytes + 1} {
					bounded, err := CompileSet(rules, Options{EnableWM: enableWM, Limits: Limits{MaxACBytes: limit}})
					if err != nil {
						t.Fatal(err)
					}
					actual, scanner := scanGateChunks(t, bounded, data, 1)
					stats := scanner.Stats()
					if stats.PrefilterBytes+stats.GateBytes+stats.FirstSetBytes > limit || !reflect.DeepEqual(actual, ref) {
						t.Fatalf("unsafe budget fallback: gate=%t count=%d limit=%d stats=%+v got=%v want=%v",
							gate, count, limit, stats, actual, ref)
					}
				}
				if index.search != nil {
					// Removing only the optional skip-table allowance must
					// keep the exact compact AC optimization available.
					extra := int64(2304+128) + int64(len(index.search.atoms))*32 +
						int64(len(index.search.pool)+index.search.maxLen-1)
					bounded, err := CompileSet(rules, Options{EnableWM: enableWM, Limits: Limits{MaxACBytes: index.bytes - extra}})
					if err != nil {
						t.Fatal(err)
					}
					stats := bounded.NewScanner().Stats()
					got := stats.PrefilterBackend
					if gate {
						got = stats.GateBackend
					}
					if got != LiteralBackendAC {
						t.Fatalf("skip-table exhaustion did not retain the bounded AC: %+v", stats)
					}
				}
			}
		}
	}
	aliases := make([]Rule, 16)
	for i := range aliases {
		aliases[i] = Rule{ID: uint32(i), Expr: "longkeyword[a-z]+"}
	}
	p, err := CompileSet(aliases, Options{EnableWM: true})
	if err != nil || p.ordered.prefix.backend != LiteralBackendBMH || len(p.ordered.prefix.search.atoms) != 1 {
		t.Fatalf("global deduplication lost: err=%v", err)
	}
	for _, backend := range []LiteralBackend{LiteralBackendNone, LiteralBackendAC, LiteralBackendBMH, LiteralBackendWuManber, LiteralBackendTwoWay} {
		if backend.String() == "" {
			t.Fatal("empty backend label")
		}
	}
}

func TestPrefilterBackendStreamingValidationAndAllocations(t *testing.T) {
	for _, gate := range []bool{false, true} {
		for _, count := range []int{1, 8} {
			rules := make([]Rule, count)
			for i := range rules {
				expr := fmt.Sprintf("longkeyword%02d[a-z]+", i)
				if gate {
					expr = fmt.Sprintf(".*longkeyword%02d", i)
				}
				rules[i] = Rule{ID: uint32(i), Expr: expr}
			}
			options := Options{EnableWM: true, EnableDFA: true}
			if !gate {
				options.MatchMode = FindAllNonOverlapping
			}
			p, err := CompileSet(rules, options)
			if err != nil {
				t.Fatal(err)
			}
			s := p.NewScanner()
			data := []byte("xlongkeyword00tail xlongkeyword07end ")
			if gate && count == 1 {
				data = []byte("xlongkeyword07tail ")
			}
			// A rare subset can appear only once per chunk. Warm through
			// the promotion threshold before measuring the steady state.
			for warm := 0; warm <= defaultDFAPromoteAfter; warm++ {
				if err := s.ScanBytes(data, false, nil); err != nil {
					t.Fatal(err)
				}
			}
			before := s.Stats()
			allocs := testing.AllocsPerRun(20, func() {
				if err := s.ScanBytes(data, false, nil); err != nil {
					t.Fatal(err)
				}
			})
			if allocs != 0 {
				t.Fatalf("backend warm scan allocates: gate=%t count=%d allocs=%f", gate, count, allocs)
			}
			after := s.Stats()
			if after.DFABytes != before.DFABytes || after.DFAMisses != before.DFAMisses {
				t.Fatal("backend allocation test did not reach a stable DFA cache")
			}
			if gate && after.GateSearchChecks <= before.GateSearchChecks ||
				!gate && after.PrefilterSearchChecks <= before.PrefilterSearchChecks {
				t.Fatal("warm allocation test did not exercise the literal backend")
			}
			s.Reset()
			if stats := s.Stats(); stats.PrefilterSearchChecks != 0 || stats.GateSearchChecks != 0 ||
				stats.PrefilterSearchFallback || stats.GateSearchFallback {
				t.Fatal("Reset retained backend work/fallback")
			}
		}
	}
	p, err := CompileSet([]Rule{{Expr: `abcdefghij[0-9]+?`}}, Options{InputMode: UTF8Mode})
	if err != nil {
		t.Fatal(err)
	}
	hits := 0
	err = p.NewScanner().ScanBytes([]byte("abcdefghij1x\xff"), true, func(Match) bool { hits++; return true })
	if err == nil || !strings.Contains(err.Error(), "UTF-8") || hits != 1 {
		t.Fatalf("backend/FindAny hid invalid input: hits=%d err=%v", hits, err)
	}
	if err := p.NewScanner().ScanBytes([]byte("abcdefghij1"), true, func(Match) bool { return false }); err != ErrScanTerminated {
		t.Fatalf("backend changed callback termination: %v", err)
	}
	p, err = CompileSet([]Rule{{Expr: `.*abcdefghij`}}, Options{InputMode: UTF8Mode})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.NewScanner().ScanBytes([]byte("x\xff"), true, nil); err == nil {
		t.Fatal("complete gate rejection hid invalid UTF-8")
	}
}

func TestPrefilterBackendConcurrentScanners(t *testing.T) {
	rules := make([]Rule, 8)
	for i := range rules {
		expr := fmt.Sprintf("longkeyword%02d[0-9]+", i)
		if i%2 != 0 {
			expr = fmt.Sprintf("(*UTF8)界longkeyword%02d[a-z]+", i)
		}
		rules[i] = Rule{ID: uint32(i), Expr: expr}
	}
	p, err := CompileSet(rules, Options{EnableWM: true, MatchMode: FindAllNonOverlapping})
	if err != nil {
		t.Fatal(err)
	}
	if p.NewScanner().Stats().PrefilterBackend != LiteralBackendWuManber {
		t.Fatal("parallel test did not select Wu-Manber")
	}
	off, err := CompileSet(rules, Options{DisablePrefilter: true, MatchMode: FindAllNonOverlapping})
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("longkeyword0012 界longkeyword01abc longkeyword0234 界longkeyword03xyz")
	want, _ := scanPlanChunks(t, off, data, 0)
	for width := 1; width <= 8; width++ {
		width := width
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			t.Parallel()
			for round := 0; round < 16; round++ {
				got, _ := scanGateChunks(t, p, data, width)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("shared index changed independent scans: got=%v want=%v", got, want)
				}
			}
		})
	}
}

func FuzzLiteralBackendDifferential(f *testing.F) {
	f.Add([]byte{1, 4, 2, 0, 3, 1, 5, 6}, []byte("ababacababcdefgh"), uint8(1))
	f.Add([]byte{0, 0, 0, 0, 0, 0}, bytes.Repeat([]byte("a"), 128), uint8(7))
	f.Fuzz(func(t *testing.T, choices, input []byte, width uint8) {
		if len(choices) < 4 || len(choices) > 96 || len(input) > 256 {
			return
		}
		literals := make([]Literal, 1+int(choices[0]%8))
		alphabet := []byte("aaabbcxyz\x00\xff")
		for i := range literals {
			size := 2 + int(choices[(i+1)%len(choices)]%31)
			literals[i] = make([]byte, size)
			for j := range literals[i] {
				literals[i][j] = alphabet[int(choices[(i+j)%len(choices)])%len(alphabet)]
			}
		}
		data := append([]byte(nil), input...)
		for _, literal := range literals {
			data = append(data, literal...)
		}
		for _, set := range [][]Literal{literals[:1], literals} {
			want := referenceLiteralHits(set, data)
			for _, backend := range []LiteralBackend{LiteralBackendAC, LiteralBackendBMH, LiteralBackendWuManber, LiteralBackendTwoWay} {
				if (backend == LiteralBackendBMH || backend == LiteralBackendTwoWay) && len(set) != 1 {
					continue
				}
				index := testLiteralIndex(t, set, backend)
				got, _ := scanLiteralTest(t, index, data, int(width%33))
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("backend=%s literals=%x data=%x width=%d got=%v want=%v", backend, set, data, width, got, want)
				}
			}
		}
	})
}

func FuzzPrefilterBackendDifferential(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 4, 5}, []byte("longprefixabc1"), uint8(1))
	f.Add([]byte{3, 2, 5, 1, 0, 0}, []byte("éabcdefghij77"), uint8(2))
	f.Add([]byte{8, 0, 8, 1, 8, 2}, []byte("long-literal aliases"), uint8(1))
	f.Fuzz(func(t *testing.T, choices, input []byte, width uint8) {
		if len(choices) < 6 || len(choices) > 24 || len(input) > 128 {
			return
		}
		catalog := []string{`longprefix[a-z]+`, `.*longkeyword`, `[a-c]{1,3}longtoken[0-9]+`,
			`(?:abcdefghij|uvwxyz0123).*z`, `longprefix[a-z]+\K[0-9]+`,
			`(?m:^longprefix[a-z]+$)`, `a*?`, `(*UTF8)éabcdefghij[0-9]+`,
			strings.Repeat("ab", 32) + `[0-9]+`, `.*` + strings.Repeat("ab", 32),
			`(*UTF8)` + strings.Repeat("界é", 8) + `[a-z]+`}
		rules := make([]Rule, 3)
		for i := range rules {
			rules[i] = Rule{ID: uint32(3 - i), Expr: catalog[int(choices[i*2])%len(catalog)],
				Priority: int(int8(choices[i*2+1])) % 3}
		}
		alphabet := []rune("abcxyz 79\né界")
		text := make([]rune, len(input))
		for i, b := range input {
			text[i] = alphabet[int(b)%len(alphabet)]
		}
		data := []byte(string(text) + "longprefixabc7 longkeyword éabcdefghij77 uvwxyz0123z " +
			strings.Repeat("ab", 32) + "77 " + strings.Repeat("界é", 8) + "xyz")
		for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			off, err := CompileSet(rules, Options{MatchMode: mode, DisablePrefilter: true})
			if err != nil {
				t.Fatal(err)
			}
			want, _ := scanPlanChunks(t, off, data, 0)
			for _, backend := range []LiteralBackend{LiteralBackendAC, LiteralBackendBMH, LiteralBackendWuManber, LiteralBackendTwoWay} {
				p, err := CompileSet(rules, Options{MatchMode: mode, EnableWM: true, EnableDFA: true,
					Limits: Limits{MaxDFAStates: 1 + int(width%16)}})
				if err != nil {
					t.Fatal(err)
				}
				if !forceProgramLiteralBackend(t, p, backend) {
					continue
				}
				got, _ := scanGateChunks(t, p, data, int(width%17)-1)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("backend=%s rules=%v data=%x width=%d got=%v want=%v", backend, rules, data, width, got, want)
				}
			}
		}
	})
}

func BenchmarkLiteralBackends(b *testing.B) {
	for _, count := range []int{1, 16} {
		literals := make([]Literal, count)
		for i := range literals {
			literals[i] = Literal(fmt.Sprintf("longkeyword%02d", i))
		}
		for _, dense := range []bool{false, true} {
			data := bytes.Repeat([]byte("x"), 32*1024)
			if dense {
				data = bytes.Repeat([]byte("longkeyword00longkeyword07 "), 1024)
			}
			for _, backend := range []LiteralBackend{LiteralBackendAC, LiteralBackendBMH, LiteralBackendWuManber, LiteralBackendTwoWay} {
				if (backend == LiteralBackendBMH || backend == LiteralBackendTwoWay) && count != 1 {
					continue
				}
				b.Run(fmt.Sprintf("count=%d/dense=%t/backend=%s", count, dense, backend), func(b *testing.B) {
					index := testLiteralIndex(b, literals, backend)
					s := newLiteralSearcher(index)
					emit := func(uint32, int) bool { return true }
					s.Scan(data, emit)
					b.SetBytes(int64(len(data)))
					b.ReportAllocs()
					b.ResetTimer()
					for i := 0; i < b.N; i++ {
						s.Scan(data, emit)
					}
				})
			}
		}
	}
}

func BenchmarkPrefilterBackendPipeline(b *testing.B) {
	for _, gate := range []bool{false, true} {
		for _, count := range []int{1, 16} {
			rules := make([]Rule, count)
			for i := range rules {
				expr := fmt.Sprintf("longkeyword%02d[a-z]+", i)
				if gate {
					expr = fmt.Sprintf(".*longkeyword%02d", i)
				}
				rules[i] = Rule{ID: uint32(i), Expr: expr}
			}
			for _, dense := range []bool{false, true} {
				data := bytes.Repeat([]byte("x"), 4096)
				if dense {
					data = bytes.Repeat([]byte("longkeyword00tail longkeyword07end "), 128)
				}
				backends := []LiteralBackend{LiteralBackendAC, LiteralBackendBMH}
				if count == 1 {
					backends = append(backends, LiteralBackendTwoWay)
				} else {
					backends[1] = LiteralBackendWuManber
				}
				for _, backend := range backends {
					b.Run(fmt.Sprintf("gate=%t/count=%d/dense=%t/backend=%s", gate, count, dense, backend), func(b *testing.B) {
						p, err := CompileSet(rules, Options{EnableWM: true, EnableDFA: true, MatchMode: FindAllNonOverlapping})
						if err != nil {
							b.Fatal(err)
						}
						if !forceProgramLiteralBackend(b, p, backend) {
							b.Fatal("inapplicable pipeline backend")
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
