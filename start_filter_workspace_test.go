package acregexp

import (
	"bytes"
	"fmt"
	"reflect"
	"runtime"
	"testing"
)

// Preserve the pre-workspace traversal as an exact-output reference. Hand-built
// expected filters below independently check its conservative semantics.
func referenceStartFilter(states []nfaState, start int) startFilter {
	if start < 0 || start >= len(states) {
		return startFilter{}
	}
	seen := make([]bool, len(states))
	pending := []int{start}
	var ranges []rune
	hasChar, unknown, nullable := false, false, false
	for len(pending) != 0 {
		index := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if index < 0 || index >= len(states) || seen[index] || unknown || nullable {
			continue
		}
		seen[index] = true
		state := &states[index]
		switch state.Kind {
		case stateEpsilon, stateAssert:
			pending = append(pending, state.Out1, state.Out2)
		case stateMatch:
			nullable = true
		case stateChar:
			hasChar = true
			if state.Special != 0 || state.Any || state.AnyNoNL || state.Fold {
				unknown = true
				continue
			}
			if len(state.Ranges) != 0 {
				ranges = unionRuneRanges(ranges, state.Ranges)
			} else {
				ranges = unionRuneRanges(ranges, []rune{state.Rune, state.Rune})
			}
		}
	}
	if !hasChar || unknown || nullable || len(ranges) == 0 {
		return startFilter{}
	}
	return startFilter{enabled: true, ranges: ranges}
}

func checkStartFilterWorkspace(t testing.TB, states []nfaState, starts []int) []startFilter {
	t.Helper()
	want := make([]startFilter, len(starts))
	for i, start := range starts {
		want[i] = referenceStartFilter(states, start)
	}
	got := buildStartFilters(states, starts)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("filters=%+v want=%+v starts=%v", got, want, starts)
	}
	return got
}

func TestStartFilterWorkspaceGraphs(t *testing.T) {
	states := []nfaState{
		{Kind: stateEpsilon, Out1: 1, Out2: 2},
		{Kind: stateAssert, Assert: assertBeginLine, Out1: 3, Out2: -1},
		{Kind: stateEpsilon, Out1: 4, Out2: 0}, // Shared cycle.
		{Kind: stateChar, Rune: 'a'},
		{Kind: stateChar, Ranges: []rune{'c', 'f'}},
		{Kind: stateMatch},
		{Kind: stateEpsilon, Out1: 3, Out2: 5}, // Nullable disables filtering.
		{Kind: stateChar, Any: true},
		{Kind: stateEpsilon, Out1: 7, Out2: 3},
		{Kind: stateFail},
		{Kind: stateEpsilon, Out1: -1, Out2: 1000},
		{Kind: stateEpsilon, Out1: 0, Out2: 6},
		{Kind: stateAssert, Assert: assertResetStart, Out1: 3, Out2: -1},
		{Kind: stateChar, Rune: 'K', Fold: true},
		{Kind: stateChar, Special: specialHorizontal},
		{Kind: stateChar, AnyNoNL: true},
		{Kind: stateEpsilon, Out1: 9, Out2: 9},
		{Kind: 255, Out1: 3}, // Unknown kinds do not add consuming paths.
		{Kind: stateChar, Rune: '中'},
	}
	expected := make([]startFilter, len(states))
	for _, index := range []int{0, 2} {
		expected[index] = startFilter{enabled: true, ranges: []rune{'a', 'a', 'c', 'f'}}
	}
	for _, index := range []int{1, 3, 12} {
		expected[index] = startFilter{enabled: true, ranges: []rune{'a', 'a'}}
	}
	expected[4] = startFilter{enabled: true, ranges: []rune{'c', 'f'}}
	expected[18] = startFilter{enabled: true, ranges: []rune{'中', '中'}}
	before := fmt.Sprintf("%#v", states)
	var starts []int
	// Both root orders, repeated roots, invalid roots and roots after early
	// nullable/unknown exits must never inherit a previous root's seen bits.
	// Nine passes also cross the byte-generation rollover.
	for round := 0; round < 9; round++ {
		starts = append(starts, -1, len(states), len(states)+1)
		for i := range states {
			index := i
			if round%2 != 0 {
				index = len(states) - 1 - i
			}
			starts = append(starts, index, 0)
		}
	}
	for repeat := 0; repeat < 2; repeat++ {
		got := checkStartFilterWorkspace(t, states, starts)
		for i, start := range starts {
			want := startFilter{}
			if start >= 0 && start < len(states) {
				want = expected[start]
			}
			if !reflect.DeepEqual(got[i], want) {
				t.Fatalf("root=%d filter=%+v want=%+v", start, got[i], want)
			}
		}
		// Returned filters must not share mutable output ranges.
		got[3].ranges[0] = 'Z'
		if !reflect.DeepEqual(got[4], expected[0]) {
			t.Fatal("separate root filters share output ranges")
		}
	}
	if fmt.Sprintf("%#v", states) != before {
		t.Fatal("start-filter construction mutated the graph")
	}
	for _, graph := range [][]nfaState{nil, {}, states} {
		checkStartFilterWorkspace(t, graph, nil)
		checkStartFilterWorkspace(t, graph, []int{-1, len(graph)})
	}
}

func TestStartFilterWorkspaceDormantRootRollover(t *testing.T) {
	states := []nfaState{
		{Kind: stateChar, Rune: 'a'},
		{Kind: stateChar, Rune: 'b'},
		{Kind: stateMatch},
		{Kind: stateChar, Any: true},
	}
	for _, between := range []int{1, 2, 3} {
		starts := []int{0}
		for i := 0; i < 254; i++ {
			starts = append(starts, between)
		}
		// Root 0 keeps its first generation until exactly the wrap point.
		starts = append(starts, 0)
		got := checkStartFilterWorkspace(t, states, starts)
		want := startFilter{enabled: true, ranges: []rune{'a', 'a'}}
		if !reflect.DeepEqual(got[255], want) {
			t.Fatalf("between=%d dormant root was not revisited: %+v", between, got[255])
		}
	}
}

func startFilterWorkspaceGraph(count, length int) ([]nfaState, []int) {
	states := make([]nfaState, count*(length+2))
	starts := make([]int, count)
	for i := range starts {
		starts[i] = i * (length + 2)
		for j := 0; j <= length; j++ {
			index := starts[i] + j
			states[index] = nfaState{Kind: stateChar, Rune: 'K', Out1: index + 1, Out2: -1}
		}
		states[starts[i]+length+1] = nfaState{Kind: stateMatch, Out1: -1, Out2: -1}
	}
	return states, starts
}

func TestStartFilterWorkspaceAllocation(t *testing.T) {
	states, starts := startFilterWorkspaceGraph(1000, 64)
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	filters := buildStartFilters(states, starts)
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(states)
	for _, filter := range filters {
		if !filter.enabled || !reflect.DeepEqual(filter.ranges, []rune{'K', 'K'}) {
			t.Fatal("allocation probe changed filter results")
		}
	}
	// One bitmap, per-root retained filter/ranges and modest DFS scratch.
	// The old per-root whole-graph bitmap exceeds this by hundreds of times.
	limit := uint64(len(states) + 64*len(starts) + 64<<10)
	allocated := after.TotalAlloc - before.TotalAlloc
	t.Logf("states=%d roots=%d allocated=%d limit=%d", len(states), len(starts), allocated, limit)
	if allocated > limit {
		t.Fatalf("start-filter workspace allocated %d bytes, limit %d", allocated, limit)
	}
}

func scanStartFilterWorkspace(t testing.TB, db *Database, input []byte, width int) []Match {
	t.Helper()
	var matches []Match
	emit := func(m Match) error { matches = append(matches, m); return nil }
	var err error
	switch db.mode {
	case ModeBlock:
		err = db.Scan(input, emit)
	case ModeVectored:
		var chunks [][]byte
		for offset := 0; offset < len(input); offset += width {
			chunks = append(chunks, input[offset:min(offset+width, len(input))])
		}
		err = db.ScanVectored(chunks, emit)
	case ModeStream:
		var stream *Stream
		stream, err = db.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		for offset := 0; offset < len(input); offset += width {
			if err = stream.Scan(input[offset:min(offset+width, len(input))], emit); err != nil {
				t.Fatal(err)
			}
		}
		err = stream.Close(emit)
	}
	if err != nil {
		t.Fatal(err)
	}
	return matches
}

func TestStartFilterWorkspacePersistence(t *testing.T) {
	expressions := []Expression{
		{ID: 1, Pattern: `a[bc]+`, Flags: FlagSOMLeftmost},
		{ID: 2, Pattern: `(?:x|ab)`, Flags: FlagSOMLeftmost},
		{ID: 3, Pattern: `\Aq\Kz`, Flags: FlagSOMLeftmost},
		{ID: 4, Pattern: `[中é]+`, Flags: FlagUTF8 | FlagSOMLeftmost},
		{ID: 5, Pattern: `b?`, Flags: FlagAllowEmpty},
		{ID: 6, Pattern: `K+`, Flags: FlagCaseless | FlagSOMLeftmost},
		{ID: 7, Pattern: `\R|\h`, Flags: FlagUTF8},
	}
	input := []byte("qzabbbx中éKk\r\n \n")
	for _, mode := range []Mode{ModeBlock, ModeStream, ModeVectored} {
		t.Run(fmt.Sprint(mode), func(t *testing.T) {
			db, err := Compile(expressions, CompileOptions{Mode: mode})
			if err != nil {
				t.Fatal(err)
			}
			checkStartFilterWorkspace(t, db.states, db.starts)
			checkStartFilterWorkspace(t, db.states, db.byteStarts)
			encoded, err := db.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			restored, err := Deserialize(encoded)
			if err != nil {
				t.Fatal(err)
			}
			again, err := restored.MarshalBinary()
			if err != nil || !bytes.Equal(encoded, again) {
				t.Fatal("filter rebuilding changed database bytes")
			}
			if !reflect.DeepEqual(db.startFilters, restored.startFilters) ||
				!reflect.DeepEqual(db.byteStartFilters, restored.byteStartFilters) {
				t.Fatal("deserialization rebuilt different filters")
			}
			unfiltered := *db
			unfiltered.startFilters, unfiltered.byteStartFilters = nil, nil
			for _, width := range []int{1, 7, len(input)} {
				want := scanStartFilterWorkspace(t, &unfiltered, input, width)
				for _, candidate := range []*Database{db, restored} {
					if got := scanStartFilterWorkspace(t, candidate, input, width); !reflect.DeepEqual(got, want) {
						t.Fatalf("width=%d got=%v want=%v", width, got, want)
					}
				}
			}
		})
	}
}

func FuzzStartFilterWorkspace(f *testing.F) {
	for _, raw := range [][]byte{nil, {0}, {1, 2, 3, 4, 5, 6, 7, 8},
		bytes.Repeat([]byte{0, 255, 0, 0, 0, 97, 99, 102}, 16),
		bytes.Repeat([]byte{2, 0, 1, 0, 9, 128, 255, 0}, 16)} {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 512 {
			return
		}
		states := make([]nfaState, 1+len(raw)/8)
		for i := range states {
			var data [8]byte
			if i*8 < len(raw) {
				copy(data[:], raw[i*8:])
			}
			s := &states[i]
			s.Kind = data[0] % 6
			s.Out1, s.Out2 = int(data[1])%(len(states)+2)-1, int(data[2])%(len(states)+2)-1
			s.Any, s.AnyNoNL, s.Fold = data[3]&1 != 0, data[3]&2 != 0, data[3]&4 != 0
			if data[3]&8 != 0 {
				s.Special = specialHorizontal
			}
			s.Assert, s.Rune = data[4]%(assertEndBeforeFinalNL+1), rune(data[5])
			if data[3]&16 != 0 {
				lo, hi := min(data[6], data[7]), max(data[6], data[7])
				s.Ranges = []rune{rune(lo), rune(hi)}
			}
		}
		starts := []int{-1, len(states), 0}
		for i := range states {
			starts = append(starts, i, len(states)-1-i, 0)
		}
		checkStartFilterWorkspace(t, states, starts)
	})
}

func BenchmarkStartFilterWorkspace(b *testing.B) {
	for _, count := range []int{1, 100, 1000, 10000} {
		b.Run(fmt.Sprintf("roots=%d", count), func(b *testing.B) {
			states, starts := startFilterWorkspaceGraph(count, 64)
			b.ReportAllocs()
			b.ResetTimer()
			var filters []startFilter
			for i := 0; i < b.N; i++ {
				filters = buildStartFilters(states, starts)
			}
			b.StopTimer()
			for _, filter := range filters {
				if !filter.enabled || !reflect.DeepEqual(filter.ranges, []rune{'K', 'K'}) {
					b.Fatal("measured filters changed")
				}
			}
			runtime.KeepAlive(states)
		})
	}
	b.Run("deep=100000", func(b *testing.B) {
		states := make([]nfaState, 100002)
		for i := 0; i < 100000; i++ {
			states[i] = nfaState{Kind: stateEpsilon, Out1: i + 1, Out2: -1}
		}
		states[100000] = nfaState{Kind: stateChar, Rune: 'x', Out1: 100001}
		states[100001] = nfaState{Kind: stateMatch}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			filters := buildStartFilters(states, []int{0})
			if !filters[0].enabled || !filters[0].allows('x', true, false) {
				b.Fatal("deep traversal changed")
			}
		}
	})
}

func BenchmarkStartFilterCompile(b *testing.B) {
	for _, count := range []int{1, 1000, 10000} {
		b.Run(fmt.Sprintf("rules=%d", count), func(b *testing.B) {
			rules := workloadRules(count, 64, "prefix")
			b.ReportAllocs()
			b.ResetTimer()
			var p *Program
			var err error
			for i := 0; i < b.N; i++ {
				p, err = CompileSet(rules, workloadOptions("auto-dfa"))
				if err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			if len(p.db.states) != count*66 || len(p.db.byteStartFilters) != count {
				b.Fatal("measured compile graph changed")
			}
		})
	}
}
