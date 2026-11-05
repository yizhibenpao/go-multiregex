package acregexp

import (
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"
)

func mixedPolicyExpressions(hamming, dense bool) []Expression {
	main := approximateAlternatingExpression(hamming)
	companion := Expression{ID: 11, Pattern: "x+", Flags: FlagQuiet,
		Extensions: &ExpressionExtensions{HasMaxLength: true, MaxLength: 2}}
	if dense {
		companion = approximateAlternatingExpression(hamming)
		companion.ID = 11
		companion.Extensions.HasMaxLength, companion.Extensions.MaxLength = true, 2
	}
	return []Expression{main, companion}
}

// Check every tuple independently, including the later start required by the
// bounded companion. Do not assume callback ordering across expression IDs.
func mixedPolicyHandler(hamming, dense bool, counts *[2]uint64) MatchHandler {
	return func(match Match) error {
		index := 0
		if match.ID == 11 && dense {
			index = 1
		} else if match.ID != 7 {
			return fmt.Errorf("unexpected match: %v", match)
		}
		counts[index]++
		end := counts[index]
		if hamming {
			end *= 2
		}
		var from uint64
		if index == 1 {
			from = end - 1
			if end%2 == 0 {
				from--
			}
		}
		if want := (Match{ID: match.ID, From: from, To: end}); match != want {
			return fmt.Errorf("match=%v want=%v", match, want)
		}
		return nil
	}
}

func TestStartPolicyMixedLongStream(t *testing.T) {
	input := []byte(strings.Repeat("ab", 32768))
	for _, hamming := range []bool{false, true} {
		for _, dense := range []bool{false, true} {
			for _, width := range []int{1, 7, 4096, len(input)} {
				t.Run(fmt.Sprintf("%t/%t/%d", hamming, dense, width), func(t *testing.T) {
					db, err := Compile(mixedPolicyExpressions(hamming, dense),
						CompileOptions{Mode: ModeStream, MaxActiveStarts: 256})
					if err != nil {
						t.Fatal(err)
					}
					stream, err := db.OpenStream()
					if err != nil {
						t.Fatal(err)
					}
					var counts [2]uint64
					h := mixedPolicyHandler(hamming, dense, &counts)
					for offset := 0; offset < len(input); offset += width {
						if err := stream.Scan(input[offset:min(offset+width, len(input))], h); err != nil {
							t.Fatalf("offset=%d matches=%v active=%d: %v", offset, counts, stream.rt.budget.count, err)
						}
					}
					if err := stream.Close(h); err != nil {
						t.Fatal(err)
					}
					want := uint64(len(input))
					if hamming {
						want /= 2
					}
					wantCounts := [2]uint64{want, 0}
					if dense {
						wantCounts[1] = want
					}
					if counts != wantCounts || stream.rt.budget.count > 256 {
						t.Fatalf("matches=%v want=%v live=%d", counts, wantCounts, stream.rt.budget.count)
					}
					t.Logf("bytes=%d matches=%v live=%d", len(input), counts, stream.rt.budget.count)
				})
			}
		}
	}
}

func TestStartPolicyResetPath(t *testing.T) {
	for _, pattern := range []string{`\Ab+\Ka`, `\Ab+(?i:\K)a`} {
		db, err := Compile([]Expression{
			{ID: 7, Pattern: "b+", Flags: FlagSOMLeftmost},
			{ID: 11, Pattern: pattern, Flags: FlagSOMLeftmost,
				Extensions: &ExpressionExtensions{HasMaxLength: true, MaxLength: 1}},
		}, CompileOptions{Mode: ModeStream, MaxActiveStarts: 64})
		if err != nil {
			t.Fatal(err)
		}
		stream, err := db.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		got := collect(t, func(h MatchHandler) error {
			for i := 0; i < 64; i++ {
				if err := stream.Scan([]byte("b"), h); err != nil {
					return err
				}
			}
			if err := stream.Scan([]byte("a"), h); err != nil {
				return err
			}
			return stream.Close(h)
		})
		var want []Match
		for end := uint64(1); end <= 64; end++ {
			want = append(want, Match{ID: 7, To: end})
		}
		want = append(want, Match{ID: 11, From: 64, To: 65})
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("reset path: %v != %v", got, want)
		}
	}
}

// Serialized databases permit shared graph paths. This fixture makes the
// unbounded loop also reach a bounded accept and disables the latter's own
// root. Metadata ownership alone would incorrectly discard its later starts.
func sharedPolicyDatabase(t testing.TB, budget int) *Database {
	t.Helper()
	db, err := Compile([]Expression{
		{ID: 7, Pattern: "a+", Flags: FlagSOMLeftmost},
		{ID: 11, Pattern: "a+", Flags: FlagSOMLeftmost,
			Extensions: &ExpressionExtensions{HasMaxLength: true, MaxLength: 2}},
	}, CompileOptions{Mode: ModeStream, MaxActiveStarts: budget})
	if err != nil {
		t.Fatal(err)
	}
	first := db.byteStarts[0]
	if db.states[first].Kind != stateChar {
		t.Fatal("shared fixture requires a character root")
	}
	split := len(db.states)
	db.states = append(db.states, nfaState{Kind: stateEpsilon,
		Out1: db.states[first].Out1, Out2: db.patterns[1].Accept})
	db.states[first].Out1 = split
	db.byteStarts[1] = len(db.states)
	db.states = append(db.states, nfaState{Kind: stateFail, Out1: -1, Out2: -1})
	wire, err := db.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	db, err = Deserialize(wire)
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func TestStartPolicySharedGraph(t *testing.T) {
	db := sharedPolicyDatabase(t, 0)
	input := []byte(strings.Repeat("a", 16))
	actual := newRuntime(db)
	got := collect(t, func(h MatchHandler) error { return actual.scan(input, h, true) })
	want := collect(t, func(h MatchHandler) error { return fullStartWindowReference(db).scan(input, h, true) })
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("shared graph: %v != %v", got, want)
	}
	found := false
	for _, match := range got {
		if match.ID == 11 && match.To == 16 {
			found = true
			if match.From != 14 {
				t.Fatalf("lost the only valid later start: %v", match)
			}
		}
	}
	if !found {
		t.Fatal("shared bounded accept did not report")
	}
	limited := sharedPolicyDatabase(t, 256)
	stream, err := limited.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Scan([]byte(strings.Repeat("a", 1024)), nil); !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("shared full-retention path bypassed budget: %v", err)
	}
	if err := stream.Scan([]byte("a"), nil); !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("resource error latch changed: %v", err)
	}
}

func TestStartPolicyMixedOldStates(t *testing.T) {
	for _, hamming := range []bool{false, true} {
		expressions := mixedPolicyExpressions(hamming, true)
		expressions = append(expressions,
			Expression{ID: 13, Pattern: "(?:é|ab)+", Flags: FlagUTF8 | FlagSOMLeftmost},
			Expression{ID: 17, Pattern: `a+\Z`, Flags: FlagSOMLeftmost,
				Extensions: &ExpressionExtensions{HasMaxLength: true, MaxLength: 2}},
			Expression{ID: 19, Pattern: "b+", Flags: FlagQuiet | FlagSingleMatch},
			Expression{ID: 23, Pattern: "19 & 7", Flags: FlagCombination})
		db, err := Compile(expressions, CompileOptions{Mode: ModeStream})
		if err != nil {
			t.Fatal(err)
		}
		prefix, suffix := []byte(strings.Repeat("ab", 32)), []byte("éabéaaa\n")
		old := &Stream{rt: fullStartWindowReference(db)}
		collect(t, func(h MatchHandler) error { return old.Scan(prefix, h) })
		source := old.rt.clone()
		raw, err := old.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		compressed, err := old.Compress()
		if err != nil {
			t.Fatal(err)
		}
		want := collect(t, func(h MatchHandler) error {
			if err := old.Scan(suffix, h); err != nil {
				return err
			}
			return old.Close(h)
		})
		a, err := DeserializeStream(db, raw)
		if err != nil {
			t.Fatal(err)
		}
		b, err := ExpandStream(db, compressed)
		if err != nil {
			t.Fatal(err)
		}
		c, err := a.Clone()
		if err != nil {
			t.Fatal(err)
		}
		for _, stream := range []*Stream{a, b, c} {
			for i, set := range []*stateSet{source.raw, source.byteNFA.raw} {
				gotSet := stream.rt.raw
				if i == 1 {
					gotSet = stream.rt.byteNFA.raw
				}
				for _, state := range set.states {
					if len(gotSet.allStarts[state]) != len(set.allStarts[state]) {
						t.Fatal("old live starts discarded during decoding")
					}
				}
			}
			got := collect(t, func(h MatchHandler) error {
				for _, value := range suffix {
					if err := stream.Scan([]byte{value}, h); err != nil {
						return err
					}
				}
				return stream.Close(h)
			})
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("old snapshot/clone continuation: %v != %v", got, want)
			}
			if err := stream.Reset(); err != nil {
				t.Fatal(err)
			}
			got = collect(t, func(h MatchHandler) error {
				if err := stream.Scan(suffix, h); err != nil {
					return err
				}
				return stream.Close(h)
			})
			resetWant := collect(t, func(h MatchHandler) error { return fullStartWindowReference(db).scan(suffix, h, true) })
			if !reflect.DeepEqual(got, resetWant) {
				t.Fatal("reset did not rederive mixed policies")
			}
		}
		clone, err := db.Clone()
		if err != nil {
			t.Fatal(err)
		}
		before, err := db.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		cloneGot := collect(t, func(h MatchHandler) error {
			stream, err := clone.OpenStream()
			if err != nil {
				return err
			}
			if err := stream.Scan(suffix, h); err != nil {
				return err
			}
			return stream.Close(h)
		})
		cloneWant := collect(t, func(h MatchHandler) error {
			return fullStartWindowReference(db).scan(suffix, h, true)
		})
		if !reflect.DeepEqual(cloneGot, cloneWant) {
			t.Fatal("database clone did not derive equivalent policies")
		}
		after, err := db.MarshalBinary()
		if err != nil || !reflect.DeepEqual(before, after) {
			t.Fatal("runtime policy changed immutable database bytes")
		}
	}
}

func TestStartPolicyWarmWorkspace(t *testing.T) {
	for _, hamming := range []bool{false, true} {
		for _, dense := range []bool{false, true} {
			db, err := Compile(mixedPolicyExpressions(hamming, dense), CompileOptions{})
			if err != nil {
				t.Fatal(err)
			}
			scratch, err := db.AllocateScratch()
			if err != nil {
				t.Fatal(err)
			}
			var previous []int
			for _, size := range []int{8192, 65536} {
				input := []byte(strings.Repeat("ab", size/2))
				if err := db.ScanWithScratch(scratch, input, nil); err != nil {
					t.Fatal(err)
				}
				allocs := testing.AllocsPerRun(3, func() {
					if err := db.ScanWithScratch(scratch, input, nil); err != nil {
						panic(err)
					}
				})
				workspace := []int{cap(scratch.rt.queue), scratch.rt.budget.count}
				for _, set := range approximateRuntimeSets(scratch.rt) {
					workspace = append(workspace, cap(set.states), set.active)
					for _, starts := range set.allStarts {
						workspace = append(workspace, cap(starts))
					}
				}
				if allocs != 0 || (previous != nil && !reflect.DeepEqual(previous, workspace)) {
					t.Fatalf("hamming=%t dense=%t size=%d allocs=%v workspace grew=%t",
						hamming, dense, size, allocs, previous != nil && !reflect.DeepEqual(previous, workspace))
				}
				previous = workspace
				t.Logf("hamming=%t dense=%t bytes=%d live=%d queue=%d warmedAllocs=%v",
					hamming, dense, size, scratch.rt.budget.count, cap(scratch.rt.queue), allocs)
			}
		}
	}
}

func TestStartPolicyLongFile(t *testing.T) {
	if os.Getenv("ACREGEXP_START_POLICY_LONG") != "1" {
		t.Skip("set ACREGEXP_START_POLICY_LONG=1 for the actual 16MiB mixed-library file gate")
	}
	path := t.TempDir() + "/alternating.bin"
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	block := []byte(strings.Repeat("ab", 32768))
	for i := 0; i < 256; i++ {
		if _, err := file.Write(block); err != nil {
			t.Fatal(err)
		}
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	for _, hamming := range []bool{false, true} {
		file, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		db, err := Compile(mixedPolicyExpressions(hamming, true),
			CompileOptions{Mode: ModeStream, MaxActiveStarts: 256})
		if err != nil {
			t.Fatal(err)
		}
		stream, err := db.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		var counts [2]uint64
		h := mixedPolicyHandler(hamming, true, &counts)
		for {
			n, err := file.Read(block)
			if n != 0 {
				if err := stream.Scan(block[:n], h); err != nil {
					t.Fatal(err)
				}
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		if err := stream.Close(h); err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		want := uint64(16 << 20)
		if hamming {
			want /= 2
		}
		if counts != [2]uint64{want, want} || stream.rt.budget.count > 256 {
			t.Fatalf("matches=%v wantEach=%d live=%d", counts, want, stream.rt.budget.count)
		}
		t.Logf("16MiB actual mixed file hamming=%t matches=%v live=%d", hamming, counts, stream.rt.budget.count)
	}
}

func FuzzStartPolicyGraph(f *testing.F) {
	for _, seed := range [][]byte{{0}, {1, 2, 3, 4, 5}, {5, 3, 1, 0, 9, 2, 4}, {255, 0, 255, 1, 2, 3, 7, 6}} {
		f.Add(seed, []byte("aabab\n"), byte(2))
	}
	f.Fuzz(func(t *testing.T, graph, input []byte, choice byte) {
		if len(graph) == 0 || len(graph) > 256 || len(input) > 16 {
			return
		}
		db, err := Compile([]Expression{
			{ID: 7, Pattern: "a+", Flags: FlagSOMLeftmost | FlagAllowEmpty},
			{ID: 11, Pattern: "a+", Flags: FlagSOMLeftmost | FlagAllowEmpty,
				Extensions: &ExpressionExtensions{HasMaxLength: true, MaxLength: uint64(choice % 5)}},
		}, CompileOptions{Mode: ModeStream})
		if err != nil {
			t.Fatal(err)
		}
		at := func(i int) byte { return graph[i%len(graph)] }
		size := 1 + int(at(0)%10)
		db.states = make([]nfaState, size+2)
		for i := 0; i < size; i++ {
			state := &db.states[i]
			state.Kind = at(1+5*i) % 5
			state.Out1 = int(at(2+5*i))%(size+3) - 1
			state.Out2 = int(at(3+5*i))%(size+3) - 1
			state.Rune = rune('a' + at(4+5*i)%2)
			state.Pattern = int(at(5+5*i) % 2)
			assertions := [...]uint8{assertBeginText, assertEndText, assertResetStart, assertWordBoundary}
			state.Assert = assertions[at(4+5*i)%4]
		}
		for i := 0; i < 2; i++ {
			db.states[size+i] = nfaState{Kind: stateMatch, Out1: -1, Out2: -1, Pattern: i}
			db.patterns[i].Accept = size + i
			db.byteStarts[i] = int(at(i+1)) % (size + 2)
		}
		if choice&16 != 0 {
			db.patterns[1].Ext.MaxLength = ^uint64(0)
		}
		wire, err := db.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		db, err = Deserialize(wire)
		if err != nil {
			t.Fatal(err)
		}
		actual, err := db.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		reference := &Stream{rt: fullStartWindowReference(db)}
		scan := func(stream *Stream, data []byte, final bool) ([]Match, error) {
			var matches []Match
			h := func(match Match) error { matches = append(matches, match); return nil }
			if final {
				err := stream.Close(h)
				return matches, err
			}
			err := stream.Scan(data, h)
			return matches, err
		}
		compare := func(data []byte, final bool) bool {
			a, ae := scan(actual, data, final)
			b, be := scan(reference, data, final)
			if !reflect.DeepEqual(a, b) || fmt.Sprint(ae) != fmt.Sprint(be) {
				t.Fatalf("graph=%x input=%x choice=%d final=%t got=%v/%v want=%v/%v",
					graph, input, choice, final, a, ae, b, be)
			}
			return ae == nil
		}
		split := int(choice) % (len(input) + 1)
		if !compare(input[:split], false) {
			return
		}
		if choice&32 != 0 {
			state, err := reference.Compress()
			if err == nil {
				actual, err = ExpandStream(db, state)
			}
			if err != nil {
				t.Fatal(err)
			}
		} else {
			state, err := reference.MarshalBinary()
			if err == nil {
				actual, err = DeserializeStream(db, state)
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		if choice&64 != 0 {
			actual, err = actual.Clone()
			if err != nil {
				t.Fatal(err)
			}
		}
		for offset := split; offset < len(input); offset++ {
			if !compare(input[offset:offset+1], false) {
				return
			}
		}
		compare(nil, true)
	})
}

func BenchmarkStartPolicyMixed(b *testing.B) {
	for _, dense := range []bool{false, true} {
		for _, size := range []int{64, 256} {
			b.Run(fmt.Sprintf("dense=%t/bytes=%d", dense, size), func(b *testing.B) {
				db, err := Compile(mixedPolicyExpressions(true, dense), CompileOptions{})
				if err != nil {
					b.Fatal(err)
				}
				scratch, err := db.AllocateScratch()
				if err != nil {
					b.Fatal(err)
				}
				input := []byte(strings.Repeat("ab", size/2))
				if err := db.ScanWithScratch(scratch, input, nil); err != nil {
					b.Fatal(err)
				}
				b.SetBytes(int64(size))
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if err := db.ScanWithScratch(scratch, input, nil); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
