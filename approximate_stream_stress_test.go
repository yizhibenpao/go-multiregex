package acregexp

import (
	"fmt"
	"io"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// On an alternating ab input, edit distance one accepts every nonempty prefix:
// an odd prefix is one deletion away from the next (ab)+ word. Hamming one
// accepts exactly the even endpoints; an odd endpoint would need an even
// substring starting at an odd offset, whose first two bytes already differ.
// Start zero is therefore the independently known leftmost start.
func approximateAlternatingHandler(hamming bool, count *uint64) MatchHandler {
	return func(match Match) error {
		*count++
		end := *count
		if hamming {
			end *= 2
		}
		want := Match{ID: 7, To: end}
		if match != want {
			return fmt.Errorf("alternating prefix match=%v want=%v", match, want)
		}
		return nil
	}
}

func approximateAlternatingExpression(hamming bool) Expression {
	return Expression{ID: 7, Pattern: "(?:ab)+", Flags: FlagSOMLeftmost,
		Extensions: &ExpressionExtensions{HasEditDistance: !hamming, EditDistance: 1,
			HasHammingDistance: hamming, HammingDistance: 1}}
}

func TestApproximateLongStreamBudget(t *testing.T) {
	input := []byte(strings.Repeat("ab", 32768))
	for _, hamming := range []bool{false, true} {
		for _, width := range []int{1, 7, 4096, len(input)} {
			t.Run(fmt.Sprintf("%t/%d", hamming, width), func(t *testing.T) {
				db, err := Compile([]Expression{approximateAlternatingExpression(hamming)},
					CompileOptions{Mode: ModeStream, MaxActiveStarts: 256})
				if err != nil {
					t.Fatal(err)
				}
				stream, err := db.OpenStream()
				if err != nil {
					t.Fatal(err)
				}
				var count uint64
				handler := approximateAlternatingHandler(hamming, &count)
				for offset := 0; offset < len(input); offset += width {
					end := offset + width
					if end > len(input) {
						end = len(input)
					}
					if err := stream.Scan(input[offset:end], handler); err != nil {
						t.Fatalf("offset=%d count=%d active=%d: %v", offset, count, stream.rt.budget.count, err)
					}
					if stream.rt.budget.count > 3*len(db.states) {
						t.Fatalf("start occupancy=%d exceeds three state sets of %d states", stream.rt.budget.count, len(db.states))
					}
				}
				if err := stream.Close(handler); err != nil {
					t.Fatal(err)
				}
				want := uint64(len(input))
				if hamming {
					want /= 2
				}
				if count != want {
					t.Fatalf("count=%d want=%d", count, want)
				}
			})
		}
	}
}

// Reconstruct the original full-start policy using the unchanged state-set
// factory. This also compiles against the pinned pre-optimization source.
func uncompactedApproximateRuntime(db *Database) *runtimeState {
	rt := newRuntime(db)
	fresh := func() *stateSet { return newStateSetPtr(len(db.states), db.trackAllStarts, rt.budget) }
	rt.raw, rt.nextRaw, rt.closure = fresh(), fresh(), fresh()
	rt.boundedStarts = false
	if rt.byteNFA != nil {
		rt.byteNFA.raw, rt.byteNFA.nextRaw, rt.byteNFA.closure = fresh(), fresh(), fresh()
		rt.byteNFA.boundedStarts = false
	}
	return rt
}

func approximateRuntimeSets(rt *runtimeState) []*stateSet {
	sets := []*stateSet{rt.raw, rt.nextRaw, rt.closure}
	if rt.byteNFA != nil {
		sets = append(sets, rt.byteNFA.raw, rt.byteNFA.nextRaw, rt.byteNFA.closure)
	}
	return sets
}

func TestApproximateStartDominanceDifferential(t *testing.T) {
	patterns := []string{"a[ab]", "(?:ab)+", "(?:a?)*b", "(?i:a)b", "a.b",
		"(?:)", `(?:a|[^\x00-\xff])b`, `[\x00\xff]a?`}
	inputs := approximateWords([]byte("ab\n"), 4)
	inputs = append(inputs, []byte("éab"), []byte("aé\nab"), []byte{0, 0xff, 'a'}, []byte("abéaba"))
	scans := 0
	for _, pattern := range patterns {
		for _, hamming := range []bool{false, true} {
			for distance := uint32(0); distance <= 2; distance++ {
				for bounds := 0; bounds < 4; bounds++ {
					ext := &ExpressionExtensions{HasEditDistance: !hamming, EditDistance: distance,
						HasHammingDistance: hamming, HammingDistance: distance}
					switch bounds {
					case 1:
						ext.HasMinLength, ext.MinLength = true, 2
					case 2:
						ext.HasMinOffset, ext.MinOffset, ext.HasMaxOffset, ext.MaxOffset = true, 2, true, 4
					case 3:
						ext.HasMaxLength, ext.MaxLength = true, 2
					}
					db, err := Compile([]Expression{
						{ID: 7, Pattern: pattern, Flags: FlagAllowEmpty | FlagSOMLeftmost, Extensions: ext},
						{ID: 11, Pattern: `(?:ab\Z|a+\K)`, Flags: FlagSOMLeftmost},
						{ID: 13, Pattern: "ab"},
						{ID: 17, Pattern: pattern, Flags: FlagAllowEmpty | FlagQuiet | FlagSingleMatch, Extensions: ext},
						{ID: 19, Pattern: "7 & 17", Flags: FlagCombination},
						{ID: 23, Pattern: "(?:é|ab)+", Flags: FlagUTF8 | FlagSOMLeftmost},
					}, CompileOptions{})
					if err != nil {
						t.Fatal(err)
					}
					for _, input := range inputs {
						if !validUTF8(input) {
							continue
						}
						want := collect(t, func(h MatchHandler) error {
							return uncompactedApproximateRuntime(db).scan(input, h, true)
						})
						got := collect(t, func(h MatchHandler) error { return db.Scan(input, h) })
						if !reflect.DeepEqual(got, want) {
							t.Fatalf("pattern=%q hamming=%t d=%d bounds=%d input=%q got=%v want=%v",
								pattern, hamming, distance, bounds, input, got, want)
						}
						scans++
					}
				}
			}
		}
	}
	if scans != 23808 { // 192 configurations, each with 124 valid inputs.
		t.Fatalf("differential matrix changed: %d", scans)
	}
}

func TestApproximateDenseOldStreamState(t *testing.T) {
	for _, hamming := range []bool{false, true} {
		db, err := Compile([]Expression{approximateAlternatingExpression(hamming)}, CompileOptions{Mode: ModeStream})
		if err != nil {
			t.Fatal(err)
		}
		original := &Stream{rt: uncompactedApproximateRuntime(db)}
		prefix := []byte(strings.Repeat("ab", 32))
		var prefixCount uint64
		if err := original.Scan(prefix, approximateAlternatingHandler(hamming, &prefixCount)); err != nil {
			t.Fatal(err)
		}
		multi := false
		for _, starts := range original.rt.raw.allStarts {
			multi = multi || len(starts) > 1
		}
		if !multi {
			t.Fatal("reference snapshot did not actually retain multiple starts")
		}
		wire, err := original.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		restored, err := DeserializeStream(db, wire)
		if err != nil {
			t.Fatal(err)
		}
		compressed, err := original.Compress()
		if err != nil {
			t.Fatal(err)
		}
		expanded, err := ExpandStream(db, compressed)
		if err != nil {
			t.Fatal(err)
		}
		cloned, err := restored.Clone()
		if err != nil {
			t.Fatal(err)
		}
		for _, stream := range []*Stream{restored, expanded, cloned} {
			// The decoder must retain the old valid state in full. Compaction
			// happens in reset destination sets on subsequent transitions.
			if !reflect.DeepEqual(stream.rt.raw.states, original.rt.raw.states) {
				t.Fatal("decoding or cloning changed active wire states")
			}
			for _, state := range original.rt.raw.states {
				want := append([]uint64(nil), original.rt.raw.allStarts[state]...)
				slices.Sort(want) // The unchanged wire format canonicalizes order.
				if !reflect.DeepEqual(stream.rt.raw.allStarts[state], want) {
					t.Fatalf("decoding or cloning changed active starts: got=%v want=%v", stream.rt.raw.allStarts[state], want)
				}
			}
			count := prefixCount
			suffix := []byte(strings.Repeat("ab", 1024))
			handler := approximateAlternatingHandler(hamming, &count)
			if err := stream.Scan(suffix, handler); err != nil {
				t.Fatal(err)
			}
			if err := stream.Close(handler); err != nil {
				t.Fatal(err)
			}
			want := uint64(len(prefix) + len(suffix))
			if hamming {
				want /= 2
			}
			if count != want {
				t.Fatalf("restored count=%d want=%d", count, want)
			}
			for _, set := range approximateRuntimeSets(stream.rt) {
				for _, state := range set.states {
					if len(set.allStarts[state]) != 1 {
						t.Fatal("continued stream retained dominated starts")
					}
				}
			}
			if err := stream.Reset(); err != nil {
				t.Fatal(err)
			}
			if err := stream.Scan(suffix, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestMinLengthOnlyLongStream(t *testing.T) {
	db, err := Compile([]Expression{{ID: 7, Pattern: "a+", Flags: FlagSOMLeftmost,
		Extensions: &ExpressionExtensions{HasMinLength: true, MinLength: 64}}},
		CompileOptions{Mode: ModeStream, MaxActiveStarts: 32})
	if err != nil {
		t.Fatal(err)
	}
	stream, err := db.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	input := []byte(strings.Repeat("a", 65536))
	next := uint64(64)
	handler := func(match Match) error {
		want := Match{ID: 7, To: next}
		if match != want {
			return fmt.Errorf("lower-length prefix match=%v want=%v", match, want)
		}
		next++
		return nil
	}
	for offset := 0; offset < len(input); offset += 7 {
		end := offset + 7
		if end > len(input) {
			end = len(input)
		}
		if err := stream.Scan(input[offset:end], handler); err != nil {
			t.Fatal(err)
		}
	}
	if err := stream.Close(handler); err != nil {
		t.Fatal(err)
	}
	if next != uint64(len(input)+1) || stream.rt.budget.count > 3*len(db.states) {
		t.Fatalf("lower-bound long stream next=%d occupancy=%d", next, stream.rt.budget.count)
	}
}

func TestApproximateDenseWorkspaceAndAllocations(t *testing.T) {
	for _, hamming := range []bool{false, true} {
		db, err := Compile([]Expression{approximateAlternatingExpression(hamming)},
			CompileOptions{MaxActiveStarts: 256})
		if err != nil {
			t.Fatal(err)
		}
		scratch, err := db.AllocateScratch()
		if err != nil {
			t.Fatal(err)
		}
		warm := []byte(strings.Repeat("ab", 4096))
		if err := db.ScanWithScratch(scratch, warm, nil); err != nil {
			t.Fatal(err)
		}
		footprint := func() int {
			total := cap(scratch.rt.queue)
			for _, set := range approximateRuntimeSets(scratch.rt) {
				total += cap(set.states)
				for _, starts := range set.allStarts {
					total += cap(starts)
				}
			}
			return total
		}
		before := footprint()
		if err := db.ScanWithScratch(scratch, []byte(strings.Repeat("ab", 32768)), nil); err != nil {
			t.Fatal(err)
		}
		if after := footprint(); after != before {
			t.Fatalf("workspace grew with input length: %d -> %d", before, after)
		}
		cloned, err := scratch.Clone()
		if err != nil {
			t.Fatal(err)
		}
		for _, candidate := range []*Scratch{scratch, cloned} {
			allocs := testing.AllocsPerRun(20, func() {
				if err := db.ScanWithScratch(candidate, warm, nil); err != nil {
					panic(err)
				}
			})
			if allocs != 0 {
				t.Fatalf("warmed repeated 8KiB scan allocations=%v", allocs)
			}
			candidate.rt.reset()
			for _, set := range approximateRuntimeSets(candidate.rt) {
				set.stamp = ^uint32(0)
			}
			var count uint64
			if err := candidate.rt.scan(warm, approximateAlternatingHandler(hamming, &count), true); err != nil {
				t.Fatal(err)
			}
			want := uint64(len(warm))
			if hamming {
				want /= 2
			}
			if count != want {
				t.Fatalf("stamp-wrap count=%d want=%d", count, want)
			}
		}
	}
}

func FuzzApproximateStartDominance(f *testing.F) {
	for i := byte(0); i < 8; i++ {
		f.Add([]byte("abab\nab"), i, byte(1), false)
		f.Add([]byte("aéab"), i, byte(2), true)
		f.Add([]byte("aéaba\n"), i|8|32, byte(1), false)
		f.Add([]byte("abab"), i|16|32, byte(2), true)
	}
	patterns := []string{"a[ab]", "(?:ab)+", "(?:a?)*b", "(?i:a)b", "a.b",
		"(?:)", `(?:a|[^\x00-\xff])b`, `[\x00\xff]a?`}
	f.Fuzz(func(t *testing.T, input []byte, choice, distance byte, hamming bool) {
		if len(input) > 32 {
			return
		}
		ext := &ExpressionExtensions{HasEditDistance: !hamming, EditDistance: uint32(distance % 3),
			HasHammingDistance: hamming, HammingDistance: uint32(distance % 3)}
		if choice&8 != 0 {
			ext.HasMinLength, ext.MinLength = true, 2
		}
		if choice&16 != 0 {
			ext.HasMaxLength, ext.MaxLength = true, 2+uint64(choice%3)
		}
		db, err := Compile([]Expression{
			{ID: 7, Pattern: patterns[int(choice)%len(patterns)], Flags: FlagAllowEmpty | FlagSOMLeftmost, Extensions: ext},
			{ID: 11, Pattern: `(?:ab\Z|a+\K)`, Flags: FlagSOMLeftmost},
			{ID: 13, Pattern: "ab"},
			{ID: 17, Pattern: "a[ab]", Flags: FlagQuiet | FlagSingleMatch},
			{ID: 19, Pattern: "7 & 17", Flags: FlagCombination},
			{ID: 23, Pattern: "(?:é|ab)+", Flags: FlagUTF8 | FlagSOMLeftmost},
		}, CompileOptions{Mode: ModeStream})
		if err != nil {
			t.Fatal(err)
		}
		actual, err := db.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		reference := &Stream{rt: uncompactedApproximateRuntime(db)}
		scan := func(s *Stream, data []byte, final bool) ([]Match, error) {
			var matches []Match
			h := func(match Match) error { matches = append(matches, match); return nil }
			if final {
				err := s.Close(h)
				return matches, err
			}
			err := s.Scan(data, h)
			return matches, err
		}
		compare := func(data []byte, final bool) bool {
			a, ae := scan(actual, data, final)
			b, be := scan(reference, data, final)
			if !reflect.DeepEqual(a, b) || fmt.Sprint(ae) != fmt.Sprint(be) {
				t.Fatalf("choice=%d d=%d hamming=%t input=%q final=%t got=%v/%v want=%v/%v",
					choice, distance%3, hamming, input, final, a, ae, b, be)
			}
			return ae == nil
		}
		split := int(choice) % (len(input) + 1)
		if !compare(input[:split], false) {
			return
		}
		wire, err := reference.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		actual, err = DeserializeStream(db, wire)
		if err != nil {
			t.Fatal(err)
		}
		if choice&32 != 0 {
			actual, err = actual.Clone()
			if err != nil {
				t.Fatal(err)
			}
		}
		width := 1 + int(distance%7)
		for offset := split; offset < len(input); offset += width {
			end := offset + width
			if end > len(input) {
				end = len(input)
			}
			if !compare(input[offset:end], false) {
				return
			}
		}
		compare(nil, true)
	})
}

func TestApproximateMaxLengthRetainsLaterStarts(t *testing.T) {
	ext := &ExpressionExtensions{HasHammingDistance: true, HammingDistance: 1, HasMaxLength: true, MaxLength: 2}
	db, err := Compile([]Expression{{ID: 7, Pattern: "(?:ab)+", Flags: FlagSOMLeftmost, Extensions: ext}}, CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	got := collect(t, func(h MatchHandler) error { return db.Scan([]byte("ababab"), h) })
	want := []Match{{ID: 7, To: 2}, {ID: 7, From: 2, To: 4}, {ID: 7, From: 4, To: 6}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("upper length bound lost later starts: got=%v want=%v", got, want)
	}
	limited, err := Compile([]Expression{{ID: 7, Pattern: "(?:ab)+", Extensions: ext}},
		CompileOptions{MaxActiveStarts: 256})
	if err != nil {
		t.Fatal(err)
	}
	if err := limited.Scan([]byte(strings.Repeat("ab", 512)), nil); err != nil {
		t.Fatalf("finite upper-bound stream exhausted the start budget: %v", err)
	}
}

func TestApproximateLongFile(t *testing.T) {
	if os.Getenv("ACREGEXP_APPROX_LONG") != "1" {
		t.Skip("set ACREGEXP_APPROX_LONG=1 for the actual 16MiB dense-file gate")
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
		db, err := Compile([]Expression{approximateAlternatingExpression(hamming)},
			CompileOptions{Mode: ModeStream, MaxActiveStarts: 256})
		if err != nil {
			t.Fatal(err)
		}
		stream, err := db.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		var count uint64
		handler := approximateAlternatingHandler(hamming, &count)
		for {
			n, err := file.Read(block)
			if n != 0 {
				if scanErr := stream.Scan(block[:n], handler); scanErr != nil {
					t.Fatal(scanErr)
				}
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		if err := stream.Close(handler); err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
		want := uint64(16 << 20)
		if hamming {
			want /= 2
		}
		if count != want || stream.rt.budget.count > 3*len(db.states) {
			t.Fatalf("long file count=%d want=%d occupancy=%d", count, want, stream.rt.budget.count)
		}
		t.Logf("16MiB actual file; hamming=%t; %d complete formula-checked matches; retained starts=%d states=%d",
			hamming, count, stream.rt.budget.count, len(db.states))
	}
}

func BenchmarkApproximateDenseStream(b *testing.B) {
	for _, hamming := range []bool{false, true} {
		for _, size := range []int{64, 256, 1024, 4096, 65536, 1 << 20} {
			b.Run(fmt.Sprintf("hamming=%t/size=%d", hamming, size), func(b *testing.B) {
				db, err := Compile([]Expression{approximateAlternatingExpression(hamming)}, CompileOptions{})
				if err != nil {
					b.Fatal(err)
				}
				scratch, err := db.AllocateScratch()
				if err != nil {
					b.Fatal(err)
				}
				input := []byte(strings.Repeat("ab", size/2))
				b.SetBytes(int64(len(input)))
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

func BenchmarkStartBoundPolicy(b *testing.B) {
	for _, policy := range []string{"none", "lower", "upper", "mixed-upper"} {
		b.Run(policy, func(b *testing.B) {
			expression := approximateAlternatingExpression(true)
			switch policy {
			case "lower":
				expression.Extensions.HasMinLength, expression.Extensions.MinLength = true, 4
			case "upper":
				expression.Extensions.HasMaxLength, expression.Extensions.MaxLength = true, 2
			}
			expressions := []Expression{expression}
			if policy == "mixed-upper" {
				expressions = append(expressions, Expression{ID: 11, Pattern: "x+", Flags: FlagQuiet,
					Extensions: &ExpressionExtensions{HasMaxLength: true, MaxLength: 2}})
			}
			db, err := Compile(expressions, CompileOptions{})
			if err != nil {
				b.Fatal(err)
			}
			scratch, err := db.AllocateScratch()
			if err != nil {
				b.Fatal(err)
			}
			input := []byte(strings.Repeat("ab", 32))
			b.SetBytes(int64(len(input)))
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
