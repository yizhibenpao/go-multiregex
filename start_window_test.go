package acregexp

import (
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// Disable constructor-derived retention policies on a private metadata copy,
// then restore the real database before scanning. The graph, filters, extension
// semantics, fingerprint and pattern/vector sizes stay identical to production.
// No new runtime fields are referenced: the same tests build on the parent.
func fullStartWindowReference(db *Database) *runtimeState {
	copyDB := *db
	copyDB.patterns = append(db.patterns[:0:0], db.patterns...)
	copyDB.patterns[0].Ext.HasMaxLength = false
	rt := uncompactedApproximateRuntime(&copyDB)
	rt.db = db
	return rt
}

func windowExpressions() []Expression {
	expression := approximateAlternatingExpression(true)
	expression.Extensions.HasMaxLength, expression.Extensions.MaxLength = true, 2
	return []Expression{expression, {ID: 11, Pattern: "x+", Flags: FlagQuiet,
		Extensions: &ExpressionExtensions{HasMaxLength: true, MaxLength: 2}}}
}

func windowSpanHandler(count *uint64) MatchHandler {
	return func(match Match) error {
		*count++
		end := 2 * *count
		want := Match{ID: 7, From: end - 2, To: end}
		if match != want {
			return fmt.Errorf("match=%v want=%v", match, want)
		}
		return nil
	}
}

func TestStartWindowLongStream(t *testing.T) {
	input := []byte(strings.Repeat("ab", 32768))
	for _, width := range []int{1, 7, 4096, len(input)} {
		t.Run(fmt.Sprint(width), func(t *testing.T) {
			db, err := Compile(windowExpressions(), CompileOptions{Mode: ModeStream, MaxActiveStarts: 256})
			if err != nil {
				t.Fatal(err)
			}
			stream, err := db.OpenStream()
			if err != nil {
				t.Fatal(err)
			}
			var count uint64
			handler := windowSpanHandler(&count)
			for offset := 0; offset < len(input); offset += width {
				end := min(offset+width, len(input))
				if err := stream.Scan(input[offset:end], handler); err != nil {
					t.Fatalf("offset=%d matches=%d active=%d: %v", offset, count, stream.rt.budget.count, err)
				}
				if stream.rt.budget.count > 256 {
					t.Fatal("start budget exceeded without error")
				}
			}
			if err := stream.Close(handler); err != nil {
				t.Fatal(err)
			}
			if count != uint64(len(input)/2) {
				t.Fatalf("count=%d want=%d", count, len(input)/2)
			}
		})
	}
}

func TestStartWindowLanguageOracle(t *testing.T) {
	patterns := []string{"(?:ab)+", "a[ab]", "(?:a?)*b", "a.b", "(?i:a)b", "(?:)"}
	var vectors int
	for _, pattern := range patterns {
		for _, hamming := range []bool{false, true} {
			costs := approximateCosts(pattern, []byte("ab\n"), 0, hamming)
			for distance := uint32(0); distance <= 2; distance++ {
				for _, limit := range []uint64{0, 1, 2, 4} {
					ext := &ExpressionExtensions{HasMaxLength: true, MaxLength: limit,
						HasEditDistance: !hamming, EditDistance: distance,
						HasHammingDistance: hamming, HammingDistance: distance}
					db, err := Compile([]Expression{{ID: 7, Pattern: pattern,
						Flags: FlagSOMLeftmost | FlagAllowEmpty, Extensions: ext}}, CompileOptions{})
					if err != nil {
						t.Fatal(err)
					}
					for _, input := range approximateWords([]byte("ab\n"), 4) {
						got := collect(t, func(h MatchHandler) error { return db.Scan(input, h) })
						want := approximateExpected(input, costs, int(distance), ext)
						if !reflect.DeepEqual(got, want) {
							t.Fatalf("pattern=%q hamming=%t d=%d max=%d input=%q got=%v want=%v",
								pattern, hamming, distance, limit, input, got, want)
						}
						vectors++
					}
				}
			}
		}
	}
	if vectors != 17424 {
		t.Fatalf("oracle vectors=%d want=17424", vectors)
	}
}

func TestStartWindowExclusions(t *testing.T) {
	for _, pattern := range []string{`\Ab+\Ka`, `\Ab+(?i:\K)a`} {
		db, err := Compile([]Expression{{ID: 7, Pattern: pattern, Flags: FlagSOMLeftmost,
			Extensions: &ExpressionExtensions{HasMaxLength: true, MaxLength: 1}}},
			CompileOptions{Mode: ModeStream, MaxActiveStarts: 64})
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
		if want := []Match{{ID: 7, From: 64, To: 65}}; !reflect.DeepEqual(got, want) {
			t.Fatalf("reset start path was expired: %v", got)
		}
	}
	expressions := windowExpressions()
	expressions = append(expressions, Expression{ID: 13, Pattern: "(?:ab)+", Flags: FlagSOMLeftmost})
	db, err := Compile(expressions, CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	input := []byte(strings.Repeat("ab", 16))
	got := collect(t, func(h MatchHandler) error { return db.Scan(input, h) })
	want := collect(t, func(h MatchHandler) error { return fullStartWindowReference(db).scan(input, h, true) })
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unbounded mixed pattern lost old valid start: %v != %v", got, want)
	}
	limited, err := Compile(expressions, CompileOptions{MaxActiveStarts: 256})
	if err != nil {
		t.Fatal(err)
	}
	if err := limited.Scan([]byte(strings.Repeat("ab", 512)), nil); err != nil {
		t.Fatalf("independent mixed paths did not use selective retention: %v", err)
	}
}

func TestStartWindowMixedAndOldStates(t *testing.T) {
	expressions := windowExpressions()
	expressions = append(expressions,
		Expression{ID: 13, Pattern: "(?:é|ab)+", Flags: FlagUTF8 | FlagSOMLeftmost,
			Extensions: &ExpressionExtensions{HasMaxLength: true, MaxLength: 4}},
		Expression{ID: 17, Pattern: `a+\Z`, Flags: FlagSOMLeftmost,
			Extensions: &ExpressionExtensions{HasMaxLength: true, MaxLength: 2}})
	db, err := Compile(expressions, CompileOptions{Mode: ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	prefix := []byte(strings.Repeat("ab", 32))
	suffix := []byte("éabéaaa\n")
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
				wantStarts := append([]uint64(nil), set.allStarts[state]...)
				slices.Sort(wantStarts)
				if !reflect.DeepEqual(gotSet.allStarts[state], wantStarts) {
					t.Fatal("decoding discarded old live starts before continuation")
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
			t.Fatalf("old mixed raw/compressed/clone continuation: %v != %v", got, want)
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
		resetWant := collect(t, func(h MatchHandler) error {
			return fullStartWindowReference(db).scan(suffix, h, true)
		})
		if !reflect.DeepEqual(got, resetWant) {
			t.Fatalf("reset complete vectors: %v != %v", got, resetWant)
		}
	}
}

func TestStartWindowMaximumAndTermination(t *testing.T) {
	db, err := Compile([]Expression{{ID: 7, Pattern: "a+", Flags: FlagSOMLeftmost,
		Extensions: &ExpressionExtensions{HasMaxLength: true, MaxLength: ^uint64(0)}}}, CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	input := []byte(strings.Repeat("a", 32))
	got := collect(t, func(h MatchHandler) error { return db.Scan(input, h) })
	want := collect(t, func(h MatchHandler) error { return fullStartWindowReference(db).scan(input, h, true) })
	if !reflect.DeepEqual(got, want) {
		t.Fatal("maximum uint64 upper length overflowed the start cutoff")
	}
	db, err = Compile(windowExpressions(), CompileOptions{Mode: ModeStream, MaxActiveStarts: 256})
	if err != nil {
		t.Fatal(err)
	}
	stream, err := db.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Scan([]byte("abab"), func(Match) error { return ErrScanTerminated }); err != ErrScanTerminated {
		t.Fatal(err)
	}
	clone, err := stream.Clone()
	if err != nil {
		t.Fatal(err)
	}
	for _, stream := range []*Stream{stream, clone} {
		if err := stream.Scan([]byte("ab"), nil); err != ErrScanTerminated {
			t.Fatal("window policy cleared termination")
		}
		if err := stream.Reset(); err != nil {
			t.Fatal(err)
		}
		var count uint64
		handler := windowSpanHandler(&count)
		if err := stream.Scan([]byte("abab"), handler); err != nil {
			t.Fatal(err)
		}
		if err := stream.Close(handler); err != nil || count != 2 {
			t.Fatalf("terminated reset count=%d err=%v", count, err)
		}
	}
	limited, err := Compile(windowExpressions(), CompileOptions{Mode: ModeStream, MaxActiveStarts: 1})
	if err != nil {
		t.Fatal(err)
	}
	budgeted, err := limited.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if err := budgeted.Scan([]byte("ab"), nil); !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("small budget was bypassed: %v", err)
	}
	if err := budgeted.Scan([]byte("ab"), nil); !errors.Is(err, ErrResourceLimit) {
		t.Fatal("window policy cleared the resource-error latch")
	}
}

func FuzzStartWindow(f *testing.F) {
	for i := byte(0); i < 6; i++ {
		f.Add([]byte("ababéaaa\n"), i, byte(1), true)
		f.Add([]byte("bbbbab"), i|32|64, byte(2), false)
	}
	patterns := []string{"(?:ab)+", "a[ab]", "(?:a?)*b", "(?i:a)b", "a.b", "(?:)"}
	f.Fuzz(func(t *testing.T, input []byte, choice, distance byte, hamming bool) {
		if len(input) > 24 {
			return
		}
		limit := uint64(choice % 5)
		ext := &ExpressionExtensions{HasMaxLength: true, MaxLength: limit,
			HasEditDistance: !hamming, EditDistance: uint32(distance % 3),
			HasHammingDistance: hamming, HammingDistance: uint32(distance % 3)}
		if choice&8 != 0 {
			ext.HasMinLength, ext.MinLength = true, uint64(choice)%(limit+1)
		}
		if choice&16 != 0 {
			ext.MaxLength = ^uint64(0)
		}
		db, err := Compile([]Expression{
			{ID: 7, Pattern: patterns[int(choice)%len(patterns)], Flags: FlagAllowEmpty | FlagSOMLeftmost, Extensions: ext},
			{ID: 11, Pattern: "a+", Flags: FlagQuiet | FlagSingleMatch,
				Extensions: &ExpressionExtensions{HasMaxLength: true, MaxLength: 3}},
			{ID: 13, Pattern: "(?:é|ab)+", Flags: FlagUTF8 | FlagSOMLeftmost,
				Extensions: &ExpressionExtensions{HasMaxLength: true, MaxLength: 4}},
			{ID: 17, Pattern: `a+\Z`, Flags: FlagSOMLeftmost,
				Extensions: &ExpressionExtensions{HasMaxLength: true, MaxLength: 2}},
		}, CompileOptions{Mode: ModeStream})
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
			var err error
			if final {
				err = stream.Close(h)
			} else {
				err = stream.Scan(data, h)
			}
			return matches, err
		}
		compare := func(data []byte, final bool) bool {
			a, ae := scan(actual, data, final)
			b, be := scan(reference, data, final)
			if !reflect.DeepEqual(a, b) || fmt.Sprint(ae) != fmt.Sprint(be) {
				t.Fatalf("input=%q choice=%d d=%d hamming=%t final=%t got=%v/%v want=%v/%v",
					input, choice, distance%3, hamming, final, a, ae, b, be)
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
		if choice&32 != 0 {
			wire, err = reference.Compress()
			if err == nil {
				actual, err = ExpandStream(db, wire)
			}
		} else {
			actual, err = DeserializeStream(db, wire)
		}
		if err != nil {
			t.Fatal(err)
		}
		if choice&64 != 0 {
			actual, err = actual.Clone()
			if err != nil {
				t.Fatal(err)
			}
		}
		width := 1 + int(distance%7)
		for offset := split; offset < len(input); offset += width {
			if !compare(input[offset:min(offset+width, len(input))], false) {
				return
			}
		}
		compare(nil, true)
	})
}

func TestStartWindowLongFile(t *testing.T) {
	if os.Getenv("ACREGEXP_START_WINDOW_LONG") != "1" {
		t.Skip("set ACREGEXP_START_WINDOW_LONG=1 for the actual 16MiB finite-bound file gate")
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
		expressions := windowExpressions()
		expressions[0] = approximateAlternatingExpression(hamming)
		expressions[0].Extensions.HasMaxLength, expressions[0].Extensions.MaxLength = true, 2
		db, err := Compile(expressions, CompileOptions{Mode: ModeStream, MaxActiveStarts: 256})
		if err != nil {
			t.Fatal(err)
		}
		stream, err := db.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		var count uint64
		handler := func(match Match) error {
			count++
			end := count
			if hamming {
				end *= 2
			}
			from := end - 1
			if end%2 == 0 {
				from--
			}
			if want := (Match{ID: 7, From: from, To: end}); match != want {
				return fmt.Errorf("match=%v want=%v", match, want)
			}
			return nil
		}
		for {
			n, err := file.Read(block)
			if n != 0 {
				if err := stream.Scan(block[:n], handler); err != nil {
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
		if count != want || stream.rt.budget.count > 256 {
			t.Fatalf("count=%d want=%d live=%d", count, want, stream.rt.budget.count)
		}
		t.Logf("16MiB actual file hamming=%t matches=%d live=%d states=%d",
			hamming, count, stream.rt.budget.count, len(db.states))
	}
}

func TestStartWindowWarmWorkspace(t *testing.T) {
	for _, hamming := range []bool{false, true} {
		expressions := windowExpressions()
		expressions[0] = approximateAlternatingExpression(hamming)
		expressions[0].Extensions.HasMaxLength, expressions[0].Extensions.MaxLength = true, 2
		db, err := Compile(expressions, CompileOptions{})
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
			if allocs != 0 {
				t.Fatalf("hamming=%t size=%d warmed allocations=%v", hamming, size, allocs)
			}
			workspace := []int{cap(scratch.rt.queue), scratch.rt.budget.count}
			for _, set := range approximateRuntimeSets(scratch.rt) {
				workspace = append(workspace, cap(set.states), set.active)
				for _, starts := range set.allStarts {
					workspace = append(workspace, cap(starts))
				}
			}
			if previous != nil && !reflect.DeepEqual(workspace, previous) {
				t.Fatalf("same bounded workload retained more workspace at %d bytes", size)
			}
			previous = workspace
			t.Logf("hamming=%t size=%d live=%d queueCapacity=%d warmedAllocs=%v",
				hamming, size, scratch.rt.budget.count, cap(scratch.rt.queue), allocs)
		}
	}
}

func BenchmarkStartWindowLarge(b *testing.B) {
	for _, policy := range []string{"upper", "mixed-upper"} {
		for _, size := range []int{4096, 65536} {
			b.Run(fmt.Sprintf("%s/size=%d", policy, size), func(b *testing.B) {
				db, err := boundCostDatabase(policy)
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
