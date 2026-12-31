package acregexp

import (
	"errors"
	"math/rand"
	"os"
	"reflect"
	"testing"
)

func blockAnyOracle(t *testing.T, db *Database, data []byte) bool {
	t.Helper()
	matched := false
	if err := db.Scan(data, func(Match) error {
		matched = true
		return nil
	}); err != nil {
		t.Fatalf("Scan(%q): %v", data, err)
	}
	return matched
}

func TestBlockAnyDifferentialAndScratchReuse(t *testing.T) {
	db, err := Compile([]Expression{
		{ID: 1, Pattern: `foo.*bar`},
		{ID: 2, Pattern: `(?:foo)?bar`},
		{ID: 3, Pattern: `foo|bar`},
		{ID: 4, Pattern: `^x+$`},
		{ID: 5, Pattern: `quiet+`, Flags: FlagQuiet},
		{ID: 6, Pattern: `fastliteral`, Flags: FlagLiteral},
		{ID: 7, Pattern: `a\Kb`},
		{ID: 8, Pattern: `z+`},
	}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	if db.blockGate == nil {
		t.Fatal("expected byte-only block gate")
	}
	scratch, err := AllocateScratch(db)
	if err != nil {
		t.Fatal(err)
	}

	inputs := [][]byte{
		nil, []byte("bar"), []byte("foo"), []byte("foobar"), []byte("barfoo"),
		[]byte("x"), []byte("xx"), []byte("quiet"), []byte("fastliteral"),
		[]byte("ab"), []byte("noise"), {0, 0xff, 'f', 'o', 'o'},
	}
	for _, input := range inputs {
		want := blockAnyOracle(t, db, input)
		got, err := db.Any(input, scratch)
		if err != nil || got != want {
			t.Fatalf("Any(%q)=(%t,%v), Scan=%t", input, got, err, want)
		}
		gotString, err := db.AnyString(string(input), scratch)
		if err != nil || gotString != want {
			t.Fatalf("AnyString(%q)=(%t,%v), Scan=%t", input, gotString, err, want)
		}
	}

	// The verifier must receive the full gate result, including ungated starts,
	// rather than a second independently reconstructed subset.
	input := []byte("bar")
	var candidateScratch blockGateScratch
	wantStarts := append([]int(nil), blockCandidates(db.blockGate, &candidateScratch, input)...)
	if got, err := db.Any(input, scratch); err != nil || !got {
		t.Fatalf("Any(%q)=(%t,%v), want match", input, got, err)
	}
	if !equalIntSets(scratch.blockVerifier.allStarts, wantStarts) {
		t.Fatalf("verifier starts=%v, gate candidates=%v",
			scratch.blockVerifier.allStarts, wantStarts)
	}
	if scratch.blockGateScratch.gate != db.blockGate {
		t.Fatal("Any did not use the compiled block gate")
	}
	if scratch.blockVerifier.hits == 0 && scratch.blockVerifier.misses == 0 {
		t.Fatal("Any did not run the bounded block verifier")
	}
	if scratch.blockGateScratch.hits == 0 {
		t.Fatal("gate counters did not record candidate hits")
	}
}

func TestBlockAnyDifferentialAfterDeserialize(t *testing.T) {
	db, err := Compile([]Expression{
		{ID: 1, Pattern: `foo.*bar`},
		{ID: 2, Pattern: `(?:foo)?bar`},
		{ID: 3, Pattern: `foo|bar`},
		{ID: 4, Pattern: `(?:foo|far)\d+`},
		{ID: 5, Pattern: `quiet+`, Flags: FlagQuiet},
		{ID: 6, Pattern: `visible.*end`},
		{ID: 7, Pattern: `^x+$`},
	}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := db.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := Deserialize(encoded)
	if err != nil {
		t.Fatal(err)
	}
	scratch, err := AllocateScratch(loaded)
	if err != nil {
		t.Fatal(err)
	}

	for _, input := range []string{
		"", "bar", "foo", "foobar", "barfoo", "far123", "foo123",
		"quiet", "quiet visible end", "visible content end", "xx", "other",
	} {
		want := blockAnyOracle(t, loaded, []byte(input))
		got, err := loaded.Any([]byte(input), scratch)
		if err != nil || got != want {
			t.Fatalf("deserialized Any(%q)=(%t,%v), Scan=%t", input, got, err, want)
		}
		gotString, err := loaded.AnyString(input, scratch)
		if err != nil || gotString != want {
			t.Fatalf("deserialized AnyString(%q)=(%t,%v), Scan=%t", input, gotString, err, want)
		}
	}
}

func TestBlockAnyQuietFastLiteralAndCombinationFallback(t *testing.T) {
	quiet, err := Compile([]Expression{
		{ID: 1, Pattern: `quiet+`, Flags: FlagQuiet},
	}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := quiet.Any([]byte("quiet"), nil); err != nil || got {
		t.Fatalf("Quiet-only Any=(%t,%v), want (false,nil)", got, err)
	}
	if got, err := quiet.AnyString("quiet", nil); err != nil || got {
		t.Fatalf("Quiet-only AnyString=(%t,%v), want (false,nil)", got, err)
	}

	mixed, err := Compile([]Expression{
		{ID: 1, Pattern: `quiettoken`, Flags: FlagQuiet},
		{ID: 2, Pattern: `visible.*end`},
	}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	scratch, err := AllocateScratch(mixed)
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{"quiettoken", "visible text end", "quiettoken visible end"} {
		want := blockAnyOracle(t, mixed, []byte(input))
		if got, err := mixed.AnyString(input, scratch); err != nil || got != want {
			t.Fatalf("mixed AnyString(%q)=(%t,%v), Scan=%t", input, got, err, want)
		}
	}

	literals, err := Compile([]Expression{
		{ID: 1, Pattern: `fast`, Flags: FlagLiteral},
		{ID: 2, Pattern: `silent`, Flags: FlagLiteral | FlagQuiet},
	}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	literalScratch, err := AllocateScratch(literals)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := literals.Any([]byte("fast"), literalScratch); err != nil || !got {
		t.Fatalf("fast literal Any=(%t,%v), want (true,nil)", got, err)
	}
	if literalScratch.blockVerifier.db != nil {
		t.Fatal("pure-literal AC match unnecessarily entered the block verifier")
	}
	if got, err := literals.AnyString("silent", literalScratch); err != nil || got {
		t.Fatalf("Quiet literal AnyString=(%t,%v), want (false,nil)", got, err)
	}

	combination, err := Compile([]Expression{
		{ID: 1, Pattern: `left`, Flags: FlagQuiet},
		{ID: 2, Pattern: `right`, Flags: FlagQuiet},
		{ID: 3, Pattern: `1&2`, Flags: FlagCombination},
	}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	combinationScratch, err := AllocateScratch(combination)
	if err != nil {
		t.Fatal(err)
	}
	for input, want := range map[string]bool{"left": false, "leftright": true, "rightleft": true} {
		got, err := combination.Any([]byte(input), combinationScratch)
		if err != nil || got != want {
			t.Fatalf("combination Any(%q)=(%t,%v), want %t", input, got, err, want)
		}
	}
	if combinationScratch.blockGateScratch.fallbacks == 0 {
		t.Fatal("combination database did not use the exact anyMode fallback")
	}
}

func TestBlockAnyUTF8StopsAtEarlierMatchAndChecksPrefix(t *testing.T) {
	for _, expression := range []Expression{
		{ID: 1, Pattern: `hit`, Flags: FlagUTF8},
		{ID: 1, Pattern: `hit`, Flags: FlagUTF8 | FlagLiteral},
	} {
		db, err := Compile([]Expression{expression}, CompileOptions{Mode: ModeBlock})
		if err != nil {
			t.Fatal(err)
		}
		scratch, err := AllocateScratch(db)
		if err != nil {
			t.Fatal(err)
		}
		for _, input := range []string{"hit\xff", "\xffhit", "\xe4\xb8", "miss"} {
			want := false
			wantErr := input != "hit\xff" && input != "miss"
			if input == "hit\xff" {
				want = true
			}
			got, gotErr := db.Any([]byte(input), scratch)
			if got != want || (gotErr != nil) != wantErr {
				t.Fatalf("Any(%q)=(%t,%v), want (%t,error=%t)",
					input, got, gotErr, want, wantErr)
			}
			got, gotErr = db.AnyString(input, scratch)
			if got != want || (gotErr != nil) != wantErr {
				t.Fatalf("AnyString(%q)=(%t,%v), want (%t,error=%t)",
					input, got, gotErr, want, wantErr)
			}
		}
	}
}

func TestBlockAnyComplexFallbackAndScratchErrors(t *testing.T) {
	ext := &ExpressionExtensions{HasMinOffset: true, MinOffset: 7}
	db, err := Compile([]Expression{
		{ID: 1, Pattern: `needle`, Extensions: ext},
		{ID: 2, Pattern: `ab+c`, Flags: FlagPrefilter},
	}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	if db.blockGate != nil {
		t.Fatal("Ext/prefilter database unexpectedly received a block gate")
	}
	scratch, err := AllocateScratch(db)
	if err != nil {
		t.Fatal(err)
	}
	for input, want := range map[string]bool{"needle": false, "xxxxneedle": true, "abbbc": true} {
		got, err := db.AnyString(input, scratch)
		if err != nil || got != want {
			t.Fatalf("complex AnyString(%q)=(%t,%v), want %t", input, got, err, want)
		}
	}
	if scratch.blockGateScratch.fallbacks == 0 {
		t.Fatal("ineligible database did not use exact anyMode fallback")
	}

	other, err := Compile([]Expression{{ID: 1, Pattern: `hit`}}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := other.Any([]byte("hit"), scratch); got || !errors.Is(err, ErrInvalidMode) {
		t.Fatalf("cross-database scratch Any=(%t,%v), want ErrInvalidMode", got, err)
	}
	if got, err := other.AnyString("hit", scratch); got || !errors.Is(err, ErrInvalidMode) {
		t.Fatalf("cross-database scratch AnyString=(%t,%v), want ErrInvalidMode", got, err)
	}
	var nilDB *Database
	if got, err := nilDB.Any(nil, nil); got || !errors.Is(err, ErrInvalidMode) {
		t.Fatalf("nil database Any=(%t,%v), want ErrInvalidMode", got, err)
	}
	stream, err := Compile([]Expression{{ID: 1, Pattern: `hit`}},
		CompileOptions{Mode: ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := stream.Any([]byte("hit"), nil); got || !errors.Is(err, ErrInvalidMode) {
		t.Fatalf("stream database Any=(%t,%v), want ErrInvalidMode", got, err)
	}
}

func TestBlockAnyMarshalReloadAndScanCallbacks(t *testing.T) {
	expressions := []Expression{
		{ID: 1, Pattern: `alpha`},
		{ID: 2, Pattern: `beta.*omega`},
		{ID: 3, Pattern: `(?:foo)?bar`},
	}
	db, err := Compile(expressions, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	if db.blockGate == nil {
		t.Fatal("expected useful block gate")
	}
	encoded, err := db.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := Compile([]Expression{{ID: 9, Pattern: `z+`}},
		CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	if err := loaded.UnmarshalBinary(encoded); err != nil {
		t.Fatal(err)
	}
	if loaded.blockGate == nil {
		t.Fatal("UnmarshalBinary did not refresh the block gate")
	}
	for _, input := range []string{"bar", "alpha", "beta xxx omega", "none"} {
		want := blockAnyOracle(t, db, []byte(input))
		if got, err := loaded.AnyString(input, nil); err != nil || got != want {
			t.Fatalf("reloaded AnyString(%q)=(%t,%v), Scan=%t", input, got, err, want)
		}
	}

	scratch, err := AllocateScratch(db)
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range [][]byte{
		[]byte("alpha beta omega"),
		[]byte("bar"),
		[]byte("unrelated"),
		[]byte("foo bar"),
	} {
		var want, got []Match
		if err := db.Scan(input, func(match Match) error {
			want = append(want, match)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := db.ScanWithScratch(scratch, input, func(match Match) error {
			got = append(got, match)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("ScanWithScratch(%q) callbacks=%v, Scan=%v", input, got, want)
		}
	}
}

func TestBlockAnyRandomizedAndStreamVectorUnchanged(t *testing.T) {
	db, err := Compile([]Expression{
		{ID: 1, Pattern: `foo.*bar`},
		{ID: 2, Pattern: `(?:ab|bc)c?`},
		{ID: 3, Pattern: `x+`},
	}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	scratch, err := AllocateScratch(db)
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewSource(0x61))
	alphabet := []byte("abcfoxyz\x00\xff")
	for iteration := 0; iteration < 200; iteration++ {
		input := make([]byte, rng.Intn(32))
		for i := range input {
			input[i] = alphabet[rng.Intn(len(alphabet))]
		}
		want := blockAnyOracle(t, db, input)
		got, err := db.Any(input, scratch)
		if err != nil || got != want {
			t.Fatalf("random Any(%x)=(%t,%v), Scan=%t", input, got, err, want)
		}
	}

	vector, err := Compile([]Expression{{ID: 1, Pattern: `ab+`}},
		CompileOptions{Mode: ModeVectored})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := vector.Any([]byte("abb"), nil); got || !errors.Is(err, ErrInvalidMode) {
		t.Fatalf("vectored Any=(%t,%v), want ErrInvalidMode", got, err)
	}
	var vectorMatches []Match
	if err := vector.ScanVectored([][]byte{[]byte("a"), []byte("bb")},
		func(match Match) error {
			vectorMatches = append(vectorMatches, match)
			return nil
		}); err != nil {
		t.Fatal(err)
	}
	var blockMatches []Match
	block, err := Compile([]Expression{{ID: 1, Pattern: `ab+`}},
		CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	if err := block.Scan([]byte("abb"), func(match Match) error {
		blockMatches = append(blockMatches, match)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(vectorMatches, blockMatches) {
		t.Fatalf("vectored matches=%v, block matches=%v", vectorMatches, blockMatches)
	}

	stream, err := Compile([]Expression{{ID: 1, Pattern: `ab+`}},
		CompileOptions{Mode: ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := stream.AnyString("abb", nil); got || !errors.Is(err, ErrInvalidMode) {
		t.Fatalf("stream AnyString=(%t,%v), want ErrInvalidMode", got, err)
	}
	streamScanner, err := stream.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	var streamMatches []Match
	if err := streamScanner.Scan([]byte("a"), func(match Match) error {
		streamMatches = append(streamMatches, match)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := streamScanner.Scan([]byte("bb"), func(match Match) error {
		streamMatches = append(streamMatches, match)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := streamScanner.Close(func(match Match) error {
		streamMatches = append(streamMatches, match)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(streamMatches, blockMatches) {
		t.Fatalf("stream matches=%v, block matches=%v", streamMatches, blockMatches)
	}
}

func TestBlockAnyPerexCandidateSubset(t *testing.T) {
	encoded, err := os.ReadFile("../generatedb/perex.db")
	if err != nil {
		t.Skipf("local perex.db is unavailable: %v", err)
	}
	db, err := Deserialize(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if db.blockGate == nil {
		t.Fatal("perex.db did not build its block gate")
	}
	scratch, err := AllocateScratch(db)
	if err != nil {
		t.Fatal(err)
	}
	input := []byte{0x00, 0xfe, 0x80, 0x00}
	var gateScratch blockGateScratch
	wantStarts := append([]int(nil), blockCandidates(db.blockGate, &gateScratch, input)...)
	want := blockAnyOracle(t, db, input)
	got, err := db.Any(input, scratch)
	if err != nil {
		t.Fatalf("perex Any: %v", err)
	}
	if got != want {
		t.Fatalf("perex Any=%t, Scan=%t", got, want)
	}
	gotString, err := db.AnyString(string(input), scratch)
	if err != nil || gotString != want {
		t.Fatalf("perex AnyString=(%t,%v), Scan=%t", gotString, err, want)
	}
	if !equalIntSets(scratch.blockVerifier.allStarts, wantStarts) {
		t.Fatalf("perex verifier starts=%d, gate candidates=%d; ungated=%d",
			len(scratch.blockVerifier.allStarts), len(wantStarts), len(db.blockGate.ungated))
	}
	for _, start := range db.blockGate.ungated {
		if !containsInt(scratch.blockVerifier.allStarts, start) {
			t.Fatalf("Any omitted ungated perex start %d", start)
		}
	}
}

func BenchmarkBlockAnyPerex(b *testing.B) {
	encoded, err := os.ReadFile("../generatedb/perex.db")
	if err != nil {
		b.Skipf("local perex.db is unavailable: %v", err)
	}
	db, err := Deserialize(encoded)
	if err != nil {
		b.Fatal(err)
	}
	var input []byte
	var scratch *Scratch
	for _, sample := range [][]byte{
		[]byte("OpenJDK Server VM (17.0.9+9)"),
		[]byte("libfoo version 1.2.3"),
		[]byte("OpenSSL 1.1.1w"),
	} {
		var want bool
		if err := db.Scan(sample, func(Match) error {
			want = true
			return nil
		}); err != nil {
			b.Fatal(err)
		}
		if !want {
			continue
		}
		candidateScratch, err := AllocateScratch(db)
		if err != nil {
			b.Fatal(err)
		}
		got, err := db.Any(sample, candidateScratch)
		if err != nil || !got {
			b.Fatalf("perex Any(%q)=(%t,%v), Scan matched", sample, got, err)
		}
		if candidateScratch.blockVerifier.db == db {
			input, scratch = sample, candidateScratch
			break
		}
	}
	if scratch == nil {
		b.Fatal("no matching perex sample exercised the block gate and verifier")
	}
	b.Run("Any", func(b *testing.B) {
		if got, err := db.Any(input, scratch); err != nil || !got {
			b.Fatalf("warmup Any=(%t,%v), want match", got, err)
		}
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if got, err := db.Any(input, scratch); err != nil || !got {
				b.Fatalf("Any=(%t,%v), want match", got, err)
			}
		}
	})
	b.Run("Scan", func(b *testing.B) {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if err := db.Scan(input, nil); err != nil {
				b.Fatal(err)
			}
		}
	})
}
