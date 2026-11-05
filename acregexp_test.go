package acregexp

import (
	"errors"
	"reflect"
	stdregexp "regexp"
	"sort"
	"strings"
	"sync"
	"testing"
)

func collect(t *testing.T, scan func(MatchHandler) error) []Match {
	t.Helper()
	var matches []Match
	if err := scan(func(match Match) error {
		matches = append(matches, match)
		return nil
	}); err != nil {
		t.Fatalf("scan failed: %v", err)
	}
	return matches
}

func TestBlockCombinesACAndNFA(t *testing.T) {
	db, err := Compile([]Expression{
		{ID: 10, Pattern: "he"},
		{ID: 20, Pattern: "she"},
		{ID: 30, Pattern: `h[ae]llo`},
		{ID: 40, Pattern: `\d+`},
	}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	got := collect(t, func(handler MatchHandler) error {
		return db.Scan([]byte("she says hello 123"), handler)
	})
	sort.Slice(got, func(i, j int) bool {
		if got[i].To != got[j].To {
			return got[i].To < got[j].To
		}
		if got[i].From != got[j].From {
			return got[i].From < got[j].From
		}
		return got[i].ID < got[j].ID
	})
	want := []Match{
		{ID: 20, From: 0, To: 3},
		{ID: 10, From: 1, To: 3},
		{ID: 10, From: 9, To: 11},
		{ID: 30, From: 9, To: 14},
		{ID: 40, From: 15, To: 16},
		{ID: 40, From: 15, To: 17},
		{ID: 40, From: 15, To: 18},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("matches = %#v, want %#v", got, want)
	}
}

func TestStreamAndVectoredCrossChunk(t *testing.T) {
	expressions := []Expression{
		{ID: 1, Pattern: "needle"},
		{ID: 2, Pattern: `n.+le`},
	}
	streamDB, err := Compile(expressions, CompileOptions{Mode: ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	stream, err := streamDB.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	var got []Match
	handler := func(match Match) error {
		got = append(got, match)
		return nil
	}
	if err := stream.Scan([]byte("nee"), handler); err != nil {
		t.Fatal(err)
	}
	if err := stream.Scan([]byte("dle"), handler); err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(handler); err != nil {
		t.Fatal(err)
	}
	sort.Slice(got, func(i, j int) bool { return got[i].ID < got[j].ID })
	want := []Match{{ID: 1, From: 0, To: 6}, {ID: 2, From: 0, To: 6}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("stream matches = %#v, want %#v", got, want)
	}

	vectoredDB, err := Compile(expressions, CompileOptions{Mode: ModeVectored})
	if err != nil {
		t.Fatal(err)
	}
	got = collect(t, func(handler MatchHandler) error {
		return vectoredDB.ScanVectored([][]byte{[]byte("nee"), []byte("dle")}, handler)
	})
	sort.Slice(got, func(i, j int) bool { return got[i].ID < got[j].ID })
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("vectored matches = %#v, want %#v", got, want)
	}

	utf8DB, err := Compile([]Expression{{ID: 3, Pattern: `\p{L}+`, Flags: FlagUTF8 | FlagUCP}}, CompileOptions{Mode: ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	utf8Stream, err := utf8DB.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	got = nil
	input := []byte("你")
	if err := utf8Stream.Scan(input[:1], handler); err != nil {
		t.Fatal(err)
	}
	if err := utf8Stream.Scan(input[1:], handler); err != nil {
		t.Fatal(err)
	}
	if err := utf8Stream.Close(handler); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != 3 || got[0].From != 0 || got[0].To != uint64(len(input)) {
		t.Fatalf("split UTF-8 matches = %#v", got)
	}
}

func TestAssertionsAndSpecialWhitespace(t *testing.T) {
	db, err := Compile([]Expression{
		{ID: 1, Pattern: `^foo$`, Flags: FlagMultiline},
		{ID: 2, Pattern: `\bcat\b`},
		{ID: 3, Pattern: `\h+`},
		{ID: 4, Pattern: `\v+`},
	}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	got := collect(t, func(handler MatchHandler) error {
		return db.Scan([]byte("foo\ncat   \n"), handler)
	})
	sort.Slice(got, func(i, j int) bool {
		if got[i].ID != got[j].ID {
			return got[i].ID < got[j].ID
		}
		return got[i].From < got[j].From
	})
	want := []Match{
		{ID: 1, From: 0, To: 3},
		{ID: 2, From: 4, To: 7},
		{ID: 3, From: 7, To: 8},
		{ID: 3, From: 7, To: 9},
		{ID: 3, From: 7, To: 10},
		{ID: 4, From: 3, To: 4},
		{ID: 4, From: 10, To: 11},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("matches = %#v, want %#v", got, want)
	}
}

func TestLineBreakEscape(t *testing.T) {
	db, err := Compile([]Expression{{ID: 1, Pattern: `\R`, Flags: FlagUTF8}}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	got := collect(t, func(handler MatchHandler) error {
		return db.Scan([]byte("\r\nX\rY\n\u2028"), handler)
	})
	want := []Match{
		{ID: 1, From: 0, To: 2},
		{ID: 1, From: 3, To: 4},
		{ID: 1, From: 5, To: 6},
		{ID: 1, From: 6, To: 9},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf(`\R matches = %#v, want %#v`, got, want)
	}
}

func TestSpecialEscapeSentinelsDoNotCollide(t *testing.T) {
	db, err := Compile([]Expression{
		{ID: 1, Pattern: `\x{e000}`, Flags: FlagUTF8},
		{ID: 2, Pattern: `\h`, Flags: FlagUTF8},
	}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	got := collect(t, func(handler MatchHandler) error {
		return db.Scan([]byte("\ue000 "), handler)
	})
	want := []Match{
		{ID: 1, From: 0, To: 3},
		{ID: 2, From: 3, To: 4},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("special sentinel matches = %#v, want %#v", got, want)
	}
}

func TestFlagsAndConstraints(t *testing.T) {
	db, err := Compile([]Expression{
		{ID: 1, Pattern: "abc", Flags: FlagCaseless | FlagSingleMatch},
		{ID: 2, Pattern: "x+", Extensions: &ExpressionExtensions{HasMinLength: true, MinLength: 2}},
		{ID: 3, Pattern: "", Flags: FlagAllowEmpty},
	}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	got := collect(t, func(handler MatchHandler) error {
		return db.Scan([]byte("ABC x xx"), handler)
	})
	var ids []uint32
	for _, match := range got {
		ids = append(ids, match.ID)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	if !reflect.DeepEqual(ids, []uint32{1, 2, 3, 3, 3, 3, 3, 3, 3, 3, 3}) {
		t.Fatalf("ids = %#v", ids)
	}
}

func TestScratchAndExpressionExtensions(t *testing.T) {
	db, err := Compile([]Expression{
		{ID: 1, Pattern: "abc"},
		{ID: 2, Pattern: "bc", Extensions: &ExpressionExtensions{
			HasMinOffset: true,
			MinOffset:    3,
			HasMaxOffset: true,
			MaxOffset:    5,
		}},
		{ID: 3, Pattern: "abc", Flags: FlagSingleMatch | FlagQuiet},
	}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	scratch, err := db.AllocateScratch()
	if err != nil {
		t.Fatal(err)
	}
	got := collect(t, func(handler MatchHandler) error {
		return db.ScanWithScratch(scratch, []byte("xabc"), handler)
	})
	sort.Slice(got, func(i, j int) bool { return got[i].ID < got[j].ID })
	if !reflect.DeepEqual(got, []Match{{ID: 1, From: 1, To: 4}, {ID: 2, From: 2, To: 4}}) {
		t.Fatalf("scratch matches = %#v", got)
	}
	got = collect(t, func(handler MatchHandler) error {
		return db.ScanWithScratch(scratch, []byte("abc"), handler)
	})
	if !reflect.DeepEqual(got, []Match{{ID: 1, From: 0, To: 3}, {ID: 2, From: 1, To: 3}}) {
		t.Fatalf("scratch reset matches = %#v", got)
	}
	clonedScratch, err := scratch.Clone()
	if err != nil {
		t.Fatal(err)
	}
	clonedMatches := collect(t, func(handler MatchHandler) error {
		return db.ScanWithScratch(clonedScratch, []byte("abc"), handler)
	})
	if !reflect.DeepEqual(clonedMatches, got) {
		t.Fatalf("cloned scratch matches = %#v, want %#v", clonedMatches, got)
	}
}

func TestLengthExtensionKeepsLaterStarts(t *testing.T) {
	db, err := Compile([]Expression{{
		ID:      1,
		Pattern: "a+",
		Extensions: &ExpressionExtensions{
			HasMaxLength: true,
			MaxLength:    1,
		},
	}}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	got := collect(t, func(handler MatchHandler) error {
		return db.Scan([]byte("aa"), handler)
	})
	want := []Match{{ID: 1, From: 0, To: 1}, {ID: 1, From: 1, To: 2}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("length-constrained matches = %#v, want %#v", got, want)
	}
}

func TestSOMLeftmostAndPrefilter(t *testing.T) {
	leftmost, err := Compile([]Expression{{
		ID:      1,
		Pattern: "a+",
		Flags:   FlagSOMLeftmost,
		Extensions: &ExpressionExtensions{
			HasMinLength: true,
			MinLength:    1,
			HasMaxLength: true,
			MaxLength:    3,
		},
	}}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	got := collect(t, func(handler MatchHandler) error {
		return leftmost.Scan([]byte("aa"), handler)
	})
	want := []Match{{ID: 1, From: 0, To: 1}, {ID: 1, From: 0, To: 2}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("SOM leftmost matches = %#v, want %#v", got, want)
	}

	exact, err := Compile([]Expression{{ID: 1, Pattern: `a+`}}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	prefilter, err := Compile([]Expression{{
		ID:      1,
		Pattern: `a+`,
		Flags:   FlagPrefilter,
	}}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	exactMatches := collect(t, func(handler MatchHandler) error {
		return exact.Scan([]byte("baa"), handler)
	})
	prefilterMatches := collect(t, func(handler MatchHandler) error {
		return prefilter.Scan([]byte("baa"), handler)
	})
	if !reflect.DeepEqual(prefilterMatches, exactMatches) {
		t.Fatalf("prefilter matches = %#v, exact matches = %#v", prefilterMatches, exactMatches)
	}
	encoded, err := prefilter.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := Deserialize(encoded)
	if err != nil {
		t.Fatal(err)
	}
	restoredMatches := collect(t, func(handler MatchHandler) error {
		return restored.Scan([]byte("baa"), handler)
	})
	if !reflect.DeepEqual(restoredMatches, exactMatches) {
		t.Fatalf("restored prefilter matches = %#v, exact matches = %#v", restoredMatches, exactMatches)
	}
}

func TestApproximateLiteralExtensions(t *testing.T) {
	edit, err := Compile([]Expression{{
		ID:      1,
		Pattern: "foo",
		Extensions: &ExpressionExtensions{
			HasEditDistance: true,
			EditDistance:    1,
		},
	}}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	editMatches := collect(t, func(handler MatchHandler) error {
		return edit.Scan([]byte("foo fxo fo fooo"), handler)
	})
	has := func(matches []Match, from, to uint64) bool {
		for _, match := range matches {
			if match.From == from && match.To == to {
				return true
			}
		}
		return false
	}
	for _, want := range []struct {
		from uint64
		to   uint64
	}{
		{0, 3},
		{4, 7},
		{8, 10},
		{11, 15},
	} {
		if !has(editMatches, want.from, want.to) {
			t.Fatalf("edit-distance match [%d,%d) missing: %#v", want.from, want.to, editMatches)
		}
	}

	hamming, err := Compile([]Expression{{
		ID:      1,
		Pattern: "foo",
		Extensions: &ExpressionExtensions{
			HasHammingDistance: true,
			HammingDistance:    1,
		},
	}}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	hammingMatches := collect(t, func(handler MatchHandler) error {
		return hamming.Scan([]byte("foo fxo fo fooo"), handler)
	})
	for _, want := range []struct {
		from uint64
		to   uint64
	}{
		{0, 3},
		{4, 7},
		{11, 14},
	} {
		if !has(hammingMatches, want.from, want.to) {
			t.Fatalf("Hamming-distance match [%d,%d) missing: %#v", want.from, want.to, hammingMatches)
		}
	}
	encoded, err := edit.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := Deserialize(encoded)
	if err != nil {
		t.Fatal(err)
	}
	restoredMatches := collect(t, func(handler MatchHandler) error {
		return restored.Scan([]byte("fxo"), handler)
	})
	if !has(restoredMatches, 0, 3) {
		t.Fatalf("serialized edit-distance match missing: %#v", restoredMatches)
	}
	streamDB, err := Compile([]Expression{{
		ID:      1,
		Pattern: "foo",
		Extensions: &ExpressionExtensions{
			HasEditDistance: true,
			EditDistance:    1,
		},
	}}, CompileOptions{Mode: ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	stream, err := streamDB.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	var streamMatches []Match
	streamHandler := func(match Match) error {
		streamMatches = append(streamMatches, match)
		return nil
	}
	if err := stream.Scan([]byte("f"), streamHandler); err != nil {
		t.Fatal(err)
	}
	if err := stream.Scan([]byte("xo"), streamHandler); err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(streamHandler); err != nil {
		t.Fatal(err)
	}
	if !has(streamMatches, 0, 3) {
		t.Fatalf("stream edit-distance match missing: %#v", streamMatches)
	}

	if _, err := Compile([]Expression{{
		ID:      1,
		Pattern: "a",
		Flags:   FlagUTF8,
		Extensions: &ExpressionExtensions{
			HasEditDistance: true,
			EditDistance:    1,
		},
	}}, CompileOptions{Mode: ModeBlock}); err == nil {
		t.Fatal("UTF-8 approximate expression was accepted")
	}
	if _, err := Compile([]Expression{{
		ID:      1,
		Pattern: "a",
		Extensions: &ExpressionExtensions{
			HasEditDistance:    true,
			EditDistance:       1,
			HasHammingDistance: true,
			HammingDistance:    1,
		},
	}}, CompileOptions{Mode: ModeBlock}); err == nil {
		t.Fatal("edit and Hamming distance were accepted together")
	}
}

func TestApproximateLiteralDifferential(t *testing.T) {
	min3 := func(a, b, c int) int {
		if b < a {
			a = b
		}
		if c < a {
			a = c
		}
		return a
	}
	levenshtein := func(a, b []byte) int {
		prev := make([]int, len(b)+1)
		for j := range prev {
			prev[j] = j
		}
		for i, av := range a {
			curr := make([]int, len(b)+1)
			curr[0] = i + 1
			for j, bv := range b {
				cost := 0
				if av != bv {
					cost = 1
				}
				curr[j+1] = min3(curr[j]+1, prev[j+1]+1, prev[j]+cost)
			}
			prev = curr
		}
		return prev[len(b)]
	}
	pattern := []byte("ab")
	db, err := Compile([]Expression{{
		ID:      1,
		Pattern: string(pattern),
		Extensions: &ExpressionExtensions{
			HasEditDistance: true,
			EditDistance:    1,
		},
	}}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{"", "a", "b", "ab", "ac", "abb", "aab", "ba", "abc", "bbab"} {
		got := collect(t, func(handler MatchHandler) error {
			return db.Scan([]byte(input), handler)
		})
		want := make(map[[2]uint64]bool)
		bestFrom := make(map[uint64]uint64)
		data := []byte(input)
		for from := 0; from <= len(data); from++ {
			for to := from + 1; to <= len(data); to++ {
				if levenshtein(pattern, data[from:to]) <= 1 {
					end := uint64(to)
					start := uint64(from)
					if previous, exists := bestFrom[end]; !exists || start < previous {
						bestFrom[end] = start
					}
				}
			}
		}
		for end, start := range bestFrom {
			want[[2]uint64{start, end}] = true
		}
		have := make(map[[2]uint64]bool)
		for _, match := range got {
			have[[2]uint64{match.From, match.To}] = true
		}
		if !reflect.DeepEqual(have, want) {
			t.Fatalf("edit differential input=%q got=%v want=%v", input, have, want)
		}
	}

	hamming, err := Compile([]Expression{{
		ID:      1,
		Pattern: string(pattern),
		Extensions: &ExpressionExtensions{
			HasHammingDistance: true,
			HammingDistance:    1,
		},
	}}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{"", "a", "b", "ab", "ac", "abb", "aab", "ba", "abc", "bbab"} {
		got := collect(t, func(handler MatchHandler) error {
			return hamming.Scan([]byte(input), handler)
		})
		want := make(map[[2]uint64]bool)
		data := []byte(input)
		bestFrom := make(map[uint64]uint64)
		for from := 0; from+len(pattern) <= len(data); from++ {
			mismatches := 0
			for i := range pattern {
				if pattern[i] != data[from+i] {
					mismatches++
				}
			}
			if mismatches <= 1 {
				end := uint64(from + len(pattern))
				start := uint64(from)
				if previous, exists := bestFrom[end]; !exists || start < previous {
					bestFrom[end] = start
				}
			}
		}
		for end, start := range bestFrom {
			want[[2]uint64{start, end}] = true
		}
		have := make(map[[2]uint64]bool)
		for _, match := range got {
			have[[2]uint64{match.From, match.To}] = true
		}
		if !reflect.DeepEqual(have, want) {
			t.Fatalf("Hamming differential input=%q got=%v want=%v", input, have, want)
		}
	}
}

func TestActiveStartResourceLimit(t *testing.T) {
	db, err := Compile([]Expression{{
		ID:      1,
		Pattern: "a+",
		Extensions: &ExpressionExtensions{
			HasMaxLength: true,
			MaxLength:    16,
		},
	}}, CompileOptions{Mode: ModeBlock, MaxActiveStarts: 1})
	if err != nil {
		t.Fatal(err)
	}
	if db.Info().MaxActiveStarts != 1 {
		t.Fatalf("MaxActiveStarts = %d", db.Info().MaxActiveStarts)
	}
	if err := db.Scan([]byte("aa"), nil); !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("resource-limit scan error = %v", err)
	}

	encoded, err := db.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := Deserialize(encoded)
	if err != nil {
		t.Fatal(err)
	}
	var restoredByMethod Database
	if err := restoredByMethod.Deserialize(encoded); err != nil {
		t.Fatal(err)
	}
	if _, err := restoredByMethod.Serialize(); err != nil {
		t.Fatal(err)
	}
	if restored.Info().MaxActiveStarts != 1 {
		t.Fatalf("restored MaxActiveStarts = %d", restored.Info().MaxActiveStarts)
	}
}

func TestCaselessAndDotAll(t *testing.T) {
	db, err := Compile([]Expression{
		{ID: 1, Pattern: "AbC", Flags: FlagCaseless},
		{ID: 2, Pattern: "a.b", Flags: FlagDotAll},
	}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	got := collect(t, func(handler MatchHandler) error {
		return db.Scan([]byte("xxabc a\nb"), handler)
	})
	sort.Slice(got, func(i, j int) bool { return got[i].ID < got[j].ID })
	want := []Match{{ID: 1, From: 2, To: 5}, {ID: 2, From: 6, To: 9}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("flag matches = %#v, want %#v", got, want)
	}
}

func TestSyntaxMatrix(t *testing.T) {
	expressions := []Expression{
		{ID: 1, Pattern: `\Astart`},
		{ID: 2, Pattern: `end\z`},
		{ID: 3, Pattern: `(?P<word>[[:alpha:]]+)`},
		{ID: 4, Pattern: `(?:ab|cd)+?`},
		{ID: 5, Pattern: `\x41\x42`},
		{ID: 6, Pattern: `(?i:go)`},
		{ID: 7, Pattern: `(?<named>GO)`},
		{ID: 8, Pattern: `(?|zz|GO)`},
	}
	db, err := Compile(expressions, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	got := collect(t, func(handler MatchHandler) error {
		return db.Scan([]byte("start xx ABC cdab GO aa abb end"), handler)
	})
	seen := make(map[uint32]bool, len(got))
	for _, match := range got {
		seen[match.ID] = true
	}
	for id := uint32(1); id <= 8; id++ {
		if !seen[id] {
			t.Fatalf("syntax ID %d did not match; matches=%#v", id, got)
		}
	}
}

func TestDifferentialAcceptanceAgainstGoRegexp(t *testing.T) {
	cases := []struct {
		pattern string
		flags   Flags
		data    []string
	}{
		{pattern: `a`, data: []string{"", "a", "ba", "bc"}},
		{pattern: `a+`, data: []string{"", "a", "baa", "bbb"}},
		{pattern: `a{1,3}`, data: []string{"", "a", "aaaa", "bbb"}},
		{pattern: `(?:ab|cd)`, data: []string{"ab", "cdx", "ac"}},
		{pattern: `[[:alpha:]]+`, data: []string{"123", "abc", "a1"}},
		{pattern: `\d+`, data: []string{"x12", "abc", "１２"}},
		{pattern: `\s+`, data: []string{"a b", "abc", "\t"}},
		{pattern: `(?i)go`, data: []string{"GO", "stop", "go"}},
		{pattern: `^foo$`, data: []string{"foo", "xfoo"}},
		{pattern: `\bcat\b`, data: []string{"cat", "bobcat", "cat!"}},
		{pattern: `a.*b`, data: []string{"ab", "aXXb", "ac"}},
		{pattern: `a.?b`, data: []string{"ab", "axb", "axxb"}},
		{pattern: `(?:ab){2}`, data: []string{"abab", "ab", "xababx"}},
		{pattern: `\p{L}+`, flags: FlagUTF8, data: []string{"123", "你好", "a1"}},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.pattern, func(t *testing.T) {
			wantRE, err := stdregexp.Compile(tc.pattern)
			if err != nil {
				t.Fatal(err)
			}
			db, err := Compile([]Expression{{ID: 1, Pattern: tc.pattern, Flags: tc.flags}}, CompileOptions{Mode: ModeBlock})
			if err != nil {
				t.Fatal(err)
			}
			for _, input := range tc.data {
				want := wantRE.FindIndex([]byte(input)) != nil
				var got bool
				if err := db.Scan([]byte(input), func(Match) error {
					got = true
					return ErrScanTerminated
				}); err != nil && !errors.Is(err, ErrScanTerminated) {
					t.Fatalf("scan %q failed: %v", input, err)
				}
				if got != want {
					t.Fatalf("pattern=%q input=%q got=%v want=%v", tc.pattern, input, got, want)
				}
			}
		})
	}
}

func TestPortableCharacterEscapes(t *testing.T) {
	expressions := []Expression{
		{ID: 1, Pattern: `\e`},
		{ID: 2, Pattern: `\o{141}`},
		{ID: 3, Pattern: `\cA`},
		{ID: 4, Pattern: `\N{U+0061}`},
	}
	db, err := Compile(expressions, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		data []byte
		id   uint32
	}{
		{data: []byte{0x1b}, id: 1},
		{data: []byte("a"), id: 2},
		{data: []byte{0x01}, id: 3},
		{data: []byte("a"), id: 4},
	} {
		got := collect(t, func(handler MatchHandler) error {
			return db.Scan(tc.data, handler)
		})
		found := false
		for _, match := range got {
			if match.ID == tc.id {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("escape id=%d did not match data %#v: %#v", tc.id, tc.data, got)
		}
	}
	for _, pattern := range []string{`\o{}`, `\o{7777777}`, `\c`, `\N{LATIN SMALL LETTER A}`} {
		if _, err := Compile([]Expression{{ID: 1, Pattern: pattern}}, CompileOptions{Mode: ModeBlock}); err == nil {
			t.Fatalf("invalid portable escape %q was accepted", pattern)
		}
	}
}

func TestCharacterClassNegatedSpecials(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		flags   Flags
		data    []byte
		want    []Match
	}{
		{
			name:    "not horizontal",
			pattern: `[\H]+`,
			data:    []byte("a b\tc"),
			want:    []Match{{ID: 1, From: 0, To: 1}, {ID: 1, From: 2, To: 3}, {ID: 1, From: 4, To: 5}},
		},
		{
			name:    "not vertical",
			pattern: `[\V]+`,
			data:    []byte("a\nb\r\nc"),
			want:    []Match{{ID: 1, From: 0, To: 1}, {ID: 1, From: 2, To: 3}, {ID: 1, From: 5, To: 6}},
		},
		{
			name:    "horizontal through negation",
			pattern: `[^\H]+`,
			data:    []byte(" \t a"),
			want:    []Match{{ID: 1, From: 0, To: 1}, {ID: 1, From: 0, To: 2}, {ID: 1, From: 0, To: 3}},
		},
		{
			name:    "mixed positive class",
			pattern: `[a\H]+`,
			data:    []byte(" a b"),
			want:    []Match{{ID: 1, From: 1, To: 2}, {ID: 1, From: 3, To: 4}},
		},
		{
			name:    "posix mixed class",
			pattern: `[\H[:alpha:]]+`,
			data:    []byte("a "),
			want:    []Match{{ID: 1, From: 0, To: 1}},
		},
		{
			name:    "mixed negative class",
			pattern: `[^a\H]+`,
			data:    []byte(" a\tb"),
			want:    []Match{{ID: 1, From: 0, To: 1}, {ID: 1, From: 2, To: 3}},
		},
		{
			name:    "utf8",
			pattern: `[\H]+`,
			flags:   FlagUTF8,
			data:    []byte("中 a"),
			want:    []Match{{ID: 1, From: 0, To: 3}, {ID: 1, From: 4, To: 5}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			db, err := Compile([]Expression{{ID: 1, Pattern: tc.pattern, Flags: tc.flags}}, CompileOptions{Mode: ModeBlock})
			if err != nil {
				t.Fatal(err)
			}
			got := collect(t, func(handler MatchHandler) error {
				return db.Scan(tc.data, handler)
			})
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("matches = %#v, want %#v", got, tc.want)
			}
		})
	}
}

func TestPortableLineAndNonNewlineEscapes(t *testing.T) {
	lineEnd, err := Compile([]Expression{{ID: 1, Pattern: `foo\Z`}}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{"foo", "foo\n"} {
		if got := collect(t, func(handler MatchHandler) error {
			return lineEnd.Scan([]byte(input), handler)
		}); len(got) != 1 || got[0].From != 0 || got[0].To != 3 {
			t.Fatalf(`\Z input %q matches = %#v`, input, got)
		}
	}
	if got := collect(t, func(handler MatchHandler) error {
		return lineEnd.Scan([]byte("foo\nx"), handler)
	}); len(got) != 0 {
		t.Fatalf(`\Z matched before non-terminal newline: %#v`, got)
	}

	dollar, err := Compile([]Expression{{ID: 1, Pattern: `^foo$`}}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	if got := collect(t, func(handler MatchHandler) error {
		return dollar.Scan([]byte("foo\n"), handler)
	}); len(got) != 1 || got[0].From != 0 || got[0].To != 3 {
		t.Fatalf(`$ final-newline match = %#v`, got)
	}
	if got := collect(t, func(handler MatchHandler) error {
		return dollar.Scan([]byte("foo\nx"), handler)
	}); len(got) != 0 {
		t.Fatalf(`$ matched before non-terminal newline: %#v`, got)
	}

	multiline, err := Compile([]Expression{{ID: 1, Pattern: `^foo$`, Flags: FlagMultiline}}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	if got := collect(t, func(handler MatchHandler) error {
		return multiline.Scan([]byte("x\nfoo\nbar"), handler)
	}); len(got) != 1 || got[0].From != 2 || got[0].To != 5 {
		t.Fatalf(`multiline $ match = %#v`, got)
	}

	scopedMultiline, err := Compile([]Expression{{ID: 1, Pattern: `(?m:foo$)`}}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	if got := collect(t, func(handler MatchHandler) error {
		return scopedMultiline.Scan([]byte("foo\nx"), handler)
	}); len(got) != 1 || got[0].From != 0 || got[0].To != 3 {
		t.Fatalf(`scoped multiline $ match = %#v`, got)
	}

	literalDollar, err := Compile([]Expression{
		{ID: 1, Pattern: `\$`},
		{ID: 2, Pattern: `[$]`},
	}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	if got := collect(t, func(handler MatchHandler) error {
		return literalDollar.Scan([]byte("$"), handler)
	}); len(got) != 2 {
		t.Fatalf(`literal dollar matches = %#v`, got)
	}

	streamDB, err := Compile([]Expression{{ID: 1, Pattern: `foo\Z`}}, CompileOptions{Mode: ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	stream, err := streamDB.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	var streamMatches []Match
	if err := stream.Scan([]byte("foo"), func(m Match) error {
		streamMatches = append(streamMatches, m)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := stream.Scan([]byte("\n"), func(m Match) error {
		streamMatches = append(streamMatches, m)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(func(m Match) error {
		streamMatches = append(streamMatches, m)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(streamMatches) != 1 || streamMatches[0].From != 0 || streamMatches[0].To != 3 {
		t.Fatalf(`stream \Z match = %#v`, streamMatches)
	}

	vectoredDB, err := Compile([]Expression{{ID: 1, Pattern: `foo\Z`}}, CompileOptions{Mode: ModeVectored})
	if err != nil {
		t.Fatal(err)
	}
	if got := collect(t, func(handler MatchHandler) error {
		return vectoredDB.ScanVectored([][]byte{[]byte("foo"), []byte("\n")}, handler)
	}); len(got) != 1 || got[0].From != 0 || got[0].To != 3 {
		t.Fatalf(`vectored \Z match = %#v`, got)
	}

	blockLineEnd, err := Compile([]Expression{{ID: 1, Pattern: `foo\Z`}}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := blockLineEnd.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := Deserialize(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if got := collect(t, func(handler MatchHandler) error {
		return restored.Scan([]byte("foo\n"), handler)
	}); len(got) != 1 || got[0].From != 0 || got[0].To != 3 {
		t.Fatalf(`serialized \Z match = %#v`, got)
	}

	notNewline, err := Compile([]Expression{{ID: 1, Pattern: `\N+`, Flags: FlagDotAll}}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	got := collect(t, func(handler MatchHandler) error {
		return notNewline.Scan([]byte("a\nb"), handler)
	})
	if len(got) != 2 || got[0].From != 0 || got[0].To != 1 || got[1].From != 2 || got[1].To != 3 {
		t.Fatalf(`\N matches = %#v`, got)
	}
}

func TestMatchStartResetEscape(t *testing.T) {
	if _, err := Compile([]Expression{{ID: 1, Pattern: `\K`}}, CompileOptions{Mode: ModeBlock}); err == nil {
		t.Fatal(`zero-width \K was accepted without FlagAllowEmpty`)
	}
	if _, err := Compile([]Expression{{ID: 1, Pattern: `\K`, Flags: FlagAllowEmpty}}, CompileOptions{Mode: ModeBlock}); err != nil {
		t.Fatalf(`FlagAllowEmpty \K was rejected: %v`, err)
	}
	db, err := Compile([]Expression{{ID: 1, Pattern: `ab\Kcd`}}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	got := collect(t, func(handler MatchHandler) error {
		return db.Scan([]byte("abcd"), handler)
	})
	want := []Match{{ID: 1, From: 2, To: 4}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf(`\K matches = %#v, want %#v`, got, want)
	}
	encoded, err := db.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := Deserialize(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if got := collect(t, func(handler MatchHandler) error {
		return restored.Scan([]byte("abcd"), handler)
	}); !reflect.DeepEqual(got, want) {
		t.Fatalf(`serialized \K matches = %#v, want %#v`, got, want)
	}

	streamDB, err := Compile([]Expression{{ID: 1, Pattern: `ab\Kcd`}}, CompileOptions{Mode: ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	stream, err := streamDB.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	var streamMatches []Match
	handler := func(match Match) error {
		streamMatches = append(streamMatches, match)
		return nil
	}
	if err := stream.Scan([]byte("ab"), handler); err != nil {
		t.Fatal(err)
	}
	if err := stream.Scan([]byte("cd"), handler); err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(handler); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(streamMatches, want) {
		t.Fatalf(`stream \K matches = %#v, want %#v`, streamMatches, want)
	}
}

func TestExtendedModeSyntax(t *testing.T) {
	for _, tc := range []struct {
		pattern string
		data    []byte
	}{
		{pattern: "(?x) a b # ignored\n", data: []byte("ab")},
		{pattern: `(?x:a b)`, data: []byte("ab")},
		{pattern: `(?x)a(?-x: b )`, data: []byte("a b ")},
		{pattern: `(?x)[ a ]`, data: []byte(" ")},
		{pattern: `(?x)\Q a # b \E`, data: []byte(" a # b ")},
	} {
		db, err := Compile([]Expression{{ID: 1, Pattern: tc.pattern}}, CompileOptions{Mode: ModeBlock})
		if err != nil {
			t.Fatalf("pattern %q did not compile: %v", tc.pattern, err)
		}
		if len(collect(t, func(handler MatchHandler) error {
			return db.Scan(tc.data, handler)
		})) == 0 {
			t.Fatalf("extended pattern %q did not match %q", tc.pattern, tc.data)
		}
	}
}

func TestQuotedLiteralSurvivesSyntaxRewrites(t *testing.T) {
	for _, tc := range []struct {
		pattern string
		data    []byte
		flags   Flags
	}{
		{pattern: `\Q(?>a++)\E`, data: []byte(`(?>a++)`)},
		{pattern: `\Q\R \w\E`, data: []byte(`\R \w`), flags: FlagUTF8 | FlagUCP},
	} {
		db, err := Compile([]Expression{{ID: 1, Pattern: tc.pattern, Flags: tc.flags}}, CompileOptions{Mode: ModeBlock})
		if err != nil {
			t.Fatalf("quoted pattern %q did not compile: %v", tc.pattern, err)
		}
		if got := collect(t, func(handler MatchHandler) error {
			return db.Scan(tc.data, handler)
		}); len(got) != 1 || got[0].From != 0 || got[0].To != uint64(len(tc.data)) {
			t.Fatalf("quoted pattern %q matches = %#v", tc.pattern, got)
		}
	}
}

func TestPortableGroupControls(t *testing.T) {
	for _, tc := range []struct {
		pattern string
		data    []byte
	}{
		{pattern: `(?# comment)a`, data: []byte("a")},
		{pattern: `(?n)(?P<x>a)`, data: []byte("a")},
		{pattern: `(?J)(?P<x>a)(?P<x>b)`, data: []byte("ab")},
	} {
		db, err := Compile([]Expression{{ID: 1, Pattern: tc.pattern}}, CompileOptions{Mode: ModeBlock})
		if err != nil {
			t.Fatalf("pattern %q did not compile: %v", tc.pattern, err)
		}
		if len(collect(t, func(handler MatchHandler) error {
			return db.Scan(tc.data, handler)
		})) == 0 {
			t.Fatalf("portable group control %q did not match %q", tc.pattern, tc.data)
		}
	}
}

func TestStopAndUTF8(t *testing.T) {
	db, err := Compile([]Expression{{ID: 1, Pattern: "x"}}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	err = db.Scan([]byte("xxx"), func(Match) error { return ErrScanTerminated })
	if !errors.Is(err, ErrScanTerminated) {
		t.Fatalf("stop error = %v", err)
	}

	utf8DB, err := Compile([]Expression{{ID: 1, Pattern: `\p{L}+`, Flags: FlagUTF8 | FlagUCP}}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	if err := utf8DB.Scan([]byte("你好"), nil); err != nil {
		t.Fatal(err)
	}
	if err := utf8DB.Scan([]byte{0xff}, nil); err == nil {
		t.Fatal("invalid UTF-8 was accepted")
	}
}

func TestUCPShorthandsAndWordBoundaries(t *testing.T) {
	expressions := []Expression{
		{ID: 1, Pattern: `\w`, Flags: FlagUTF8 | FlagUCP},
		{ID: 2, Pattern: `\W`, Flags: FlagUTF8 | FlagUCP},
		{ID: 3, Pattern: `\s`, Flags: FlagUTF8 | FlagUCP},
		{ID: 4, Pattern: `\S`, Flags: FlagUTF8 | FlagUCP},
		{ID: 5, Pattern: `\bé\b`, Flags: FlagUTF8 | FlagUCP},
		{ID: 6, Pattern: `[\w-]`, Flags: FlagUTF8 | FlagUCP},
		{ID: 7, Pattern: `[\S]`, Flags: FlagUTF8 | FlagUCP},
		{ID: 8, Pattern: `\d`, Flags: FlagUTF8 | FlagUCP},
	}
	db, err := Compile(expressions, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	input := []byte("中- \u3000é-١")
	got := collect(t, func(handler MatchHandler) error {
		return db.Scan(input, handler)
	})
	has := func(id uint32, from, to uint64) bool {
		for _, match := range got {
			if match.ID == id && match.From == from && match.To == to {
				return true
			}
		}
		return false
	}
	for _, want := range []struct {
		id       uint32
		from, to uint64
	}{
		{1, 0, 3}, {1, 8, 10}, {1, 11, 13},
		{2, 3, 4}, {2, 4, 5}, {2, 5, 8}, {2, 10, 11},
		{3, 4, 5}, {3, 5, 8},
		{4, 0, 3}, {4, 3, 4}, {4, 8, 10}, {4, 10, 11}, {4, 11, 13},
		{5, 8, 10},
		{6, 0, 3}, {6, 3, 4}, {6, 8, 10}, {6, 10, 11}, {6, 11, 13},
		{7, 0, 3}, {7, 3, 4}, {7, 8, 10}, {7, 10, 11}, {7, 11, 13},
		{8, 11, 13},
	} {
		if !has(want.id, want.from, want.to) {
			t.Fatalf("missing UCP match id=%d range=[%d,%d), matches=%#v", want.id, want.from, want.to, got)
		}
	}
	encoded, err := db.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := Deserialize(encoded)
	if err != nil {
		t.Fatal(err)
	}
	restoredMatches := collect(t, func(handler MatchHandler) error {
		return restored.Scan(input, handler)
	})
	if !reflect.DeepEqual(restoredMatches, got) {
		t.Fatalf("UCP round-trip matches = %#v, want %#v", restoredMatches, got)
	}

	asciiWord, err := Compile([]Expression{{ID: 1, Pattern: `\w`, Flags: FlagUTF8}}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	if got := collect(t, func(handler MatchHandler) error {
		return asciiWord.Scan([]byte("中"), handler)
	}); len(got) != 0 {
		t.Fatalf("ASCII \\w unexpectedly matched non-ASCII input: %#v", got)
	}
}

func TestHyperscanControlVerbs(t *testing.T) {
	db, err := Compile([]Expression{
		{ID: 1, Pattern: `(*UTF8)\p{L}+`},
		{ID: 2, Pattern: `(*UCP)\w+`},
	}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	got := collect(t, func(handler MatchHandler) error {
		return db.Scan([]byte("你好 é"), handler)
	})
	seen := make(map[uint32]bool, len(got))
	for _, match := range got {
		seen[match.ID] = true
	}
	if !seen[1] || !seen[2] {
		t.Fatalf("control-verb matches = %#v", got)
	}
	if err := db.Scan([]byte{0xff}, nil); err == nil {
		t.Fatal("(*UTF8) did not enable UTF-8 input validation")
	}
	encoded, err := db.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := Deserialize(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if err := restored.Scan([]byte{0xff}, nil); err == nil {
		t.Fatal("restored control-verb database lost UTF-8 mode")
	}
}

func TestUCPWordMarksAndConnectors(t *testing.T) {
	if !isUCPWord('\u0301') || !isUCPWord('\u203f') {
		t.Fatal("UCP word predicate does not include marks/connectors")
	}
	db, err := Compile([]Expression{
		{ID: 1, Pattern: `\w+`, Flags: FlagUTF8 | FlagUCP},
		{ID: 2, Pattern: `\b\w+\b`, Flags: FlagUTF8 | FlagUCP},
	}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	input := []byte("e\u0301 \u203f")
	got := collect(t, func(handler MatchHandler) error {
		return db.Scan(input, handler)
	})
	has := func(id uint32, from, to uint64) bool {
		for _, match := range got {
			if match.ID == id && match.From == from && match.To == to {
				return true
			}
		}
		return false
	}
	if !has(1, 0, 3) || !has(1, 4, 7) || !has(2, 0, 3) || !has(2, 4, 7) {
		t.Fatalf("UCP mark/connector matches = %#v", got)
	}
}

func TestLogicalCombinations(t *testing.T) {
	db, err := Compile([]Expression{
		{ID: 1, Pattern: "foo"},
		{ID: 2, Pattern: "bar", Flags: FlagQuiet},
		{ID: 3, Pattern: "1&!2", Flags: FlagCombination},
		{ID: 4, Pattern: "1|2", Flags: FlagCombination},
	}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	got := collect(t, func(handler MatchHandler) error {
		return db.Scan([]byte("foo bar"), handler)
	})
	sort.Slice(got, func(i, j int) bool {
		if got[i].To != got[j].To {
			return got[i].To < got[j].To
		}
		return got[i].ID < got[j].ID
	})
	want := []Match{
		{ID: 1, From: 0, To: 3},
		{ID: 3, From: 0, To: 3},
		{ID: 4, From: 0, To: 3},
		{ID: 4, From: 0, To: 7},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("matches = %#v, want %#v", got, want)
	}

	empty, err := Compile([]Expression{
		{ID: 1, Pattern: "missing"},
		{ID: 2, Pattern: "!1", Flags: FlagCombination},
	}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	got = collect(t, func(handler MatchHandler) error {
		return empty.Scan(nil, handler)
	})
	if want := []Match{{ID: 2, From: 0, To: 0}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("empty-input combination matches = %#v, want %#v", got, want)
	}

	encoded, err := db.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := Deserialize(encoded)
	if err != nil {
		t.Fatal(err)
	}
	restoredMatches := collect(t, func(handler MatchHandler) error {
		return restored.Scan([]byte("foo bar"), handler)
	})
	sort.Slice(restoredMatches, func(i, j int) bool {
		if restoredMatches[i].To != restoredMatches[j].To {
			return restoredMatches[i].To < restoredMatches[j].To
		}
		return restoredMatches[i].ID < restoredMatches[j].ID
	})
	if !reflect.DeepEqual(restoredMatches, want) {
		t.Fatalf("restored combination matches = %#v, want %#v", restoredMatches, want)
	}
}

func TestLogicalCombinationStreamAndVectored(t *testing.T) {
	expressions := []Expression{
		{ID: 1, Pattern: "foo"},
		{ID: 2, Pattern: "bar"},
		{ID: 3, Pattern: "1&!2", Flags: FlagCombination},
		{ID: 4, Pattern: "!1", Flags: FlagCombination},
	}
	streamDB, err := Compile(expressions, CompileOptions{Mode: ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	stream, err := streamDB.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	var streamMatches []Match
	handler := func(match Match) error {
		streamMatches = append(streamMatches, match)
		return nil
	}
	if err := stream.Scan([]byte("fo"), handler); err != nil {
		t.Fatal(err)
	}
	if err := stream.Scan([]byte("o b"), handler); err != nil {
		t.Fatal(err)
	}
	if err := stream.Scan([]byte("ar"), handler); err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(handler); err != nil {
		t.Fatal(err)
	}
	sort.Slice(streamMatches, func(i, j int) bool {
		if streamMatches[i].To != streamMatches[j].To {
			return streamMatches[i].To < streamMatches[j].To
		}
		return streamMatches[i].ID < streamMatches[j].ID
	})
	want := []Match{
		{ID: 1, From: 0, To: 3},
		{ID: 3, From: 0, To: 3},
		{ID: 2, From: 4, To: 7},
	}
	if !reflect.DeepEqual(streamMatches, want) {
		t.Fatalf("stream combination matches = %#v, want %#v", streamMatches, want)
	}

	vectoredDB, err := Compile(expressions, CompileOptions{Mode: ModeVectored})
	if err != nil {
		t.Fatal(err)
	}
	vectoredMatches := collect(t, func(handler MatchHandler) error {
		return vectoredDB.ScanVectored([][]byte{[]byte("fo"), []byte("o b"), []byte("ar")}, handler)
	})
	sort.Slice(vectoredMatches, func(i, j int) bool {
		if vectoredMatches[i].To != vectoredMatches[j].To {
			return vectoredMatches[i].To < vectoredMatches[j].To
		}
		return vectoredMatches[i].ID < vectoredMatches[j].ID
	})
	if !reflect.DeepEqual(vectoredMatches, want) {
		t.Fatalf("vectored combination matches = %#v, want %#v", vectoredMatches, want)
	}
}

func TestLogicalCombinationValidation(t *testing.T) {
	tests := []string{"", "1&", "1||2", "(1", "9", "1 2", "1^2"}
	for _, expression := range tests {
		t.Run(expression, func(t *testing.T) {
			_, err := Compile([]Expression{
				{ID: 1, Pattern: "a"},
				{ID: 2, Pattern: expression, Flags: FlagCombination},
			}, CompileOptions{Mode: ModeBlock})
			if err == nil {
				t.Fatalf("invalid combination %q was accepted", expression)
			}
		})
	}
	if _, err := Compile([]Expression{
		{ID: 1, Pattern: "1", Flags: FlagCombination},
	}, CompileOptions{}); err == nil {
		t.Fatal("self-referencing combination was accepted")
	}
	if _, err := Compile([]Expression{
		{ID: 1, Pattern: "a"},
		{ID: 2, Pattern: "1", Flags: FlagCombination},
		{ID: 3, Pattern: "2", Flags: FlagCombination},
	}, CompileOptions{}); err == nil {
		t.Fatal("combination referencing another combination was accepted")
	}
}

func TestNonUTF8NFAUsesByteOffsets(t *testing.T) {
	db, err := Compile([]Expression{
		{ID: 1, Pattern: "."},
		{ID: 2, Pattern: `\C`},
	}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	got := collect(t, func(handler MatchHandler) error {
		return db.Scan([]byte{0xff, 'a'}, handler)
	})
	want := []Match{
		{ID: 1, From: 0, To: 1}, {ID: 2, From: 0, To: 1},
		{ID: 1, From: 1, To: 2}, {ID: 2, From: 1, To: 2},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("byte-mode matches = %#v, want %#v", got, want)
	}
	if _, err := Compile([]Expression{{ID: 1, Pattern: `\C`, Flags: FlagUTF8}}, CompileOptions{Mode: ModeBlock}); err == nil {
		t.Fatal(`\C with FlagUTF8 was accepted`)
	}
}

func TestByteLiteralEscapesUseByteSemantics(t *testing.T) {
	db, err := Compile([]Expression{
		{ID: 1, Pattern: `\xFF`},
		{ID: 2, Pattern: `(?:\xFF)+`},
		{ID: 3, Pattern: `\x{100}`},
	}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	got := collect(t, func(handler MatchHandler) error {
		return db.Scan([]byte{0xff, 0xc3, 0xbf}, handler)
	})
	want := []Match{
		{ID: 1, From: 0, To: 1},
		{ID: 2, From: 0, To: 1},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("byte literal matches = %#v, want %#v", got, want)
	}
}

func TestDatabaseConcurrentScans(t *testing.T) {
	db, err := Compile([]Expression{
		{ID: 1, Pattern: "needle"},
		{ID: 2, Pattern: `n.+le`},
	}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- db.Scan([]byte("needle"), nil)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent scan failed: %v", err)
		}
	}
}

func TestMixedUTF8AndByteExpressions(t *testing.T) {
	db, err := Compile([]Expression{
		{ID: 1, Pattern: `\w`, Flags: FlagUTF8 | FlagUCP},
		{ID: 2, Pattern: `.`},
	}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	input := []byte("中a")
	got := collect(t, func(handler MatchHandler) error {
		return db.Scan(input, handler)
	})
	has := func(id uint32, from, to uint64) bool {
		for _, match := range got {
			if match.ID == id && match.From == from && match.To == to {
				return true
			}
		}
		return false
	}
	for _, want := range []struct {
		id       uint32
		from, to uint64
	}{
		{1, 0, 3}, {1, 3, 4},
		{2, 0, 1}, {2, 1, 2}, {2, 2, 3}, {2, 3, 4},
	} {
		if !has(want.id, want.from, want.to) {
			t.Fatalf("missing mixed-mode match id=%d range=[%d,%d), matches=%#v", want.id, want.from, want.to, got)
		}
	}

	streamDB, err := Compile([]Expression{
		{ID: 1, Pattern: `\w`, Flags: FlagUTF8 | FlagUCP},
		{ID: 2, Pattern: `.`},
	}, CompileOptions{Mode: ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	stream, err := streamDB.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	var streamMatches []Match
	streamHandler := func(match Match) error {
		streamMatches = append(streamMatches, match)
		return nil
	}
	if err := stream.Scan(input[:1], streamHandler); err != nil {
		t.Fatal(err)
	}
	if err := stream.Scan(input[1:3], streamHandler); err != nil {
		t.Fatal(err)
	}
	if err := stream.Scan(input[3:], streamHandler); err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(streamHandler); err != nil {
		t.Fatal(err)
	}
	for _, want := range []struct {
		id       uint32
		from, to uint64
	}{
		{1, 0, 3}, {1, 3, 4},
		{2, 0, 1}, {2, 1, 2}, {2, 2, 3}, {2, 3, 4},
	} {
		found := false
		for _, match := range streamMatches {
			if match.ID == want.id && match.From == want.from && match.To == want.to {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("missing mixed stream match id=%d range=[%d,%d), matches=%#v", want.id, want.from, want.to, streamMatches)
		}
	}
}

func TestSerializationRoundTrip(t *testing.T) {
	db, err := Compile([]Expression{
		{ID: 1, Pattern: "alpha"},
		{ID: 2, Pattern: `a.+a`},
		{ID: 3, Pattern: `\R`, Flags: FlagUTF8},
	}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := db.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := Deserialize(encoded)
	if err != nil {
		t.Fatal(err)
	}
	got := collect(t, func(handler MatchHandler) error {
		return restored.Scan([]byte("alpha"), handler)
	})
	if len(got) != 2 {
		t.Fatalf("restored matches = %#v", got)
	}
	sort.Slice(got, func(i, j int) bool { return got[i].ID < got[j].ID })
	if got[0].ID != 1 || got[1].ID != 2 {
		t.Fatalf("restored ids = %#v", got)
	}
	if restored.Info().SerializedSize == 0 {
		t.Fatalf("Info.SerializedSize is not populated: %#v", restored.Info())
	}
	serializedInfo, err := SerializedDatabaseInfo(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if serializedInfo.Expressions != restored.Info().Expressions ||
		serializedInfo.Mode != restored.Info().Mode {
		t.Fatalf("serialized info = %#v, restored info = %#v", serializedInfo, restored.Info())
	}
	serializedSize, err := SerializedDatabaseSize(encoded)
	if err != nil || serializedSize != len(encoded) {
		t.Fatalf("serialized size = %d, err=%v, len=%d", serializedSize, err, len(encoded))
	}
	if _, err := Deserialize([]byte("not a database")); err == nil {
		t.Fatal("invalid serialized data was accepted")
	}
	if _, err := SerializedDatabaseInfo([]byte("not a database")); err == nil {
		t.Fatal("invalid serialized info input was accepted")
	}
	cloned, err := restored.Clone()
	if err != nil {
		t.Fatal(err)
	}
	if got := collect(t, func(handler MatchHandler) error {
		return cloned.Scan([]byte("alpha"), handler)
	}); !reflect.DeepEqual(got, collect(t, func(handler MatchHandler) error {
		return restored.Scan([]byte("alpha"), handler)
	})) {
		t.Fatal("cloned database did not preserve matches")
	}
}

func TestMalformedInputs(t *testing.T) {
	var nilDB *Database
	if nilDB.Mode() != 0 || nilDB.Info() != (Info{}) {
		t.Fatal("nil database metadata access was not safe")
	}

	patterns := []string{
		"(", "[", `\`, `\1`, `(?<=a)b`, `(?<!a)b`, `(?R)`,
		`a{999999999}`, `a++`, `a{2}+`, `(?>ab|a)b`, `\X`,
		`[\K]`, `(?'unterminated`,
	}
	for _, pattern := range patterns {
		t.Run(pattern, func(t *testing.T) {
			defer func() {
				if recovered := recover(); recovered != nil {
					t.Fatalf("Compile panicked for %q: %v", pattern, recovered)
				}
			}()
			if _, err := Compile([]Expression{{ID: 1, Pattern: pattern}}, CompileOptions{Mode: ModeBlock, MaxStates: 1024}); err == nil {
				t.Fatalf("malformed or unsupported pattern %q was accepted", pattern)
			}
		})
	}
}

func TestCompileValidation(t *testing.T) {
	if _, err := Compile([]Expression{{ID: 1, Pattern: "a"}, {ID: 1, Pattern: "b"}}, CompileOptions{}); err == nil {
		t.Fatal("duplicate expression IDs were accepted")
	}
	if _, err := Compile([]Expression{{ID: 1, Pattern: "a", Flags: FlagUCP}}, CompileOptions{}); err == nil {
		t.Fatal("UCP without UTF8 was accepted")
	}
	if _, err := Compile([]Expression{{ID: 1, Pattern: "a"}}, CompileOptions{Mode: Mode(99)}); !errors.Is(err, ErrInvalidMode) {
		t.Fatalf("invalid mode error = %v", err)
	}
	for _, tc := range []struct {
		name    string
		options CompileOptions
	}{
		{name: "negative NFA states", options: CompileOptions{MaxStates: -1}},
		{name: "negative AC nodes", options: CompileOptions{MaxACNodes: -1}},
		{name: "negative active starts", options: CompileOptions{MaxActiveStarts: -1}},
		{name: "negative pattern bytes", options: CompileOptions{MaxPatternBytes: -1}},
		{name: "negative AST depth", options: CompileOptions{MaxASTDepth: -1}},
		{name: "negative AST nodes", options: CompileOptions{MaxASTNodes: -1}},
		{name: "negative alternation branches", options: CompileOptions{MaxAlternationBranches: -1}},
		{name: "negative repeat count", options: CompileOptions{MaxRepeatCount: -1}},
		{name: "negative character class ranges", options: CompileOptions{MaxCharClassRanges: -1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Compile([]Expression{{ID: 1, Pattern: "a"}}, tc.options); !errors.Is(err, ErrInvalidCompileOptions) {
				t.Fatalf("negative compile option error = %v", err)
			}
			if _, err := CompileLiteralMulti([][]byte{[]byte("a")}, []uint32{1}, []Flags{0}, tc.options); !errors.Is(err, ErrInvalidCompileOptions) {
				t.Fatalf("negative literal compile option error = %v", err)
			}
		})
	}
	if _, err := CompileMulti([]string{"a"}, nil, []Flags{0}, CompileOptions{}); err == nil {
		t.Fatal("mismatched CompileMulti inputs were accepted")
	}
	extendedDB, err := CompileMultiWithExtensions(
		[]string{"foo"},
		[]uint32{1},
		[]Flags{0},
		[]*ExpressionExtensions{{HasHammingDistance: true, HammingDistance: 1}},
		CompileOptions{Mode: ModeBlock},
	)
	if err != nil {
		t.Fatalf("CompileMultiWithExtensions failed: %v", err)
	}
	if got := collect(t, func(handler MatchHandler) error {
		return extendedDB.Scan([]byte("fxo"), handler)
	}); len(got) == 0 {
		t.Fatal("CompileMultiWithExtensions did not preserve extensions")
	}
	if _, err := CompileMultiWithExtensions([]string{"a"}, []uint32{1}, []Flags{0}, nil, CompileOptions{}); err == nil {
		t.Fatal("mismatched CompileMultiWithExtensions inputs were accepted")
	}
	if _, err := Compile([]Expression{{ID: 1, Pattern: "a"}}, CompileOptions{MaxActiveStarts: maxActiveStartsLimit + 1}); err == nil {
		t.Fatal("excessive MaxActiveStarts was accepted")
	}
	if _, err := Compile([]Expression{{ID: 1, Pattern: "abcd"}}, CompileOptions{MaxACNodes: 4}); err == nil {
		t.Fatal("Aho-Corasick node budget was ignored")
	}
	if _, err := Compile([]Expression{{ID: 1, Pattern: "a"}}, CompileOptions{MaxACNodes: maxACNodesLimit + 1}); err == nil {
		t.Fatal("excessive MaxACNodes was accepted")
	}
	if _, err := Compile([]Expression{{ID: 1, Pattern: "a"}}, CompileOptions{MaxStates: maxNFAStatesLimit + 1}); err == nil {
		t.Fatal("excessive MaxStates was accepted")
	}
	for _, tc := range []struct {
		name    string
		options CompileOptions
	}{
		{name: "pattern bytes", options: CompileOptions{MaxPatternBytes: maxPatternBytesLimit + 1}},
		{name: "AST depth", options: CompileOptions{MaxASTDepth: maxASTDepthLimit + 1}},
		{name: "AST nodes", options: CompileOptions{MaxASTNodes: maxASTNodesLimit + 1}},
		{name: "alternation branches", options: CompileOptions{MaxAlternationBranches: maxAlternationBranchesLimit + 1}},
		{name: "repeat count", options: CompileOptions{MaxRepeatCount: maxRepeatCountLimit + 1}},
		{name: "character class ranges", options: CompileOptions{MaxCharClassRanges: maxCharClassRangesLimit + 1}},
	} {
		t.Run("excessive "+tc.name, func(t *testing.T) {
			if _, err := Compile([]Expression{{ID: 1, Pattern: "a"}}, tc.options); !errors.Is(err, ErrInvalidCompileOptions) {
				t.Fatalf("excessive shape limit error = %v", err)
			}
		})
	}
	if _, err := CompileLiteral([]byte("a"), 1, 0, CompileOptions{MaxStates: maxNFAStatesLimit + 1}); err == nil {
		t.Fatal("excessive literal MaxStates was accepted")
	}
}

func TestCompileLiteralAPI(t *testing.T) {
	db, err := CompileLiteralMulti(
		[][]byte{
			[]byte(`a+b`),
			{0x00, 0xff},
			[]byte("Foo"),
		},
		[]uint32{1, 2, 3},
		[]Flags{0, 0, FlagCaseless},
		CompileOptions{Mode: ModeBlock},
	)
	if err != nil {
		t.Fatal(err)
	}
	got := collect(t, func(handler MatchHandler) error {
		return db.Scan([]byte("xa+by\x00\xfffoo"), handler)
	})
	want := []Match{
		{ID: 1, From: 1, To: 4},
		{ID: 2, From: 5, To: 7},
		{ID: 3, From: 7, To: 10},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("literal matches = %#v, want %#v", got, want)
	}

	fast, err := CompileLiteralMulti(
		[][]byte{[]byte("a+b"), {0x00, 0xff}},
		[]uint32{20, 21},
		[]Flags{0, 0},
		CompileOptions{Mode: ModeBlock},
	)
	if err != nil {
		t.Fatal(err)
	}
	info := fast.Info()
	if info.FastLiteralCount != 2 || info.NFAStates != 0 || info.ACNodes == 0 {
		t.Fatalf("literal fast path info = %#v", info)
	}
	caselessDB, err := CompileLiteralMulti(
		[][]byte{[]byte("Foo"), []byte("BAR")},
		[]uint32{40, 41},
		[]Flags{FlagCaseless, FlagCaseless},
		CompileOptions{Mode: ModeBlock},
	)
	if err != nil {
		t.Fatal(err)
	}
	caselessInfo := caselessDB.Info()
	if caselessInfo.FastLiteralCount != 2 || caselessInfo.NFAStates != 0 || caselessInfo.ACNodes == 0 {
		t.Fatalf("caseless literal fast path info = %#v", caselessInfo)
	}
	caselessMatches := collect(t, func(handler MatchHandler) error {
		return caselessDB.Scan([]byte("xFoO BAR"), handler)
	})
	if !reflect.DeepEqual(caselessMatches, []Match{
		{ID: 40, From: 1, To: 4},
		{ID: 41, From: 5, To: 8},
	}) {
		t.Fatalf("caseless literal matches = %#v", caselessMatches)
	}
	serializedCaseless, err := caselessDB.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	restoredCaseless, err := Deserialize(serializedCaseless)
	if err != nil {
		t.Fatal(err)
	}
	restoredMatches := collect(t, func(handler MatchHandler) error {
		return restoredCaseless.Scan([]byte("xFoO BAR"), handler)
	})
	if !reflect.DeepEqual(restoredMatches, caselessMatches) {
		t.Fatalf("serialized caseless literal matches = %#v", restoredMatches)
	}
	streamDB, err := CompileLiteral([]byte("a+b"), 30, 0, CompileOptions{Mode: ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	stream, err := streamDB.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	var streamMatches []Match
	handler := func(match Match) error {
		streamMatches = append(streamMatches, match)
		return nil
	}
	if err := stream.Scan([]byte("a"), handler); err != nil {
		t.Fatal(err)
	}
	if err := stream.Scan([]byte("+b"), handler); err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(handler); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(streamMatches, []Match{{ID: 30, From: 0, To: 3}}) {
		t.Fatalf("stream literal matches = %#v", streamMatches)
	}

	vectored, err := CompileLiteral([]byte("a+b"), 31, 0, CompileOptions{Mode: ModeVectored})
	if err != nil {
		t.Fatal(err)
	}
	if got := collect(t, func(handler MatchHandler) error {
		return vectored.ScanVectored([][]byte{[]byte("a"), []byte("+b")}, handler)
	}); !reflect.DeepEqual(got, []Match{{ID: 31, From: 0, To: 3}}) {
		t.Fatalf("vectored literal matches = %#v", got)
	}

	single, err := CompileLiteral([]byte("needle"), 10, FlagSOMLeftmost, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	if got := collect(t, func(handler MatchHandler) error {
		return single.Scan([]byte("needle"), handler)
	}); !reflect.DeepEqual(got, []Match{{ID: 10, From: 0, To: 6}}) {
		t.Fatalf("single literal matches = %#v", got)
	}

	if _, err := CompileLiteral(nil, 1, 0, CompileOptions{}); err == nil {
		t.Fatal("empty literal was accepted")
	}
	if _, err := CompileLiteral([]byte("x"), 1, FlagUTF8, CompileOptions{}); err == nil {
		t.Fatal("unsupported literal flag was accepted")
	}
	if _, err := CompileLiteralMulti([][]byte{{'a'}}, nil, nil, CompileOptions{}); err == nil {
		t.Fatal("mismatched literal inputs were accepted")
	}
	if _, err := CompileLiteralMulti(nil, nil, nil, CompileOptions{}); err == nil {
		t.Fatal("empty literal set was accepted")
	}
}

func TestAnalyzeExpression(t *testing.T) {
	info, err := AnalyzeExpression(Expression{ID: 10, Pattern: "abc"})
	if err != nil {
		t.Fatal(err)
	}
	if info.ID != 10 || info.MinWidth != 3 || info.MaxWidth != 3 || !info.Literal || info.CanMatchEmpty {
		t.Fatalf("literal info = %#v", info)
	}
	if !info.MatchesAtEOD || info.MatchesOnlyAtEOD || info.UnorderedMatches {
		t.Fatalf("literal EOD/order info = %#v", info)
	}

	info, err = AnalyzeExpression(Expression{Pattern: "a{2,4}"})
	if err != nil {
		t.Fatal(err)
	}
	if info.MinWidth != 2 || info.MaxWidth != 4 {
		t.Fatalf("repeat info = %#v", info)
	}

	info, err = AnalyzeExpression(Expression{Pattern: "a*", Flags: FlagAllowEmpty})
	if err != nil {
		t.Fatal(err)
	}
	if info.MinWidth != 0 || info.MaxWidth != UnboundedWidth || !info.CanMatchEmpty {
		t.Fatalf("unbounded info = %#v", info)
	}

	info, err = AnalyzeExpression(Expression{Pattern: `(*UTF8)\p{L}`})
	if err != nil {
		t.Fatal(err)
	}
	if info.Flags&FlagUTF8 == 0 || info.MinWidth != 1 || info.MaxWidth != 4 {
		t.Fatalf("UTF-8 info = %#v", info)
	}

	info, err = AnalyzeExpression(Expression{Pattern: `a\z`})
	if err != nil {
		t.Fatal(err)
	}
	if !info.MatchesAtEOD || !info.MatchesOnlyAtEOD || !info.UnorderedMatches {
		t.Fatalf("end-text info = %#v", info)
	}

	info, err = AnalyzeExpression(Expression{Pattern: `a$`})
	if err != nil {
		t.Fatal(err)
	}
	if !info.MatchesAtEOD || !info.MatchesOnlyAtEOD || !info.UnorderedMatches {
		t.Fatalf("end-line info = %#v", info)
	}

	info, err = AnalyzeExpression(Expression{Pattern: `a$`, Flags: FlagMultiline})
	if err != nil {
		t.Fatal(err)
	}
	if !info.MatchesAtEOD || info.MatchesOnlyAtEOD || !info.UnorderedMatches {
		t.Fatalf("multiline end-line info = %#v", info)
	}

	info, err = AnalyzeExpression(Expression{Pattern: "1|2", Flags: FlagCombination})
	if err != nil {
		t.Fatal(err)
	}
	if !info.Combination || info.MinWidth != 0 || info.MaxWidth != 0 {
		t.Fatalf("combination info = %#v", info)
	}
	if _, err := AnalyzeExpression(Expression{Pattern: "(?>a)"}); err == nil {
		t.Fatal("unsupported atomic expression was analyzed")
	}

	info, err = AnalyzeExpression(Expression{
		Pattern: "foo",
		Extensions: &ExpressionExtensions{
			HasEditDistance: true,
			EditDistance:    1,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if info.MinWidth != 2 || info.MaxWidth != 4 {
		t.Fatalf("edit-distance info = %#v", info)
	}

	info, err = AnalyzeExpression(Expression{
		Pattern: "foo",
		Extensions: &ExpressionExtensions{
			HasHammingDistance: true,
			HammingDistance:    1,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if info.MinWidth != 3 || info.MaxWidth != 3 {
		t.Fatalf("Hamming-distance info = %#v", info)
	}

	info, err = AnalyzeExpression(Expression{
		Pattern: "a+",
		Extensions: &ExpressionExtensions{
			HasMinLength: true,
			MinLength:    2,
			HasMaxLength: true,
			MaxLength:    4,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if info.MinWidth != 2 || info.MaxWidth != 4 {
		t.Fatalf("length-constraint info = %#v", info)
	}

	info, err = AnalyzeExpression(Expression{
		Pattern: "a*",
		Flags:   FlagAllowEmpty,
		Extensions: &ExpressionExtensions{
			HasMinLength: true,
			MinLength:    2,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if info.CanMatchEmpty {
		t.Fatalf("minimum length did not remove empty matches: %#v", info)
	}

	info, err = AnalyzeExpression(Expression{
		Pattern: "foo",
		Flags:   FlagAllowEmpty,
		Extensions: &ExpressionExtensions{
			HasEditDistance: true,
			EditDistance:    3,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !info.CanMatchEmpty || info.MinWidth != 0 || info.MaxWidth != 6 {
		t.Fatalf("empty edit-distance info = %#v", info)
	}
}

func TestStartFilterHandlesDeepNFA(t *testing.T) {
	const depth = 100_000
	states := make([]nfaState, depth+2)
	for i := 0; i < depth; i++ {
		states[i] = nfaState{Kind: stateEpsilon, Out1: i + 1, Out2: -1}
	}
	states[depth] = nfaState{Kind: stateChar, Out1: depth + 1, Out2: -1, Rune: 'x'}
	states[depth+1] = nfaState{Kind: stateMatch, Out1: -1, Out2: -1}

	filter := buildStartFilters(states, []int{0})[0]
	if !filter.enabled || !filter.allows('x', true, false) {
		t.Fatalf("deep NFA start filter = %#v, want an x filter", filter)
	}
	if filter.allows('y', true, false) {
		t.Fatal("deep NFA start filter allowed an impossible start character")
	}
}

func TestLifecycleAndCorruptedSerialization(t *testing.T) {
	db, err := Compile([]Expression{{ID: 1, Pattern: "a+"}}, CompileOptions{Mode: ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	stream, err := db.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Scan([]byte{0x00, 0xff, 'a'}, nil); err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(nil); err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(nil); !errors.Is(err, ErrClosedStream) {
		t.Fatalf("second Close error = %v", err)
	}
	if err := stream.Scan(nil, nil); !errors.Is(err, ErrClosedStream) {
		t.Fatalf("Scan after Close error = %v", err)
	}

	block, err := Compile([]Expression{{ID: 1, Pattern: "alpha"}, {ID: 2, Pattern: `a.+a`}}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := block.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateDatabase(encoded); err != nil || !IsValidDatabase(encoded) {
		t.Fatalf("valid serialized database rejected: %v", err)
	}
	if ValidateDatabase([]byte("not a database")) == nil || IsValidDatabase([]byte("not a database")) {
		t.Fatal("invalid serialized database accepted by validation helpers")
	}
	for i := 0; i < len(encoded); i += 7 {
		corrupted := append([]byte(nil), encoded...)
		corrupted[i] ^= byte(i + 1)
		func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					t.Fatalf("Deserialize panicked at byte %d: %v", i, recovered)
				}
			}()
			restored, err := Deserialize(corrupted)
			if err == nil {
				if scanErr := restored.Scan([]byte("alpha"), nil); scanErr != nil {
					t.Fatalf("accepted corrupted database failed scanning: %v", scanErr)
				}
			}
		}()
	}
}

func TestDatabaseDeserializePreservesReceiverOnFailure(t *testing.T) {
	target, err := Compile([]Expression{{ID: 1, Pattern: "xyz"}}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	before := collect(t, func(handler MatchHandler) error {
		return target.Scan([]byte("xyz"), handler)
	})
	source, err := Compile([]Expression{{ID: 2, Pattern: "abc"}}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := source.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{
		[]byte("not a database"),
		wire[:len(wire)-1],
	} {
		if err := target.Deserialize(data); err == nil {
			t.Fatalf("invalid database was accepted: %x", data)
		}
		after := collect(t, func(handler MatchHandler) error {
			return target.Scan([]byte("xyz"), handler)
		})
		if !reflect.DeepEqual(after, before) {
			t.Fatalf("receiver changed after failed Deserialize: got=%v want=%v", after, before)
		}
	}
}

func TestStreamClone(t *testing.T) {
	db, err := Compile([]Expression{
		{ID: 1, Pattern: "abc"},
		{ID: 2, Pattern: "a.+b"},
	}, CompileOptions{Mode: ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	stream, err := db.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Scan([]byte("a"), nil); err != nil {
		t.Fatal(err)
	}
	cloned, err := stream.Clone()
	if err != nil {
		t.Fatal(err)
	}

	var originalMatches []Match
	if err := stream.Scan([]byte("bc"), func(match Match) error {
		originalMatches = append(originalMatches, match)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(nil); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(originalMatches, []Match{{ID: 1, From: 0, To: 3}}) {
		t.Fatalf("original stream matches = %#v", originalMatches)
	}

	var clonedMatches []Match
	if err := cloned.Scan([]byte("Xb"), func(match Match) error {
		clonedMatches = append(clonedMatches, match)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := cloned.Close(nil); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(clonedMatches, []Match{{ID: 2, From: 0, To: 3}}) {
		t.Fatalf("cloned stream matches = %#v", clonedMatches)
	}
	if _, err := stream.Clone(); !errors.Is(err, ErrClosedStream) {
		t.Fatalf("clone after close error = %v", err)
	}
	var nilStream *Stream
	if _, err := nilStream.Clone(); !errors.Is(err, ErrClosedStream) {
		t.Fatalf("nil stream clone error = %v", err)
	}

	boundedDB, err := Compile([]Expression{{
		ID:      3,
		Pattern: "a+",
		Extensions: &ExpressionExtensions{
			HasMinLength: true,
			MinLength:    2,
		},
	}}, CompileOptions{Mode: ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	bounded, err := boundedDB.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if err := bounded.Scan([]byte("a"), nil); err != nil {
		t.Fatal(err)
	}
	boundedClone, err := bounded.Clone()
	if err != nil {
		t.Fatal(err)
	}
	var boundedMatches []Match
	if err := bounded.Scan([]byte("a"), func(match Match) error {
		boundedMatches = append(boundedMatches, match)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := bounded.Close(func(match Match) error {
		boundedMatches = append(boundedMatches, match)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var boundedCloneMatches []Match
	if err := boundedClone.Scan([]byte("a"), func(match Match) error {
		boundedCloneMatches = append(boundedCloneMatches, match)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := boundedClone.Close(func(match Match) error {
		boundedCloneMatches = append(boundedCloneMatches, match)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	wantBounded := []Match{{ID: 3, From: 0, To: 2}}
	if !reflect.DeepEqual(boundedMatches, wantBounded) ||
		!reflect.DeepEqual(boundedCloneMatches, wantBounded) {
		t.Fatalf("bounded stream clone matches = %#v and %#v", boundedMatches, boundedCloneMatches)
	}
}

func TestStreamReset(t *testing.T) {
	db, err := Compile([]Expression{{ID: 1, Pattern: "abc"}}, CompileOptions{Mode: ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	stream, err := db.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Scan([]byte("abc"), nil); err != nil {
		t.Fatal(err)
	}
	if err := stream.Reset(); err != nil {
		t.Fatal(err)
	}
	var matches []Match
	if err := stream.Scan([]byte("abc"), func(match Match) error {
		matches = append(matches, match)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(nil); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(matches, []Match{{ID: 1, From: 0, To: 3}}) {
		t.Fatalf("reset stream matches = %#v", matches)
	}
}

func TestStreamResetAfterClose(t *testing.T) {
	db, err := Compile([]Expression{{ID: 1, Pattern: "abc"}}, CompileOptions{Mode: ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	stream, err := db.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Scan([]byte("abc"), nil); err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(nil); err != nil {
		t.Fatal(err)
	}
	if err := stream.Reset(); err != nil {
		t.Fatalf("Reset after Close failed: %v", err)
	}
	var matches []Match
	if err := stream.Scan([]byte("abc"), func(match Match) error {
		matches = append(matches, match)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(nil); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(matches, []Match{{ID: 1, From: 0, To: 3}}) {
		t.Fatalf("stream reused after Close matches = %#v", matches)
	}
}

func FuzzCompileAndScan(f *testing.F) {
	for _, seed := range []struct {
		pattern string
		data    []byte
	}{
		{pattern: "a+", data: []byte("aaaa")},
		{pattern: "(ab|cd)*", data: []byte("abcd")},
		{pattern: `[\p{L}\d]{1,3}`, data: []byte("a12")},
		{pattern: `\h*\w+`, data: []byte(" abc")},
		{pattern: `[\H\V]+`, data: []byte("a \n")},
		{pattern: `[^a\H]+`, data: []byte(" a\t")},
		{pattern: "[", data: []byte{0xff, 0x00}},
	} {
		f.Add(seed.pattern, seed.data)
	}
	f.Fuzz(func(t *testing.T, pattern string, data []byte) {
		if len(pattern) > 128 {
			pattern = pattern[:128]
		}
		if len(data) > 512 {
			data = data[:512]
		}
		db, err := Compile([]Expression{{ID: 1, Pattern: pattern, Flags: FlagAllowEmpty}}, CompileOptions{
			Mode:      ModeBlock,
			MaxStates: 4096,
		})
		if err != nil {
			return
		}
		if err := db.Scan(data, nil); err != nil {
			t.Fatalf("block scan failed after successful compile: %v", err)
		}
	})
}

func FuzzCompileLiteral(f *testing.F) {
	f.Add([]byte("a+b"), false, false, false)
	f.Add([]byte{0x00, 0xff, 'x'}, true, true, true)
	f.Fuzz(func(t *testing.T, literal []byte, caseless, single, som bool) {
		if len(literal) > 256 {
			literal = literal[:256]
		}
		flags := Flags(0)
		if caseless {
			flags |= FlagCaseless
		}
		if single {
			flags |= FlagSingleMatch
		}
		if som {
			flags |= FlagSOMLeftmost
		}
		defer func() {
			if recovered := recover(); recovered != nil {
				t.Fatalf("literal compile panicked for %x: %v", literal, recovered)
			}
		}()
		db, err := CompileLiteral(literal, 1, flags, CompileOptions{
			Mode:      ModeBlock,
			MaxStates: 4096,
		})
		if len(literal) == 0 {
			if err == nil {
				t.Fatal("empty literal was accepted")
			}
			return
		}
		if err != nil {
			t.Fatalf("literal compile failed for %x: %v", literal, err)
		}
		data := append(append([]byte(nil), literal...), literal...)
		if err := db.Scan(data, nil); err != nil {
			t.Fatalf("literal scan failed for %x: %v", literal, err)
		}
		encoded, err := db.MarshalBinary()
		if err != nil {
			t.Fatalf("literal serialization failed for %x: %v", literal, err)
		}
		if _, err := Deserialize(encoded); err != nil {
			t.Fatalf("literal deserialization failed for %x: %v", literal, err)
		}
	})
}

// This fuzzer's normalized input alphabet has LF but no other vertical
// whitespace. Portable \v therefore equals \n on that alphabet, not Go's VT.
// Legacy all-endpoint \B is false on empty text; ordered \B is not changed.
// Keep escaped backslashes and Go's \Q...\E literals unchanged.
func differentialAcceptanceReference(pattern string, emptyText bool) string {
	var out strings.Builder
	quoted := false
	for i := 0; i < len(pattern); i++ {
		ch := pattern[i]
		if ch == '\\' && i+1 < len(pattern) {
			next := pattern[i+1]
			if quoted {
				if next == 'E' {
					quoted = false
					out.WriteString(pattern[i : i+2])
					i++
					continue
				}
			} else {
				if next == 'v' {
					out.WriteString(`\n`)
				} else if emptyText && next == 'B' {
					out.WriteString(`\b`) // Also false on empty text.
				} else {
					out.WriteString(pattern[i : i+2])
					quoted = next == 'Q'
				}
				i++
				continue
			}
		}
		out.WriteByte(ch)
	}
	return out.String()
}

func TestDifferentialAcceptanceReference(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{`\v+`, `\n+`}, {`[^\v]`, `[^\n]`},
		{`\\v`, `\\v`}, {`\Q\v\E\v`, `\Q\v\E\n`},
		{`\Q\\E\v`, `\Q\\E\n`},
		{`(?:a|\v)(b)`, `(?:a|\n)(b)`},
	} {
		if got := differentialAcceptanceReference(tc.input, false); got != tc.want {
			t.Fatalf("input=%q got=%q want=%q", tc.input, got, tc.want)
		}
	}
	for _, tc := range []struct{ input, want string }{
		{`\B`, `\b`}, {`(?:\B)?`, `(?:\b)?`},
		{`\\B`, `\\B`}, {`\Q\B\E`, `\Q\B\E`},
	} {
		if got := differentialAcceptanceReference(tc.input, true); got != tc.want {
			t.Fatalf("empty input pattern=%q got=%q want=%q", tc.input, got, tc.want)
		}
	}
}

func FuzzDifferentialAcceptance(f *testing.F) {
	for _, seed := range []struct {
		pattern string
		data    string
	}{
		{pattern: "abc", data: "xxabc"},
		{pattern: "a+", data: "baaac"},
		{pattern: "(ab|cd)", data: "xxcd"},
		{pattern: "[a-c]+", data: "xxabc"},
		{pattern: `\d+`, data: "x123"},
		{pattern: `\bcat\b`, data: "bob cat!"},
		{pattern: `(?i)go`, data: "stop GO"},
		{pattern: `a.*b`, data: "a\nb"},
		{pattern: `\v`, data: "\x00"},
		{pattern: `\v`, data: "\x01"},
		{pattern: `\B`, data: ""},
	} {
		f.Add(seed.pattern, []byte(seed.data))
	}
	f.Fuzz(func(t *testing.T, pattern string, data []byte) {
		if len(pattern) > 128 {
			pattern = pattern[:128]
		}
		if len(data) > 64 {
			data = data[:64]
		}
		if strings.Contains(pattern, "$") || strings.Contains(pattern, `\Z`) {
			return
		}
		// A fuzz argument belongs to testing's corpus; do not mutate it or
		// persisted failures may contain normalized rather than original data.
		data = append([]byte(nil), data...)
		for i, value := range data {
			switch value % 8 {
			case 0:
				data[i] = '\n'
			case 1:
				data[i] = ' '
			default:
				data[i] = 'a' + value%3
			}
		}
		wantRE, err := stdregexp.Compile(differentialAcceptanceReference(pattern, len(data) == 0))
		if err != nil {
			return
		}
		db, err := Compile([]Expression{{
			ID:      1,
			Pattern: pattern,
			Flags:   FlagAllowEmpty,
		}}, CompileOptions{Mode: ModeBlock, MaxStates: 4096})
		if err != nil {
			return
		}
		want := wantRE.FindIndex(data) != nil
		var got bool
		err = db.Scan(data, func(Match) error {
			got = true
			return ErrScanTerminated
		})
		if err != nil && !errors.Is(err, ErrScanTerminated) {
			t.Fatalf("scan failed for %q: %v", pattern, err)
		}
		if got != want {
			t.Fatalf("pattern=%q data=%q got=%v want=%v", pattern, data, got, want)
		}
	})
}

func FuzzCompileExtensions(f *testing.F) {
	for _, seed := range []struct {
		pattern string
		data    []byte
		edit    uint8
		hamming uint8
		allow   bool
		both    bool
	}{
		{pattern: "foo", data: []byte("fo"), edit: 1, allow: false},
		{pattern: "bar", data: []byte("baar"), hamming: 1, allow: false},
		{pattern: "a*", data: []byte("aaaa"), edit: 2, allow: true},
		{pattern: "[", data: []byte{0xff}, edit: 3, hamming: 2, both: true},
	} {
		f.Add(seed.pattern, seed.data, seed.edit, seed.hamming, seed.allow, seed.both)
	}
	f.Fuzz(func(t *testing.T, pattern string, data []byte, edit, hamming uint8, allow, both bool) {
		if len(pattern) > 128 {
			pattern = pattern[:128]
		}
		if len(data) > 512 {
			data = data[:512]
		}
		minLength := uint64(hamming % 8)
		ext := &ExpressionExtensions{
			HasMinOffset: true,
			MinOffset:    uint64(edit % 16),
			HasMaxOffset: true,
			MaxOffset:    uint64(edit%16) + uint64(hamming%16),
			HasMinLength: true,
			MinLength:    minLength,
			HasMaxLength: true,
			MaxLength:    minLength + uint64(edit%8),
		}
		if both {
			ext.HasEditDistance = true
			ext.HasHammingDistance = true
		} else if edit&1 == 0 {
			ext.HasEditDistance = true
			ext.EditDistance = uint32(edit % 4)
		} else {
			ext.HasHammingDistance = true
			ext.HammingDistance = uint32(hamming % 4)
		}
		flags := Flags(0)
		if allow {
			flags |= FlagAllowEmpty
		}
		defer func() {
			if recovered := recover(); recovered != nil {
				t.Fatalf("extension compile panicked for %q: %v", pattern, recovered)
			}
		}()
		db, err := Compile([]Expression{{
			ID:         1,
			Pattern:    pattern,
			Flags:      flags,
			Extensions: ext,
		}}, CompileOptions{
			Mode:            ModeBlock,
			MaxStates:       4096,
			MaxActiveStarts: 1024,
		})
		if err != nil {
			return
		}
		_ = db.Scan(data, nil)
		encoded, err := db.MarshalBinary()
		if err != nil {
			t.Fatalf("extension serialization failed: %v", err)
		}
		if _, err := Deserialize(encoded); err != nil {
			t.Fatalf("extension deserialization failed: %v", err)
		}
	})
}

func FuzzCompileCombination(f *testing.F) {
	for _, seed := range []string{
		"1&!2",
		"!1",
		"(1|2)&!1",
		"1 | 2 & !3",
		"(",
		"1^2",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, expression string) {
		if len(expression) > 256 {
			expression = expression[:256]
		}
		defer func() {
			if recovered := recover(); recovered != nil {
				t.Fatalf("combination compile panicked for %q: %v", expression, recovered)
			}
		}()
		db, err := Compile([]Expression{
			{ID: 1, Pattern: "a"},
			{ID: 2, Pattern: "b"},
			{ID: 3, Pattern: expression, Flags: FlagCombination},
		}, CompileOptions{Mode: ModeBlock, MaxStates: 4096})
		if err != nil {
			return
		}
		if err := db.Scan([]byte("ab"), nil); err != nil {
			t.Fatalf("combination scan failed after successful compile: %v", err)
		}
		encoded, err := db.MarshalBinary()
		if err != nil {
			t.Fatalf("combination serialization failed after successful compile: %v", err)
		}
		if _, err := Deserialize(encoded); err != nil {
			t.Fatalf("combination deserialization failed after successful compile: %v", err)
		}
	})
}

func FuzzStreamAndVectoredScan(f *testing.F) {
	for _, seed := range []struct {
		pattern string
		data    []byte
		step    uint8
	}{
		{pattern: "a+", data: []byte("aaaa"), step: 1},
		{pattern: "(ab|cd)+", data: []byte("abcd"), step: 2},
		{pattern: `(*UTF8)\p{L}+`, data: []byte("你好abc"), step: 3},
		{pattern: "[", data: []byte{0xff, 0x00}, step: 4},
	} {
		f.Add(seed.pattern, seed.data, seed.step)
	}
	f.Fuzz(func(t *testing.T, pattern string, data []byte, step uint8) {
		if len(pattern) > 128 {
			pattern = pattern[:128]
		}
		if len(data) > 512 {
			data = data[:512]
		}
		width := int(step%8) + 1
		expression := Expression{ID: 1, Pattern: pattern, Flags: FlagAllowEmpty}
		defer func() {
			if recovered := recover(); recovered != nil {
				t.Fatalf("stream/vectored scan panicked for %q: %v", pattern, recovered)
			}
		}()

		streamDB, err := Compile([]Expression{expression}, CompileOptions{Mode: ModeStream, MaxStates: 4096})
		if err == nil {
			stream, err := streamDB.OpenStream()
			if err != nil {
				t.Fatalf("open stream failed: %v", err)
			}
			for offset := 0; offset < len(data); {
				end := offset + width
				if end > len(data) {
					end = len(data)
				}
				if scanErr := stream.Scan(data[offset:end], nil); scanErr != nil {
					break
				}
				offset = end
			}
			_ = stream.Close(nil)
		}

		vectoredDB, err := Compile([]Expression{expression}, CompileOptions{Mode: ModeVectored, MaxStates: 4096})
		if err != nil {
			return
		}
		chunks := make([][]byte, 0, (len(data)+width-1)/width)
		for offset := 0; offset < len(data); {
			end := offset + width
			if end > len(data) {
				end = len(data)
			}
			chunks = append(chunks, data[offset:end])
			offset = end
		}
		_ = vectoredDB.ScanVectored(chunks, nil)
	})
}

func FuzzStreamClone(f *testing.F) {
	f.Add("a+", []byte("aaaa"), uint8(1))
	f.Add(`(*UTF8)\p{L}+`, []byte("你好abc"), uint8(2))
	f.Add("[", []byte{0xff, 0x00}, uint8(3))
	f.Fuzz(func(t *testing.T, pattern string, data []byte, split uint8) {
		if len(pattern) > 128 {
			pattern = pattern[:128]
		}
		if len(data) > 512 {
			data = data[:512]
		}
		defer func() {
			if recovered := recover(); recovered != nil {
				t.Fatalf("stream clone panicked for %q: %v", pattern, recovered)
			}
		}()
		db, err := Compile([]Expression{{
			ID:      1,
			Pattern: pattern,
			Flags:   FlagAllowEmpty,
		}}, CompileOptions{Mode: ModeStream, MaxStates: 4096})
		if err != nil {
			return
		}
		stream, err := db.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		cut := 0
		if len(data) != 0 {
			cut = int(split) % (len(data) + 1)
		}
		if err := stream.Scan(data[:cut], nil); err != nil {
			return
		}
		clone, err := stream.Clone()
		if err != nil {
			t.Fatalf("stream clone failed for %q: %v", pattern, err)
		}
		_ = stream.Scan(data[cut:], nil)
		_ = clone.Scan(data[cut:], nil)
		_ = stream.Close(nil)
		_ = clone.Close(nil)
	})
}

func FuzzAnalyzeExpression(f *testing.F) {
	for _, seed := range []string{
		"abc",
		"a{2,4}",
		"a*",
		`(*UTF8)[\H]`,
		"(?>a)",
		"[",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, pattern string) {
		if len(pattern) > 256 {
			pattern = pattern[:256]
		}
		defer func() {
			if recovered := recover(); recovered != nil {
				t.Fatalf("expression analysis panicked for %q: %v", pattern, recovered)
			}
		}()
		info, err := AnalyzeExpression(Expression{
			ID:      1,
			Pattern: pattern,
			Flags:   FlagAllowEmpty,
		})
		if err != nil {
			return
		}
		if info.MaxWidth != UnboundedWidth && info.MinWidth > info.MaxWidth {
			t.Fatalf("invalid analyzed width bounds for %q: %#v", pattern, info)
		}
	})
}

func FuzzDeserialize(f *testing.F) {
	db, err := Compile([]Expression{
		{ID: 1, Pattern: "alpha"},
		{ID: 2, Pattern: `a.+a`},
		{ID: 3, Pattern: "1&!2", Flags: FlagCombination},
	}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		f.Fatal(err)
	}
	seed, err := db.MarshalBinary()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			data = data[:1<<20]
		}
		defer func() {
			if recovered := recover(); recovered != nil {
				t.Fatalf("Deserialize panicked: %v", recovered)
			}
		}()
		restored, err := Deserialize(data)
		if err != nil {
			return
		}
		if err := restored.Scan([]byte("alpha"), nil); err != nil {
			t.Fatalf("scan after successful Deserialize failed: %v", err)
		}
	})
}
