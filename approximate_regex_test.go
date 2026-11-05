package acregexp

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

func TestApproximateRegexRepeatedGroup(t *testing.T) {
	for _, hamming := range []bool{false, true} {
		t.Run(fmt.Sprint(hamming), func(t *testing.T) {
			ext := &ExpressionExtensions{HasEditDistance: !hamming, EditDistance: 1,
				HasHammingDistance: hamming, HammingDistance: 1}
			db, err := Compile([]Expression{{ID: 7, Pattern: "foo(bar)+",
				Flags: FlagSOMLeftmost, Extensions: ext}}, CompileOptions{})
			if err != nil {
				t.Fatal(err)
			}
			got := collect(t, func(h MatchHandler) error { return db.Scan([]byte("xxfoobbrbar"), h) })
			want := []Match{{ID: 7, From: 2, To: 8}, {ID: 7, From: 2, To: 11}}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("matches = %v, want %v", got, want)
			}
		})
	}
}

// The reference enumerates the base language with Go's regexp engine, then
// computes ordinary string edit distances. It uses neither our parser/NFA nor
// the error-counter product. Inputs are at most four bytes; words up to six
// bytes cover all possible witnesses for distances up to two.
func approximateWords(alphabet []byte, max int) [][]byte {
	out := [][]byte{nil}
	level := [][]byte{nil}
	for n := 1; n <= max; n++ {
		var next [][]byte
		for _, prefix := range level {
			for _, b := range alphabet {
				word := append(append([]byte(nil), prefix...), b)
				next = append(next, word)
				out = append(out, word)
			}
		}
		level = next
	}
	return out
}

func approximateLatin1(data []byte) string {
	runes := make([]rune, len(data))
	for i, b := range data {
		runes[i] = rune(b)
	}
	return string(runes)
}

func approximateDistance(a, b []byte, hamming bool) int {
	if hamming {
		if len(a) != len(b) {
			return int(^uint(0) >> 1)
		}
		distance := 0
		for i := range a {
			if a[i] != b[i] {
				distance++
			}
		}
		return distance
	}
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	next := make([]int, len(b)+1)
	for i, av := range a {
		next[0] = i + 1
		for j, bv := range b {
			cost := 0
			if av != bv {
				cost = 1
			}
			value := prev[j] + cost
			if next[j]+1 < value {
				value = next[j] + 1
			}
			if prev[j+1]+1 < value {
				value = prev[j+1] + 1
			}
			next[j+1] = value
		}
		prev, next = next, prev
	}
	return prev[len(b)]
}

func approximateCosts(pattern string, alphabet []byte, flags Flags, hamming bool) map[string]int {
	prefix := ""
	if flags&FlagCaseless != 0 {
		prefix += "(?i)"
	}
	if flags&FlagDotAll != 0 {
		prefix += "(?s)"
	}
	rx := regexp.MustCompile(prefix + `\A(?:` + pattern + `)\z`)
	var language [][]byte
	for _, word := range approximateWords(alphabet, 6) {
		if rx.MatchString(approximateLatin1(word)) {
			language = append(language, word)
		}
	}
	costs := make(map[string]int)
	for _, input := range approximateWords(alphabet, 4) {
		best := int(^uint(0) >> 1)
		for _, word := range language {
			if distance := approximateDistance(word, input, hamming); distance < best {
				best = distance
			}
		}
		costs[string(input)] = best
	}
	return costs
}

func approximateExpected(input []byte, costs map[string]int, distance int, ext *ExpressionExtensions) []Match {
	var out []Match
	for to := 0; to <= len(input); to++ {
		for from := 0; from <= to; from++ {
			if costs[string(input[from:to])] > distance {
				continue
			}
			if ext != nil && (ext.HasMinOffset && uint64(to) < ext.MinOffset ||
				ext.HasMaxOffset && uint64(to) > ext.MaxOffset ||
				ext.HasMinLength && uint64(to-from) < ext.MinLength ||
				ext.HasMaxLength && uint64(to-from) > ext.MaxLength) {
				continue
			}
			out = append(out, Match{ID: 7, From: uint64(from), To: uint64(to)})
			break
		}
	}
	return out
}

func TestApproximateRegexLanguageOracle(t *testing.T) {
	tests := []struct {
		pattern  string
		alphabet []byte
		flags    Flags
	}{
		{"a[ab]", []byte("ab\n"), 0},
		{"a(?:b|aa)", []byte("ab\n"), 0},
		{"(?:ab){1,2}", []byte("ab\n"), 0},
		{"a+b", []byte("ab\n"), 0},
		{"ab*", []byte("ab\n"), 0},
		{"a?b", []byte("ab\n"), 0},
		{"(?:a?)*b", []byte("ab\n"), 0},
		{"(?:a|b)*", []byte("ab\n"), 0},
		{"(?:ab|ba)+", []byte("ab\n"), 0},
		{"(?i:a)b", []byte("aAb"), 0},
		{"[ab]+", []byte("aAb"), FlagCaseless},
		{"[^\\n]b", []byte("ab\n"), 0},
		{"a.b", []byte("ab\n"), 0},
		{"a.b", []byte("ab\n"), FlagDotAll},
		{"(?P<x>a+)b", []byte("ab\n"), 0},
		{"(?:a|ab)+?b", []byte("ab\n"), 0},
		{`[^\x00-\xff]b`, []byte("ab\n"), 0},
		{`(?:a|[^\x00-\xff])b`, []byte("ab\n"), 0},
		{`(?i:\x{17f})b`, []byte("sSb"), 0},
		{`[\x00\xff]a?`, []byte{0, 0xff, 'a'}, 0},
		{"(?:)", []byte("ab\n"), 0},
		{`(?:[^\x00-\xff])+`, []byte("ab\n"), 0},
	}
	for i, test := range tests {
		for _, hamming := range []bool{false, true} {
			costs := approximateCosts(test.pattern, test.alphabet, test.flags, hamming)
			for distance := 0; distance <= 2; distance++ {
				t.Run(fmt.Sprintf("%d/%t/%d", i, hamming, distance), func(t *testing.T) {
					ext := &ExpressionExtensions{HasEditDistance: !hamming, EditDistance: uint32(distance),
						HasHammingDistance: hamming, HammingDistance: uint32(distance)}
					db, err := Compile([]Expression{{ID: 7, Pattern: test.pattern,
						Flags: test.flags | FlagSOMLeftmost | FlagAllowEmpty, Extensions: ext}}, CompileOptions{})
					if err != nil {
						t.Fatal(err)
					}
					for _, input := range approximateWords(test.alphabet, 4) {
						got := collect(t, func(h MatchHandler) error { return db.Scan(input, h) })
						if want := approximateExpected(input, costs, distance, ext); !reflect.DeepEqual(got, want) {
							t.Fatalf("pattern=%q input=%q matches=%v want=%v", test.pattern, input, got, want)
						}
					}
				})
			}
		}
	}
}

func TestApproximateRegexConstraintsAndInfo(t *testing.T) {
	for _, hamming := range []bool{false, true} {
		costs := approximateCosts("(?:ab)+", []byte("ab\n"), 0, hamming)
		ext := &ExpressionExtensions{HasEditDistance: !hamming, EditDistance: 1,
			HasHammingDistance: hamming, HammingDistance: 1,
			HasMinOffset: true, MinOffset: 2, HasMaxOffset: true, MaxOffset: 3,
			HasMinLength: true, MinLength: 2, HasMaxLength: true, MaxLength: 3}
		expression := Expression{ID: 7, Pattern: "(?:ab)+", Flags: FlagSOMLeftmost, Extensions: ext}
		db, err := Compile([]Expression{expression}, CompileOptions{})
		if err != nil {
			t.Fatal(err)
		}
		for _, input := range approximateWords([]byte("ab\n"), 4) {
			got := collect(t, func(h MatchHandler) error { return db.Scan(input, h) })
			if want := approximateExpected(input, costs, 1, ext); !reflect.DeepEqual(got, want) {
				t.Fatalf("hamming=%t input=%q matches=%v want=%v", hamming, input, got, want)
			}
		}
		info, err := AnalyzeExpression(expression)
		if err != nil || info.MinWidth != 2 || info.MaxWidth != 3 || info.CanMatchEmpty || info.Literal {
			t.Fatalf("constrained info=%+v err=%v", info, err)
		}
	}
	for _, test := range []struct {
		pattern string
		d       uint32
		hamming bool
		min     uint64
		max     uint64
		empty   bool
	}{
		{"a[bc]{1,2}", 1, false, 1, 4, false},
		{"a[bc]{1,2}", 1, true, 2, 3, false},
		{"(?:ab)+", 2, false, 0, UnboundedWidth, true},
		{"(?:ab)+", 2, true, 2, UnboundedWidth, false},
		{"a*", 1, true, 0, UnboundedWidth, true},
		{`[^\x00-\xff]`, 1, false, 0, 2, false},
	} {
		ext := &ExpressionExtensions{HasEditDistance: !test.hamming, EditDistance: test.d,
			HasHammingDistance: test.hamming, HammingDistance: test.d}
		info, err := AnalyzeExpression(Expression{Pattern: test.pattern, Flags: FlagAllowEmpty, Extensions: ext})
		if err != nil || info.MinWidth != test.min || info.MaxWidth != test.max || info.CanMatchEmpty != test.empty {
			t.Fatalf("pattern=%q hamming=%t info=%+v err=%v", test.pattern, test.hamming, info, err)
		}
	}
}

func TestApproximateRegexLimits(t *testing.T) {
	for _, pattern := range []string{`^ab`, `ab$`, `\Aab`, `ab\z`, `ab\Z`, `\bab`, `a\Bb`, `a\Kb`, `a\Rb`} {
		_, err := Compile([]Expression{{Pattern: pattern,
			Extensions: &ExpressionExtensions{HasEditDistance: true, EditDistance: 1}}}, CompileOptions{})
		if err == nil {
			t.Fatalf("unsupported assertion %q accepted", pattern)
		}
	}
	for _, expression := range []Expression{
		{Pattern: "(?:ab)+", Flags: FlagUTF8, Extensions: &ExpressionExtensions{HasHammingDistance: true}},
		{Pattern: "(?:ab)+", Extensions: &ExpressionExtensions{HasEditDistance: true, EditDistance: maxApproxDistance + 1}},
		{Pattern: "(?:ab)+", Extensions: &ExpressionExtensions{HasHammingDistance: true, HammingDistance: maxApproxDistance + 1}},
		{Pattern: "(?:ab)+", Extensions: &ExpressionExtensions{HasEditDistance: true, HasHammingDistance: true}},
		{Pattern: "(?:ab)+", Extensions: &ExpressionExtensions{HasEditDistance: true, EditDistance: 2}},
		{Pattern: "(?:a?)*", Extensions: &ExpressionExtensions{HasHammingDistance: true}},
	} {
		if _, err := Compile([]Expression{expression}, CompileOptions{}); err == nil {
			t.Fatalf("invalid expression %+v extensions=%+v accepted", expression, *expression.Extensions)
		}
	}
	expression := Expression{Pattern: "(?:ab){2,4}", Extensions: &ExpressionExtensions{HasEditDistance: true, EditDistance: 1}}
	db, err := Compile([]Expression{expression}, CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	count := len(db.states)
	for _, limit := range []int{1, count - 1, count} {
		got, err := Compile([]Expression{expression}, CompileOptions{MaxStates: limit})
		if limit < count && err == nil || limit == count && (err != nil || len(got.states) != count) {
			t.Fatalf("limit=%d count=%d err=%v", limit, count, err)
		}
	}
	expression.Pattern = "(?:aa|aaa)+"
	db, err = Compile([]Expression{expression}, CompileOptions{MaxActiveStarts: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Scan([]byte(strings.Repeat("a", 128)), nil); !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("bounded runtime error=%v", err)
	}
}

func TestApproximateRegexTransportAndPersistence(t *testing.T) {
	for _, hamming := range []bool{false, true} {
		for _, nullable := range []bool{false, true} {
			ext := &ExpressionExtensions{HasEditDistance: !hamming, EditDistance: 1,
				HasHammingDistance: hamming, HammingDistance: 1}
			pattern := "a[ab]{0,2}b"
			if nullable {
				pattern = "(?:a|b)*"
			}
			expressions := []Expression{
				{ID: 7, Pattern: pattern, Flags: FlagSOMLeftmost | FlagAllowEmpty, Extensions: ext},
				{ID: 11, Pattern: "ab"},
				{ID: 13, Pattern: "[ab]+", Flags: FlagSingleMatch},
				{ID: 17, Pattern: pattern, Flags: FlagQuiet | FlagAllowEmpty, Extensions: ext},
				{ID: 19, Pattern: "17 & 7", Flags: FlagCombination},
			}
			input := []byte("abba")
			block, err := Compile(expressions, CompileOptions{})
			if err != nil {
				t.Fatal(err)
			}
			want := collect(t, func(h MatchHandler) error { return block.Scan(input, h) })
			// Independently check the approximate expression inside the mixed set.
			var first []Match
			for _, match := range want {
				if match.ID == 7 {
					first = append(first, match)
				}
				if match.ID == 17 {
					t.Fatal("quiet expression emitted a match")
				}
			}
			costs := approximateCosts(pattern, []byte("ab\n"), 0, hamming)
			if oracle := approximateExpected(input, costs, 1, ext); !reflect.DeepEqual(first, oracle) {
				t.Fatalf("mixed oracle matches=%v want=%v", first, oracle)
			}
			encoded, err := block.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			block, err = Deserialize(encoded)
			if err != nil {
				t.Fatal(err)
			}
			scratch, err := block.AllocateScratch()
			if err != nil {
				t.Fatal(err)
			}
			for repeat := 0; repeat < 3; repeat++ {
				got := collect(t, func(h MatchHandler) error { return block.ScanWithScratch(scratch, input, h) })
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("scratch repeat=%d matches=%v want=%v", repeat, got, want)
				}
			}
			for _, mode := range []Mode{ModeVectored, ModeStream} {
				db, err := Compile(expressions, CompileOptions{Mode: mode})
				if err != nil {
					t.Fatal(err)
				}
				wire, err := db.MarshalBinary()
				if err != nil {
					t.Fatal(err)
				}
				db, err = Deserialize(wire)
				if err != nil {
					t.Fatal(err)
				}
				for split := 0; split <= len(input); split++ {
					if mode == ModeVectored {
						got := collect(t, func(h MatchHandler) error {
							return db.ScanVectored([][]byte{nil, input[:split], nil, input[split:], nil}, h)
						})
						if !reflect.DeepEqual(got, want) {
							t.Fatalf("vectored split=%d matches=%v want=%v", split, got, want)
						}
						continue
					}
					stream, err := db.OpenStream()
					if err != nil {
						t.Fatal(err)
					}
					prefix := collect(t, func(h MatchHandler) error { return stream.Scan(input[:split], h) })
					clone, err := stream.Clone()
					if err != nil {
						t.Fatal(err)
					}
					state, err := stream.MarshalBinary()
					if err != nil {
						t.Fatal(err)
					}
					restored, err := DeserializeStream(db, state)
					if err != nil {
						t.Fatal(err)
					}
					compressed, err := stream.Compress()
					if err != nil {
						t.Fatal(err)
					}
					expanded, err := ExpandStream(db, compressed)
					if err != nil {
						t.Fatal(err)
					}
					for index, candidate := range []*Stream{stream, clone, restored, expanded} {
						got := collect(t, func(h MatchHandler) error {
							for _, b := range input[split:] {
								if err := candidate.Scan([]byte{b}, h); err != nil {
									return err
								}
							}
							return candidate.Close(h)
						})
						got = append(append([]Match(nil), prefix...), got...)
						if !reflect.DeepEqual(got, want) {
							t.Fatalf("stream=%d split=%d matches=%v want=%v", index, split, got, want)
						}
						if err := candidate.Reset(); err != nil {
							t.Fatal(err)
						}
						got = collect(t, func(h MatchHandler) error {
							if err := candidate.Scan(input, h); err != nil {
								return err
							}
							return candidate.Close(h)
						})
						if !reflect.DeepEqual(got, want) {
							t.Fatalf("stream reset matches=%v want=%v", got, want)
						}
					}
				}
			}
			if err := block.Scan(input, func(Match) error { return ErrScanTerminated }); !errors.Is(err, ErrScanTerminated) {
				t.Fatalf("termination error=%v", err)
			}
		}
	}
}

func TestApproximateRegexStreamStartCanonicalization(t *testing.T) {
	db, err := Compile([]Expression{{Pattern: "a[ab]",
		Extensions: &ExpressionExtensions{HasHammingDistance: true, HammingDistance: 1}}}, CompileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	set := newStateSet(len(db.states), true, &activeStartBudget{limit: 16})
	for _, start := range []uint64{3, 1, 2} {
		set.add(0, start)
	}
	var writer binaryWriter
	if err := writeStreamStateSet(&writer, &set, 3, db); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(set.allStarts[0], []uint64{3, 1, 2}) {
		t.Fatalf("serialization mutated live starts: %v", set.allStarts[0])
	}
	reader := binaryReader{data: writer.data}
	if reader.u32() != 1 || reader.i32() != 0 || reader.u32() != 3 {
		t.Fatal("state set framing changed")
	}
	for _, want := range []uint64{1, 2, 3} {
		if got := reader.u64(); got != want {
			t.Fatalf("serialized start=%d want=%d", got, want)
		}
	}
	for _, starts := range [][]uint64{{3, 1, 2}, {1, 1, 2}, {1, 2, 4}} {
		var bad binaryWriter
		bad.u32(1)
		bad.i32(0)
		bad.u32(3)
		for _, start := range starts {
			bad.u64(start)
		}
		reader := binaryReader{data: bad.data}
		if _, err := readStreamStateSet(&reader, true, 3, db, &activeStartBudget{limit: 16}); err == nil {
			t.Fatalf("invalid start set %v accepted", starts)
		}
	}
}

// These hashes are captured from the pre-change compiler, not regenerated from
// the implementation under test. The old literal fast path and wire versions
// must remain compatible while general regex support is added.
func TestApproximateRegexLiteralGraphCompatibility(t *testing.T) {
	hashes := map[string]string{
		"database/1/false": "b0c324c911c65b2254268db538fb53c49d47c0ac623bf2915efc39586dcb8734",
		"database/1/true":  "89ba08cae8402e880c9ae4ec8e7cbd39e144018f634aea597ca0e69a9bca96fd",
		"database/2/false": "6b616fc77ac28a52246a2a920c95f33367ba11e9ebd4382f5ac3e6a1f9cd43af",
		"database/2/true":  "c5108dec77859178f911fca7f620518605b0bff766217c431d6890b23e2b604f",
		"database/4/false": "071f456897c12ae33c4a30acc3b7b342f975c990e1c759f8492b3b3343930620",
		"database/4/true":  "e0122695a6b96ba46faa1c41e0d79688890177d02d099b667f59886fb44438af",
		"stream/false":     "728a5b35fd5b5fda6a216bad3e0c8d2757b5f768e8a9d84754c26c7abec4b727",
		"stream/true":      "3c5c5397b0f6e3bbca944f7f10b22830cba427f05ce4846b71c7239bf20572b5",
	}
	check := func(key string, data []byte) {
		t.Helper()
		if got := fmt.Sprintf("%x", sha256.Sum256(data)); got != hashes[key] {
			t.Fatalf("%s hash=%s want=%s", key, got, hashes[key])
		}
	}
	for _, mode := range []Mode{ModeBlock, ModeStream, ModeVectored} {
		for _, hamming := range []bool{false, true} {
			ext := &ExpressionExtensions{HasEditDistance: !hamming, EditDistance: 1,
				HasHammingDistance: hamming, HammingDistance: 1}
			db, err := Compile([]Expression{{ID: 7, Pattern: "foobar",
				Flags: FlagSOMLeftmost, Extensions: ext}}, CompileOptions{Mode: mode})
			if err != nil {
				t.Fatal(err)
			}
			wire, err := db.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			check(fmt.Sprintf("database/%d/%t", mode, hamming), wire)
			if mode == ModeStream {
				stream, err := db.OpenStream()
				if err != nil {
					t.Fatal(err)
				}
				if err := stream.Scan([]byte("f"), nil); err != nil {
					t.Fatal(err)
				}
				wire, err := stream.MarshalBinary()
				if err != nil {
					t.Fatal(err)
				}
				check(fmt.Sprintf("stream/%t", hamming), wire)
			}
		}
	}
}

func TestApproximateRegexMaximumDistance(t *testing.T) {
	for _, hamming := range []bool{false, true} {
		ext := &ExpressionExtensions{HasEditDistance: !hamming, EditDistance: maxApproxDistance,
			HasHammingDistance: hamming, HammingDistance: maxApproxDistance}
		db, err := Compile([]Expression{{ID: 7, Pattern: "a[ab]",
			Flags: FlagAllowEmpty | FlagSOMLeftmost, Extensions: ext}}, CompileOptions{})
		if err != nil {
			t.Fatal(err)
		}
		input := []byte("aab")
		got := collect(t, func(h MatchHandler) error { return db.Scan(input, h) })
		want := []Match{{ID: 7, From: 0, To: 2}, {ID: 7, From: 1, To: 3}}
		if !hamming {
			want = []Match{{ID: 7}, {ID: 7, To: 1}, {ID: 7, To: 2}, {ID: 7, To: 3}}
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("maximum distance hamming=%t matches=%v want=%v", hamming, got, want)
		}
	}
}

func TestApproximateRegexSpecialBytePredicates(t *testing.T) {
	for _, pattern := range []string{`a\Cb`, `a\hb`, `a\Hb`, `a\vb`, `a\Vb`, `a\Nb`, `a\wb`, `a\db`} {
		// Enumerate the fixed three-byte base language using the already
		// supported exact predicate path, then use the string-distance oracle.
		exact, err := Compile([]Expression{{Pattern: pattern, Flags: FlagSOMLeftmost}}, CompileOptions{})
		if err != nil {
			t.Fatal(err)
		}
		var words [][]byte
		for b := 0; b <= 0xff; b++ {
			word := []byte{'a', byte(b), 'b'}
			if matches := collect(t, func(h MatchHandler) error { return exact.Scan(word, h) }); len(matches) != 0 {
				words = append(words, word)
			}
		}
		for _, hamming := range []bool{false, true} {
			ext := &ExpressionExtensions{HasEditDistance: !hamming, EditDistance: 1,
				HasHammingDistance: hamming, HammingDistance: 1}
			db, err := Compile([]Expression{{ID: 7, Pattern: pattern,
				Flags: FlagSOMLeftmost, Extensions: ext}}, CompileOptions{})
			if err != nil {
				t.Fatal(err)
			}
			for _, input := range [][]byte{nil, []byte("ab"), []byte("a b"), []byte("a\tb"),
				[]byte("a\nb"), []byte("aab"), []byte("a1b"), {'a', 0xff, 'b'}, {'a', 0, 'b'}} {
				costs := make(map[string]int)
				for to := 0; to <= len(input); to++ {
					for from := 0; from <= to; from++ {
						part := input[from:to]
						best := int(^uint(0) >> 1)
						for _, word := range words {
							if cost := approximateDistance(word, part, hamming); cost < best {
								best = cost
							}
						}
						costs[string(part)] = best
					}
				}
				got := collect(t, func(h MatchHandler) error { return db.Scan(input, h) })
				if want := approximateExpected(input, costs, 1, ext); !reflect.DeepEqual(got, want) {
					t.Fatalf("pattern=%q hamming=%t input=%q matches=%v want=%v", pattern, hamming, input, got, want)
				}
			}
		}
	}
}

func FuzzApproximateRegex(f *testing.F) {
	for i := byte(0); i < 8; i++ {
		f.Add([]byte{0, 1, 0, 1}, i, byte(1), false)
		f.Add([]byte{1, 0, 2}, i, byte(2), true)
	}
	patterns := []string{"a[ab]", "(?:ab)+", "a?b", "(?:a?)*b", "(?i:a)b",
		"a.b", `(?:a|[^\x00-\xff])b`, "(?:)"}
	costs := make([][2]map[string]int, len(patterns))
	for i, pattern := range patterns {
		costs[i][0] = approximateCosts(pattern, []byte("ab\n"), 0, false)
		costs[i][1] = approximateCosts(pattern, []byte("ab\n"), 0, true)
	}
	f.Fuzz(func(t *testing.T, raw []byte, choice, distance byte, hamming bool) {
		if len(raw) > 4 {
			return
		}
		input := append([]byte(nil), raw...)
		for i := range input {
			input[i] = []byte("ab\n")[input[i]%3]
		}
		pattern := patterns[int(choice)%len(patterns)]
		d := int(distance % 3)
		ext := &ExpressionExtensions{HasEditDistance: !hamming, EditDistance: uint32(d),
			HasHammingDistance: hamming, HammingDistance: uint32(d)}
		db, err := Compile([]Expression{{ID: 7, Pattern: pattern,
			Flags: FlagSOMLeftmost | FlagAllowEmpty, Extensions: ext}}, CompileOptions{})
		if err != nil {
			t.Fatal(err)
		}
		wire, err := db.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		db, err = Deserialize(wire)
		if err != nil {
			t.Fatal(err)
		}
		got := collect(t, func(h MatchHandler) error { return db.Scan(input, h) })
		kind := 0
		if hamming {
			kind = 1
		}
		if want := approximateExpected(input, costs[int(choice)%len(patterns)][kind], d, ext); !reflect.DeepEqual(got, want) {
			t.Fatalf("pattern=%q input=%q d=%d hamming=%t matches=%v want=%v", pattern, input, d, hamming, got, want)
		}
	})
}

func BenchmarkApproximateRegex(b *testing.B) {
	for _, test := range []struct {
		name    string
		pattern string
		ext     *ExpressionExtensions
	}{
		{"Literal", "foobar", &ExpressionExtensions{HasEditDistance: true, EditDistance: 1}},
		{"Ordinary", "foo[ab]r", nil},
		{"ClassEdit", "foo[ab]r", &ExpressionExtensions{HasEditDistance: true, EditDistance: 1}},
		{"RepeatEdit", "foo(bar)+", &ExpressionExtensions{HasEditDistance: true, EditDistance: 1}},
		{"RepeatHamming", "foo(bar)+", &ExpressionExtensions{HasHammingDistance: true, HammingDistance: 1}},
	} {
		expression := Expression{Pattern: test.pattern, Extensions: test.ext}
		b.Run(test.name+"/Compile", func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if _, err := Compile([]Expression{expression}, CompileOptions{}); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(test.name+"/Scan", func(b *testing.B) {
			db, err := Compile([]Expression{expression}, CompileOptions{})
			if err != nil {
				b.Fatal(err)
			}
			scratch, err := db.AllocateScratch()
			if err != nil {
				b.Fatal(err)
			}
			input := []byte(strings.Repeat("xxfoobbrbar--", 8))
			b.ReportAllocs()
			b.SetBytes(int64(len(input)))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := db.ScanWithScratch(scratch, input, nil); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
