package acregexp

import (
	"errors"
	"fmt"
	"math/rand"
	"reflect"
	stdregexp "regexp"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestHyperscanSupportedSyntaxCorpus(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		flags   Flags
		data    []byte
	}{
		{name: "literal", pattern: `abc`, data: []byte("xxabc")},
		{name: "quoted literal", pattern: `\Q(a+b)\E`, data: []byte("x(a+b)y")},
		{name: "hex escape", pattern: `\x{41}\101`, data: []byte("AA")},
		{name: "braced octal escape", pattern: `\o{101}`, data: []byte("A")},
		{name: "escape character", pattern: `\e`, data: []byte{0x1b}},
		{name: "control escape", pattern: `\cA`, data: []byte{0x01}},
		{name: "named code point escape", pattern: `\N{U+1F600}`, flags: FlagUTF8, data: []byte("😀")},
		{name: "dot", pattern: `a.b`, data: []byte("a b")},
		{name: "classes", pattern: `[a-c]+`, data: []byte("xxabc")},
		{name: "negated class", pattern: `[^a]+`, data: []byte("aXYZ")},
		{name: "predefined classes", pattern: `[\d\s\w\v\h]+`, data: []byte("a1 \t")},
		{name: "negated space class", pattern: `\S+`, data: []byte(" 123")},
		{name: "negated digit class", pattern: `\D+`, data: []byte("123abc")},
		{name: "negated word class", pattern: `\W+`, data: []byte("abc!!!")},
		{name: "negated vertical class", pattern: `\V+`, data: []byte("\nabc")},
		{name: "negated horizontal class", pattern: `\H+`, data: []byte(" \tX")},
		{name: "POSIX class", pattern: `[[:alpha:]]+`, data: []byte("123abc")},
		{name: "negated POSIX class", pattern: `[[:^alpha:]]+`, data: []byte("abc123")},
		{name: "Unicode property", pattern: `\p{Greek}+`, flags: FlagUTF8, data: []byte("xΩ")},
		{name: "negated Unicode property", pattern: `\P{Greek}+`, flags: FlagUTF8, data: []byte("Ωabc")},
		{name: "question", pattern: `ab?c`, data: []byte("ac")},
		{name: "star", pattern: `ab*c`, data: []byte("abbbc")},
		{name: "plus", pattern: `ab+c`, data: []byte("abbbc")},
		{name: "bounded repeat", pattern: `(?:ab){2,3}`, data: []byte("xabab")},
		{name: "lazy repeat", pattern: `a.+?b`, data: []byte("axxb")},
		{name: "capture", pattern: `(abc)`, data: []byte("abc")},
		{name: "named capture", pattern: `(?P<word>abc)`, data: []byte("abc")},
		{name: "apostrophe named capture", pattern: `(?'word'abc)`, data: []byte("abc")},
		{name: "noncapture", pattern: `(?:ab|cd)`, data: []byte("cd")},
		{name: "alternation", pattern: `foo|bar`, data: []byte("bar")},
		{name: "anchors", pattern: `^abc$`, data: []byte("abc")},
		{name: "text anchors", pattern: `\Aabc\z`, data: []byte("abc")},
		{name: "before-final-newline anchor", pattern: `abc\Z`, data: []byte("abc\n")},
		{name: "not-newline wildcard", pattern: `\N+`, flags: FlagDotAll, data: []byte("abc")},
		{name: "byte wildcard", pattern: `\C+`, data: []byte{0x00, 0xff}},
		{name: "line-break class", pattern: `[\R]+`, data: []byte("\r\n")},
		{name: "byte wildcard class", pattern: `[\C]+`, data: []byte{0x00, 0xff}},
		{name: "not-newline class", pattern: `[\N]+`, data: []byte("abc")},
		{name: "word boundary", pattern: `\bcat\b`, data: []byte("a cat!")},
		{name: "not word boundary", pattern: `\Bcat\B`, data: []byte("scatx")},
		{name: "inline caseless", pattern: `(?i)abc`, data: []byte("ABC")},
		{name: "scoped caseless", pattern: `(?i:abc)def`, data: []byte("ABCdef")},
		{name: "scoped dotall", pattern: `(?s:a.b)`, data: []byte("a\nb")},
		{name: "scoped multiline", pattern: `(?m:^b$)`, data: []byte("a\nb\n")},
		{name: "inline disable", pattern: `(?i)abc(?-i)def`, data: []byte("ABCdef")},
		{name: "ungreedy mode", pattern: `(?U)a.+b`, data: []byte("a1b2b")},
		{name: "extended mode", pattern: "(?x) a  # comment\n b", data: []byte("ab")},
		{name: "comment group", pattern: `(?# comment)abc`, data: []byte("abc")},
		{name: "extended comment group", pattern: `(?x)(?# comment)abc`, data: []byte("abc")},
		{name: "scoped extended comment group", pattern: `(?x:(?# comment)abc)`, data: []byte("abc")},
		{name: "branch reset", pattern: `(?|abc|def)`, data: []byte("def")},
		{name: "no unnamed capture", pattern: `(?n)(abc)`, data: []byte("abc")},
		{name: "duplicate capture names", pattern: `(?J)(?P<x>a)(?P<x>b)`, data: []byte("ab")},
		{name: "UTF8 control", pattern: `(*UTF8)\p{L}+`, data: []byte("Ω")},
		{name: "UTF control", pattern: `(*UTF)\p{L}+`, data: []byte("Ω")},
		{name: "UCP control", pattern: `(*UCP)\w+`, data: []byte("é")},
	}

	for _, tc := range tests {
		for _, mode := range []struct {
			name string
			mode Mode
		}{
			{name: "block", mode: ModeBlock},
			{name: "stream", mode: ModeStream},
			{name: "vectored", mode: ModeVectored},
		} {
			tc, mode := tc, mode
			t.Run(fmt.Sprintf("%s/%s", tc.name, mode.name), func(t *testing.T) {
				db, err := Compile([]Expression{{
					ID:      1,
					Pattern: tc.pattern,
					Flags:   tc.flags,
				}}, CompileOptions{Mode: mode.mode, MaxStates: 4096})
				if err != nil {
					t.Fatalf("compile %q: %v", tc.pattern, err)
				}
				var got []Match
				switch mode.mode {
				case ModeBlock:
					got = collect(t, func(handler MatchHandler) error {
						return db.Scan(tc.data, handler)
					})
				case ModeStream:
					stream, err := db.OpenStream()
					if err != nil {
						t.Fatal(err)
					}
					handler := func(match Match) error {
						got = append(got, match)
						return nil
					}
					for _, value := range tc.data {
						if err := stream.Scan([]byte{value}, handler); err != nil {
							t.Fatal(err)
						}
					}
					if err := stream.Close(handler); err != nil {
						t.Fatal(err)
					}
				case ModeVectored:
					chunks := make([][]byte, len(tc.data))
					for i, value := range tc.data {
						chunks[i] = []byte{value}
					}
					got = collect(t, func(handler MatchHandler) error {
						return db.ScanVectored(chunks, handler)
					})
				}
				if len(got) == 0 {
					t.Fatalf("pattern %q did not match %q", tc.pattern, tc.data)
				}
			})
		}
	}
}

func TestPortableEscapeSpansAcrossModes(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		flags   Flags
		data    []byte
		want    [][2]uint64
	}{
		{
			name:    "braced-octal",
			pattern: `\o{101}`,
			data:    []byte("A"),
			want:    [][2]uint64{{0, 1}},
		},
		{
			name:    "braced-octal-open-bracket",
			pattern: `\o{133}`,
			data:    []byte("["),
			want:    [][2]uint64{{0, 1}},
		},
		{
			name:    "braced-octal-backslash",
			pattern: `\o{134}`,
			data:    []byte{'\\'},
			want:    [][2]uint64{{0, 1}},
		},
		{
			name:    "braced-octal-star",
			pattern: `\o{52}`,
			data:    []byte("*"),
			want:    [][2]uint64{{0, 1}},
		},
		{
			name:    "escape-character",
			pattern: `\e`,
			data:    []byte{0x1b},
			want:    [][2]uint64{{0, 1}},
		},
		{
			name:    "control-character",
			pattern: `\cA`,
			data:    []byte{0x01},
			want:    [][2]uint64{{0, 1}},
		},
		{
			name:    "bell-escape",
			pattern: `\a`,
			data:    []byte{0x07},
			want:    [][2]uint64{{0, 1}},
		},
		{
			name:    "form-feed-escape",
			pattern: `\f`,
			data:    []byte{0x0c},
			want:    [][2]uint64{{0, 1}},
		},
		{
			name:    "tab-escape",
			pattern: `\t`,
			data:    []byte{0x09},
			want:    [][2]uint64{{0, 1}},
		},
		{
			name:    "newline-escape",
			pattern: `\n`,
			data:    []byte{0x0a},
			want:    [][2]uint64{{0, 1}},
		},
		{
			name:    "carriage-return-escape",
			pattern: `\r`,
			data:    []byte{0x0d},
			want:    [][2]uint64{{0, 1}},
		},
		{
			name:    "short-hex-escape",
			pattern: `\x41`,
			data:    []byte("A"),
			want:    [][2]uint64{{0, 1}},
		},
		{
			name:    "plain-octal-escape",
			pattern: `\101`,
			data:    []byte("A"),
			want:    [][2]uint64{{0, 1}},
		},
		{
			name:    "unicode-short-escape",
			pattern: `\u0061`,
			data:    []byte("a"),
			want:    [][2]uint64{{0, 1}},
		},
		{
			name:    "unicode-long-escape",
			pattern: `\U0001F600`,
			flags:   FlagUTF8,
			data:    []byte("😀"),
			want:    [][2]uint64{{0, 4}},
		},
		{
			name:    "named-code-point",
			pattern: `\N{U+1F600}`,
			flags:   FlagUTF8,
			data:    []byte("😀"),
			want:    [][2]uint64{{0, 4}},
		},
		{
			name:    "named-code-point-open-bracket",
			pattern: `\N{U+005B}`,
			flags:   FlagUTF8,
			data:    []byte("["),
			want:    [][2]uint64{{0, 1}},
		},
		{
			name:    "quoted-literal",
			pattern: `\Q(a+b)\E`,
			data:    []byte("(a+b)"),
			want:    [][2]uint64{{0, 5}},
		},
		{
			name:    "not-newline",
			pattern: `\N+`,
			flags:   FlagDotAll,
			data:    []byte("a\nb"),
			want:    [][2]uint64{{0, 1}, {2, 3}},
		},
		{
			name:    "byte-wildcard",
			pattern: `\C+`,
			data:    []byte{0x00, 0xff},
			want:    [][2]uint64{{0, 1}, {0, 2}},
		},
		{
			name:    "line-break-class",
			pattern: `[\R]+`,
			data:    []byte("\r\n"),
			want:    [][2]uint64{{0, 1}, {0, 2}},
		},
		{
			name:    "byte-wildcard-class",
			pattern: `[\C]+`,
			data:    []byte{0x00, 0xff},
			want:    [][2]uint64{{0, 1}, {0, 2}},
		},
		{
			name:    "not-newline-class",
			pattern: `[\N]+`,
			data:    []byte("a\nb"),
			want:    [][2]uint64{{0, 1}, {2, 3}},
		},
		{
			name:    "before-final-newline",
			pattern: `a\Z`,
			data:    []byte("a\n"),
			want:    [][2]uint64{{0, 1}},
		},
		{
			name:    "absolute-end",
			pattern: `a\z`,
			data:    []byte("a"),
			want:    [][2]uint64{{0, 1}},
		},
		{
			name:    "branch-reset",
			pattern: `(?|abc|def)`,
			data:    []byte("def"),
			want:    [][2]uint64{{0, 3}},
		},
		{
			name:    "no-unnamed-capture",
			pattern: `(?n)(abc)`,
			data:    []byte("abc"),
			want:    [][2]uint64{{0, 3}},
		},
		{
			name:    "duplicate-capture-names",
			pattern: `(?J)(?P<x>a)(?P<x>b)`,
			data:    []byte("ab"),
			want:    [][2]uint64{{0, 2}},
		},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			var baseline [][2]uint64
			for _, mode := range []Mode{ModeBlock, ModeStream, ModeVectored} {
				mode := mode
				t.Run(fmt.Sprintf("mode-%d", mode), func(t *testing.T) {
					db, err := Compile([]Expression{{
						ID:      1,
						Pattern: tc.pattern,
						Flags:   tc.flags,
					}}, CompileOptions{Mode: mode, MaxStates: 4096})
					if err != nil {
						t.Fatalf("compile %q: %v", tc.pattern, err)
					}
					got, err := scanGeneratedMode(db, mode, tc.data)
					if err != nil {
						t.Fatal(err)
					}
					if !reflect.DeepEqual(got, tc.want) {
						t.Fatalf("pattern %q mode=%d spans=%v want=%v",
							tc.pattern, mode, got, tc.want)
					}
					if mode == ModeBlock {
						baseline = got
					} else if !reflect.DeepEqual(got, baseline) {
						t.Fatalf("pattern %q mode=%d differs from block: %v vs %v",
							tc.pattern, mode, got, baseline)
					}
				})
			}
		})
	}
}

func TestUnicodeEscapeClassesAndSerialization(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		flags   Flags
		data    []byte
	}{
		{
			name:    "byte-class",
			pattern: `[\u0030-\u0032]+`,
			data:    []byte("012"),
		},
		{
			name:    "unicode-class",
			pattern: `[\u4E00-\u4E01]+`,
			flags:   FlagUTF8,
			data:    []byte("一丁"),
		},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			for _, mode := range []Mode{ModeBlock, ModeVectored} {
				mode := mode
				t.Run(fmt.Sprintf("mode-%d", mode), func(t *testing.T) {
					db, err := Compile([]Expression{{
						ID:      1,
						Pattern: tc.pattern,
						Flags:   tc.flags,
					}}, CompileOptions{Mode: mode, MaxStates: 4096})
					if err != nil {
						t.Fatalf("compile %q: %v", tc.pattern, err)
					}
					want, err := scanGeneratedMode(db, mode, tc.data)
					if err != nil {
						t.Fatal(err)
					}
					expected := [2]uint64{0, uint64(len(tc.data))}
					if !containsSpan(want, expected) {
						t.Fatalf("pattern %q mode=%d spans=%v missing=%v",
							tc.pattern, mode, want, expected)
					}

					wire, err := db.MarshalBinary()
					if err != nil {
						t.Fatal(err)
					}
					restored, err := Deserialize(wire)
					if err != nil {
						t.Fatal(err)
					}
					got, err := scanGeneratedMode(restored, mode, tc.data)
					if err != nil {
						t.Fatal(err)
					}
					if !reflect.DeepEqual(got, want) {
						t.Fatalf("pattern %q mode=%d restored spans=%v want=%v",
							tc.pattern, mode, got, want)
					}
				})
			}
		})
	}

	t.Run("stream-state-and-database", func(t *testing.T) {
		pattern := `[\U0001F600-\U0001F601]+`
		data := []byte("😀😁")
		db, err := Compile([]Expression{{
			ID:      1,
			Pattern: pattern,
			Flags:   FlagUTF8,
		}}, CompileOptions{Mode: ModeStream, MaxStates: 4096})
		if err != nil {
			t.Fatalf("compile %q: %v", pattern, err)
		}
		blockDB, err := Compile([]Expression{{
			ID:      1,
			Pattern: pattern,
			Flags:   FlagUTF8,
		}}, CompileOptions{Mode: ModeBlock, MaxStates: 4096})
		if err != nil {
			t.Fatal(err)
		}
		want := collect(t, func(handler MatchHandler) error {
			return blockDB.Scan(data, handler)
		})

		stream, err := db.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		if err := stream.Scan(data[:1], nil); err != nil {
			t.Fatal(err)
		}
		streamState, err := stream.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		databaseState, err := db.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		restoredDB, err := Deserialize(databaseState)
		if err != nil {
			t.Fatal(err)
		}
		restored, err := DeserializeStream(restoredDB, streamState)
		if err != nil {
			t.Fatal(err)
		}

		var original, resumed []Match
		if err := stream.Scan(data[1:], func(match Match) error {
			original = append(original, match)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := restored.Scan(data[1:], func(match Match) error {
			resumed = append(resumed, match)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := stream.Close(func(match Match) error {
			original = append(original, match)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := restored.Close(func(match Match) error {
			resumed = append(resumed, match)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(resumed, original) {
			t.Fatalf("restored stream matches=%#v want=%#v", resumed, original)
		}
		if !reflect.DeepEqual(original, want) {
			t.Fatalf("stream matches=%#v block=%#v", original, want)
		}
		if !containsMatchSpan(original, [2]uint64{0, uint64(len(data))}) {
			t.Fatalf("stream matches=%#v missing full Unicode class span", original)
		}
	})
}

func containsSpan(spans [][2]uint64, want [2]uint64) bool {
	for _, span := range spans {
		if span == want {
			return true
		}
	}
	return false
}

func containsMatchSpan(matches []Match, want [2]uint64) bool {
	for _, match := range matches {
		if [2]uint64{match.From, match.To} == want {
			return true
		}
	}
	return false
}

func TestHyperscanShapedAPIAliases(t *testing.T) {
	single, err := CompileSingle("abc", 7, 0, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	if got := collect(t, func(handler MatchHandler) error {
		return single.Scan([]byte("xabc"), handler)
	}); !reflect.DeepEqual(got, []Match{{ID: 7, From: 1, To: 4}}) {
		t.Fatalf("CompileSingle matches = %#v", got)
	}

	extended, err := CompileExtMulti(
		[]string{"foo"},
		[]uint32{9},
		[]Flags{0},
		[]*ExpressionExtensions{{HasHammingDistance: true, HammingDistance: 1}},
		CompileOptions{Mode: ModeBlock},
	)
	if err != nil {
		t.Fatal(err)
	}
	if got := collect(t, func(handler MatchHandler) error {
		return extended.Scan([]byte("fxo"), handler)
	}); len(got) != 1 || got[0].ID != 9 {
		t.Fatalf("CompileExtMulti matches = %#v", got)
	}

	streamDB, err := CompileSingle("ab", 11, 0, CompileOptions{Mode: ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	stream, err := streamDB.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Scan([]byte("a"), nil); err != nil {
		t.Fatal(err)
	}
	copyStream, err := stream.Copy()
	if err != nil {
		t.Fatal(err)
	}
	var original, copied []Match
	if err := stream.Close(func(match Match) error {
		original = append(original, match)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := copyStream.Close(func(match Match) error {
		copied = append(copied, match)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(original, copied) {
		t.Fatalf("Stream.Copy matches = %#v, want %#v", copied, original)
	}
}

func TestHyperscanUnsupportedSyntaxCorpus(t *testing.T) {
	tests := []struct {
		name        string
		pattern     string
		wantMessage string
	}{
		{name: "numeric backreference", pattern: `\1`, wantMessage: "error parsing regexp"},
		{name: "named backreference", pattern: `(?P=name)`, wantMessage: "error parsing regexp"},
		{name: "angle backreference", pattern: `\k<name>`, wantMessage: "error parsing regexp"},
		{name: "quoted backreference", pattern: `\k'name'`, wantMessage: "error parsing regexp"},
		{name: "brace backreference", pattern: `\g{name}`, wantMessage: "error parsing regexp"},
		{name: "positive lookahead", pattern: `(?=a)b`, wantMessage: "error parsing regexp"},
		{name: "negative lookahead", pattern: `(?!a)b`, wantMessage: "error parsing regexp"},
		{name: "positive lookbehind", pattern: `(?<=a)b`, wantMessage: "error parsing regexp"},
		{name: "negative lookbehind", pattern: `(?<!a)b`, wantMessage: "error parsing regexp"},
		{name: "whole-pattern recursion", pattern: `(?R)`, wantMessage: "error parsing regexp"},
		{name: "numeric recursion", pattern: `(?0)`, wantMessage: "error parsing regexp"},
		{name: "numeric subroutine", pattern: `(?1)`, wantMessage: "error parsing regexp"},
		{name: "relative negative subroutine", pattern: `(?-1)`, wantMessage: "error parsing regexp"},
		{name: "relative positive subroutine", pattern: `(?+1)`, wantMessage: "possessive quantifiers are not supported"},
		{name: "named subroutine", pattern: `(?&name)`, wantMessage: "error parsing regexp"},
		{name: "named subroutine perl", pattern: `(?P>name)`, wantMessage: "error parsing regexp"},
		{name: "numeric conditional", pattern: `(?(1)a|b)`, wantMessage: "error parsing regexp"},
		{name: "assertion conditional", pattern: `(?(?=a)b|c)`, wantMessage: "error parsing regexp"},
		{name: "skip fail verbs", pattern: `(*SKIP)(*FAIL)`, wantMessage: "error parsing regexp"},
		{name: "prune verb", pattern: `(*PRUNE)`, wantMessage: "error parsing regexp"},
		{name: "accept verb", pattern: `(*ACCEPT)`, wantMessage: "error parsing regexp"},
		{name: "commit verb", pattern: `(*COMMIT)`, wantMessage: "error parsing regexp"},
		{name: "mark verb", pattern: `(*MARK:foo)`, wantMessage: "error parsing regexp"},
		{name: "atomic group", pattern: `(?>a)`, wantMessage: "atomic groups are not supported"},
		{name: "possessive plus", pattern: `a++`, wantMessage: "possessive quantifiers are not supported"},
		{name: "possessive star", pattern: `a*+`, wantMessage: "possessive quantifiers are not supported"},
		{name: "possessive question", pattern: `a?+`, wantMessage: "possessive quantifiers are not supported"},
		{name: "bounded possessive", pattern: `a{2}+`, wantMessage: "error parsing regexp"},
		{name: "truncated unicode-short escape", pattern: `\u12`, wantMessage: "requires exactly 4 hexadecimal digits"},
		{name: "invalid unicode-short escape", pattern: `\uGGGG`, wantMessage: "invalid \\u escape"},
		{name: "invalid unicode-long escape", pattern: `\U00110000`, wantMessage: "invalid \\U escape"},
		{name: "surrogate unicode escape", pattern: `\uD800`, wantMessage: "invalid \\u escape"},
		{name: "start reset class", pattern: `[\K]`, wantMessage: "inside a character class is not supported"},
		{name: "unterminated named capture", pattern: `(?P<`, wantMessage: "error parsing regexp"},
		{name: "unterminated angle capture", pattern: `(?<name>`, wantMessage: "error parsing regexp"},
		{name: "unterminated apostrophe capture", pattern: `(?'name'`, wantMessage: "error parsing regexp"},
		{name: "unterminated extended flag", pattern: `(?x`, wantMessage: "error parsing regexp"},
		{name: "unterminated class", pattern: `[`, wantMessage: "error parsing regexp"},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			for _, mode := range []Mode{ModeBlock, ModeStream, ModeVectored} {
				mode := mode
				t.Run(fmt.Sprintf("mode-%d", mode), func(t *testing.T) {
					compile := func() (err error) {
						defer func() {
							if recovered := recover(); recovered != nil {
								t.Fatalf("Compile panicked for %q: %v", tc.pattern, recovered)
							}
						}()
						_, err = Compile([]Expression{{ID: 1, Pattern: tc.pattern}},
							CompileOptions{Mode: mode, MaxStates: 4096})
						return err
					}
					err := compile()
					if err == nil {
						t.Fatalf("unsupported pattern %q was accepted", tc.pattern)
					}
					var compileErr *CompileError
					if !errors.As(err, &compileErr) {
						t.Fatalf("error for %q is not CompileError: %T (%v)", tc.pattern, err, err)
					}
					if !strings.Contains(err.Error(), tc.wantMessage) {
						t.Fatalf("error for %q = %q, want substring %q", tc.pattern, err, tc.wantMessage)
					}
					repeated := compile()
					if repeated == nil || repeated.Error() != err.Error() {
						t.Fatalf("error for %q was unstable: first=%v repeated=%v", tc.pattern, err, repeated)
					}
				})
			}
		})
	}
}

func TestUnsupportedSyntaxHasStableSentinel(t *testing.T) {
	unsupported := []string{
		`\1`,
		`(?P=name)`,
		`\k<name>`,
		`(?=a)b`,
		`(?<=a)b`,
		`(?R)`,
		`(?1)`,
		`(?(1)a|b)`,
		`(*SKIP)(*FAIL)`,
		`(?>a)`,
		`a++`,
		`[\K]`,
	}
	for _, pattern := range unsupported {
		for _, mode := range []Mode{ModeBlock, ModeStream, ModeVectored} {
			_, err := Compile([]Expression{{ID: 17, Pattern: pattern}},
				CompileOptions{Mode: mode, MaxStates: 4096})
			if err == nil {
				t.Fatalf("unsupported pattern %q was accepted in mode %d", pattern, mode)
			}
			if !errors.Is(err, ErrUnsupportedSyntax) {
				t.Fatalf("unsupported pattern %q in mode %d did not expose ErrUnsupportedSyntax: %v",
					pattern, mode, err)
			}
			var compileErr *CompileError
			if !errors.As(err, &compileErr) || compileErr.Index != 0 || compileErr.ID != 17 {
				t.Fatalf("unsupported pattern %q lost compile location: %T %v", pattern, err, err)
			}
		}
	}

	for _, pattern := range []string{`(?P<`, `(?<name>`, `(?x`, `[`, `(*UTF)[`} {
		_, err := Compile([]Expression{{ID: 23, Pattern: pattern}},
			CompileOptions{Mode: ModeBlock, MaxStates: 4096})
		if err == nil {
			t.Fatalf("malformed pattern %q was accepted", pattern)
		}
		if errors.Is(err, ErrUnsupportedSyntax) {
			t.Fatalf("malformed pattern %q was misclassified as unsupported: %v", pattern, err)
		}
	}
}

func TestPortableEscapeClassesUseSetSemantics(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		flags   Flags
		data    []byte
		want    [][2]uint64
	}{
		{
			name:    "not-newline-negation",
			pattern: `[^\N]`,
			data:    []byte("a\nb"),
			want:    [][2]uint64{{1, 2}},
		},
		{
			name:    "line-break-negation",
			pattern: `[^\R]+`,
			data:    []byte("a\r\nb"),
			want:    [][2]uint64{{0, 1}, {3, 4}},
		},
		{
			name:    "unicode-line-break-class",
			pattern: `[\R]`,
			flags:   FlagUTF8,
			data:    []byte("a\u2028b"),
			want:    [][2]uint64{{1, 4}},
		},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			db, err := Compile([]Expression{{ID: 1, Pattern: tc.pattern, Flags: tc.flags}},
				CompileOptions{Mode: ModeBlock, MaxStates: 4096})
			if err != nil {
				t.Fatal(err)
			}
			got := collect(t, func(handler MatchHandler) error {
				return db.Scan(tc.data, handler)
			})
			spans := make([][2]uint64, 0, len(got))
			for _, match := range got {
				spans = append(spans, [2]uint64{uint64(match.From), uint64(match.To)})
			}
			if !reflect.DeepEqual(spans, tc.want) {
				t.Fatalf("pattern %q spans=%v want=%v", tc.pattern, spans, tc.want)
			}
		})
	}

	if _, err := Compile([]Expression{{ID: 1, Pattern: `[\C]`, Flags: FlagUTF8}},
		CompileOptions{Mode: ModeBlock}); !errors.Is(err, ErrUnsupportedSyntax) {
		t.Fatalf("UTF-8 byte wildcard class error = %v, want ErrUnsupportedSyntax", err)
	}
}

func TestGraphemeClustersAcrossModes(t *testing.T) {
	data := []byte("a\u0301b👩‍💻🇺🇸\r\n")
	want := [][2]uint64{{0, 3}, {3, 4}, {4, 15}, {15, 23}, {23, 25}}
	expression := Expression{ID: 1, Pattern: `\X`, Flags: FlagUTF8}

	for _, mode := range []Mode{ModeBlock, ModeStream, ModeVectored} {
		mode := mode
		t.Run(fmt.Sprintf("mode-%d", mode), func(t *testing.T) {
			db, err := Compile([]Expression{expression}, CompileOptions{Mode: mode, MaxStates: 4096})
			if err != nil {
				t.Fatal(err)
			}
			got, err := scanGeneratedMode(db, mode, data)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("mode=%d spans=%v want=%v", mode, got, want)
			}

			wire, err := db.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			restored, err := Deserialize(wire)
			if err != nil {
				t.Fatal(err)
			}
			restoredGot, err := scanGeneratedMode(restored, mode, data)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(restoredGot, want) {
				t.Fatalf("restored mode=%d spans=%v want=%v", mode, restoredGot, want)
			}
		})
	}
}

func TestGraphemeSyntaxBoundaries(t *testing.T) {
	if _, err := Compile([]Expression{{ID: 1, Pattern: `\X`}},
		CompileOptions{Mode: ModeBlock}); !errors.Is(err, ErrUnsupportedSyntax) {
		t.Fatalf("byte-mode \\X error = %v, want ErrUnsupportedSyntax", err)
	}
	if _, err := Compile([]Expression{{ID: 1, Pattern: `[\X]`, Flags: FlagUTF8}},
		CompileOptions{Mode: ModeBlock}); !errors.Is(err, ErrUnsupportedSyntax) {
		t.Fatalf("class \\X error = %v, want ErrUnsupportedSyntax", err)
	}
	info, err := AnalyzeExpression(Expression{Pattern: `\X`, Flags: FlagUTF8})
	if err != nil {
		t.Fatal(err)
	}
	if info.MinWidth != 1 || info.MaxWidth != UnboundedWidth || info.CanMatchEmpty {
		t.Fatalf("\\X analysis = %#v", info)
	}
}

func TestPlanGraphemeClusters(t *testing.T) {
	data := []byte("a\u0301b👩‍💻🇺🇸\r\n")
	want := []Match{
		{RuleID: 1, Start: 0, End: 3},
		{RuleID: 1, Start: 3, End: 4},
		{RuleID: 1, Start: 4, End: 15},
		{RuleID: 1, Start: 15, End: 23},
		{RuleID: 1, Start: 23, End: 25},
	}
	program, err := CompileSet([]Rule{{ID: 1, Expr: `\X`}}, Options{
		InputMode: UTF8Mode, MatchMode: FindAllNonOverlapping,
	})
	if err != nil {
		t.Fatal(err)
	}
	var got []Match
	if err := program.NewScanner().ScanBytes(data, true, func(match Match) bool {
		got = append(got, match)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("plan spans=%#v want=%#v", got, want)
	}
	wire, err := program.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := DeserializeProgram(wire)
	if err != nil {
		t.Fatal(err)
	}
	var restoredGot []Match
	if err := restored.NewScanner().ScanBytes(data, true, func(match Match) bool {
		restoredGot = append(restoredGot, match)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(restoredGot, want) {
		t.Fatalf("restored plan spans=%#v want=%#v", restoredGot, want)
	}
}

func TestPlanGraphemeCaptures(t *testing.T) {
	program, err := CompileSet([]Rule{{ID: 1, Expr: `(?P<x>\X)`}}, Options{
		InputMode: UTF8Mode, MatchMode: FindAllNonOverlapping,
	})
	if err != nil {
		t.Fatal(err)
	}
	var got []CaptureMatch
	if err := program.ScanCaptures([]byte("a\u0301b👩‍💻"), func(match CaptureMatch) bool {
		got = append(got, match)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 ||
		got[0].Start != 0 || got[0].End != 3 ||
		got[1].Start != 3 || got[1].End != 4 ||
		got[2].Start != 4 || got[2].End != 15 ||
		len(got[0].Captures) < 2 || got[0].Captures[1].Start != 0 ||
		got[0].Captures[1].End != 3 {
		t.Fatalf("grapheme captures=%#v", got)
	}
}

func TestSupportedSyntaxCombinationsAcrossModesAndReference(t *testing.T) {
	tests := []struct {
		name            string
		pattern         string
		reference       string
		requireBoundary bool
		flags           Flags
		data            []byte
	}{
		{
			name:      "scoped-caseless-alternation-repeat",
			pattern:   `(?i:(?:foo|bar){1,2})[0-9]?`,
			reference: `(?i:(?:foo|bar){1,2})[0-9]?`,
			data:      []byte("xxFOObar2yyBAR"),
		},
		{
			name:      "scoped-dotall-optional",
			pattern:   `(?s:(?:a.|b?)+?)c`,
			reference: `(?s:(?:a.|b?)+?)c`,
			data:      []byte("xa\nbcabxc"),
		},
		{
			name:      "multiline-line-start",
			pattern:   `(?m:^foo[ \t]+(?:bar|baz))`,
			reference: `(?m:^foo[ \t]+(?:bar|baz))`,
			data:      []byte("x\nfoo bar\nfoo baz"),
		},
		{
			name:      "extended-class-and-repeat",
			pattern:   "(?x)(?:foo|bar)[ \\t]+[A-Z]{2,3}",
			reference: "(?:foo|bar)[ \\t]+[A-Z]{2,3}",
			data:      []byte("xfoo AB bar XYZ y"),
		},
		{
			name:            "ascii-word-boundary",
			pattern:         `\b(?:cat|dog)\b`,
			reference:       `(?:cat|dog)`,
			requireBoundary: true,
			data:            []byte("a cat dogma dog!"),
		},
		{
			name:      "utf8-properties-and-repeat",
			pattern:   `\p{L}+(?:\d{1,2})?`,
			reference: `\p{L}+(?:\d{1,2})?`,
			flags:     FlagUTF8,
			data:      []byte("x界é12 yabc3"),
		},
		{
			name:      "utf8-caseless-alternation",
			pattern:   `(?i)(?:k|é)+`,
			reference: `(?i)(?:k|é)+`,
			flags:     FlagUTF8,
			data:      []byte("xKKÉéz"),
		},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			var want map[[2]uint64]struct{}
			var wantEnds map[uint64]struct{}
			if tc.reference != "" {
				var err error
				want, wantEnds, err = referenceSpans(
					tc.reference, tc.flags, tc.data, tc.requireBoundary,
				)
				if err != nil {
					t.Fatalf("reference compile %q: %v", tc.reference, err)
				}
			}

			var baseline [][2]uint64
			for _, mode := range []Mode{ModeBlock, ModeStream, ModeVectored} {
				mode := mode
				t.Run(fmt.Sprintf("mode-%d", mode), func(t *testing.T) {
					db, err := Compile([]Expression{{
						ID:      1,
						Pattern: tc.pattern,
						Flags:   tc.flags,
					}}, CompileOptions{Mode: mode, MaxStates: 4096})
					if err != nil {
						t.Fatalf("compile %q: %v", tc.pattern, err)
					}
					var got []Match
					switch mode {
					case ModeBlock:
						got = collect(t, func(handler MatchHandler) error {
							return db.Scan(tc.data, handler)
						})
					case ModeStream:
						stream, err := db.OpenStream()
						if err != nil {
							t.Fatal(err)
						}
						handler := func(match Match) error {
							got = append(got, match)
							return nil
						}
						for _, value := range tc.data {
							if err := stream.Scan([]byte{value}, handler); err != nil {
								t.Fatal(err)
							}
						}
						if err := stream.Close(handler); err != nil {
							t.Fatal(err)
						}
					case ModeVectored:
						chunks := make([][]byte, 0, 5)
						if len(tc.data) > 0 {
							chunks = append(chunks, tc.data[:1])
						}
						chunks = append(chunks, nil)
						if len(tc.data) > 3 {
							chunks = append(chunks, tc.data[1:3], tc.data[3:])
						} else if len(tc.data) > 1 {
							chunks = append(chunks, tc.data[1:])
						}
						got = collect(t, func(handler MatchHandler) error {
							return db.ScanVectored(chunks, handler)
						})
					}

					gotSpans := make([][2]uint64, 0, len(got))
					gotSet := make(map[[2]uint64]struct{}, len(got))
					for _, match := range got {
						span := [2]uint64{match.From, match.To}
						gotSpans = append(gotSpans, span)
						gotSet[span] = struct{}{}
					}
					if want != nil {
						for span := range gotSet {
							if _, ok := want[span]; !ok {
								t.Fatalf("pattern %q mode=%d reported non-reference span=%v", tc.pattern, mode, span)
							}
						}
						for end := range wantEnds {
							found := false
							for span := range gotSet {
								if span[1] == end {
									found = true
									break
								}
							}
							if !found {
								t.Fatalf("pattern %q mode=%d missed reference end=%d; got=%v", tc.pattern, mode, end, gotSet)
							}
						}
					}
					if mode == ModeBlock {
						baseline = gotSpans
					} else if !reflect.DeepEqual(gotSpans, baseline) {
						t.Fatalf("pattern %q mode=%d order/spans=%v, block=%v", tc.pattern, mode, gotSpans, baseline)
					}
				})
			}
		})
	}
}

func TestRandomSupportedSyntaxCombinations(t *testing.T) {
	rng := rand.New(rand.NewSource(20261031))
	for iteration := 0; iteration < 128; iteration++ {
		unicodeMode := iteration%2 == 1
		pattern := generatedSupportedPattern(rng, 3, unicodeMode)
		data := generatedSupportedInput(rng, unicodeMode)
		flags := Flags(0)
		if unicodeMode {
			flags = FlagUTF8
		}
		t.Run(fmt.Sprintf("case-%03d", iteration), func(t *testing.T) {
			want, wantEnds, err := referenceSpans(pattern, flags, data, false)
			if err != nil {
				t.Fatalf("reference compile %q: %v", pattern, err)
			}
			var baseline [][2]uint64
			for _, mode := range []Mode{ModeBlock, ModeStream, ModeVectored} {
				mode := mode
				t.Run(fmt.Sprintf("mode-%d", mode), func(t *testing.T) {
					db, err := Compile([]Expression{{
						ID:      1,
						Pattern: pattern,
						Flags:   flags,
					}}, CompileOptions{Mode: mode, MaxStates: 2048, MaxACNodes: 2048})
					if err != nil {
						t.Fatalf("generated supported pattern %q rejected: %v", pattern, err)
					}
					got, err := scanGeneratedMode(db, mode, data)
					if err != nil {
						t.Fatalf("pattern %q mode=%d scan failed: %v", pattern, mode, err)
					}
					gotSet := make(map[[2]uint64]struct{}, len(got))
					for _, span := range got {
						gotSet[span] = struct{}{}
						if _, ok := want[span]; !ok {
							t.Fatalf("pattern %q mode=%d reported non-reference span=%v", pattern, mode, span)
						}
					}
					for end := range wantEnds {
						found := false
						for span := range gotSet {
							if span[1] == end {
								found = true
								break
							}
						}
						if !found {
							t.Fatalf("pattern %q mode=%d missed reference end=%d; got=%v", pattern, mode, end, gotSet)
						}
					}
					if mode == ModeBlock {
						baseline = got
					} else if !reflect.DeepEqual(got, baseline) {
						t.Fatalf("pattern %q mode=%d order/spans=%v, block=%v", pattern, mode, got, baseline)
					}
				})
			}
		})
	}
}

func generatedSupportedPattern(rng *rand.Rand, depth int, unicodeMode bool) string {
	atoms := []string{`a`, `b`, `c`, `[ab]`, `[0-2]`, `\d`, `.`}
	if unicodeMode {
		atoms = []string{`a`, `b`, `é`, `界`, `[aé界]`, `\p{L}`, `\d`, `.`}
	}
	if depth <= 0 {
		return atoms[rng.Intn(len(atoms))]
	}
	switch rng.Intn(6) {
	case 0:
		return `(?:` + generatedSupportedPattern(rng, depth-1, unicodeMode) + `|` +
			generatedSupportedPattern(rng, depth-1, unicodeMode) + `)`
	case 1:
		return `(?:` + generatedSupportedPattern(rng, depth-1, unicodeMode) + `){1,2}`
	case 2:
		return generatedSupportedPattern(rng, depth-1, unicodeMode) +
			generatedSupportedPattern(rng, depth-1, unicodeMode)
	case 3:
		return `(?i:` + generatedSupportedPattern(rng, depth-1, unicodeMode) + `)`
	case 4:
		return `(?s:` + generatedSupportedPattern(rng, depth-1, unicodeMode) + `)`
	default:
		return `(?:` + generatedSupportedPattern(rng, depth-1, unicodeMode) + `)+`
	}
}

func generatedSupportedInput(rng *rand.Rand, unicodeMode bool) []byte {
	alphabet := []string{"a", "b", "c", "0", "1", "2", " ", "\n"}
	if unicodeMode {
		alphabet = []string{"a", "b", "é", "界", "0", "1", " ", "\n"}
	}
	length := 1 + rng.Intn(24)
	data := make([]byte, 0, length*2)
	for i := 0; i < length; i++ {
		data = append(data, alphabet[rng.Intn(len(alphabet))]...)
	}
	return data
}

func scanGeneratedMode(db *Database, mode Mode, data []byte) ([][2]uint64, error) {
	var matches []Match
	handler := func(match Match) error {
		matches = append(matches, match)
		return nil
	}
	switch mode {
	case ModeBlock:
		if err := db.Scan(data, handler); err != nil {
			return nil, err
		}
	case ModeStream:
		stream, err := db.OpenStream()
		if err != nil {
			return nil, err
		}
		for _, value := range data {
			if err := stream.Scan([]byte{value}, handler); err != nil {
				return nil, err
			}
		}
		if err := stream.Close(handler); err != nil {
			return nil, err
		}
	case ModeVectored:
		chunks := make([][]byte, 0, 5)
		if len(data) > 0 {
			chunks = append(chunks, data[:1])
		}
		chunks = append(chunks, nil)
		if len(data) > 3 {
			chunks = append(chunks, data[1:3], data[3:])
		} else if len(data) > 1 {
			chunks = append(chunks, data[1:])
		}
		if err := db.ScanVectored(chunks, handler); err != nil {
			return nil, err
		}
	default:
		return nil, ErrInvalidMode
	}
	spans := make([][2]uint64, 0, len(matches))
	for _, match := range matches {
		spans = append(spans, [2]uint64{match.From, match.To})
	}
	return spans, nil
}

func referenceSpans(
	pattern string,
	flags Flags,
	data []byte,
	requireASCIIWordBoundary bool,
) (map[[2]uint64]struct{}, map[uint64]struct{}, error) {
	reference, err := stdregexp.Compile(`\A(?:` + pattern + `)\z`)
	if err != nil {
		return nil, nil, err
	}
	if flags&FlagUTF8 != 0 && !utf8.Valid(data) {
		return nil, nil, fmt.Errorf("reference input is not valid UTF-8")
	}
	spans := make(map[[2]uint64]struct{})
	ends := make(map[uint64]struct{})
	for from := 0; from < len(data); from++ {
		if flags&FlagUTF8 != 0 && !utf8.RuneStart(data[from]) {
			continue
		}
		for to := from + 1; to <= len(data); to++ {
			if flags&FlagUTF8 != 0 && to < len(data) && !utf8.RuneStart(data[to]) {
				continue
			}
			if requireASCIIWordBoundary &&
				(!asciiWordBoundary(data, from) || !asciiWordBoundary(data, to)) {
				continue
			}
			if !reference.Match(data[from:to]) {
				continue
			}
			span := [2]uint64{uint64(from), uint64(to)}
			spans[span] = struct{}{}
			ends[uint64(to)] = struct{}{}
		}
	}
	return spans, ends, nil
}

func asciiWordBoundary(data []byte, offset int) bool {
	var left, right bool
	if offset > 0 {
		left = isASCIIWordByte(data[offset-1])
	}
	if offset < len(data) {
		right = isASCIIWordByte(data[offset])
	}
	return left != right
}

func isASCIIWordByte(value byte) bool {
	return value >= 'a' && value <= 'z' ||
		value >= 'A' && value <= 'Z' ||
		value >= '0' && value <= '9' ||
		value == '_'
}

func TestDifferentialMatchSpans(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		data    []byte
	}{
		{name: "literal", pattern: `a`, data: []byte("baac")},
		{name: "plus", pattern: `a+`, data: []byte("baaac")},
		{name: "bounded", pattern: `a{1,3}`, data: []byte("baaaac")},
		{name: "alternation", pattern: `(?:ab|cd)`, data: []byte("xxcdab")},
		{name: "class", pattern: `[a-c]+`, data: []byte("xxabca")},
		{name: "digits", pattern: `\d+`, data: []byte("x12a3")},
		{name: "caseless", pattern: `(?i)go`, data: []byte("xGOgo")},
		{name: "dot", pattern: `a.*b`, data: []byte("xaXXbyaB")},
		{name: "optional", pattern: `a.?b`, data: []byte("abaxby")},
		{name: "repeated-group", pattern: `(?:ab){2}`, data: []byte("xababab")},
		{name: "negated-class", pattern: `[^x]+`, data: []byte("xabcxdef")},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			full, err := stdregexp.Compile(`\A(?:` + tc.pattern + `)\z`)
			if err != nil {
				t.Fatalf("Go regexp wrapper for %q: %v", tc.pattern, err)
			}
			want := make(map[[2]uint64]struct{})
			wantEnds := make(map[uint64]struct{})
			for from := 0; from <= len(tc.data); from++ {
				for to := from + 1; to <= len(tc.data); to++ {
					if !full.Match(tc.data[from:to]) {
						continue
					}
					want[[2]uint64{uint64(from), uint64(to)}] = struct{}{}
					wantEnds[uint64(to)] = struct{}{}
				}
			}

			db, err := Compile([]Expression{{ID: 1, Pattern: tc.pattern}}, CompileOptions{Mode: ModeBlock})
			if err != nil {
				t.Fatal(err)
			}
			got := make(map[[2]uint64]struct{})
			for _, match := range collect(t, func(handler MatchHandler) error {
				return db.Scan(tc.data, handler)
			}) {
				got[[2]uint64{match.From, match.To}] = struct{}{}
			}
			for span := range got {
				if _, exists := want[span]; !exists {
					t.Fatalf("pattern %q data %q reported invalid span %v in %v", tc.pattern, tc.data, span, got)
				}
			}
			for end := range wantEnds {
				found := false
				for span := range got {
					if span[1] == end {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("pattern %q data %q missed end offset %d in %v", tc.pattern, tc.data, end, got)
				}
			}
		})
	}
}
