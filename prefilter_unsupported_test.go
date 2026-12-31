package acregexp

import (
	"errors"
	"fmt"
	"reflect"
	"testing"
)

func TestPrefilterUnsupportedSyntaxSuperset(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		flags   Flags
		data    []byte
		want    [2]uint64
	}{
		{
			name:    "positive-lookahead",
			pattern: `a(?=b)`,
			data:    []byte("ab"),
			want:    [2]uint64{0, 1},
		},
		{
			name:    "portable-octal-remains-literal",
			pattern: `\101`,
			data:    []byte("A"),
			want:    [2]uint64{0, 1},
		},
		{
			name:    "negative-lookahead",
			pattern: `(?!x)a`,
			data:    []byte("xa"),
			want:    [2]uint64{1, 2},
		},
		{
			name:    "positive-lookbehind",
			pattern: `(?<=a)b`,
			data:    []byte("abxb"),
			want:    [2]uint64{1, 2},
		},
		{
			name:    "negative-lookbehind",
			pattern: `(?<!x)b`,
			data:    []byte("abxb"),
			want:    [2]uint64{1, 2},
		},
		{
			name:    "numeric-backreference",
			pattern: `(a)\1`,
			data:    []byte("aa"),
			want:    [2]uint64{0, 2},
		},
		{
			name:    "named-backreference",
			pattern: `(?P<x>a)(?P=x)`,
			data:    []byte("aa"),
			want:    [2]uint64{0, 2},
		},
		{
			name:    "escaped-named-backreference",
			pattern: `\k<x>`,
			flags:   FlagAllowEmpty,
			data:    []byte("a"),
			want:    [2]uint64{0, 1},
		},
		{
			name:    "conditional",
			pattern: `(a)?(?(1)b|c)`,
			data:    []byte("ab"),
			want:    [2]uint64{0, 2},
		},
		{
			name:    "whole-pattern-recursion",
			pattern: `(?R)a`,
			data:    []byte("a"),
			want:    [2]uint64{0, 1},
		},
		{
			name:    "numeric-subroutine",
			pattern: `(?1)a`,
			data:    []byte("a"),
			want:    [2]uint64{0, 1},
		},
		{
			name:    "named-subroutine",
			pattern: `(?&name)`,
			flags:   FlagAllowEmpty,
			data:    []byte("a"),
			want:    [2]uint64{0, 1},
		},
		{
			name:    "relative-negative-subroutine",
			pattern: `(?-1)a`,
			data:    []byte("a"),
			want:    [2]uint64{0, 1},
		},
		{
			name:    "relative-positive-subroutine",
			pattern: `(?+1)a`,
			data:    []byte("a"),
			want:    [2]uint64{0, 1},
		},
		{
			name:    "atomic-group",
			pattern: `(?>ab)c`,
			data:    []byte("abc"),
			want:    [2]uint64{0, 3},
		},
		{
			name:    "possessive-repeat",
			pattern: `a++b`,
			data:    []byte("aaab"),
			want:    [2]uint64{0, 4},
		},
		{
			name:    "possessive-bounded-repeat",
			pattern: `a{2,3}+b`,
			data:    []byte("aaab"),
			want:    [2]uint64{0, 4},
		},
		{
			name:    "braced-hex-repeat-suffix",
			pattern: `^\x{41}+$`,
			data:    []byte("AA"),
			want:    [2]uint64{0, 2},
		},
		{
			name:    "control-verb",
			pattern: `a(*PRUNE)b`,
			data:    []byte("ab"),
			want:    [2]uint64{0, 2},
		},
		{
			name:    "grapheme-escape",
			pattern: `\X+`,
			flags:   FlagUTF8,
			data:    []byte("😀"),
			want:    [2]uint64{0, 4},
		},
		{
			name:    "grapheme-escape-single",
			pattern: `\X`,
			flags:   FlagUTF8,
			data:    []byte("😀"),
			want:    [2]uint64{0, 4},
		},
		{
			name:    "class-linebreak",
			pattern: `[\R]`,
			data:    []byte("\r\n"),
			want:    [2]uint64{0, 2},
		},
		{
			name:    "class-byte-wildcard",
			pattern: `[\C]`,
			data:    []byte{0xff},
			want:    [2]uint64{0, 1},
		},
		{
			name:    "class-grapheme",
			pattern: `[\X]`,
			flags:   FlagUTF8,
			data:    []byte("😀"),
			want:    [2]uint64{0, 4},
		},
		{
			name:    "class-not-horizontal",
			pattern: `[\H]`,
			data:    []byte("a"),
			want:    [2]uint64{0, 1},
		},
		{
			name:    "class-non-newline",
			pattern: `[\N]`,
			data:    []byte("a"),
			want:    [2]uint64{0, 1},
		},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			var baseline []Match
			for _, mode := range []Mode{ModeBlock, ModeStream, ModeVectored} {
				mode := mode
				t.Run(fmt.Sprintf("mode-%d", mode), func(t *testing.T) {
					db, err := Compile([]Expression{{
						ID:      1,
						Pattern: tc.pattern,
						Flags:   tc.flags | FlagPrefilter,
					}}, CompileOptions{Mode: mode, MaxStates: 4096})
					if err != nil {
						t.Fatalf("prefilter compile %q: %v", tc.pattern, err)
					}
					got := collectPrefilterMatches(t, db, mode, tc.data)
					if !containsPrefilterSpan(got, tc.want) {
						t.Fatalf("pattern %q mode=%d matches=%#v missing required span=%v",
							tc.pattern, mode, got, tc.want)
					}
					if mode == ModeBlock {
						baseline = got
					} else if !reflect.DeepEqual(got, baseline) {
						t.Fatalf("pattern %q mode=%d matches=%#v block=%#v",
							tc.pattern, mode, got, baseline)
					}
				})
			}
		})
	}
}

func collectPrefilterMatches(t *testing.T, db *Database, mode Mode, data []byte) []Match {
	t.Helper()
	var matches []Match
	handler := func(match Match) error {
		matches = append(matches, match)
		return nil
	}
	switch mode {
	case ModeBlock:
		if err := db.Scan(data, handler); err != nil {
			t.Fatal(err)
		}
	case ModeStream:
		stream, err := db.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		for _, value := range data {
			if err := stream.Scan([]byte{value}, handler); err != nil {
				t.Fatal(err)
			}
		}
		if err := stream.Close(handler); err != nil {
			t.Fatal(err)
		}
	case ModeVectored:
		chunks := make([][]byte, 0, len(data)+1)
		for i, value := range data {
			if i == len(data)/2 {
				chunks = append(chunks, nil)
			}
			chunks = append(chunks, []byte{value})
		}
		if err := db.ScanVectored(chunks, handler); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("unsupported test mode %d", mode)
	}
	return matches
}

func containsPrefilterSpan(matches []Match, want [2]uint64) bool {
	for _, match := range matches {
		if [2]uint64{match.From, match.To} == want {
			return true
		}
	}
	return false
}

func TestPrefilterCaptureBoundary(t *testing.T) {
	db, err := Compile([]Expression{{
		ID:      1,
		Pattern: `(a)\1`,
		Flags:   FlagPrefilter,
	}}, CompileOptions{Mode: ModeBlock})
	if err != nil {
		t.Fatal(err)
	}
	err = db.ScanCaptures([]byte("aa"), func(CaptureMatch) bool {
		t.Fatal("prefilter capture callback must not be invoked")
		return true
	})
	if !errors.Is(err, ErrCaptureUnavailable) {
		t.Fatalf("prefilter capture error = %v, want ErrCaptureUnavailable", err)
	}
}

func TestPrefilterUnsupportedSyntaxRejectsMalformedLowering(t *testing.T) {
	for _, pattern := range []string{
		`(?=`,
		`(?<=a`,
		`(?(`,
		`(*`,
		`\k<name`,
		`\g{name`,
		`(?-`,
		`[\R`,
		`[\Qfoo`,
	} {
		pattern := pattern
		t.Run(pattern, func(t *testing.T) {
			for _, mode := range []Mode{ModeBlock, ModeStream, ModeVectored} {
				mode := mode
				t.Run(fmt.Sprintf("mode-%d", mode), func(t *testing.T) {
					defer func() {
						if recovered := recover(); recovered != nil {
							t.Fatalf("prefilter compile panicked: %v", recovered)
						}
					}()
					if _, err := Compile([]Expression{{
						ID:      1,
						Pattern: pattern,
						Flags:   FlagPrefilter | FlagAllowEmpty,
					}}, CompileOptions{Mode: mode, MaxStates: 1024}); err == nil {
						t.Fatalf("malformed prefilter pattern %q compiled", pattern)
					}
				})
			}
		})
	}
}

func FuzzPrefilterUnsupportedSyntax(f *testing.F) {
	for _, seed := range []struct {
		pattern string
		data    []byte
	}{
		{pattern: `a(?=b)`, data: []byte("ab")},
		{pattern: `(a)\1`, data: []byte("aa")},
		{pattern: `(?<=a)b`, data: []byte("ab")},
		{pattern: `(?(1)a|b)`, data: []byte("ab")},
		{pattern: `(?R)a`, data: []byte("a")},
		{pattern: `(?1)a`, data: []byte("a")},
		{pattern: `(?-1)a`, data: []byte("a")},
		{pattern: `(?+1)a`, data: []byte("a")},
		{pattern: `(?>ab)++`, data: []byte("ab")},
		{pattern: `a(*PRUNE)b`, data: []byte("ab")},
		{pattern: `\X`, data: []byte("a")},
	} {
		f.Add(seed.pattern, seed.data)
	}
	f.Fuzz(func(t *testing.T, pattern string, data []byte) {
		if len(pattern) > 256 {
			pattern = pattern[:256]
		}
		if len(data) > 512 {
			data = data[:512]
		}
		for _, mode := range []Mode{ModeBlock, ModeStream, ModeVectored} {
			db, err := Compile([]Expression{{
				ID:      1,
				Pattern: pattern,
				Flags:   FlagPrefilter | FlagAllowEmpty,
			}}, CompileOptions{Mode: mode, MaxStates: 2048, MaxACNodes: 4096})
			if err != nil {
				continue
			}
			switch mode {
			case ModeBlock:
				if err := db.Scan(data, nil); err != nil {
					t.Fatal(err)
				}
			case ModeStream:
				stream, err := db.OpenStream()
				if err != nil {
					t.Fatal(err)
				}
				if err := stream.Scan(data, nil); err != nil {
					t.Fatal(err)
				}
				if err := stream.Close(nil); err != nil {
					t.Fatal(err)
				}
			case ModeVectored:
				mid := len(data) / 2
				if err := db.ScanVectored([][]byte{data[:mid], nil, data[mid:]}, nil); err != nil {
					t.Fatal(err)
				}
			}
		}
	})
}
