package acregexp

import (
	"bytes"
	"reflect"
	"sort"
	"testing"
)

func TestLegacyFlagInputModeCompatibilityMatrix(t *testing.T) {
	tests := []struct {
		name        string
		expressions []Expression
		chunks      [][]byte
	}{
		{
			name:        "caseless",
			expressions: []Expression{{ID: 1, Pattern: "abc", Flags: FlagCaseless}},
			chunks:      [][]byte{[]byte("xAB"), []byte("Cabc")},
		},
		{
			name:        "dotall",
			expressions: []Expression{{ID: 1, Pattern: "a.b", Flags: FlagDotAll}},
			chunks:      [][]byte{[]byte("a\n"), []byte("b")},
		},
		{
			name:        "multiline",
			expressions: []Expression{{ID: 1, Pattern: "^foo$", Flags: FlagMultiline}},
			chunks:      [][]byte{[]byte("x\nfo"), []byte("o\ny")},
		},
		{
			name:        "single-match",
			expressions: []Expression{{ID: 1, Pattern: "a", Flags: FlagSingleMatch}},
			chunks:      [][]byte{[]byte("a"), []byte("aa")},
		},
		{
			name:        "allow-empty",
			expressions: []Expression{{ID: 1, Pattern: "(?:a)?", Flags: FlagAllowEmpty}},
			chunks:      [][]byte{[]byte("b"), []byte("a")},
		},
		{
			name: "utf8-ucp",
			expressions: []Expression{{
				ID: 1, Pattern: `\w+`, Flags: FlagUTF8 | FlagUCP,
			}},
			chunks: [][]byte{[]byte("é_"), []byte("中")},
		},
		{
			name: "som-leftmost",
			expressions: []Expression{{
				ID: 1, Pattern: "a+", Flags: FlagSOMLeftmost,
			}},
			chunks: [][]byte{[]byte("ba"), []byte("aa")},
		},
		{
			name: "quiet-does-not-disable-other-rules",
			expressions: []Expression{
				{ID: 1, Pattern: "secret", Flags: FlagQuiet},
				{ID: 2, Pattern: "public"},
			},
			chunks: [][]byte{[]byte("secret pu"), []byte("blic secret")},
		},
		{
			name:        "literal",
			expressions: []Expression{{ID: 1, Pattern: `a.b`, Flags: FlagLiteral}},
			chunks:      [][]byte{[]byte("x a."), []byte("b aab")},
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			var want []legacyFlagMatch
			for _, mode := range []Mode{ModeBlock, ModeStream, ModeVectored} {
				db, err := Compile(tc.expressions, CompileOptions{Mode: mode})
				if err != nil {
					t.Fatalf("mode=%d compile: %v", mode, err)
				}
				got := scanLegacyFlagMatrix(t, db, mode, tc.chunks)
				if mode == ModeBlock {
					want = got
					continue
				}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("mode=%d matches=%v, block=%v", mode, got, want)
				}
			}
		})
	}
}

func TestLegacyFlagCombinationsAcrossInputModes(t *testing.T) {
	tests := []struct {
		name        string
		expressions []Expression
		chunks      [][]byte
		expected    []legacyFlagMatch
	}{
		{
			name: "caseless-dotall-multiline",
			expressions: []Expression{{
				ID: 1, Pattern: `^a.b$`,
				Flags: FlagCaseless | FlagDotAll | FlagMultiline,
			}},
			chunks:   [][]byte{[]byte("x\nA"), []byte("\nB\ny")},
			expected: []legacyFlagMatch{{id: 1, from: 2, to: 5}},
		},
		{
			name: "utf8-ucp-caseless",
			expressions: []Expression{{
				ID: 1, Pattern: `é+`,
				Flags: FlagUTF8 | FlagUCP | FlagCaseless,
			}},
			chunks: [][]byte{[]byte("xÉ"), []byte("éy")},
			expected: []legacyFlagMatch{
				{id: 1, from: 1, to: 3},
				{id: 1, from: 1, to: 5},
			},
		},
		{
			name: "literal-caseless",
			expressions: []Expression{{
				ID: 1, Pattern: `a.b`,
				Flags: FlagLiteral | FlagCaseless,
			}},
			chunks:   [][]byte{[]byte("xA."), []byte("Baab")},
			expected: []legacyFlagMatch{{id: 1, from: 1, to: 4}},
		},
		{
			name: "quiet-caseless-mixed-rules",
			expressions: []Expression{
				{ID: 1, Pattern: "secret", Flags: FlagQuiet | FlagCaseless},
				{ID: 2, Pattern: "public", Flags: FlagCaseless},
			},
			chunks:   [][]byte{[]byte("SECRET pu"), []byte("blic secret")},
			expected: []legacyFlagMatch{{id: 2, from: 7, to: 13}},
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			var want []legacyFlagMatch
			for _, mode := range []Mode{ModeBlock, ModeStream, ModeVectored} {
				db, err := Compile(tc.expressions, CompileOptions{Mode: mode})
				if err != nil {
					t.Fatalf("mode=%d compile: %v", mode, err)
				}
				got := scanLegacyFlagMatrix(t, db, mode, tc.chunks)
				if !reflect.DeepEqual(got, tc.expected) {
					t.Fatalf("mode=%d matches=%v, expected=%v", mode, got, tc.expected)
				}
				if mode == ModeBlock {
					want = got
					continue
				}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("mode=%d matches=%v, block=%v", mode, got, want)
				}
			}
		})
	}
}

type legacyFlagMatch struct {
	id   uint32
	from uint64
	to   uint64
}

func scanLegacyFlagMatrix(
	t *testing.T,
	db *Database,
	mode Mode,
	chunks [][]byte,
) []legacyFlagMatch {
	t.Helper()
	var matches []legacyFlagMatch
	handler := func(match Match) error {
		matches = append(matches, legacyFlagMatch{
			id: match.ID, from: match.From, to: match.To,
		})
		return nil
	}
	switch mode {
	case ModeBlock:
		if err := db.Scan(bytes.Join(chunks, nil), handler); err != nil {
			t.Fatal(err)
		}
	case ModeVectored:
		if err := db.ScanVectored(chunks, handler); err != nil {
			t.Fatal(err)
		}
	case ModeStream:
		stream, err := db.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		for _, chunk := range chunks {
			if err := stream.Scan(chunk, handler); err != nil {
				t.Fatal(err)
			}
		}
		if err := stream.Close(handler); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("unsupported mode=%d", mode)
	}
	sort.Slice(matches, func(i, j int) bool {
		if matches[i].from != matches[j].from {
			return matches[i].from < matches[j].from
		}
		if matches[i].to != matches[j].to {
			return matches[i].to < matches[j].to
		}
		return matches[i].id < matches[j].id
	})
	return matches
}
