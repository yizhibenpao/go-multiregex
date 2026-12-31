package acregexp

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestCompileShapeLimits(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		option  CompileOptions
		want    string
	}{
		{
			name:    "pattern bytes",
			pattern: "abcd",
			option:  CompileOptions{MaxPatternBytes: 3},
			want:    "MaxPatternBytes",
		},
		{
			name:    "AST depth",
			pattern: "(a(b(c)))",
			option:  CompileOptions{MaxASTDepth: 2},
			want:    "MaxASTDepth",
		},
		{
			name:    "AST nodes",
			pattern: "a(b|c)",
			option:  CompileOptions{MaxASTNodes: 3},
			want:    "MaxASTNodes",
		},
		{
			name:    "alternation branches",
			pattern: "foo|bar|baz",
			option:  CompileOptions{MaxAlternationBranches: 1},
			want:    "MaxAlternationBranches",
		},
		{
			name:    "repeat bound",
			pattern: "a{4}",
			option:  CompileOptions{MaxRepeatCount: 3},
			want:    "MaxRepeatCount",
		},
		{
			name:    "character class ranges",
			pattern: "[a-z0-9]",
			option:  CompileOptions{MaxCharClassRanges: 1},
			want:    "MaxCharClassRanges",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Compile([]Expression{{ID: 1, Pattern: tc.pattern}}, tc.option)
			if !errors.Is(err, ErrResourceLimit) {
				t.Fatalf("error = %v, want ErrResourceLimit", err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %s", err, tc.want)
			}
		})
	}
}

func TestPreparePatternSourceByteLimit(t *testing.T) {
	options, err := normalizeCompileOptions(CompileOptions{MaxPatternBytes: 3})
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, err = preparePatternWithLimitsContext(
		context.Background(), "abcd", FlagAllowEmpty, options,
	)
	if !errors.Is(err, ErrResourceLimit) || !strings.Contains(err.Error(), "MaxPatternBytes") {
		t.Fatalf("source byte limit error = %v", err)
	}
}

func TestLiteralPatternByteLimitUsesSourceBytes(t *testing.T) {
	literal := strings.Repeat(".", 256)
	if _, err := Compile([]Expression{{
		ID:      1,
		Pattern: literal,
		Flags:   FlagLiteral,
	}}, CompileOptions{MaxPatternBytes: len(literal)}); err != nil {
		t.Fatalf("literal source-byte limit rejected escaped expansion: %v", err)
	}
}

func TestCompileSetPropagatesShapeLimits(t *testing.T) {
	_, err := CompileSet([]Rule{{ID: 7, Expr: "foo|bar|baz"}}, Options{
		Limits: Limits{MaxAlternationBranches: 1},
	})
	if !errors.Is(err, ErrResourceLimit) ||
		!strings.Contains(err.Error(), "expression 0") ||
		!strings.Contains(err.Error(), "id=7") {
		t.Fatalf("CompileSet shape-limit error = %v", err)
	}
}

func TestCompileLexicalShapeLimitsRunBeforeParser(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		option  CompileOptions
		want    string
	}{
		{
			name:    "nested groups",
			pattern: "(a(b(c)))",
			option:  CompileOptions{MaxASTDepth: 2},
			want:    "lexical depth",
		},
		{
			name:    "large repeat",
			pattern: "a{999999999999999999999999}",
			option:  CompileOptions{MaxRepeatCount: 32},
			want:    "lexical repeat bound",
		},
		{
			name:    "too many branches",
			pattern: "a|b|c",
			option:  CompileOptions{MaxAlternationBranches: 2},
			want:    "lexical alternation branches",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Compile([]Expression{{ID: 1, Pattern: tc.pattern}}, tc.option)
			if !errors.Is(err, ErrResourceLimit) ||
				!strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want ErrResourceLimit containing %q", err, tc.want)
			}
		})
	}
}

func TestCompileLexicalASTAndClassLimitsRunBeforeParser(t *testing.T) {
	t.Run("AST lower bound", func(t *testing.T) {
		pattern := strings.Repeat("(a)", 128)
		_, err := Compile([]Expression{{ID: 1, Pattern: pattern}},
			CompileOptions{MaxASTNodes: 64})
		if !errors.Is(err, ErrResourceLimit) ||
			!strings.Contains(err.Error(), "lexical AST node lower bound") {
			t.Fatalf("error = %v, want lexical AST lower-bound rejection", err)
		}
	})
	t.Run("character-class range lower bound", func(t *testing.T) {
		_, err := Compile([]Expression{{ID: 1, Pattern: `[a-bc-d]`}},
			CompileOptions{MaxCharClassRanges: 1})
		if !errors.Is(err, ErrResourceLimit) ||
			!strings.Contains(err.Error(), "lexical character-class ranges") {
			t.Fatalf("error = %v, want lexical character-class rejection", err)
		}
	})
	if _, err := Compile([]Expression{{ID: 1, Pattern: `[a-z]`}},
		CompileOptions{MaxCharClassRanges: 1}); err != nil {
		t.Fatalf("compile single range at one-range limit: %v", err)
	}
	if _, err := Compile([]Expression{{ID: 1, Pattern: `[\x{41}]`}},
		CompileOptions{MaxCharClassRanges: 1}); err != nil {
		t.Fatalf("compile braced escape at one-range limit: %v", err)
	}
}

func TestCompileLexicalShapeLowerBoundsIgnoreControlPrefixes(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		limit   int
	}{
		{name: "scoped flags", pattern: `(?i:abc)`, limit: 1},
		{name: "named capture", pattern: `(?P<name>abc)`, limit: 2},
		{name: "apostrophe capture", pattern: `(?'name'abc)`, limit: 2},
		{name: "quoted literal", pattern: `\Q(a|b){999999}\E`, limit: 1},
		{name: "single extended literal", pattern: `(?x) a # comment
 b`, limit: 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Compile([]Expression{{ID: 1, Pattern: tc.pattern}},
				CompileOptions{MaxASTNodes: tc.limit}); err != nil {
				t.Fatalf("compile %q with lexical lower-bound limit: %v", tc.pattern, err)
			}
		})
	}
}

func TestCompileLexicalShapeLimitsIgnoreQuotedEscapedAndUnboundedSyntax(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
	}{
		{name: "quoted delimiters", pattern: `\Q(a|b){999999}\E`},
		{name: "escaped braces", pattern: `a\{999999\}`},
		{name: "literal closing bracket", pattern: `[]]`},
		{name: "unbounded repeat", pattern: `a{1,}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Compile([]Expression{{ID: 1, Pattern: tc.pattern}},
				CompileOptions{MaxASTDepth: 4, MaxAlternationBranches: 1, MaxRepeatCount: 1})
			if err != nil {
				t.Fatalf("compile %q: %v", tc.pattern, err)
			}
		})
	}
}

func TestCompileLexicalShapeCountsCompleteEscapesAsSingleNodes(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		flags   Flags
	}{
		{name: "short hex", pattern: `\x41`},
		{name: "braced hex", pattern: `\x{41}`},
		{name: "short unicode", pattern: `\u0041`},
		{name: "long unicode", pattern: `\U00000041`},
		{name: "braced octal", pattern: `\o{101}`},
		{name: "unicode property", pattern: `\p{L}`, flags: FlagUTF8},
		{name: "named code point", pattern: `\N{U+0041}`, flags: FlagUTF8},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Compile([]Expression{{
				ID:      1,
				Pattern: tc.pattern,
				Flags:   tc.flags,
			}}, CompileOptions{MaxASTNodes: 1}); err != nil {
				t.Fatalf("compile %q with one AST-node limit: %v", tc.pattern, err)
			}
		})
	}
}

func TestCompileLexicalDepthDoesNotRejectFlattenedGroups(t *testing.T) {
	for _, pattern := range []string{`(?:a)`, `(?i:a)`} {
		t.Run(pattern, func(t *testing.T) {
			if _, err := Compile([]Expression{{ID: 1, Pattern: pattern}},
				CompileOptions{MaxASTDepth: 1}); err != nil {
				t.Fatalf("compile flattened group %q: %v", pattern, err)
			}
		})
	}
}

func TestFixedRepeatLiteralAnalysisIsBounded(t *testing.T) {
	analysis, err := AnalyzeRule(Rule{
		ID:   1,
		Expr: strings.Repeat("a", 8) + "{1000}",
	}, ByteMode)
	if err != nil {
		t.Fatal(err)
	}
	if len(analysis.FixedPrefix) > defaultMaxPrefixWindow ||
		len(analysis.FixedSuffix) > defaultMaxPrefixWindow {
		t.Fatalf("repeat literal analysis expanded without bound: prefix=%d suffix=%d",
			len(analysis.FixedPrefix), len(analysis.FixedSuffix))
	}
}
