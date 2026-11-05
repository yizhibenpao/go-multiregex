package acregexp

import (
	"bytes"
	"errors"
	"reflect"
	stdregexp "regexp"
	"sort"
	"strings"
	"testing"
)

func TestCompileSetPriorityAndFindAny(t *testing.T) {
	program, err := CompileSet([]Rule{
		{ID: 20, Name: "low", Expr: "a", Priority: 20},
		{ID: 10, Name: "high", Expr: "a", Priority: 10},
	}, Options{MatchMode: FindAny})
	if err != nil {
		t.Fatal(err)
	}
	scanner := program.NewScanner()
	var got []Match
	if err := scanner.ScanBytes([]byte("a"), true, func(match Match) bool {
		got = append(got, match)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	want := []Match{{RuleID: 10, Start: 0, End: 1}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("FindAny matches = %#v, want %#v", got, want)
	}
}

func TestCompileSetNonOverlappingAndChunkConsistency(t *testing.T) {
	rules := []Rule{
		{ID: 2, Expr: "a+", Priority: 20},
		{ID: 1, Expr: "a", Priority: 10},
	}
	oneShotProgram, err := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping})
	if err != nil {
		t.Fatal(err)
	}
	chunkedProgram, err := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping})
	if err != nil {
		t.Fatal(err)
	}
	scan := func(scanner *Scanner, chunks ...[]byte) ([]Match, error) {
		var got []Match
		for i, chunk := range chunks {
			final := i == len(chunks)-1
			if err := scanner.ScanBytes(chunk, final, func(match Match) bool {
				got = append(got, match)
				return true
			}); err != nil {
				return nil, err
			}
		}
		return got, nil
	}
	oneShot, err := scan(oneShotProgram.NewScanner(), []byte("aaa"))
	if err != nil {
		t.Fatal(err)
	}
	chunked, err := scan(chunkedProgram.NewScanner(), []byte("a"), []byte("aa"))
	if err != nil {
		t.Fatal(err)
	}
	want := []Match{{RuleID: 1, Start: 0, End: 1}, {RuleID: 1, Start: 1, End: 2}, {RuleID: 1, Start: 2, End: 3}}
	if !reflect.DeepEqual(oneShot, want) || !reflect.DeepEqual(chunked, want) {
		t.Fatalf("non-overlap matches = %#v and %#v, want %#v", oneShot, chunked, want)
	}
}

func TestCompileSetVectoredConsistency(t *testing.T) {
	tests := []struct {
		name    string
		rules   []Rule
		options Options
		data    []byte
		chunks  [][]byte
		want    []Match
	}{
		{
			name:    "byte-non-overlap",
			rules:   []Rule{{ID: 2, Expr: "a+", Priority: 20}, {ID: 1, Expr: "a", Priority: 10}},
			options: Options{MatchMode: FindAllNonOverlapping},
			data:    []byte("aaa"),
			chunks:  [][]byte{nil, []byte("a"), nil, []byte("aa"), []byte{}},
			want:    []Match{{RuleID: 1, Start: 0, End: 1}, {RuleID: 1, Start: 1, End: 2}, {RuleID: 1, Start: 2, End: 3}},
		},
		{
			name:    "empty-vector",
			rules:   []Rule{{ID: 3, Expr: ""}},
			options: Options{MatchMode: FindAllNonOverlapping},
			data:    nil,
			chunks:  nil,
			want:    []Match{{RuleID: 3, Start: 0, End: 0}},
		},
		{
			name:    "utf8-non-overlap",
			rules:   []Rule{{ID: 1, Expr: `é+`}},
			options: Options{InputMode: UTF8Mode, MatchMode: FindAllNonOverlapping},
			data:    []byte("éé"),
			chunks:  [][]byte{{0xc3}, {0xa9, 0xc3}, {0xa9}},
			want:    []Match{{RuleID: 1, Start: 0, End: 4}},
		},
		{
			name:    "byte-overlap",
			rules:   []Rule{{ID: 1, Expr: "a+"}},
			options: Options{MatchMode: FindAllOverlapping},
			data:    []byte("aa"),
			chunks:  [][]byte{[]byte("a"), nil, []byte("a")},
			want:    []Match{{RuleID: 1, Start: 0, End: 1}, {RuleID: 1, Start: 0, End: 2}, {RuleID: 1, Start: 1, End: 2}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			program, err := CompileSet(tc.rules, tc.options)
			if err != nil {
				t.Fatal(err)
			}
			var vectored []Match
			if err := program.NewScanner().ScanVectored(tc.chunks, func(match Match) bool {
				vectored = append(vectored, match)
				return true
			}); err != nil {
				t.Fatal(err)
			}
			var oneShot []Match
			if err := program.NewScanner().ScanBytes(tc.data, true, func(match Match) bool {
				oneShot = append(oneShot, match)
				return true
			}); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(vectored, tc.want) || !reflect.DeepEqual(oneShot, tc.want) {
				t.Fatalf("vectored=%v one-shot=%v want=%v", vectored, oneShot, tc.want)
			}
		})
	}
}

func TestCompileSetVectoredTerminationAndReset(t *testing.T) {
	program, err := CompileSet([]Rule{{ID: 1, Expr: "abc"}}, Options{
		MatchMode: FindAllNonOverlapping,
	})
	if err != nil {
		t.Fatal(err)
	}
	scanner := program.NewScanner()
	if err := scanner.ScanVectored([][]byte{[]byte("ab"), []byte("c")}, func(Match) bool {
		return false
	}); !errors.Is(err, ErrScanTerminated) {
		t.Fatalf("vectored callback stop = %v", err)
	}
	if err := scanner.ScanVectored([][]byte{[]byte("abc")}, nil); !errors.Is(err, ErrScanTerminated) {
		t.Fatalf("terminated vectored scanner resumed: %v", err)
	}
	scanner.Reset()
	var got []Match
	if err := scanner.ScanVectored([][]byte{nil, []byte("a"), []byte("bc"), nil}, func(match Match) bool {
		got = append(got, match)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	want := []Match{{RuleID: 1, Start: 0, End: 3}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("reset vectored matches = %v, want %v", got, want)
	}
}

func TestCompileSetOverlappingAndChunkConsistency(t *testing.T) {
	rules := []Rule{
		{ID: 2, Expr: "a+", Priority: 20},
		{ID: 1, Expr: "a", Priority: 10},
	}
	program, err := CompileSet(rules, Options{MatchMode: FindAllOverlapping})
	if err != nil {
		t.Fatal(err)
	}
	oneShot, _ := scanPlanChunks(t, program, []byte("aaa"), 0)
	chunked, _ := scanPlanChunks(t, program, []byte("aaa"), 1)
	want := []Match{
		{RuleID: 1, Start: 0, End: 1},
		{RuleID: 2, Start: 0, End: 1},
		{RuleID: 2, Start: 0, End: 2},
		{RuleID: 1, Start: 1, End: 2},
		{RuleID: 2, Start: 1, End: 2},
		{RuleID: 2, Start: 0, End: 3},
		{RuleID: 2, Start: 1, End: 3},
		{RuleID: 1, Start: 2, End: 3},
		{RuleID: 2, Start: 2, End: 3},
	}
	if !reflect.DeepEqual(oneShot, want) || !reflect.DeepEqual(chunked, want) {
		t.Fatalf("overlap matches = %#v and %#v, want %#v", oneShot, chunked, want)
	}

	utf8Program, err := CompileSet([]Rule{{ID: 3, Expr: `é+`}}, Options{
		InputMode: UTF8Mode, MatchMode: FindAllOverlapping,
	})
	if err != nil {
		t.Fatal(err)
	}
	utf8Matches, _ := scanPlanChunks(t, utf8Program, []byte("éé"), 1)
	utf8Want := []Match{
		{RuleID: 3, Start: 0, End: 2},
		{RuleID: 3, Start: 0, End: 4},
		{RuleID: 3, Start: 2, End: 4},
	}
	if !reflect.DeepEqual(utf8Matches, utf8Want) {
		t.Fatalf("overlap UTF-8 matches = %#v, want %#v", utf8Matches, utf8Want)
	}

	emptyProgram, err := CompileSet([]Rule{{ID: 4, Expr: ""}}, Options{
		MatchMode: FindAllOverlapping,
	})
	if err != nil {
		t.Fatal(err)
	}
	emptyMatches, _ := scanPlanChunks(t, emptyProgram, []byte("ab"), 1)
	emptyWant := []Match{
		{RuleID: 4, Start: 0, End: 0},
		{RuleID: 4, Start: 1, End: 1},
		{RuleID: 4, Start: 2, End: 2},
	}
	if !reflect.DeepEqual(emptyMatches, emptyWant) {
		t.Fatalf("overlap empty matches = %#v, want %#v", emptyMatches, emptyWant)
	}
}

func TestCompileSetOverlappingTerminationAndReset(t *testing.T) {
	program, err := CompileSet([]Rule{{ID: 1, Expr: "a+"}}, Options{
		MatchMode: FindAllOverlapping,
	})
	if err != nil {
		t.Fatal(err)
	}
	scanner := program.NewScanner()
	if err := scanner.ScanBytes([]byte("aa"), true, func(Match) bool {
		return false
	}); !errors.Is(err, ErrScanTerminated) {
		t.Fatalf("overlap callback stop = %v", err)
	}
	if err := scanner.ScanBytes([]byte("a"), true, nil); !errors.Is(err, ErrScanTerminated) {
		t.Fatalf("terminated overlap scanner resumed: %v", err)
	}
	scanner.Reset()
	var got []Match
	if err := scanner.ScanBytes([]byte("aa"), true, func(match Match) bool {
		got = append(got, match)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	want := []Match{
		{RuleID: 1, Start: 0, End: 1},
		{RuleID: 1, Start: 0, End: 2},
		{RuleID: 1, Start: 1, End: 2},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("reset overlap matches = %#v, want %#v", got, want)
	}
}

func TestCompileSetOverlappingBufferLimit(t *testing.T) {
	program, err := CompileSet([]Rule{{ID: 1, Expr: "a+"}}, Options{
		MatchMode: FindAllOverlapping,
		Limits:    Limits{MaxBufferedBytes: 128},
	})
	if err != nil {
		t.Fatal(err)
	}
	scanner := program.NewScanner()
	var got []Match
	err = scanner.ScanBytes([]byte("aa"), true, func(match Match) bool {
		got = append(got, match)
		return true
	})
	if !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("overlap buffer limit error = %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("overlap buffer limit emitted partial results: %v", got)
	}
	stats := scanner.Stats()
	if stats.BufferedBytes > 128 || stats.PeakBufferedBytes > 128 {
		t.Fatalf("overlap buffer accounting exceeded limit: %+v", stats)
	}
	if retryErr := scanner.ScanBytes(nil, true, nil); retryErr == nil ||
		retryErr.Error() != err.Error() {
		t.Fatalf("overlap buffer error was not sticky: first=%v retry=%v", err, retryErr)
	}
	scanner.Reset()
	if stats := scanner.Stats(); stats.BufferedBytes != 0 || stats.PeakBufferedBytes != 0 {
		t.Fatalf("overlap buffer reset stats = %+v", stats)
	}
	if err := scanner.ScanBytes([]byte("a"), true, nil); err != nil {
		t.Fatalf("overlap buffer reset scan = %v", err)
	}
}

func TestCompileSetFiniteMatchesFlushBeforeFinal(t *testing.T) {
	program, err := CompileSet([]Rule{{ID: 7, Expr: "abc"}}, Options{
		MatchMode: FindAllNonOverlapping,
	})
	if err != nil {
		t.Fatal(err)
	}
	scanner := program.NewScanner()
	var got []Match
	if err := scanner.ScanBytes([]byte("abcX"), false, func(match Match) bool {
		got = append(got, match)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	want := []Match{{RuleID: 7, Start: 0, End: 3}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("early finite matches = %#v, want %#v", got, want)
	}
	if err := scanner.ScanBytes(nil, true, func(match Match) bool {
		got = append(got, match)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("early finite matches duplicated at finalization: %#v", got)
	}
}

func TestCompileSetFiniteUTF8FoldChunkConsistency(t *testing.T) {
	p, err := CompileSet([]Rule{
		{ID: 1, Expr: `(?i:k)`, Priority: 2},
		{ID: 2, Expr: `(?i:k)a`, Priority: 1},
	}, Options{
		InputMode: UTF8Mode, MatchMode: FindAllNonOverlapping,
	})
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("Ka!")
	want, _ := scanPlanChunks(t, p, data, 0)
	got, _ := scanPlanChunks(t, p, data, 1)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("UTF-8 fold chunking changed matches: got=%v want=%v", got, want)
	}
}

func TestCompileSetIncrementalTermination(t *testing.T) {
	p, err := CompileSet([]Rule{{ID: 1, Expr: "abc"}}, Options{
		MatchMode: FindAllNonOverlapping,
	})
	if err != nil {
		t.Fatal(err)
	}
	s := p.NewScanner()
	if err := s.ScanBytes([]byte("abcX"), false, func(Match) bool {
		return false
	}); !errors.Is(err, ErrScanTerminated) {
		t.Fatalf("callback stop=%v", err)
	}
	if err := s.ScanBytes([]byte("abc"), true, nil); !errors.Is(err, ErrScanTerminated) {
		t.Fatalf("terminated scanner resumed: %v", err)
	}
	s.Reset()
	if err := s.ScanBytes([]byte("abc"), true, nil); err != nil {
		t.Fatal(err)
	}
}

func TestCompileSetEmptyMatchAndReader(t *testing.T) {
	program, err := CompileSet([]Rule{{ID: 1, Expr: ""}}, Options{
		MatchMode: FindAllNonOverlapping,
	})
	if err != nil {
		t.Fatal(err)
	}
	scanner := program.NewScanner()
	var matches []Match
	if err := scanner.ScanBytes([]byte("ab"), true, func(match Match) bool {
		matches = append(matches, match)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	want := []Match{
		{RuleID: 1, Start: 0, End: 0},
		{RuleID: 1, Start: 1, End: 1},
		{RuleID: 1, Start: 2, End: 2},
	}
	if !reflect.DeepEqual(matches, want) {
		t.Fatalf("empty matches = %#v, want %#v", matches, want)
	}

	readerProgram, err := CompileSet([]Rule{{ID: 2, Expr: "bc"}}, Options{MatchMode: FindAllNonOverlapping})
	if err != nil {
		t.Fatal(err)
	}
	var readerMatches []Match
	if err := readerProgram.NewScanner().ScanReader(strings.NewReader("abc"), func(match Match) bool {
		readerMatches = append(readerMatches, match)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(readerMatches, []Match{{RuleID: 2, Start: 1, End: 3}}) {
		t.Fatalf("reader matches = %#v", readerMatches)
	}
}

func TestCompileSetResetAndValidation(t *testing.T) {
	if _, err := CompileSet([]Rule{{ID: 1, Expr: "a"}, {ID: 1, Expr: "b"}}, Options{}); !errors.Is(err, ErrInvalidProgram) {
		t.Fatalf("duplicate rule error = %v", err)
	}
	if _, err := CompileSet([]Rule{{ID: 1, Expr: "a"}}, Options{InputMode: InputMode(9)}); !errors.Is(err, ErrInvalidProgram) {
		t.Fatalf("invalid input mode error = %v", err)
	}
	if _, err := CompileSet([]Rule{{ID: 1, Expr: "a"}}, Options{MatchMode: MatchMode(9)}); !errors.Is(err, ErrInvalidProgram) {
		t.Fatalf("invalid match mode error = %v", err)
	}
	for _, tc := range []struct {
		name   string
		limits Limits
	}{
		{name: "negative pattern bytes", limits: Limits{MaxPatternBytes: -1}},
		{name: "negative AST depth", limits: Limits{MaxASTDepth: -1}},
		{name: "negative AST nodes", limits: Limits{MaxASTNodes: -1}},
		{name: "negative alternation branches", limits: Limits{MaxAlternationBranches: -1}},
		{name: "negative repeat count", limits: Limits{MaxRepeatCount: -1}},
		{name: "negative character class ranges", limits: Limits{MaxCharClassRanges: -1}},
		{name: "negative guard nodes", limits: Limits{MaxGuardNodes: -1}},
		{name: "negative literal bytes", limits: Limits{MaxLiteralBytes: -1}},
		{name: "negative NFA states", limits: Limits{MaxNFAStates: -1}},
		{name: "negative shard NFA states", limits: Limits{MaxShardNFAStates: -1}},
		{name: "negative shard AC bytes", limits: Limits{MaxShardACBytes: -1}},
		{name: "negative total NFA states", limits: Limits{MaxTotalNFAStates: -1}},
		{name: "negative total AC bytes", limits: Limits{MaxTotalACBytes: -1}},
		{name: "negative total bytes", limits: Limits{MaxTotalBytes: -1}},
		{name: "negative runtime bytes", limits: Limits{MaxRuntimeBytes: -1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := CompileSet([]Rule{{ID: 1, Expr: "a"}}, Options{Limits: tc.limits}); !errors.Is(err, ErrInvalidProgram) {
				t.Fatalf("negative plan limit error = %v", err)
			}
		})
	}
	program, err := CompileSet([]Rule{{ID: 1, Expr: "a"}}, Options{MatchMode: FindAny})
	if err != nil {
		t.Fatal(err)
	}
	scanner := program.NewScanner()
	if err := scanner.ScanBytes([]byte("a"), true, nil); err != nil {
		t.Fatal(err)
	}
	scanner.Reset()
	var got []Match
	if err := scanner.ScanBytes([]byte("a"), true, func(match Match) bool {
		got = append(got, match)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, []Match{{RuleID: 1, Start: 0, End: 1}}) {
		t.Fatalf("reset matches = %#v", got)
	}
	var nilScanner *Scanner
	if err := nilScanner.ScanBytes(nil, true, nil); !errors.Is(err, ErrInvalidScanner) {
		t.Fatalf("nil scanner error = %v", err)
	}
	if _, err := CompileSet([]Rule{{ID: 2, Expr: "abc"}}, Options{
		Limits: Limits{MaxGuardNodes: 1},
	}); !errors.Is(err, ErrInvalidProgram) {
		t.Fatalf("guard node limit error = %v", err)
	}
	if _, err := CompileSet([]Rule{{ID: 3, Expr: "abc"}}, Options{
		Limits: Limits{MaxLiteralBytes: 2},
	}); !errors.Is(err, ErrInvalidProgram) {
		t.Fatalf("literal byte limit error = %v", err)
	}
	if err := validatePlanAnalysisLimits(Rule{ID: 4}, RuleAnalysis{
		GuardAtoms: []Literal{[]byte("ab"), []byte("cd")},
	}, Limits{MaxLiteralBytes: 3}); !errors.Is(err, ErrInvalidProgram) {
		t.Fatalf("literal byte accumulation limit error = %v", err)
	}
	if _, err := CompileSet([]Rule{{ID: 3, Expr: "abc"}}, Options{
		Limits: Limits{MaxACBytes: 1024},
	}); !errors.Is(err, ErrInvalidProgram) {
		t.Fatalf("AC storage limit error = %v", err)
	}
}

func TestPlanRuleAnalysis(t *testing.T) {
	analysis, err := AnalyzeRule(Rule{
		ID:       1,
		Name:     "url",
		Expr:     `foo.*bar`,
		Priority: 3,
	}, ByteMode)
	if err != nil {
		t.Fatal(err)
	}
	if analysis.MinLen != 6 || analysis.MaxLen != MaxInf ||
		string(analysis.FixedPrefix) != "foo" ||
		string(analysis.FixedSuffix) != "bar" ||
		analysis.Anchor.Kind != AnchorPrefix {
		t.Fatalf("foo analysis = %#v", analysis)
	}
	if len(analysis.GuardAtoms) != 2 || analysis.GuardRoot == 0 {
		t.Fatalf("foo guard = %#v", analysis)
	}
	if len(analysis.RequiredLiterals) != 2 {
		t.Fatalf("foo required literals = %#v", analysis.RequiredLiterals)
	}
	if !evaluatePlanGuard(analysis, []byte("foo123bar")) {
		t.Fatal("foo guard rejected a valid witness")
	}

	optional, err := AnalyzeRule(Rule{ID: 2, Expr: `a?bc`}, ByteMode)
	if err != nil {
		t.Fatal(err)
	}
	if len(optional.FixedPrefix) != 0 || string(optional.FixedSuffix) != "bc" ||
		len(optional.GuardAtoms) != 1 || string(optional.GuardAtoms[0]) != "bc" ||
		len(optional.RequiredLiterals) != 1 ||
		string(optional.RequiredLiterals[0]) != "bc" {
		t.Fatalf("optional analysis = %#v", optional)
	}

	utf8Analysis, err := AnalyzeRule(Rule{ID: 3, Expr: `é+`}, UTF8Mode)
	if err != nil {
		t.Fatal(err)
	}
	if !utf8Analysis.FirstSet.Contains('é') || utf8Analysis.MinLen != 2 {
		t.Fatalf("UTF-8 analysis = %#v", utf8Analysis)
	}
	folded, err := AnalyzeRule(Rule{ID: 4, Expr: `(?i:k)`}, UTF8Mode)
	if err != nil {
		t.Fatal(err)
	}
	if folded.MinLen != 1 || folded.MaxLen != 3 ||
		!folded.FirstSet.Contains('k') || !folded.FirstSet.Contains('K') {
		t.Fatalf("Unicode folding was not conservative: %+v", folded)
	}

	program, err := CompileSet([]Rule{{ID: 7, Name: "x", Expr: "x"}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	explained := program.Explain()
	if len(explained) != 1 || explained[0].Name != "x" {
		t.Fatalf("program explain = %#v", explained)
	}
	explained[0].FixedPrefix[0] = 'z'
	if program.Explain()[0].FixedPrefix[0] != 'x' {
		t.Fatal("Program.Explain did not return an independent snapshot")
	}

	for _, tc := range []struct {
		expression string
		data       string
	}{
		{expression: `foo.*bar`, data: "fooXXbar"},
		{expression: `a?bc`, data: "abc"},
		{expression: `(?:foo|bar)baz`, data: "barbaz"},
	} {
		analysis, err := AnalyzeRule(Rule{Expr: tc.expression}, ByteMode)
		if err != nil {
			t.Fatal(err)
		}
		re, err := stdregexp.Compile(`\A(?:` + tc.expression + `)\z`)
		if err != nil {
			t.Fatal(err)
		}
		if !re.MatchString(tc.data) || !evaluatePlanGuard(analysis, []byte(tc.data)) {
			t.Fatalf("guard rejected valid expression=%q data=%q analysis=%#v", tc.expression, tc.data, analysis)
		}
	}
}

func TestExecutionPlanDeterministicClassification(t *testing.T) {
	cases := []struct {
		name     string
		rule     Rule
		options  Options
		wantKind ExecutionGroupKind
	}{
		{
			name:     "literal",
			rule:     Rule{ID: 1, Expr: "needle"},
			options:  Options{EnableDFA: true},
			wantKind: LiteralGroup,
		},
		{
			name:     "cheap dfa",
			rule:     Rule{ID: 2, Expr: "a+"},
			options:  Options{EnableDFA: true},
			wantKind: CheapDFAGroup,
		},
		{
			name:     "window nfa",
			rule:     Rule{ID: 3, Expr: "foo.*bar"},
			options:  Options{},
			wantKind: WindowNFAGroup,
		},
		{
			name:     "assertion complex",
			rule:     Rule{ID: 4, Expr: `(?m)^foo`},
			options:  Options{EnableDFA: true},
			wantKind: ComplexNFAGroup,
		},
		{
			name:     "capture complex",
			rule:     Rule{ID: 5, Expr: `(foo)`},
			options:  Options{EnableDFA: true},
			wantKind: ComplexNFAGroup,
		},
		{
			name:     "reset complex",
			rule:     Rule{ID: 6, Expr: `foo\Kbar`},
			options:  Options{EnableDFA: true},
			wantKind: ComplexNFAGroup,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			analysis, err := AnalyzeRule(tc.rule, tc.options.InputMode)
			if err != nil {
				t.Fatal(err)
			}
			got, err := classifyRuleComplexity(tc.rule, analysis, tc.options)
			if err != nil {
				t.Fatal(err)
			}
			if got.Group != tc.wantKind {
				t.Fatalf("group=%s want=%s complexity=%+v", got.Group, tc.wantKind, got)
			}
		})
	}
}

func TestExecutionPlanExplainIsStableAndIndependent(t *testing.T) {
	rules := []Rule{
		{ID: 30, Name: "complex", Expr: `(?m)^foo`, Priority: 3},
		{ID: 10, Name: "literal-b", Expr: "b", Priority: 2},
		{ID: 20, Name: "literal-a", Expr: "a", Priority: 1},
		{ID: 40, Name: "cheap", Expr: "a+", Priority: 4},
	}
	p, err := CompileSet(rules, Options{EnableDFA: true, MatchMode: FindAllNonOverlapping})
	if err != nil {
		t.Fatal(err)
	}
	plan := p.ExplainExecutionPlan()
	if plan.TotalRuleCount != len(rules) || len(plan.Rules) != len(rules) || len(plan.Groups) != 3 {
		t.Fatalf("unexpected execution plan: %+v", plan)
	}
	for i := 1; i < len(plan.Groups); i++ {
		if plan.Groups[i-1].Kind >= plan.Groups[i].Kind {
			t.Fatalf("groups are not strictly kind-ordered: %+v", plan.Groups)
		}
	}
	for _, group := range plan.Groups {
		for i := 1; i < len(group.RuleIDs); i++ {
			if group.RuleIDs[i-1] >= group.RuleIDs[i] {
				t.Fatalf("group rule IDs are not sorted: %+v", group)
			}
		}
	}
	analysis := p.Explain()
	for i, complexity := range plan.Rules {
		if analysis[i].ExecutionGroup != complexity.Group {
			t.Fatalf("analysis/group mismatch at %d: %+v vs %+v", i, analysis[i], complexity)
		}
	}
	if len(plan.Groups) == 0 || len(plan.Groups[0].RuleIDs) == 0 {
		t.Fatal("execution plan lost group members")
	}
	plan.Groups[0].RuleIDs[0] = 999
	plan.Rules[0].RuleID = 999
	again := p.ExplainExecutionPlan()
	if again.Groups[0].RuleIDs[0] == 999 || again.Rules[0].RuleID == 999 {
		t.Fatal("ExplainExecutionPlan returned aliased mutable storage")
	}
}

func TestExecutionPlanShardPackingAndBudgetGates(t *testing.T) {
	rules := []Rule{
		{ID: 30, Expr: "c"},
		{ID: 10, Expr: "a"},
		{ID: 20, Expr: "b"},
	}
	p, err := CompileSet(rules, Options{
		EnableDFA: true,
		Limits:    Limits{MaxShardNFAStates: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	plan := p.ExplainExecutionPlan()
	if plan.ShardCount != 3 {
		t.Fatalf("shard count=%d want=3: %+v", plan.ShardCount, plan.Groups)
	}
	var ids []uint32
	for _, group := range plan.Groups {
		for _, shard := range group.Shards {
			if shard.EstimatedNFAStates > 3 {
				t.Fatalf("shard exceeded NFA budget: %+v", shard)
			}
			ids = append(ids, shard.RuleIDs...)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	if !reflect.DeepEqual(ids, []uint32{10, 20, 30}) {
		t.Fatalf("shard packing lost rules: %v", ids)
	}
	if _, err := CompileSet([]Rule{{ID: 99, Expr: "a+"}}, Options{
		Limits: Limits{MaxShardNFAStates: 1},
	}); !errors.Is(err, ErrResourceLimit) || !strings.Contains(err.Error(), "rule 99") {
		t.Fatalf("NFA shard rejection = %v", err)
	}
	if _, err := CompileSet(rules, Options{
		Limits: Limits{MaxShardACBytes: 15},
	}); !errors.Is(err, ErrResourceLimit) || !strings.Contains(err.Error(), "rule 10") {
		t.Fatalf("AC shard rejection = %v", err)
	}
	base, err := CompileSet(rules, Options{})
	if err != nil {
		t.Fatal(err)
	}
	total := base.ExplainExecutionPlan().EstimatedNFAStates
	if total <= 1 {
		t.Fatalf("test fixture has unexpectedly small total estimate: %d", total)
	}
	if _, err := CompileSet(rules, Options{
		Limits: Limits{MaxTotalNFAStates: total - 1},
	}); !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("total NFA rejection = %v", err)
	}
}

func TestExecutionPlanProgramBudgetSnapshot(t *testing.T) {
	rules := []Rule{
		{ID: 30, Expr: `a+`},
		{ID: 10, Expr: `ab`},
		{ID: 20, Expr: `[a-z]{2,4}`},
	}
	base, err := CompileSet(rules, Options{MatchMode: FindAllNonOverlapping, EnableDFA: true})
	if err != nil {
		t.Fatal(err)
	}
	plan := base.ExplainExecutionPlan()
	if plan.EstimatedProgramBytes <= 0 ||
		plan.EstimatedNFABytes <= 0 ||
		plan.EstimatedMetadataBytes <= 0 ||
		plan.EstimatedIndexBytes < 0 ||
		plan.EstimatedShardBytes < 0 {
		t.Fatalf("incomplete program budget snapshot: %+v", plan)
	}
	if plan.EstimatedProgramBytes < plan.EstimatedNFABytes ||
		plan.EstimatedProgramBytes < plan.EstimatedMetadataBytes {
		t.Fatalf("program estimate does not cover components: %+v", plan)
	}
	limited, err := CompileSet(rules, Options{
		MatchMode: FindAllNonOverlapping,
		EnableDFA: true,
		Limits:    Limits{MaxTotalBytes: plan.EstimatedProgramBytes - 1},
	})
	if err == nil || !errors.Is(err, ErrResourceLimit) ||
		!strings.Contains(err.Error(), "MaxTotalBytes") ||
		!strings.Contains(err.Error(), "rule") {
		t.Fatalf("program byte budget rejection = %v", err)
	}
	if limited != nil {
		t.Fatal("rejected program was returned")
	}
	equal, err := CompileSet(rules, Options{
		MatchMode: FindAllNonOverlapping,
		EnableDFA: true,
		Limits:    Limits{MaxTotalBytes: plan.EstimatedProgramBytes},
	})
	if err != nil {
		t.Fatal(err)
	}
	equalPlan := equal.ExplainExecutionPlan()
	if equalPlan.MaxProgramBytes != plan.EstimatedProgramBytes ||
		equalPlan.EstimatedProgramBytes != plan.EstimatedProgramBytes {
		t.Fatalf("budget snapshot changed at exact limit: base=%+v equal=%+v", plan, equalPlan)
	}
}

func TestProgramBudgetArithmeticSaturates(t *testing.T) {
	if got := budgetBytesFor(maxBudgetBytes, 2); got != maxBudgetBytes {
		t.Fatalf("budget multiplication overflow = %d, want saturation", got)
	}
	if got := budgetAdd(maxBudgetBytes-1, 2); got != maxBudgetBytes {
		t.Fatalf("budget addition overflow = %d, want saturation", got)
	}
	if budgetBytesFor(0, 64) != 0 || budgetAdd(123, 0) != 123 {
		t.Fatal("zero budget components changed the accumulator")
	}
}

func TestProgramByteBudgetCheck(t *testing.T) {
	within := ExecutionPlan{
		MaxProgramBytes:       100,
		EstimatedProgramBytes: 100,
		Rules:                 []RuleComplexity{{RuleID: 7, NFAStates: 1}},
	}
	if err := checkProgramByteBudget(within); err != nil {
		t.Fatalf("exact program budget rejected: %v", err)
	}
	over := within
	over.EstimatedProgramBytes++
	err := checkProgramByteBudget(over)
	if err == nil || !errors.Is(err, ErrResourceLimit) ||
		!strings.Contains(err.Error(), "MaxTotalBytes=100") ||
		!strings.Contains(err.Error(), "rule 7") {
		t.Fatalf("program budget error = %v", err)
	}
}

func TestExecutionPlanShardSnapshotIsIndependent(t *testing.T) {
	p, err := CompileSet([]Rule{{ID: 2, Expr: "a"}, {ID: 1, Expr: "b"}}, Options{
		Limits: Limits{MaxShardNFAStates: 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	plan := p.ExplainExecutionPlan()
	if len(plan.Groups) == 0 || len(plan.Groups[0].Shards) == 0 {
		t.Fatalf("missing shard plan: %+v", plan)
	}
	plan.Groups[0].Shards[0].RuleIDs[0] = 999
	plan.Groups[0].Shards[0].Limits.MaxShardNFAStates = 999
	again := p.ExplainExecutionPlan()
	if again.Groups[0].Shards[0].RuleIDs[0] == 999 ||
		again.Groups[0].Shards[0].Limits.MaxShardNFAStates == 999 {
		t.Fatal("shard plan snapshot aliases Program storage")
	}
}

func TestPlanAnalysisLiteralHintsAreNecessary(t *testing.T) {
	for _, tc := range []struct{ expression, witness string }{
		{`a+b`, "aaab"},
		{`(a+b)c`, "aaabc"},
		{`(?:ab?){2}c`, "ababc"},
		{`a(b)c`, "abc"},
		{`(?:foo.*bar)baz`, "fooXbarbaz"},
		{`(?:foo|far)bar`, "farbar"},
	} {
		a, err := AnalyzeRule(Rule{Expr: tc.expression}, ByteMode)
		if err != nil {
			t.Fatal(err)
		}
		re := stdregexp.MustCompile(`\A(?:` + tc.expression + `)\z`)
		if !re.MatchString(tc.witness) || !bytes.HasPrefix([]byte(tc.witness), a.FixedPrefix) ||
			!bytes.HasSuffix([]byte(tc.witness), a.FixedSuffix) || !evaluatePlanGuard(a, []byte(tc.witness)) {
			t.Fatalf("unsafe analysis expression=%q witness=%q analysis=%+v", tc.expression, tc.witness, a)
		}
		if a.Anchor.Kind == AnchorPrefix &&
			(int(a.Anchor.AtomID) >= len(a.GuardAtoms) ||
				!bytes.Equal(a.GuardAtoms[a.Anchor.AtomID], a.FixedPrefix)) {
			t.Fatalf("anchor references a missing or different atom: %+v", a)
		}
	}
}

func evaluatePlanGuard(analysis RuleAnalysis, data []byte) bool {
	var eval func(uint32) bool
	eval = func(index uint32) bool {
		if index == 0 {
			return true
		}
		if int(index) >= len(analysis.GuardNodes) {
			return false
		}
		node := analysis.GuardNodes[index]
		switch node.Op {
		case GuardTrue:
			return true
		case GuardAtom:
			if int(node.Atom) >= len(analysis.GuardAtoms) {
				return false
			}
			return strings.Contains(string(data), string(analysis.GuardAtoms[node.Atom]))
		case GuardAnd:
			return eval(node.Left) && eval(node.Right)
		case GuardOr:
			return eval(node.Left) || eval(node.Right)
		default:
			return false
		}
	}
	return eval(analysis.GuardRoot)
}

func FuzzCompileSetScanner(f *testing.F) {
	f.Add("a+", []byte("aaaa"), uint8(0), uint8(0))
	f.Add("(ab|cd)*", []byte("abcd"), uint8(1), uint8(1))
	f.Add("[", []byte{0xff, 0x00}, uint8(0), uint8(1))
	f.Add(`(?:a\K|ab)c`, []byte("acabc"), uint8(0), uint8(1))
	f.Add(`(?:a?\K)*a`, []byte("aaa"), uint8(1), uint8(1))
	f.Add(`[\K]`, []byte("a"), uint8(0), uint8(0))
	f.Add(`(*UTF8).\K`, []byte{0xff}, uint8(0), uint8(0))
	f.Fuzz(func(t *testing.T, expression string, data []byte, modeByte, matchByte uint8) {
		if len(expression) > 256 {
			expression = expression[:256]
		}
		if len(data) > 1024 {
			data = data[:1024]
		}
		inputMode := ByteMode
		if modeByte&1 != 0 {
			inputMode = UTF8Mode
		}
		matchMode := FindAny
		switch matchByte % 3 {
		case 1:
			matchMode = FindAllNonOverlapping
		case 2:
			matchMode = FindAllOverlapping
		}
		defer func() {
			if recovered := recover(); recovered != nil {
				t.Fatalf("plan scanner panicked for %q: %v", expression, recovered)
			}
		}()
		program, err := CompileSet([]Rule{{ID: 1, Expr: expression}}, Options{
			InputMode: inputMode,
			MatchMode: matchMode,
		})
		if err != nil {
			return
		}
		scanner := program.NewScanner()
		if err := scanner.ScanBytes(data, true, func(Match) bool { return true }); err != nil &&
			!errors.Is(err, ErrResourceLimit) {
			// Control verbs may enable UTF-8 even under default ByteMode.
			// Invalid UTF-8 must follow the effective compiled rule mode.
			if !program.db.requiresUTF8 {
				t.Fatalf("plan scan failed for %q: %v", expression, err)
			}
		}
	})
}

func FuzzExecutionPlanBudgets(f *testing.F) {
	f.Add("a+", []byte("aaaa"), uint8(1), uint8(0), uint8(0))
	f.Add("(ab|cd)*", []byte("abcd"), uint8(4), uint8(8), uint8(2))
	f.Add("[", []byte{0xff, 0x00}, uint8(255), uint8(255), uint8(255))
	f.Fuzz(func(t *testing.T, expression string, data []byte, shardByte, acByte, totalByte uint8) {
		if len(expression) > 256 {
			expression = expression[:256]
		}
		if len(data) > 1024 {
			data = data[:1024]
		}
		budget := func(value uint8) int {
			if value&0x80 != 0 {
				return -1
			}
			return int(value)
		}
		defer func() {
			if recovered := recover(); recovered != nil {
				t.Fatalf("execution plan panicked for %q: %v", expression, recovered)
			}
		}()
		program, err := CompileSet([]Rule{{ID: 1, Expr: expression}}, Options{
			EnableDFA: true,
			Limits: Limits{
				MaxShardNFAStates: budget(shardByte),
				MaxShardACBytes:   int64(budget(acByte)),
				MaxTotalNFAStates: budget(totalByte),
			},
		})
		if err != nil {
			return
		}
		plan := program.ExplainExecutionPlan()
		if plan.TotalRuleCount != 1 {
			t.Fatalf("unexpected rule count: %+v", plan)
		}
		_ = program.NewScanner().ScanBytes(data, true, nil)
	})
}

func FuzzCompileSetVectoredLifecycle(f *testing.F) {
	f.Add("a+", []byte("aaaa"), uint8(0), uint8(0), uint8(1))
	f.Add("(ab|cd)*", []byte("abcd"), uint8(1), uint8(1), uint8(2))
	f.Add("[", []byte{0xff, 0x00}, uint8(0), uint8(2), uint8(3))
	f.Add(`(?:a\K|ab)c`, []byte("acabc"), uint8(0), uint8(2), uint8(4))
	f.Fuzz(func(t *testing.T, expression string, data []byte, modeByte, matchByte, splitByte uint8) {
		if len(expression) > 256 {
			expression = expression[:256]
		}
		if len(data) > 1024 {
			data = data[:1024]
		}
		inputMode := ByteMode
		if modeByte&1 != 0 {
			inputMode = UTF8Mode
		}
		matchMode := FindAny
		switch matchByte % 3 {
		case 1:
			matchMode = FindAllNonOverlapping
		case 2:
			matchMode = FindAllOverlapping
		}
		defer func() {
			if recovered := recover(); recovered != nil {
				t.Fatalf("vectored plan scanner panicked for %q: %v", expression, recovered)
			}
		}()
		program, err := CompileSet([]Rule{{ID: 1, Expr: expression}}, Options{
			InputMode: inputMode,
			MatchMode: matchMode,
		})
		if err != nil {
			return
		}
		width := int(splitByte%8) + 1
		chunks := make([][]byte, 0, (len(data)/width)*2+1)
		for start := 0; start < len(data); start += width {
			end := start + width
			if end > len(data) {
				end = len(data)
			}
			if len(chunks)%2 == 0 {
				chunks = append(chunks, nil)
			}
			chunks = append(chunks, data[start:end])
		}
		if len(data) == 0 {
			chunks = append(chunks, nil)
		}

		var vectored, oneShot []Match
		vectoredErr := program.NewScanner().ScanVectored(chunks, func(match Match) bool {
			vectored = append(vectored, match)
			return true
		})
		oneShotErr := program.NewScanner().ScanBytes(data, true, func(match Match) bool {
			oneShot = append(oneShot, match)
			return true
		})
		if (vectoredErr == nil) != (oneShotErr == nil) {
			t.Fatalf("vectored/one-shot error mismatch: vectored=%v one-shot=%v expression=%q data=%x",
				vectoredErr, oneShotErr, expression, data)
		}
		if vectoredErr == nil && !reflect.DeepEqual(vectored, oneShot) {
			t.Fatalf("vectored/one-shot matches differ: vectored=%v one-shot=%v expression=%q data=%x",
				vectored, oneShot, expression, data)
		}
	})
}
