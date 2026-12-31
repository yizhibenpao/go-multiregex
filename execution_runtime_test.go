package acregexp

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func collectPlanScan(t *testing.T, program *Program, chunks [][]byte) []Match {
	t.Helper()
	scanner := program.NewScanner()
	if scanner == nil {
		t.Fatal("NewScanner returned nil")
	}
	var matches []Match
	for _, chunk := range chunks {
		if err := scanner.ScanBytes(chunk, false, func(match Match) bool {
			matches = append(matches, match)
			return true
		}); err != nil {
			t.Fatalf("non-final scan: %v", err)
		}
	}
	if err := scanner.ScanBytes(nil, true, func(match Match) bool {
		matches = append(matches, match)
		return true
	}); err != nil {
		t.Fatalf("final scan: %v", err)
	}
	return matches
}

func collectPlanVectored(t *testing.T, program *Program, chunks [][]byte) []Match {
	t.Helper()
	scanner := program.NewScanner()
	if scanner == nil {
		t.Fatal("NewScanner returned nil")
	}
	var matches []Match
	if err := scanner.ScanVectored(chunks, func(match Match) bool {
		matches = append(matches, match)
		return true
	}); err != nil {
		t.Fatalf("vectored scan: %v", err)
	}
	return matches
}

func TestExecutionUTF8CandidateLeadRanges(t *testing.T) {
	ranges := []rune{
		0x80, 0xbf,
		0x800, 0xfff,
		0xd000, 0xd7ff,
		0x10000, 0x3ffff,
		0x100000, 0x10ffff,
	}
	var candidates [256]bool
	addUTF8StartBytes(&candidates, ranges)
	for _, value := range []byte{0xc2, 0xe0, 0xed, 0xf0, 0xf4} {
		if !candidates[value] {
			t.Fatalf("valid lead 0x%02x was omitted", value)
		}
	}
	for _, value := range []byte{0x00, 0xc3, 0xe1, 0xee, 0xf1, 0xf3} {
		if candidates[value] {
			t.Fatalf("overbroad lead 0x%02x was selected", value)
		}
	}
}

func TestExecutionShardCandidateBytesMergesByteAndUTF8Starts(t *testing.T) {
	db, err := Compile([]Expression{
		{ID: 1, Pattern: `[ab]`},
		{ID: 2, Pattern: `(*UTF8)[xy]`},
		{ID: 3, Pattern: `z`},
	}, CompileOptions{Mode: ModeStream})
	if err != nil {
		t.Fatal(err)
	}
	if !db.requiresUTF8 || len(db.byteStarts) == 0 || len(db.starts) == 0 {
		t.Fatalf("fixture did not create mixed byte/UTF-8 starts: requiresUTF8=%t byteStarts=%d starts=%d",
			db.requiresUTF8, len(db.byteStarts), len(db.starts))
	}
	candidates, indexed, literal := executionShardCandidateBytes(db)
	if !indexed || literal {
		t.Fatalf("mixed candidate index = indexed:%t literal:%t", indexed, literal)
	}
	for _, value := range []byte{'a', 'x'} {
		if !candidates[value] {
			t.Fatalf("candidate byte %q was omitted from mixed byte/UTF-8 index", value)
		}
	}
}

func TestExecutionShardOverlapMatchesUnshardedBaseline(t *testing.T) {
	rules := []Rule{
		{ID: 30, Expr: `a`},
		{ID: 10, Expr: `ab`},
		{ID: 20, Expr: `a+`},
		{ID: 40, Expr: `b+`},
	}
	options := Options{
		MatchMode: FindAllOverlapping,
		EnableDFA: true,
	}
	baselineOptions := options
	baselineOptions.disableExecutionShards = true
	baseline, err := CompileSet(rules, baselineOptions)
	if err != nil {
		t.Fatal(err)
	}
	sharded, err := CompileSet(rules, options)
	if err != nil {
		t.Fatal(err)
	}
	if len(sharded.executionSources) < 2 {
		t.Fatalf("expected runtime shards, got %d", len(sharded.executionSources))
	}
	data := [][]byte{[]byte("a"), []byte("aba"), []byte("b")}
	want := collectPlanScan(t, baseline, data)
	got := collectPlanScan(t, sharded, data)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("sharded overlap results differ:\n got=%v\nwant=%v", got, want)
	}
	scanner := sharded.NewScanner()
	if stats := scanner.Stats(); !stats.ExecutionSharded ||
		stats.ExecutionShardCount != len(sharded.executionSources) {
		t.Fatalf("unexpected shard stats: %+v", stats)
	}
	if err := scanner.ScanBytes([]byte("ababa"), true, nil); err != nil {
		t.Fatal(err)
	}
	if stats := scanner.Stats(); stats.ExecutionCandidates == 0 {
		t.Fatalf("shard runtime produced no candidates: %+v", stats)
	}
	scanner.Reset()
	var reset []Match
	if err := scanner.ScanBytes([]byte("ababa"), true, func(match Match) bool {
		reset = append(reset, match)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(reset, collectPlanScan(t, baseline, [][]byte{[]byte("ababa")})) {
		t.Fatalf("reset changed sharded results: %v", reset)
	}
}

func TestExecutionShardOverlapVectoredAndUTF8(t *testing.T) {
	tests := []struct {
		name  string
		mode  InputMode
		rules []Rule
		data  [][]byte
	}{
		{
			name: "byte",
			rules: []Rule{
				{ID: 1, Expr: `foo`},
				{ID: 2, Expr: `o+`},
				{ID: 3, Expr: `f.o`},
			},
			data: [][]byte{[]byte("f"), []byte("oo"), []byte("o")},
		},
		{
			name: "utf8",
			mode: UTF8Mode,
			rules: []Rule{
				{ID: 1, Expr: `é`},
				{ID: 2, Expr: `.`},
				{ID: 3, Expr: `é+`},
			},
			data: [][]byte{[]byte{0xc3}, []byte{0xa9, 0xc3, 0xa9}},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			options := Options{InputMode: tc.mode, MatchMode: FindAllOverlapping, EnableDFA: true}
			baselineOptions := options
			baselineOptions.disableExecutionShards = true
			baseline, err := CompileSet(tc.rules, baselineOptions)
			if err != nil {
				t.Fatal(err)
			}
			sharded, err := CompileSet(tc.rules, options)
			if err != nil {
				t.Fatal(err)
			}
			want := collectPlanVectored(t, baseline, tc.data)
			got := collectPlanVectored(t, sharded, tc.data)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("vectored overlap results differ:\n got=%v\nwant=%v", got, want)
			}
		})
	}
}

func TestExecutionShardOverlapCaptureScanner(t *testing.T) {
	rules := []Rule{
		{ID: 1, Expr: `a(b+)`},
		{ID: 2, Expr: `ab`},
		{ID: 3, Expr: `b+`},
	}
	p, err := CompileSet(rules, Options{MatchMode: FindAllOverlapping})
	if err != nil {
		t.Fatal(err)
	}
	scanner := p.NewCaptureScanner()
	if scanner == nil {
		t.Fatal("NewCaptureScanner returned nil")
	}
	var got []CaptureMatch
	if err := scanner.ScanVectored([][]byte{[]byte("a"), []byte("bb")}, func(match CaptureMatch) bool {
		got = append(got, match)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if len(got) == 0 {
		t.Fatal("capture shard runtime produced no matches")
	}
	var found bool
	for _, match := range got {
		if match.RuleID == 1 && match.Start == 0 && match.End == 3 {
			found = len(match.Captures) >= 2 &&
				match.Captures[0].Start == 0 && match.Captures[0].End == 3 &&
				match.Captures[1].Start == 1 && match.Captures[1].End == 3
		}
	}
	if !found {
		t.Fatalf("capture result missing: %+v", got)
	}
}

func TestExecutionShardScanReaderMatchesBaseline(t *testing.T) {
	rules := []Rule{
		{ID: 1, Expr: `abc`, Priority: 2},
		{ID: 2, Expr: `xyz`, Priority: 1},
	}
	options := Options{
		MatchMode: FindAllNonOverlapping,
		Limits:    Limits{MaxShardNFAStates: 3},
	}
	baselineOptions := options
	baselineOptions.disableExecutionShards = true
	baseline, err := CompileSet(rules, baselineOptions)
	if err != nil {
		t.Fatal(err)
	}
	sharded, err := CompileSet(rules, options)
	if err != nil {
		t.Fatal(err)
	}
	if len(sharded.executionSources) < 2 {
		t.Fatalf("expected reader execution shards, got %d", len(sharded.executionSources))
	}
	collectReader := func(program *Program) []Match {
		t.Helper()
		var matches []Match
		err := program.NewScanner().ScanReader(strings.NewReader("xyz--abc--xyz"),
			func(match Match) bool {
				matches = append(matches, match)
				return true
			})
		if err != nil {
			t.Fatal(err)
		}
		return matches
	}
	want := collectReader(baseline)
	got := collectReader(sharded)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("reader shard results differ:\n got=%v\nwant=%v", got, want)
	}
	if stats := sharded.NewScanner().Stats(); !stats.ExecutionSharded {
		t.Fatalf("reader fixture did not use execution shards: %+v", stats)
	}
}

func TestExecutionShardLiteralSelectionMatchesUnshardedBaseline(t *testing.T) {
	tests := []struct {
		name  string
		mode  InputMode
		rules []Rule
		data  [][]byte
	}{
		{
			name: "byte",
			rules: []Rule{
				{ID: 20, Expr: `a`, Priority: 20},
				{ID: 10, Expr: `ab`, Priority: 10},
				{ID: 30, Expr: `ba`, Priority: 30},
			},
			data: [][]byte{[]byte("a"), []byte("b"), []byte("aba")},
		},
		{
			name: "utf8",
			mode: UTF8Mode,
			rules: []Rule{
				{ID: 1, Expr: `é`, Priority: 5},
				{ID: 2, Expr: `界`, Priority: 1},
				{ID: 3, Expr: `é界`, Priority: 0},
			},
			data: [][]byte{[]byte{0xc3}, []byte{0xa9}, []byte{0xe7, 0x95, 0x8c, 0xc3, 0xa9}},
		},
	}
	for _, tc := range tests {
		for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			t.Run(tc.name+"/"+fmt.Sprint(mode), func(t *testing.T) {
				options := Options{
					InputMode: tc.mode,
					MatchMode: mode,
					Limits:    Limits{MaxShardNFAStates: 2},
				}
				baselineOptions := options
				baselineOptions.disableExecutionShards = true
				baseline, err := CompileSet(tc.rules, baselineOptions)
				if err != nil {
					t.Fatal(err)
				}
				sharded, err := CompileSet(tc.rules, options)
				if err != nil {
					t.Fatal(err)
				}
				if len(sharded.executionSources) < 2 {
					t.Fatalf("expected literal execution shards, got %d", len(sharded.executionSources))
				}
				want := collectPlanScan(t, baseline, tc.data)
				got := collectPlanScan(t, sharded, tc.data)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("literal shard results differ:\n got=%v\nwant=%v", got, want)
				}
				if stats := sharded.NewScanner().Stats(); !stats.ExecutionSharded {
					t.Fatalf("literal scanner did not use execution shards: %+v", stats)
				}
			})
		}
	}
}

func TestExecutionShardFixedWidthAssertionsMatchBaseline(t *testing.T) {
	tests := []struct {
		name  string
		rules []Rule
		data  [][]byte
	}{
		{
			name: "begin",
			rules: []Rule{
				{ID: 1, Expr: `^ab`, Priority: 1},
				{ID: 2, Expr: `zz`, Priority: 2},
			},
			data: [][]byte{[]byte("a"), []byte("bzz")},
		},
		{
			name: "end",
			rules: []Rule{
				{ID: 1, Expr: `ab$`, Priority: 1},
				{ID: 2, Expr: `zz`, Priority: 2},
			},
			data: [][]byte{[]byte("zz"), []byte("ab")},
		},
		{
			name: "word-boundary",
			rules: []Rule{
				{ID: 1, Expr: `ab\b`, Priority: 1},
				{ID: 2, Expr: `zz`, Priority: 2},
			},
			data: [][]byte{[]byte("ab"), []byte(" zz")},
		},
		{
			name: "end-before-final-newline",
			rules: []Rule{
				{ID: 1, Expr: `ab\Z`, Priority: 1},
				{ID: 2, Expr: `zz`, Priority: 2},
			},
			data: [][]byte{[]byte("zzab"), []byte("\n")},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			options := Options{
				MatchMode: FindAllNonOverlapping,
				Limits:    Limits{MaxShardNFAStates: 4},
			}
			baselineOptions := options
			baselineOptions.disableExecutionShards = true
			baseline, err := CompileSet(tc.rules, baselineOptions)
			if err != nil {
				t.Fatal(err)
			}
			sharded, err := CompileSet(tc.rules, options)
			if err != nil {
				t.Fatal(err)
			}
			if len(sharded.executionSources) < 2 {
				t.Fatalf("expected assertion execution shards, got %d plan=%+v",
					len(sharded.executionSources), sharded.executionPlan)
			}
			want := collectPlanScan(t, baseline, tc.data)
			got := collectPlanScan(t, sharded, tc.data)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("assertion shard results differ:\n got=%v\nwant=%v", got, want)
			}
			wantVectored := collectPlanVectored(t, baseline, tc.data)
			gotVectored := collectPlanVectored(t, sharded, tc.data)
			if !reflect.DeepEqual(gotVectored, wantVectored) {
				t.Fatalf("assertion vectored results differ:\n got=%v\nwant=%v",
					gotVectored, wantVectored)
			}
		})
	}
}

func TestExecutionShardCaptureMatchesBaseline(t *testing.T) {
	rules := []Rule{
		{ID: 1, Expr: `(?P<word>ab)`, Priority: 1},
		{ID: 2, Expr: `cd`, Priority: 2},
	}
	options := Options{
		MatchMode: FindAllNonOverlapping,
		Limits:    Limits{MaxShardNFAStates: 4},
	}
	baselineOptions := options
	baselineOptions.disableExecutionShards = true
	baseline, err := CompileSet(rules, baselineOptions)
	if err != nil {
		t.Fatal(err)
	}
	sharded, err := CompileSet(rules, options)
	if err != nil {
		t.Fatal(err)
	}
	if len(sharded.executionSources) < 2 {
		t.Fatalf("expected capture execution shards, got %d plan=%+v",
			len(sharded.executionSources), sharded.executionPlan)
	}
	data := []byte("ab cd")
	collect := func(program *Program) []CaptureMatch {
		t.Helper()
		var matches []CaptureMatch
		if err := program.ScanCaptures(data, func(match CaptureMatch) bool {
			matches = append(matches, match)
			return true
		}); err != nil {
			t.Fatal(err)
		}
		return matches
	}
	want := collect(baseline)
	got := collect(sharded)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("capture shard results differ:\n got=%v\nwant=%v", got, want)
	}
}

func TestExecutionShardDeterministicRegexSelectionMatchesBaseline(t *testing.T) {
	tests := []struct {
		name  string
		mode  InputMode
		rules []Rule
		data  [][]byte
	}{
		{
			name: "byte",
			rules: []Rule{
				{ID: 20, Expr: `a[0-9]`, Priority: 20},
				{ID: 10, Expr: `xy.`, Priority: 10},
				{ID: 30, Expr: `a|b`, Priority: 30},
				{ID: 40, Expr: `z{2}`, Priority: 40},
			},
			data: [][]byte{[]byte("xya"), []byte("1xx"), []byte("yq"), []byte("zz")},
		},
		{
			name: "utf8",
			mode: UTF8Mode,
			rules: []Rule{
				{ID: 20, Expr: `é界`, Priority: 20},
				{ID: 10, Expr: `界é`, Priority: 10},
				{ID: 30, Expr: `é|ß`, Priority: 30},
				{ID: 40, Expr: `é{2}`, Priority: 40},
			},
			data: [][]byte{
				{0xc3},
				{0xa9, 0xe7, 0x95},
				{0x8c, 0xc3},
				{0xa9},
				{0xc3, 0x9f, 0xc3, 0xa9},
			},
		},
	}
	for _, tc := range tests {
		for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
			t.Run(fmt.Sprintf("%s/%d", tc.name, mode), func(t *testing.T) {
				options := Options{
					InputMode: tc.mode,
					MatchMode: mode,
					Limits:    Limits{MaxShardNFAStates: 3},
				}
				baselineOptions := options
				baselineOptions.disableExecutionShards = true
				baseline, err := CompileSet(tc.rules, baselineOptions)
				if err != nil {
					t.Fatal(err)
				}
				sharded, err := CompileSet(tc.rules, options)
				if err != nil {
					t.Fatal(err)
				}
				if len(sharded.executionSources) < 2 {
					t.Fatalf("expected deterministic regex shards, got %d plan=%+v",
						len(sharded.executionSources), sharded.executionPlan)
				}
				want := collectPlanScan(t, baseline, tc.data)
				got := collectPlanScan(t, sharded, tc.data)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("deterministic regex shard results differ:\n got=%v\nwant=%v",
						got, want)
				}
				wantVectored := collectPlanVectored(t, baseline, tc.data)
				gotVectored := collectPlanVectored(t, sharded, tc.data)
				if !reflect.DeepEqual(gotVectored, wantVectored) {
					t.Fatalf("deterministic regex vectored results differ:\n got=%v\nwant=%v",
						gotVectored, wantVectored)
				}
				stats := sharded.NewScanner().Stats()
				if !stats.ExecutionSharded {
					t.Fatalf("deterministic regex scanner did not use shards: %+v", stats)
				}
			})
		}
	}
}

func TestExecutionShardGreedyVariableRegexSelectionMatchesBaseline(t *testing.T) {
	rules := []Rule{
		{ID: 20, Expr: `a{1,3}`, Priority: 20},
		{ID: 10, Expr: `x{1,2}y`, Priority: 10},
		{ID: 30, Expr: `m{2,3}n`, Priority: 30},
	}
	options := Options{
		MatchMode: FindAllNonOverlapping,
		Limits:    Limits{MaxShardNFAStates: 8},
	}
	baselineOptions := options
	baselineOptions.disableExecutionShards = true
	baseline, err := CompileSet(rules, baselineOptions)
	if err != nil {
		t.Fatal(err)
	}
	sharded, err := CompileSet(rules, options)
	if err != nil {
		t.Fatal(err)
	}
	if len(sharded.executionSources) < 2 {
		t.Fatalf("expected greedy variable execution shards, got %d plan=%+v",
			len(sharded.executionSources), sharded.executionPlan)
	}
	data := [][]byte{
		[]byte("a"),
		[]byte("aabx"),
		[]byte("xy"),
		[]byte("xxy"),
		[]byte("mmn"),
		[]byte("mmmn"),
	}
	want := collectPlanScan(t, baseline, data)
	got := collectPlanScan(t, sharded, data)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("greedy variable shard results differ:\n got=%v\nwant=%v",
			got, want)
	}
	wantVectored := collectPlanVectored(t, baseline, data)
	gotVectored := collectPlanVectored(t, sharded, data)
	if !reflect.DeepEqual(gotVectored, wantVectored) {
		t.Fatalf("greedy variable vectored results differ:\n got=%v\nwant=%v",
			gotVectored, wantVectored)
	}
}

func TestExecutionShardMixedFiniteRulesMatchBaseline(t *testing.T) {
	rules := []Rule{
		{ID: 20, Expr: `x{1,3}`, Priority: 20},
		{ID: 10, Expr: `a|bc`, Priority: 10},
	}
	options := Options{
		MatchMode: FindAllNonOverlapping,
		Limits:    Limits{MaxShardNFAStates: 8},
	}
	baselineOptions := options
	baselineOptions.disableExecutionShards = true
	baseline, err := CompileSet(rules, baselineOptions)
	if err != nil {
		t.Fatal(err)
	}
	sharded, err := CompileSet(rules, options)
	if err != nil {
		t.Fatal(err)
	}
	if len(sharded.executionSources) != 1 || sharded.orderedFallback == nil {
		t.Fatalf("expected one endpoint shard plus ordered fallback, sources=%d fallback=%t plan=%+v",
			len(sharded.executionSources), sharded.orderedFallback != nil, sharded.executionPlan)
	}
	data := [][]byte{[]byte("a"), []byte("b"), []byte("cxx"), []byte("x")}
	want := collectPlanScan(t, baseline, data)
	got := collectPlanScan(t, sharded, data)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("mixed finite shard results differ:\n got=%v\nwant=%v",
			got, want)
	}
	wantVectored := collectPlanVectored(t, baseline, data)
	gotVectored := collectPlanVectored(t, sharded, data)
	if !reflect.DeepEqual(gotVectored, wantVectored) {
		t.Fatalf("mixed finite vectored results differ:\n got=%v\nwant=%v",
			gotVectored, wantVectored)
	}
}

func TestExecutionPlanUniqueEndpointClassification(t *testing.T) {
	check := func(expression string) bool {
		t.Helper()
		rx, flags, special, err := preparePattern(expression, FlagAllowEmpty)
		if err != nil {
			t.Fatal(err)
		}
		return regexpHasUniqueEndpoint(rx, flags&FlagUTF8 != 0, special)
	}
	if !check(`a|bc`) {
		t.Fatal("disjoint alternation was not classified as unique-endpoint")
	}
	if check(`a|ab`) {
		t.Fatal("overlapping alternation was classified as unique-endpoint")
	}
	if check(`a{1,2}?`) {
		t.Fatal("lazy variable repetition was classified as unique-endpoint")
	}
}

func TestExecutionShardMixedFiniteSerializationRoundTrip(t *testing.T) {
	rules := []Rule{
		{ID: 20, Expr: `x{1,3}`, Priority: 20},
		{ID: 10, Expr: `a|bc`, Priority: 10},
	}
	program, err := CompileSet(rules, Options{
		MatchMode: FindAllNonOverlapping,
		Limits:    Limits{MaxShardNFAStates: 8},
	})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := program.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := DeserializeProgram(wire)
	if err != nil {
		t.Fatal(err)
	}
	if len(restored.executionSources) != 1 || restored.orderedFallback == nil {
		t.Fatalf("restored mixed program lost execution split: sources=%d fallback=%t plan=%+v",
			len(restored.executionSources), restored.orderedFallback != nil,
			restored.executionPlan)
	}
	data := [][]byte{[]byte("a"), []byte("b"), []byte("cxx"), []byte("x")}
	want := collectPlanScan(t, program, data)
	got := collectPlanScan(t, restored, data)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("restored mixed shard results differ:\n got=%v\nwant=%v",
			got, want)
	}
	restoredWire, err := restored.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(restoredWire, wire) {
		t.Fatal("restored mixed program image is not deterministic")
	}
}

func TestExecutionShardOrderedPerStartFallbackMatchesBaseline(t *testing.T) {
	tests := []struct {
		name  string
		rules []Rule
		data  [][]byte
	}{
		{
			name: "lazy",
			rules: []Rule{
				{ID: 20, Expr: `x{1,3}`, Priority: 20},
				{ID: 10, Expr: `a{1,2}?`, Priority: 10},
			},
			data: [][]byte{[]byte("a"), []byte("aax"), []byte("xx")},
		},
		{
			name: "overlapping alternation",
			rules: []Rule{
				{ID: 20, Expr: `x{1,3}`, Priority: 20},
				{ID: 10, Expr: `a|ab`, Priority: 10},
			},
			data: [][]byte{[]byte("a"), []byte("bxx"), []byte("x")},
		},
		{
			name: "assertion and capture",
			rules: []Rule{
				{ID: 20, Expr: `x{1,3}`, Priority: 20},
				{ID: 10, Expr: `(?P<head>a{1,2})\B`, Priority: 10},
			},
			data: [][]byte{[]byte("a"), []byte("bxx"), []byte("x")},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
				t.Run(fmt.Sprintf("mode-%d", mode), func(t *testing.T) {
					options := Options{
						MatchMode: mode,
						Limits:    Limits{MaxShardNFAStates: 8},
					}
					baselineOptions := options
					baselineOptions.disableExecutionShards = true
					baseline, err := CompileSet(test.rules, baselineOptions)
					if err != nil {
						t.Fatal(err)
					}
					sharded, err := CompileSet(test.rules, options)
					if err != nil {
						t.Fatal(err)
					}
					scanner := sharded.NewScanner()
					if len(sharded.executionSources) != 1 ||
						sharded.orderedFallback == nil ||
						scanner == nil || scanner.orderedFallback == nil ||
						scanner.orderedFallback.perStart != (mode != FindAny) {
						t.Fatalf("unexpected fallback execution mode, sources=%d fallback=%t perStart=%t mode=%d",
							len(sharded.executionSources), sharded.orderedFallback != nil,
							scanner.orderedFallback.perStart, mode)
					}
					if scanner.orderedFallback.prefix == nil &&
						scanner.orderedFallback.gate == nil &&
						scanner.orderedFallback.program.first == nil &&
						scanner.orderedFallback.program.candidates == nil {
						t.Fatal("ordered fallback did not receive any candidate index")
					}
					fallbackIndexBytes := int64(0)
					if scanner.orderedFallback.prefix != nil {
						fallbackIndexBytes += scanner.orderedFallback.prefix.index.bytes
					}
					if scanner.orderedFallback.gate != nil {
						fallbackIndexBytes += scanner.orderedFallback.gate.index.bytes
					}
					if scanner.orderedFallback.program.first != nil {
						fallbackIndexBytes += scanner.orderedFallback.program.first.bytes
					}
					if scanner.orderedFallback.program.candidates != nil {
						fallbackIndexBytes += scanner.orderedFallback.program.candidates.bytes
					}
					if sharded.executionPlan.EstimatedIndexBytes < fallbackIndexBytes {
						t.Fatalf("fallback indexes were not budgeted: estimated=%d fallback=%d",
							sharded.executionPlan.EstimatedIndexBytes, fallbackIndexBytes)
					}
					want := collectPlanScan(t, baseline, test.data)
					got := collectPlanScan(t, sharded, test.data)
					if !reflect.DeepEqual(got, want) {
						t.Fatalf("scan results differ:\n got=%v\nwant=%v", got, want)
					}
					wantVectored := collectPlanVectored(t, baseline, test.data)
					gotVectored := collectPlanVectored(t, sharded, test.data)
					if !reflect.DeepEqual(gotVectored, wantVectored) {
						t.Fatalf("vectored results differ:\n got=%v\nwant=%v",
							gotVectored, wantVectored)
					}
					scanner.Reset()
					var resetMatches []Match
					for _, chunk := range test.data {
						if err := scanner.ScanBytes(chunk, false, func(match Match) bool {
							resetMatches = append(resetMatches, match)
							return true
						}); err != nil {
							t.Fatal(err)
						}
					}
					if err := scanner.ScanBytes(nil, true, func(match Match) bool {
						resetMatches = append(resetMatches, match)
						return true
					}); err != nil {
						t.Fatal(err)
					}
					if !reflect.DeepEqual(resetMatches, want) {
						t.Fatalf("reset results differ:\n got=%v\nwant=%v",
							resetMatches, want)
					}
					stats := scanner.Stats()
					if !stats.ExecutionSharded || !stats.Ordered ||
						stats.ExecutionShardCount != len(sharded.executionSources) ||
						stats.ScanSteps == 0 || stats.NFAStateVisits == 0 ||
						!stats.PrefilterActive && !stats.FirstSetActive {
						t.Fatalf("hybrid stats lost ordered fallback accounting: %+v", stats)
					}
				})
			}
		})
	}
}

func TestExecutionShardFallbackIndexesRespectProgramBudget(t *testing.T) {
	rules := []Rule{
		{ID: 20, Expr: `x{1,3}`, Priority: 20},
		{ID: 10, Expr: `a{1,2}?`, Priority: 10},
	}
	options := Options{
		MatchMode: FindAllNonOverlapping,
		Limits:    Limits{MaxShardNFAStates: 8},
	}
	program, err := CompileSet(rules, options)
	if err != nil {
		t.Fatal(err)
	}
	if program.orderedFallback == nil ||
		program.executionPlan.EstimatedIndexBytes == 0 {
		t.Fatalf("hybrid fallback/index estimate missing: %+v", program.executionPlan)
	}
	tooSmall := options
	tooSmall.Limits.MaxTotalBytes = program.executionPlan.EstimatedProgramBytes - 1
	if _, err := CompileSet(rules, tooSmall); !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("MaxTotalBytes below fallback estimate error=%v", err)
	}
	exact := options
	exact.Limits.MaxTotalBytes = program.executionPlan.EstimatedProgramBytes
	if _, err := CompileSet(rules, exact); err != nil {
		t.Fatalf("exact fallback budget rejected: %v", err)
	}
}

func TestExecutionShardUnboundedFallbackMatchesBaseline(t *testing.T) {
	rules := []Rule{
		{ID: 30, Expr: `a+`, Priority: 1},
		{ID: 10, Expr: `aa`, Priority: 10},
		{ID: 20, Expr: `x`, Priority: 20},
	}
	for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
		t.Run(fmt.Sprintf("mode-%d", mode), func(t *testing.T) {
			options := Options{
				MatchMode: mode,
				Limits:    Limits{MaxShardNFAStates: 8},
			}
			baselineOptions := options
			baselineOptions.disableExecutionShards = true
			baseline, err := CompileSet(rules, baselineOptions)
			if err != nil {
				t.Fatal(err)
			}
			sharded, err := CompileSet(rules, options)
			if err != nil {
				t.Fatal(err)
			}
			if len(sharded.executionSources) == 0 ||
				sharded.orderedFallback == nil {
				t.Fatalf("expected unbounded hybrid execution, sources=%d fallback=%t",
					len(sharded.executionSources), sharded.orderedFallback != nil)
			}
			data := [][]byte{[]byte("a"), []byte("aa x a"), []byte("a")}
			want := collectPlanScan(t, baseline, data)
			got := collectPlanScan(t, sharded, data)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("unbounded hybrid results differ:\n got=%v\nwant=%v",
					got, want)
			}
			wantVectored := collectPlanVectored(t, baseline, data)
			gotVectored := collectPlanVectored(t, sharded, data)
			if !reflect.DeepEqual(gotVectored, wantVectored) {
				t.Fatalf("unbounded hybrid vectored results differ:\n got=%v\nwant=%v",
					gotVectored, wantVectored)
			}
		})
	}
}

func TestExecutionShardUnboundedFallbackMatrix(t *testing.T) {
	tests := []struct {
		name     string
		fallback string
		anchor   string
		data     []byte
	}{
		{name: "star", fallback: `a*`, anchor: `x`, data: []byte("aaaxaa")},
		{name: "group-plus", fallback: `(?:ab)+`, anchor: `x`, data: []byte("ababxabab")},
		{name: "dot-star", fallback: `a.*b`, anchor: `x`, data: []byte("a12bxxa3b")},
		{name: "lazy-dot-star", fallback: `.*?x`, anchor: `y`, data: []byte("abxcyx")},
		{name: "begin-assertion", fallback: `^a+`, anchor: `x`, data: []byte("aaax")},
		{name: "end-assertion", fallback: `a+$`, anchor: `x`, data: []byte("xaa")},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rules := []Rule{
				{ID: 20, Expr: test.fallback, Priority: 1},
				{ID: 10, Expr: test.anchor, Priority: 10},
			}
			for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
				t.Run(fmt.Sprintf("mode-%d", mode), func(t *testing.T) {
					options := Options{
						MatchMode: mode,
						Limits:    Limits{MaxShardNFAStates: 8},
					}
					baselineOptions := options
					baselineOptions.disableExecutionShards = true
					baseline, err := CompileSet(rules, baselineOptions)
					if err != nil {
						t.Fatal(err)
					}
					sharded, err := CompileSet(rules, options)
					if err != nil {
						t.Fatal(err)
					}
					if len(sharded.executionSources) == 0 ||
						sharded.orderedFallback == nil {
						t.Fatalf("expected unbounded hybrid execution, sources=%d fallback=%t",
							len(sharded.executionSources), sharded.orderedFallback != nil)
					}
					chunks := [][]byte{
						test.data[:1],
						test.data[1 : len(test.data)/2],
						test.data[len(test.data)/2:],
					}
					want := collectPlanScan(t, baseline, chunks)
					got := collectPlanScan(t, sharded, chunks)
					if !reflect.DeepEqual(got, want) {
						t.Fatalf("matrix results differ:\n got=%v\nwant=%v",
							got, want)
					}
					wantVectored := collectPlanVectored(t, baseline, chunks)
					gotVectored := collectPlanVectored(t, sharded, chunks)
					if !reflect.DeepEqual(gotVectored, wantVectored) {
						t.Fatalf("matrix vectored results differ:\n got=%v\nwant=%v",
							gotVectored, wantVectored)
					}
				})
			}
		})
	}
}

func TestExecutionShardUnboundedFallbackReleasesReadyMatches(t *testing.T) {
	rules := []Rule{
		{ID: 20, Expr: `a+`, Priority: 1},
		{ID: 10, Expr: `x`, Priority: 10},
	}
	options := Options{
		MatchMode: FindAllNonOverlapping,
		Limits: Limits{
			MaxShardNFAStates: 8,
			MaxBufferedBytes:  128,
		},
	}
	baselineOptions := options
	baselineOptions.disableExecutionShards = true
	baseline, err := CompileSet(rules, baselineOptions)
	if err != nil {
		t.Fatal(err)
	}
	sharded, err := CompileSet(rules, options)
	if err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte("ax"), 256)
	chunks := make([][]byte, 0, len(data))
	for _, value := range data {
		chunks = append(chunks, []byte{value})
	}
	want := collectPlanScan(t, baseline, chunks)
	got := collectPlanScan(t, sharded, chunks)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("long unbounded hybrid results differ:\n got=%v\nwant=%v",
			got, want)
	}
}

func TestExecutionShardOrderedPerStartFallbackUTF8(t *testing.T) {
	rules := []Rule{
		{ID: 20, Expr: `x{1,3}`, Priority: 20},
		{ID: 10, Expr: `é{1,2}?`, Priority: 10},
	}
	options := Options{
		InputMode: UTF8Mode,
		MatchMode: FindAllNonOverlapping,
		Limits:    Limits{MaxShardNFAStates: 8},
	}
	baselineOptions := options
	baselineOptions.disableExecutionShards = true
	baseline, err := CompileSet(rules, baselineOptions)
	if err != nil {
		t.Fatal(err)
	}
	sharded, err := CompileSet(rules, options)
	if err != nil {
		t.Fatal(err)
	}
	if len(sharded.executionSources) != 1 || sharded.orderedFallback == nil ||
		sharded.orderedFallback.mixed {
		t.Fatalf("expected UTF-8 per-start fallback, sources=%d fallback=%t mixed=%t",
			len(sharded.executionSources), sharded.orderedFallback != nil,
			sharded.orderedFallback != nil && sharded.orderedFallback.mixed)
	}
	data := [][]byte{{0xc3}, {0xa9, 0xc3}, {0xa9, 'x'}}
	want := collectPlanScan(t, baseline, data)
	got := collectPlanScan(t, sharded, data)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("UTF-8 fallback results differ:\n got=%v\nwant=%v", got, want)
	}
}

func TestExecutionShardSplitsResetWithUnboundedOrderedRules(t *testing.T) {
	for _, test := range []struct {
		expression string
		split      bool
	}{
		{expression: `a+`, split: true},
		{expression: `a|ab`, split: true},
		{expression: `a{1,2}?`, split: true},
		// Non-overlapping \K scheduling remains on the complete ordered
		// machine until cross-shard origin selection is fully proved.
		{expression: `a\Kb`, split: false},
	} {
		expression := test.expression
		t.Run(expression, func(t *testing.T) {
			program, err := CompileSet([]Rule{
				{ID: 1, Expr: expression},
				{ID: 2, Expr: `q`},
			}, Options{
				MatchMode: FindAllNonOverlapping,
				Limits:    Limits{MaxShardNFAStates: 4},
			})
			if err != nil {
				t.Fatal(err)
			}
			if !test.split {
				if len(program.executionSources) != 0 || program.orderedFallback != nil {
					t.Fatalf("non-overlapping reset rule entered split execution: expr=%q sources=%d fallback=%t",
						expression, len(program.executionSources), program.orderedFallback != nil)
				}
				return
			}
			if len(program.executionSources) != 1 || program.orderedFallback == nil {
				t.Fatalf("ambiguous ordered rule entered endpoint shards: expr=%q sources=%d",
					expression, len(program.executionSources))
			}
		})
	}
}

func TestExecutionShardResetFallbackMatchesBaseline(t *testing.T) {
	rules := []Rule{
		{ID: 1, Expr: `a\Kb`, Priority: 0},
		{ID: 2, Expr: `q`, Priority: 5},
		{ID: 3, Expr: `x`, Priority: 6},
		{ID: 4, Expr: `a.*\Kb`, Priority: 2},
	}
	data := []byte("abqxaab qx")
	chunks := [][]byte{
		data[:1],
		nil,
		data[1:3],
		data[3:6],
		data[6:],
	}

	for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
		t.Run(matchModeName(mode), func(t *testing.T) {
			options := Options{
				MatchMode: mode,
				Limits:    Limits{MaxShardNFAStates: 16},
			}
			baselineOptions := options
			baselineOptions.disableExecutionShards = true
			baseline, err := CompileSet(rules, baselineOptions)
			if err != nil {
				t.Fatal(err)
			}
			sharded, err := CompileSet(rules, options)
			if err != nil {
				t.Fatal(err)
			}
			if mode == FindAny {
				if len(sharded.executionSources) == 0 || len(sharded.orderedFallbacks) == 0 {
					t.Fatalf("reset fallback was not split in FindAny mode: sources=%d fallbacks=%d plan=%+v",
						len(sharded.executionSources), len(sharded.orderedFallbacks),
						sharded.executionPlan)
				}
			} else if len(sharded.executionSources) != 0 || len(sharded.orderedFallbacks) != 0 {
				t.Fatalf("non-overlapping reset fallback was unexpectedly split: sources=%d fallbacks=%d",
					len(sharded.executionSources), len(sharded.orderedFallbacks))
			}

			scans := map[string]func(*Program) ([]Match, error){
				"one-shot": func(program *Program) ([]Match, error) {
					return scanPlanMatrixOneShot(program, data)
				},
				"chunked": func(program *Program) ([]Match, error) {
					return scanPlanMatrixChunks(program, chunks)
				},
				"vectored": func(program *Program) ([]Match, error) {
					return scanPlanMatrixVectored(program, chunks)
				},
				"reader": func(program *Program) ([]Match, error) {
					return scanPlanMatrixReader(program, data)
				},
			}
			for name, scan := range scans {
				t.Run(name, func(t *testing.T) {
					want, err := scan(baseline)
					if err != nil {
						t.Fatalf("baseline scan: %v", err)
					}
					got, err := scan(sharded)
					if err != nil {
						t.Fatalf("sharded scan: %v", err)
					}
					if !reflect.DeepEqual(got, want) {
						t.Fatalf("results differ:\n got=%v\nwant=%v", got, want)
					}
				})
			}

			scanner := sharded.NewScanner()
			var resetMatches []Match
			for _, chunk := range chunks {
				if err := scanner.ScanBytes(chunk, false, func(match Match) bool {
					resetMatches = append(resetMatches, match)
					return true
				}); err != nil {
					t.Fatal(err)
				}
			}
			if err := scanner.ScanBytes(nil, true, func(match Match) bool {
				resetMatches = append(resetMatches, match)
				return true
			}); err != nil {
				t.Fatal(err)
			}
			want, err := scanPlanMatrixOneShot(baseline, data)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(resetMatches, want) {
				t.Fatalf("reset results differ:\n got=%v\nwant=%v",
					resetMatches, want)
			}
			scanner.Reset()
			var resetAgain []Match
			if err := scanner.ScanBytes(data, true, func(match Match) bool {
				resetAgain = append(resetAgain, match)
				return true
			}); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(resetAgain, want) {
				t.Fatalf("one-shot after reset differs:\n got=%v\nwant=%v",
					resetAgain, want)
			}
		})
	}
}

func FuzzExecutionShardResetFallbackDifferential(f *testing.F) {
	for _, seed := range [][]byte{
		[]byte("abqxaab qx"),
		[]byte("abc"),
		[]byte(""),
		{0, 'a', 'b', 'q', 'x', 255},
	} {
		f.Add(seed, uint8(0))
	}
	f.Fuzz(func(t *testing.T, data []byte, control uint8) {
		if len(data) > 512 {
			data = data[:512]
		}
		mode := FindAllNonOverlapping
		if control&1 != 0 {
			mode = FindAny
		}
		rules := []Rule{
			{ID: 1, Expr: `a\Kb`, Priority: 0},
			{ID: 2, Expr: `q`, Priority: 5},
			{ID: 3, Expr: `x`, Priority: 6},
			{ID: 4, Expr: `a.*\Kb`, Priority: 2},
		}
		options := Options{
			MatchMode: mode,
			Limits:    Limits{MaxShardNFAStates: 16},
		}
		baselineOptions := options
		baselineOptions.disableExecutionShards = true
		baseline, err := CompileSet(rules, baselineOptions)
		if err != nil {
			t.Fatal(err)
		}
		sharded, err := CompileSet(rules, options)
		if err != nil {
			t.Fatal(err)
		}
		if len(sharded.executionSources) == 0 || len(sharded.orderedFallbacks) == 0 {
			t.Skip("fixture did not produce a split execution plan")
		}
		chunks := splitPlanCompatibilityBytes(data)
		for name, scan := range map[string]func(*Program) ([]Match, error){
			"one-shot": func(program *Program) ([]Match, error) {
				return scanPlanMatrixOneShot(program, data)
			},
			"chunked": func(program *Program) ([]Match, error) {
				return scanPlanMatrixChunks(program, chunks)
			},
			"vectored": func(program *Program) ([]Match, error) {
				return scanPlanMatrixVectored(program, chunks)
			},
		} {
			want, err := scan(baseline)
			if err != nil {
				t.Fatalf("baseline %s scan: %v", name, err)
			}
			got, err := scan(sharded)
			if err != nil {
				t.Fatalf("sharded %s scan: %v", name, err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("%s results differ:\n got=%v\nwant=%v", name, got, want)
			}
		}
	})
}

func TestExecutionShardRejectsMixedByteUTF8Clock(t *testing.T) {
	program, err := CompileSet([]Rule{
		{ID: 1, Expr: `.`},
		{ID: 2, Expr: `(*UTF8).+?`},
	}, Options{MatchMode: FindAllNonOverlapping})
	if err != nil {
		t.Fatal(err)
	}
	if len(program.executionSources) != 0 || program.orderedFallback != nil ||
		program.ordered == nil {
		t.Fatalf("mixed byte/UTF-8 clock entered split execution: sources=%d fallback=%t ordered=%t",
			len(program.executionSources), program.orderedFallback != nil,
			program.ordered != nil)
	}
}

func FuzzExecutionShardOrderedFallbackDifferential(f *testing.F) {
	for _, seed := range [][]byte{
		[]byte("aaabxx"),
		[]byte(""),
		{0x00, 'a', 'b', 'x'},
	} {
		f.Add(seed, uint8(0))
	}
	f.Fuzz(func(t *testing.T, data []byte, split uint8) {
		if len(data) > 4096 {
			data = data[:4096]
		}
		rules := []Rule{
			{ID: 1, Expr: `x{1,3}`, Priority: 5},
			{ID: 2, Expr: `a{1,2}?`, Priority: 1},
			{ID: 3, Expr: `a|ab`, Priority: 2},
		}
		mode := FindAllNonOverlapping
		if split&1 != 0 {
			mode = FindAny
		}
		options := Options{
			MatchMode: mode,
			Limits:    Limits{MaxShardNFAStates: 8},
		}
		baselineOptions := options
		baselineOptions.disableExecutionShards = true
		baseline, err := CompileSet(rules, baselineOptions)
		if err != nil {
			t.Fatal(err)
		}
		sharded, err := CompileSet(rules, options)
		if err != nil {
			t.Fatal(err)
		}
		if len(sharded.executionSources) != 1 || sharded.orderedFallback == nil {
			t.Fatalf("ordered fallback fuzz fixture lost split: sources=%d fallback=%t plan=%+v",
				len(sharded.executionSources), sharded.orderedFallback != nil,
				sharded.executionPlan)
		}
		width := int(split%8) + 1
		chunks := make([][]byte, 0, (len(data)+width-1)/width)
		for offset := 0; offset < len(data); offset += width {
			end := offset + width
			if end > len(data) {
				end = len(data)
			}
			chunks = append(chunks, data[offset:end])
		}
		if len(chunks) == 0 {
			chunks = [][]byte{{}}
		}
		want := collectPlanScan(t, baseline, chunks)
		got := collectPlanScan(t, sharded, chunks)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("ordered fallback fuzz scan mismatch:\n got=%v\nwant=%v",
				got, want)
		}
		wantVectored := collectPlanVectored(t, baseline, chunks)
		gotVectored := collectPlanVectored(t, sharded, chunks)
		if !reflect.DeepEqual(gotVectored, wantVectored) {
			t.Fatalf("ordered fallback fuzz vectored mismatch:\n got=%v\nwant=%v",
				gotVectored, wantVectored)
		}
	})
}

func FuzzExecutionShardUnboundedFallbackDifferential(f *testing.F) {
	for _, seed := range [][]byte{
		[]byte("aaaxaa"),
		[]byte("ababxabab"),
		[]byte("a12bxxa3b"),
		[]byte(""),
		{0x00, 'a', 'x', 'b'},
	} {
		f.Add(seed, uint8(0), uint8(0))
	}
	f.Fuzz(func(t *testing.T, data []byte, split, pattern uint8) {
		if len(data) > 512 {
			data = data[:512]
		}
		fallbackPatterns := []string{
			`a+`, `a*`, `(?:ab)+`, `a.*b`, `.*?x`, `^a+`, `a+$`,
		}
		anchors := []string{`x`, `y`, `z`}
		rules := []Rule{
			{ID: 20, Expr: fallbackPatterns[int(pattern)%len(fallbackPatterns)], Priority: 1},
			{ID: 10, Expr: anchors[int(pattern)%len(anchors)], Priority: 10},
		}
		mode := FindAllNonOverlapping
		if split&1 != 0 {
			mode = FindAny
		}
		options := Options{
			MatchMode: mode,
			Limits:    Limits{MaxShardNFAStates: 8},
		}
		baselineOptions := options
		baselineOptions.disableExecutionShards = true
		baseline, err := CompileSet(rules, baselineOptions)
		if err != nil {
			t.Fatal(err)
		}
		sharded, err := CompileSet(rules, options)
		if err != nil {
			t.Fatal(err)
		}
		if len(sharded.executionSources) == 0 ||
			sharded.orderedFallback == nil {
			t.Fatalf("unbounded fuzz fixture lost execution split: sources=%d fallback=%t",
				len(sharded.executionSources), sharded.orderedFallback != nil)
		}
		width := int(split%8) + 1
		chunks := make([][]byte, 0, (len(data)+width-1)/width)
		for offset := 0; offset < len(data); offset += width {
			end := offset + width
			if end > len(data) {
				end = len(data)
			}
			chunks = append(chunks, data[offset:end])
		}
		if len(chunks) == 0 {
			chunks = [][]byte{{}}
		}
		want := collectPlanScan(t, baseline, chunks)
		got := collectPlanScan(t, sharded, chunks)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("unbounded fallback fuzz scan mismatch:\n got=%v\nwant=%v",
				got, want)
		}
		wantVectored := collectPlanVectored(t, baseline, chunks)
		gotVectored := collectPlanVectored(t, sharded, chunks)
		if !reflect.DeepEqual(gotVectored, wantVectored) {
			t.Fatalf("unbounded fallback fuzz vectored mismatch:\n got=%v\nwant=%v",
				gotVectored, wantVectored)
		}
	})
}

func FuzzExecutionShardFixedWidthDifferential(f *testing.F) {
	for _, seed := range [][]byte{
		[]byte("aabbx1xyzz"),
		[]byte(""),
		{0x00, 0xff, 'a', 'b', '2'},
	} {
		f.Add(seed, uint8(0))
	}
	f.Fuzz(func(t *testing.T, data []byte, split uint8) {
		if len(data) > 4096 {
			data = data[:4096]
		}
		rules := []Rule{
			{ID: 1, Expr: `(?:a|b){2}`, Priority: 2},
			{ID: 2, Expr: `x[0-9]`, Priority: 1},
			{ID: 3, Expr: `(?:xy|zz)`, Priority: 3},
		}
		mode := FindAllNonOverlapping
		if split&1 != 0 {
			mode = FindAny
		}
		options := Options{
			MatchMode: mode,
			Limits:    Limits{MaxShardNFAStates: 8},
		}
		baselineOptions := options
		baselineOptions.disableExecutionShards = true
		baseline, err := CompileSet(rules, baselineOptions)
		if err != nil {
			t.Fatal(err)
		}
		sharded, err := CompileSet(rules, options)
		if err != nil {
			t.Fatal(err)
		}
		if len(sharded.executionSources) < 2 {
			t.Fatalf("fixed-width fuzz fixture lost execution shards: %+v",
				sharded.executionPlan)
		}
		width := int(split%8) + 1
		chunks := make([][]byte, 0, (len(data)+width-1)/width)
		for offset := 0; offset < len(data); offset += width {
			end := offset + width
			if end > len(data) {
				end = len(data)
			}
			chunks = append(chunks, data[offset:end])
		}
		if len(chunks) == 0 {
			chunks = [][]byte{{}}
		}
		want := collectPlanScan(t, baseline, chunks)
		got := collectPlanScan(t, sharded, chunks)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("fixed-width fuzz scan mismatch:\n got=%v\nwant=%v", got, want)
		}
		wantVectored := collectPlanVectored(t, baseline, chunks)
		gotVectored := collectPlanVectored(t, sharded, chunks)
		if !reflect.DeepEqual(gotVectored, wantVectored) {
			t.Fatalf("fixed-width fuzz vectored mismatch:\n got=%v\nwant=%v",
				gotVectored, wantVectored)
		}
	})
}

func FuzzExecutionShardGreedyVariableDifferential(f *testing.F) {
	for _, seed := range [][]byte{
		[]byte("aaabxxyxmmmn"),
		[]byte(""),
		{0x00, 'a', 'x', 'y', 'm', 'n'},
	} {
		f.Add(seed, uint8(0))
	}
	f.Fuzz(func(t *testing.T, data []byte, split uint8) {
		if len(data) > 4096 {
			data = data[:4096]
		}
		rules := []Rule{
			{ID: 1, Expr: `a{1,3}`, Priority: 2},
			{ID: 2, Expr: `x{1,2}y`, Priority: 1},
			{ID: 3, Expr: `m{2,3}n`, Priority: 3},
		}
		mode := FindAllNonOverlapping
		if split&1 != 0 {
			mode = FindAny
		}
		options := Options{
			MatchMode: mode,
			Limits:    Limits{MaxShardNFAStates: 8},
		}
		baselineOptions := options
		baselineOptions.disableExecutionShards = true
		baseline, err := CompileSet(rules, baselineOptions)
		if err != nil {
			t.Fatal(err)
		}
		sharded, err := CompileSet(rules, options)
		if err != nil {
			t.Fatal(err)
		}
		if len(sharded.executionSources) < 2 {
			t.Fatalf("greedy variable fuzz fixture lost execution shards: %+v",
				sharded.executionPlan)
		}
		width := int(split%8) + 1
		chunks := make([][]byte, 0, (len(data)+width-1)/width)
		for offset := 0; offset < len(data); offset += width {
			end := offset + width
			if end > len(data) {
				end = len(data)
			}
			chunks = append(chunks, data[offset:end])
		}
		if len(chunks) == 0 {
			chunks = [][]byte{{}}
		}
		want := collectPlanScan(t, baseline, chunks)
		got := collectPlanScan(t, sharded, chunks)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("greedy variable fuzz scan mismatch:\n got=%v\nwant=%v",
				got, want)
		}
		wantVectored := collectPlanVectored(t, baseline, chunks)
		gotVectored := collectPlanVectored(t, sharded, chunks)
		if !reflect.DeepEqual(gotVectored, wantVectored) {
			t.Fatalf("greedy variable fuzz vectored mismatch:\n got=%v\nwant=%v",
				gotVectored, wantVectored)
		}
	})
}

func FuzzExecutionShardMixedFiniteDifferential(f *testing.F) {
	for _, seed := range [][]byte{
		[]byte("abcxxx"),
		[]byte(""),
		{0x00, 'a', 'b', 'c', 'x'},
	} {
		f.Add(seed, uint8(0))
	}
	f.Fuzz(func(t *testing.T, data []byte, split uint8) {
		if len(data) > 4096 {
			data = data[:4096]
		}
		rules := []Rule{
			{ID: 1, Expr: `x{1,3}`, Priority: 2},
			{ID: 2, Expr: `a|bc`, Priority: 1},
		}
		mode := FindAllNonOverlapping
		if split&1 != 0 {
			mode = FindAny
		}
		options := Options{
			MatchMode: mode,
			Limits:    Limits{MaxShardNFAStates: 8},
		}
		baselineOptions := options
		baselineOptions.disableExecutionShards = true
		baseline, err := CompileSet(rules, baselineOptions)
		if err != nil {
			t.Fatal(err)
		}
		sharded, err := CompileSet(rules, options)
		if err != nil {
			t.Fatal(err)
		}
		if len(sharded.executionSources) != 1 || sharded.orderedFallback == nil {
			t.Fatalf("mixed finite fuzz fixture lost execution split: sources=%d fallback=%t plan=%+v",
				len(sharded.executionSources), sharded.orderedFallback != nil,
				sharded.executionPlan)
		}
		width := int(split%8) + 1
		chunks := make([][]byte, 0, (len(data)+width-1)/width)
		for offset := 0; offset < len(data); offset += width {
			end := offset + width
			if end > len(data) {
				end = len(data)
			}
			chunks = append(chunks, data[offset:end])
		}
		if len(chunks) == 0 {
			chunks = [][]byte{{}}
		}
		want := collectPlanScan(t, baseline, chunks)
		got := collectPlanScan(t, sharded, chunks)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("mixed finite fuzz scan mismatch:\n got=%v\nwant=%v",
				got, want)
		}
		wantVectored := collectPlanVectored(t, baseline, chunks)
		gotVectored := collectPlanVectored(t, sharded, chunks)
		if !reflect.DeepEqual(gotVectored, wantVectored) {
			t.Fatalf("mixed finite fuzz vectored mismatch:\n got=%v\nwant=%v",
				gotVectored, wantVectored)
		}
	})
}

func TestExecutionCandidateIndexSkipsImpossibleLiteralShards(t *testing.T) {
	tests := []struct {
		name    string
		mode    InputMode
		rules   []Rule
		chunks  [][]byte
		options Limits
	}{
		{
			name: "byte partial literal",
			rules: []Rule{
				{ID: 1, Expr: `abc`},
				{ID: 2, Expr: `xyz`},
			},
			chunks:  [][]byte{[]byte("zz"), []byte("a"), []byte("b"), []byte("c")},
			options: Limits{MaxShardNFAStates: 3},
		},
		{
			name: "utf8 partial rune",
			mode: UTF8Mode,
			rules: []Rule{
				{ID: 3, Expr: `é`},
				{ID: 4, Expr: `界`},
			},
			chunks:  [][]byte{[]byte{0xc3}, []byte{0xa9}, []byte{0xe7}, []byte{0x95, 0x8c}},
			options: Limits{MaxShardNFAStates: 1},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			options := Options{
				InputMode: tc.mode,
				MatchMode: FindAllOverlapping,
				Limits:    tc.options,
			}
			baselineOptions := options
			baselineOptions.disableExecutionShards = true
			baseline, err := CompileSet(tc.rules, baselineOptions)
			if err != nil {
				t.Fatal(err)
			}
			sharded, err := CompileSet(tc.rules, options)
			if err != nil {
				t.Fatal(err)
			}
			if len(sharded.executionSources) != 2 {
				t.Fatalf("expected one shard per literal, got %d", len(sharded.executionSources))
			}
			want := collectPlanScan(t, baseline, tc.chunks)
			scanner := sharded.NewScanner()
			if scanner == nil {
				t.Fatal("NewScanner returned nil")
			}
			var got []Match
			for _, chunk := range tc.chunks {
				if err := scanner.ScanBytes(chunk, false, func(match Match) bool {
					got = append(got, match)
					return true
				}); err != nil {
					t.Fatalf("non-final scan: %v", err)
				}
			}
			if err := scanner.ScanBytes(nil, true, func(match Match) bool {
				got = append(got, match)
				return true
			}); err != nil {
				t.Fatalf("final scan: %v", err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("candidate-index results differ:\n got=%v\nwant=%v", got, want)
			}
			stats := scanner.Stats()
			if stats.ExecutionShardSkips == 0 ||
				stats.ExecutionShardDispatches == 0 {
				t.Fatalf("candidate index did not split dispatches/skips: %+v", stats)
			}
		})
	}
}

func TestExecutionCandidateIndexCaselessLiteralShards(t *testing.T) {
	options := Options{
		MatchMode: FindAllOverlapping,
		Limits:    Limits{MaxShardNFAStates: 3},
	}
	baselineOptions := options
	baselineOptions.disableExecutionShards = true
	rules := []Rule{
		{ID: 1, Expr: `(?i:abc)`},
		{ID: 2, Expr: `xyz`},
	}
	baseline, err := CompileSet(rules, baselineOptions)
	if err != nil {
		t.Fatal(err)
	}
	sharded, err := CompileSet(rules, options)
	if err != nil {
		t.Fatal(err)
	}
	if len(sharded.executionSources) != 2 {
		t.Fatalf("expected two literal shards, got %d", len(sharded.executionSources))
	}

	data := []byte("qqqQQQ")
	want := collectPlanScan(t, baseline, [][]byte{data})
	scanner := sharded.NewScanner()
	var got []Match
	if err := scanner.ScanBytes(data, true, func(match Match) bool {
		got = append(got, match)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("caseless candidate results differ: got=%v want=%v", got, want)
	}
	stats := scanner.Stats()
	if stats.ExecutionShardSkips != uint64(len(sharded.executionSources)) {
		t.Fatalf("caseless candidate skips=%d, want=%d: %+v",
			stats.ExecutionShardSkips, len(sharded.executionSources), stats)
	}
	if stats.ExecutionShardDispatches != 0 {
		t.Fatalf("caseless impossible shards dispatched: %+v", stats)
	}

	positive := []byte("qABC")
	want = collectPlanScan(t, baseline, [][]byte{positive})
	scanner = sharded.NewScanner()
	got = nil
	if err := scanner.ScanBytes(positive, true, func(match Match) bool {
		got = append(got, match)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("caseless positive candidate results differ: got=%v want=%v", got, want)
	}
	if stats := scanner.Stats(); stats.ExecutionShardDispatches == 0 ||
		stats.ExecutionShardSkips == 0 {
		t.Fatalf("caseless candidate did not mix dispatch and skip: %+v", stats)
	}
}

func TestExecutionMixedOverlapShards(t *testing.T) {
	options := Options{
		InputMode: ByteMode,
		MatchMode: FindAllOverlapping,
		Limits:    Limits{MaxShardNFAStates: 4},
	}
	baselineOptions := options
	baselineOptions.disableExecutionShards = true
	rules := []Rule{
		{ID: 1, Expr: `a.`},
		{ID: 2, Expr: `(*UTF8)é`},
	}
	baseline, err := CompileSet(rules, baselineOptions)
	if err != nil {
		t.Fatal(err)
	}
	sharded, err := CompileSet(rules, options)
	if err != nil {
		t.Fatal(err)
	}
	if len(sharded.executionSources) != 2 {
		t.Fatalf("expected mixed overlap shards, got %d", len(sharded.executionSources))
	}
	data := []byte("aé")
	want := collectPlanScan(t, baseline, [][]byte{data})
	got := collectPlanScan(t, sharded, [][]byte{data})
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("mixed overlap results differ: got=%v want=%v", got, want)
	}
	if stats := sharded.NewScanner().Stats(); stats.ExecutionShardCount != 2 {
		t.Fatalf("mixed overlap scanner shard count=%d", stats.ExecutionShardCount)
	}
	if err := sharded.NewScanner().ScanBytes([]byte{0xff}, true, nil); err == nil {
		t.Fatal("mixed overlap shard path accepted invalid UTF-8")
	}
}

func TestExecutionMixedEndpointShardsNonOverlap(t *testing.T) {
	rules := []Rule{
		{ID: 1, Expr: `a.`},
		{ID: 2, Expr: `(*UTF8)é`},
	}
	data := [][]byte{[]byte("xa"), []byte("éaé")}
	for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
		t.Run(fmt.Sprint(mode), func(t *testing.T) {
			options := Options{
				InputMode: ByteMode,
				MatchMode: mode,
				Limits:    Limits{MaxShardNFAStates: 4},
			}
			baselineOptions := options
			baselineOptions.disableExecutionShards = true
			baseline, err := CompileSet(rules, baselineOptions)
			if err != nil {
				t.Fatal(err)
			}
			sharded, err := CompileSet(rules, options)
			if err != nil {
				t.Fatal(err)
			}
			if len(sharded.executionSources) != 2 || sharded.orderedFallback != nil {
				t.Fatalf("expected mixed endpoint shards without fallback, sources=%d fallback=%t",
					len(sharded.executionSources), sharded.orderedFallback != nil)
			}
			want := collectPlanScan(t, baseline, data)
			got := collectPlanScan(t, sharded, data)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("mixed endpoint results differ:\n got=%v\nwant=%v", got, want)
			}
			wantVectored := collectPlanVectored(t, baseline, data)
			gotVectored := collectPlanVectored(t, sharded, data)
			if !reflect.DeepEqual(gotVectored, wantVectored) {
				t.Fatalf("mixed endpoint vectored results differ:\n got=%v\nwant=%v",
					gotVectored, wantVectored)
			}
			reader := func(program *Program) []Match {
				t.Helper()
				var matches []Match
				err := program.NewScanner().ScanReader(bytes.NewReader(bytes.Join(data, nil)),
					func(match Match) bool {
						matches = append(matches, match)
						return true
					})
				if err != nil {
					t.Fatal(err)
				}
				return matches
			}
			if gotReader, wantReader := reader(sharded), reader(baseline); !reflect.DeepEqual(gotReader, wantReader) {
				t.Fatalf("mixed endpoint reader results differ:\n got=%v\nwant=%v",
					gotReader, wantReader)
			}
			if err := sharded.NewScanner().ScanBytes([]byte{0xff}, true, nil); err == nil {
				t.Fatal("mixed non-overlap shard path accepted invalid UTF-8")
			}
		})
	}
}

func FuzzExecutionMixedEndpointDifferential(f *testing.F) {
	for _, seed := range [][]byte{
		[]byte("xaéaé"),
		[]byte("a"),
		[]byte{0xc3, 0xa9},
		[]byte{0xff, 'a'},
		[]byte{},
	} {
		f.Add(seed)
	}
	rules := []Rule{
		{ID: 1, Expr: `a.`},
		{ID: 2, Expr: `(*UTF8)é`},
	}
	type programPair struct {
		mode     MatchMode
		baseline *Program
		sharded  *Program
	}
	pairs := make([]programPair, 0, 2)
	for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
		options := Options{
			InputMode: ByteMode,
			MatchMode: mode,
			Limits:    Limits{MaxShardNFAStates: 4},
		}
		baselineOptions := options
		baselineOptions.disableExecutionShards = true
		baseline, err := CompileSet(rules, baselineOptions)
		if err != nil {
			f.Fatal(err)
		}
		sharded, err := CompileSet(rules, options)
		if err != nil {
			f.Fatal(err)
		}
		pairs = append(pairs, programPair{
			mode: mode, baseline: baseline, sharded: sharded,
		})
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, pair := range pairs {
			want, wantErr := scanMixedEndpointFuzz(pair.baseline, data)
			got, gotErr := scanMixedEndpointFuzz(pair.sharded, data)
			if (wantErr == nil) != (gotErr == nil) {
				t.Fatalf("mode=%d error mismatch: baseline=%v sharded=%v data=%x",
					pair.mode, wantErr, gotErr, data)
			}
			if wantErr == nil && !reflect.DeepEqual(got, want) {
				t.Fatalf("mode=%d match mismatch: baseline=%v sharded=%v data=%x",
					pair.mode, want, got, data)
			}
		}
	})
}

func scanMixedEndpointFuzz(program *Program, data []byte) ([]Match, error) {
	scanner := program.NewScanner()
	if scanner == nil {
		return nil, ErrInvalidScanner
	}
	var matches []Match
	emit := func(match Match) bool {
		matches = append(matches, match)
		return true
	}
	split := len(data) / 2
	if err := scanner.ScanBytes(data[:split], false, emit); err != nil {
		return nil, err
	}
	if err := scanner.ScanBytes(data[split:], false, emit); err != nil {
		return nil, err
	}
	if err := scanner.ScanBytes(nil, true, emit); err != nil {
		return nil, err
	}
	return matches, nil
}

func TestExecutionCandidateIndexPreservesUTF8Validation(t *testing.T) {
	options := Options{
		InputMode: UTF8Mode,
		MatchMode: FindAllOverlapping,
		Limits:    Limits{MaxShardNFAStates: 1},
	}
	sharded, err := CompileSet([]Rule{
		{ID: 1, Expr: `é`},
		{ID: 2, Expr: `界`},
	}, options)
	if err != nil {
		t.Fatal(err)
	}
	if err := sharded.NewScanner().ScanBytes([]byte{0xff}, true, nil); err == nil {
		t.Fatal("candidate-index skip accepted invalid UTF-8")
	}
}

func TestExecutionCandidateIndexNonOverlapNoMatch(t *testing.T) {
	for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
		t.Run(fmt.Sprint(mode), func(t *testing.T) {
			options := Options{
				MatchMode: mode,
				Limits:    Limits{MaxShardNFAStates: 3},
			}
			p, err := CompileSet([]Rule{
				{ID: 1, Expr: `abc`},
				{ID: 2, Expr: `xyz`},
			}, options)
			if err != nil {
				t.Fatal(err)
			}
			scanner := p.NewScanner()
			var got []Match
			if err := scanner.ScanBytes([]byte("qwertqwert"), true, func(match Match) bool {
				got = append(got, match)
				return true
			}); err != nil {
				t.Fatal(err)
			}
			if len(got) != 0 {
				t.Fatalf("no-match candidate index emitted %v", got)
			}
			stats := scanner.Stats()
			if stats.ExecutionShardSkips != uint64(len(p.executionSources)) {
				t.Fatalf("no-match shard skips = %d, want %d: %+v",
					stats.ExecutionShardSkips, len(p.executionSources), stats)
			}
			if stats.ExecutionShardDispatches != 0 {
				t.Fatalf("no-match dispatched shards: %+v", stats)
			}
		})
	}
}

func TestExecutionCandidateIndexByteNFA(t *testing.T) {
	tests := []struct {
		name   string
		mode   InputMode
		rules  []Rule
		chunks [][]byte
	}{
		{
			name: "continuation",
			rules: []Rule{
				{ID: 1, Expr: `a.b`},
				{ID: 2, Expr: `x.y`},
			},
			chunks: [][]byte{[]byte("zz"), []byte("a"), []byte("q"), []byte("b")},
		},
		{
			name: "previous byte for boundary",
			rules: []Rule{
				{ID: 3, Expr: `\ba`},
				{ID: 4, Expr: `y`},
			},
			chunks: [][]byte{[]byte("x"), []byte("a")},
		},
		{
			name: "utf8 start bytes",
			mode: UTF8Mode,
			rules: []Rule{
				{ID: 5, Expr: `é.`},
				{ID: 6, Expr: `界.`},
			},
			chunks: [][]byte{[]byte("x"), []byte{0xc3}, []byte{0xa9}, []byte("q")},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			options := Options{
				InputMode: tc.mode,
				MatchMode: FindAllOverlapping,
				Limits:    Limits{MaxShardNFAStates: 3},
			}
			baselineOptions := options
			baselineOptions.disableExecutionShards = true
			baseline, err := CompileSet(tc.rules, baselineOptions)
			if err != nil {
				t.Fatal(err)
			}
			sharded, err := CompileSet(tc.rules, options)
			if err != nil {
				t.Fatal(err)
			}
			if len(sharded.executionSources) != 2 {
				t.Fatalf("expected two byte-NFA shards, got %d", len(sharded.executionSources))
			}
			scanner := sharded.NewScanner()
			if scanner == nil {
				t.Fatal("NewScanner returned nil")
			}
			for index, shard := range scanner.execution.shards {
				if !shard.indexed {
					t.Fatalf("shard %d was not indexed", index)
				}
			}
			want := collectPlanScan(t, baseline, tc.chunks)
			var got []Match
			for _, chunk := range tc.chunks {
				if err := scanner.ScanBytes(chunk, false, func(match Match) bool {
					got = append(got, match)
					return true
				}); err != nil {
					t.Fatalf("non-final scan: %v", err)
				}
			}
			if err := scanner.ScanBytes(nil, true, func(match Match) bool {
				got = append(got, match)
				return true
			}); err != nil {
				t.Fatalf("final scan: %v", err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("byte-NFA candidate results differ:\n got=%v\nwant=%v", got, want)
			}
			stats := scanner.Stats()
			if stats.ExecutionShardSkips == 0 {
				t.Fatalf("byte-NFA candidate index did not skip: %+v", stats)
			}
			if tc.name != "previous byte for boundary" &&
				stats.ExecutionShardDispatches == 0 {
				t.Fatalf("byte-NFA continuation was never dispatched: %+v", stats)
			}
		})
	}
}

func TestExecutionCandidateIndexUTF8NFAValidation(t *testing.T) {
	p, err := CompileSet([]Rule{
		{ID: 1, Expr: `é.`},
		{ID: 2, Expr: `界.`},
	}, Options{
		InputMode: InputMode(UTF8Mode),
		MatchMode: FindAllOverlapping,
		Limits:    Limits{MaxShardNFAStates: 3},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.NewScanner().ScanBytes([]byte{0xff}, true, nil); err == nil {
		t.Fatal("UTF-8 NFA candidate skip accepted invalid input")
	}
}

func TestExecutionCandidateIndexCaptureScanner(t *testing.T) {
	rules := []Rule{
		{ID: 1, Expr: `abc`},
		{ID: 2, Expr: `xyz`},
	}
	options := Options{
		MatchMode: FindAllOverlapping,
		Limits:    Limits{MaxShardNFAStates: 3},
	}
	baselineOptions := options
	baselineOptions.disableExecutionShards = true
	baseline, err := CompileSet(rules, baselineOptions)
	if err != nil {
		t.Fatal(err)
	}
	sharded, err := CompileSet(rules, options)
	if err != nil {
		t.Fatal(err)
	}
	var want, got []CaptureMatch
	if err := baseline.ScanCaptures([]byte("zzabc"), func(match CaptureMatch) bool {
		want = append(want, match)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if err := sharded.ScanCaptures([]byte("zzabc"), func(match CaptureMatch) bool {
		got = append(got, match)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("candidate-index capture results differ:\n got=%v\nwant=%v", got, want)
	}
}

func FuzzExecutionShardOverlapLifecycle(f *testing.F) {
	f.Add("a", []byte("aaba"))
	f.Add("(ab|a)+", []byte("ababa"))
	f.Add("[", []byte{0xff, 0x00})
	f.Fuzz(func(t *testing.T, expression string, data []byte) {
		if len(expression) > 128 {
			expression = expression[:128]
		}
		if len(data) > 512 {
			data = data[:512]
		}
		defer func() {
			if recovered := recover(); recovered != nil {
				t.Fatalf("shard runtime panicked for %q: %v", expression, recovered)
			}
		}()
		p, err := CompileSet([]Rule{
			{ID: 1, Expr: expression},
			{ID: 2, Expr: `a`},
		}, Options{MatchMode: FindAllOverlapping})
		if err != nil {
			return
		}
		s := p.NewScanner()
		if s == nil {
			t.Fatal("NewScanner returned nil")
		}
		mid := len(data) / 2
		if err := s.ScanBytes(data[:mid], false, nil); err != nil {
			return
		}
		if err := s.ScanBytes(data[mid:], true, nil); err != nil {
			return
		}
		s.Reset()
		if err := s.ScanVectored([][]byte{nil, data, nil}, nil); err != nil {
			return
		}
	})
}
