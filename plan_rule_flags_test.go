package acregexp

import (
	"bytes"
	"errors"
	"reflect"
	"strconv"
	"testing"
	"testing/iotest"
)

func TestPlanRuleFlagsUseExactLegacySemantics(t *testing.T) {
	tests := []struct {
		name          string
		rules         []Rule
		options       Options
		input         []byte
		want          []Match
		wantOptimized bool
	}{
		{
			name:          "caseless",
			rules:         []Rule{{ID: 1, Expr: "abc", Flags: FlagCaseless}},
			input:         []byte("xABc"),
			want:          []Match{{RuleID: 1, Start: 1, End: 4}},
			wantOptimized: true,
		},
		{
			name:          "dotall",
			rules:         []Rule{{ID: 1, Expr: "a.b", Flags: FlagDotAll}},
			input:         []byte("a\nb"),
			want:          []Match{{RuleID: 1, Start: 0, End: 3}},
			wantOptimized: true,
		},
		{
			name:          "multiline",
			rules:         []Rule{{ID: 1, Expr: "^foo$", Flags: FlagMultiline}},
			input:         []byte("x\nfoo\ny"),
			want:          []Match{{RuleID: 1, Start: 2, End: 5}},
			wantOptimized: true,
		},
		{
			name:  "literal",
			rules: []Rule{{ID: 1, Expr: `a.b`, Flags: FlagLiteral}},
			input: []byte("x a.b aab"),
			want:  []Match{{RuleID: 1, Start: 2, End: 5}},
		},
		{
			name: "single-and-quiet",
			rules: []Rule{
				{ID: 1, Expr: "a", Flags: FlagSingleMatch | FlagQuiet},
				{ID: 2, Expr: "b"},
			},
			input: []byte("aaab"),
			want:  []Match{{RuleID: 2, Start: 3, End: 4}},
		},
		{
			name:          "utf8-ucp",
			options:       Options{InputMode: UTF8Mode},
			rules:         []Rule{{ID: 1, Expr: `\w+`, Flags: FlagUCP}},
			input:         []byte("é_中"),
			want:          []Match{{RuleID: 1, Start: 0, End: 6}},
			wantOptimized: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			program, err := CompileSet(tc.rules, tc.options)
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantOptimized &&
				program.ordered == nil && len(program.executionSources) == 0 {
				t.Fatal("native flagged plan did not select an optimized execution path")
			}
			if !tc.wantOptimized &&
				(program.ordered != nil || len(program.executionSources) != 0) {
				t.Fatalf("output-policy flagged plan unexpectedly selected optimized execution: ordered=%v execution=%v",
					program.ordered != nil, len(program.executionSources) != 0)
			}
			var got []Match
			if err := program.NewScanner().ScanBytes(tc.input, true, func(match Match) bool {
				got = append(got, match)
				return true
			}); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("matches=%v want=%v", got, tc.want)
			}
		})
	}
}

func TestPlanRuleCombinationUsesLegacyDatabase(t *testing.T) {
	program, err := CompileSet([]Rule{
		{ID: 1, Expr: "foo"},
		{ID: 2, Expr: "bar"},
		{ID: 3, Expr: "1&!2", Flags: FlagCombination},
	}, Options{MatchMode: FindAllOverlapping})
	if err != nil {
		t.Fatal(err)
	}
	var got []Match
	if err := program.NewScanner().ScanBytes([]byte("foo bar"), true, func(match Match) bool {
		got = append(got, match)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	want := []Match{
		{RuleID: 1, Start: 0, End: 3},
		{RuleID: 3, Start: 0, End: 3},
		{RuleID: 2, Start: 4, End: 7},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("combination matches=%v want=%v", got, want)
	}
	if gotAnalysis := program.Explain()[2]; gotAnalysis.ExecutionGroup != ComplexNFAGroup ||
		gotAnalysis.MaxLen != MaxInf {
		t.Fatalf("combination analysis=%+v", gotAnalysis)
	}
}

func TestPlanNativeRuleFlagsMatchLegacyBaseline(t *testing.T) {
	tests := []struct {
		name   string
		mode   InputMode
		flags  Flags
		expr   string
		chunks [][]byte
	}{
		{
			name:   "caseless",
			mode:   ByteMode,
			flags:  FlagCaseless,
			expr:   "a+b",
			chunks: [][]byte{[]byte("xA"), []byte("Ab")},
		},
		{
			name:   "dotall",
			mode:   ByteMode,
			flags:  FlagDotAll,
			expr:   "a.b",
			chunks: [][]byte{[]byte("a\n"), []byte("b")},
		},
		{
			name:   "multiline",
			mode:   ByteMode,
			flags:  FlagMultiline,
			expr:   "^foo$",
			chunks: [][]byte{[]byte("x\nfo"), []byte("o\ny")},
		},
		{
			name:   "utf8-ucp",
			mode:   UTF8Mode,
			flags:  FlagUCP,
			expr:   `\w+`,
			chunks: [][]byte{[]byte("é_"), []byte("中")},
		},
		{
			name:   "literal",
			mode:   ByteMode,
			flags:  FlagLiteral,
			expr:   "a.b",
			chunks: [][]byte{[]byte("x a"), []byte(".b")},
		},
		{
			name:   "caseless-dotall-multiline",
			mode:   ByteMode,
			flags:  FlagCaseless | FlagDotAll | FlagMultiline,
			expr:   "^a.b$",
			chunks: [][]byte{[]byte("x\nA\n"), []byte("B\ny")},
		},
		{
			name:   "utf8-ucp-caseless",
			mode:   UTF8Mode,
			flags:  FlagUCP | FlagCaseless,
			expr:   `\w+`,
			chunks: [][]byte{[]byte("É_"), []byte("中")},
		},
		{
			name:   "literal-caseless",
			mode:   ByteMode,
			flags:  FlagLiteral | FlagCaseless,
			expr:   "a.B",
			chunks: [][]byte{[]byte("xA"), []byte(".b")},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rules := []Rule{{ID: 1, Expr: tc.expr, Flags: tc.flags}}
			for _, matchMode := range []MatchMode{
				FindAny,
				FindAllNonOverlapping,
				FindAllOverlapping,
			} {
				t.Run(matchModeName(matchMode), func(t *testing.T) {
					options := Options{
						InputMode: tc.mode,
						MatchMode: matchMode,
						EnableDFA: true,
					}
					native, err := CompileSet(rules, options)
					if err != nil {
						t.Fatal(err)
					}
					baselineOptions := options
					baselineOptions.disableExecutionShards = true
					baselineOptions.disableOrderedExecution = true
					baseline, err := CompileSet(rules, baselineOptions)
					if err != nil {
						t.Fatal(err)
					}
					got := collectPlanScan(t, native, tc.chunks)
					want := collectPlanScan(t, baseline, tc.chunks)
					if !reflect.DeepEqual(got, want) {
						t.Fatalf("chunked matches=%v want=%v", got, want)
					}
					gotVectored := collectPlanVectored(t, native, tc.chunks)
					wantVectored := collectPlanVectored(t, baseline, tc.chunks)
					if !reflect.DeepEqual(gotVectored, wantVectored) {
						t.Fatalf("vectored matches=%v want=%v", gotVectored, wantVectored)
					}
					data := bytes.Join(tc.chunks, nil)
					gotReader, err := scanPlanMatrixReader(native, data)
					if err != nil {
						t.Fatalf("native reader scan: %v", err)
					}
					wantReader, err := scanPlanMatrixReader(baseline, data)
					if err != nil {
						t.Fatalf("baseline reader scan: %v", err)
					}
					if !reflect.DeepEqual(gotReader, wantReader) {
						t.Fatalf("reader matches=%v want=%v", gotReader, wantReader)
					}
					gotReset := collectPlanResetLifecycle(t, native, data, tc.chunks)
					wantReset := collectPlanResetLifecycle(t, baseline, data, tc.chunks)
					if !reflect.DeepEqual(gotReset, wantReset) {
						t.Fatalf("Reset matches=%v want=%v", gotReset, wantReset)
					}
				})
			}
		})
	}
}

func TestPlanNativeRuleFlagCombinationMatrix(t *testing.T) {
	type testCase struct {
		name  string
		mode  InputMode
		flags Flags
		expr  string
		data  []byte
	}

	var tests []testCase
	for mask := 0; mask < 8; mask++ {
		flags := Flags(0)
		if mask&1 != 0 {
			flags |= FlagCaseless
		}
		if mask&2 != 0 {
			flags |= FlagDotAll
		}
		if mask&4 != 0 {
			flags |= FlagMultiline
		}
		core := "Axb"
		if flags&FlagCaseless != 0 {
			core = "axb"
		}
		if flags&FlagDotAll != 0 {
			core = string([]byte{core[0], '\n', core[2]})
		}
		data := core
		if flags&FlagMultiline != 0 {
			data = "x\n" + core + "\ny"
		}
		tests = append(tests, testCase{
			name:  "byte-regexp-" + strconv.Itoa(mask),
			mode:  ByteMode,
			flags: flags,
			expr:  `^A.B$`,
			data:  []byte(data),
		})
	}
	for mask := 0; mask < 16; mask++ {
		flags := FlagUTF8
		if mask&1 != 0 {
			flags |= FlagUCP
		}
		if mask&2 != 0 {
			flags |= FlagCaseless
		}
		if mask&4 != 0 {
			flags |= FlagDotAll
		}
		if mask&8 != 0 {
			flags |= FlagMultiline
		}
		core := "ΩxX"
		if flags&FlagUCP != 0 {
			core = "ΩéX"
		}
		if flags&FlagCaseless != 0 {
			core = "ω" + core[len("Ω"):]
		}
		if flags&FlagDotAll != 0 {
			core = core[:len(core)-1] + "\n"
		}
		data := core
		if flags&FlagMultiline != 0 {
			data = "q\n" + core + "\nz"
		}
		tests = append(tests, testCase{
			name:  "utf8-regexp-" + strconv.Itoa(mask),
			mode:  UTF8Mode,
			flags: flags,
			expr:  `^Ω\w.$`,
			data:  []byte(data),
		})
	}
	for mask := 0; mask < 16; mask++ {
		flags := FlagLiteral
		if mask&1 != 0 {
			flags |= FlagCaseless
		}
		if mask&2 != 0 {
			flags |= FlagDotAll
		}
		if mask&4 != 0 {
			flags |= FlagMultiline
		}
		if mask&8 != 0 {
			flags |= FlagUTF8 | FlagUCP
		}
		value := "A.B"
		if flags&FlagCaseless != 0 {
			value = "a.b"
		}
		tests = append(tests, testCase{
			name: "literal-" + strconv.Itoa(mask),
			mode: func() InputMode {
				if flags&FlagUTF8 != 0 {
					return UTF8Mode
				}
				return ByteMode
			}(),
			flags: flags,
			expr:  "A.B",
			data:  []byte("x" + value + "y"),
		})
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rules := []Rule{{ID: 1, Expr: tc.expr, Flags: tc.flags}}
			for _, matchMode := range []MatchMode{
				FindAny,
				FindAllNonOverlapping,
				FindAllOverlapping,
			} {
				t.Run(matchModeName(matchMode), func(t *testing.T) {
					options := Options{
						InputMode: tc.mode,
						MatchMode: matchMode,
						EnableDFA: true,
					}
					native, err := CompileSet(rules, options)
					if err != nil {
						t.Fatal(err)
					}
					baselineOptions := options
					baselineOptions.disableExecutionShards = true
					baselineOptions.disableOrderedExecution = true
					baseline, err := CompileSet(rules, baselineOptions)
					if err != nil {
						t.Fatal(err)
					}
					split := len(tc.data) / 2
					chunks := [][]byte{tc.data[:split], tc.data[split:]}
					if got, want := collectPlanScan(t, native, chunks), collectPlanScan(t, baseline, chunks); !reflect.DeepEqual(got, want) {
						t.Fatalf("chunked matches=%v want=%v", got, want)
					}
					if got, want := collectPlanVectored(t, native, chunks), collectPlanVectored(t, baseline, chunks); !reflect.DeepEqual(got, want) {
						t.Fatalf("vectored matches=%v want=%v", got, want)
					}
					gotReader, err := scanPlanMatrixReader(native, tc.data)
					if err != nil {
						t.Fatalf("native reader scan: %v", err)
					}
					wantReader, err := scanPlanMatrixReader(baseline, tc.data)
					if err != nil {
						t.Fatalf("baseline reader scan: %v", err)
					}
					if !reflect.DeepEqual(gotReader, wantReader) {
						t.Fatalf("reader matches=%v want=%v", gotReader, wantReader)
					}
					gotReset := collectPlanResetLifecycle(t, native, tc.data, chunks)
					wantReset := collectPlanResetLifecycle(t, baseline, tc.data, chunks)
					if !reflect.DeepEqual(gotReset, wantReset) {
						t.Fatalf("Reset matches=%v want=%v", gotReset, wantReset)
					}
				})
			}
		})
	}
}

func TestPlanOutputRuleFlagsFallbackMatrix(t *testing.T) {
	tests := []struct {
		name  string
		rules []Rule
		data  []byte
		mode  InputMode
	}{
		{
			name: "single-match",
			rules: []Rule{
				{ID: 1, Expr: "a", Flags: FlagSingleMatch},
				{ID: 2, Expr: "b"},
			},
			data: []byte("aaab"),
		},
		{
			name: "quiet-and-single-match",
			rules: []Rule{
				{ID: 1, Expr: "a", Flags: FlagSingleMatch | FlagQuiet},
				{ID: 2, Expr: "b"},
			},
			data: []byte("aaab"),
		},
		{
			name:  "som-leftmost",
			rules: []Rule{{ID: 1, Expr: "a.*b", Flags: FlagSOMLeftmost}},
			data:  []byte("a1a2b"),
		},
		{
			name:  "prefilter",
			rules: []Rule{{ID: 1, Expr: `foo.*bar`, Flags: FlagPrefilter}},
			data:  []byte("xfoo123barfoo456barz"),
		},
		{
			name: "mixed-output-policy",
			rules: []Rule{
				{ID: 1, Expr: `a.*b`, Flags: FlagSOMLeftmost | FlagSingleMatch},
				{ID: 2, Expr: "bar", Flags: FlagQuiet},
				{ID: 3, Expr: "é", Flags: FlagSingleMatch},
			},
			data: []byte("a1a2b bar éé"),
			mode: UTF8Mode,
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			for _, matchMode := range []MatchMode{
				FindAny,
				FindAllNonOverlapping,
				FindAllOverlapping,
			} {
				t.Run(matchModeName(matchMode), func(t *testing.T) {
					options := Options{
						InputMode: tc.mode,
						MatchMode: matchMode,
						EnableDFA: true,
					}
					program, err := CompileSet(tc.rules, options)
					if err != nil {
						t.Fatal(err)
					}
					if program.ordered != nil || len(program.executionSources) != 0 {
						t.Fatalf("output-policy flags selected optimized execution: ordered=%v shards=%d",
							program.ordered != nil, len(program.executionSources))
					}
					baselineOptions := options
					baselineOptions.disableExecutionShards = true
					baselineOptions.disableOrderedExecution = true
					baseline, err := CompileSet(tc.rules, baselineOptions)
					if err != nil {
						t.Fatal(err)
					}
					split := len(tc.data) / 2
					chunks := [][]byte{tc.data[:split], tc.data[split:]}
					if got, want := collectPlanScan(t, program, chunks), collectPlanScan(t, baseline, chunks); !reflect.DeepEqual(got, want) {
						t.Fatalf("chunked matches=%v want=%v", got, want)
					}
					if got, want := collectPlanVectored(t, program, chunks), collectPlanVectored(t, baseline, chunks); !reflect.DeepEqual(got, want) {
						t.Fatalf("vectored matches=%v want=%v", got, want)
					}
					gotReader, err := scanPlanMatrixReader(program, tc.data)
					if err != nil {
						t.Fatalf("program reader scan: %v", err)
					}
					wantReader, err := scanPlanMatrixReader(baseline, tc.data)
					if err != nil {
						t.Fatalf("baseline reader scan: %v", err)
					}
					if !reflect.DeepEqual(gotReader, wantReader) {
						t.Fatalf("reader matches=%v want=%v", gotReader, wantReader)
					}
					if got, want := collectPlanResetLifecycle(t, program, tc.data, chunks), collectPlanResetLifecycle(t, baseline, tc.data, chunks); !reflect.DeepEqual(got, want) {
						t.Fatalf("Reset matches=%v want=%v", got, want)
					}
				})
			}
		})
	}
}

func FuzzPlanOutputPolicyDifferential(f *testing.F) {
	f.Add(uint8(0), uint8(0), []byte("aaabfoo123bar"))
	f.Add(uint8(0x3f), uint8(1), []byte("a1a2b bar aa"))
	f.Add(uint8(0x9d), uint8(2), []byte("é_中aé中"))

	f.Fuzz(func(t *testing.T, flagMask, patternChoice uint8, raw []byte) {
		const maxInputBytes = 128
		if len(raw) > maxInputBytes {
			raw = raw[:maxInputBytes]
		}

		inputMode := ByteMode
		var data []byte
		var patterns []string
		if flagMask&0x80 != 0 {
			inputMode = UTF8Mode
			patterns = []string{`é+`, `\w+`, `中.*é`, `^é+$`}
			data = []byte("xé_中 a\n")
			for _, value := range raw {
				switch value % 5 {
				case 0:
					data = append(data, 'a')
				case 1:
					data = append(data, 'b')
				case 2:
					data = append(data, []byte("é")...)
				case 3:
					data = append(data, []byte("中")...)
				default:
					data = append(data, '\n')
				}
			}
		} else {
			patterns = []string{`a+`, `a.*b`, `foo.*bar`, `^a+$`}
			data = append([]byte("x"), raw...)
			for i, value := range data[1:] {
				switch value % 7 {
				case 0:
					data[i+1] = 'a'
				case 1:
					data[i+1] = 'b'
				case 2:
					data[i+1] = 'f'
				case 3:
					data[i+1] = 'o'
				case 4:
					data[i+1] = 'r'
				case 5:
					data[i+1] = '.'
				default:
					data[i+1] = '\n'
				}
			}
		}

		var outputFlags Flags
		if flagMask&0x01 != 0 {
			outputFlags |= FlagSingleMatch
		}
		if flagMask&0x02 != 0 {
			outputFlags |= FlagQuiet
		}
		if flagMask&0x04 != 0 {
			outputFlags |= FlagSOMLeftmost
		}
		if flagMask&0x08 != 0 {
			outputFlags |= FlagPrefilter
		}
		nativeFlags := Flags(0)
		if flagMask&0x10 != 0 {
			nativeFlags |= FlagCaseless
		}
		if flagMask&0x20 != 0 {
			nativeFlags |= FlagDotAll
		}
		if flagMask&0x40 != 0 {
			nativeFlags |= FlagMultiline
		}
		if inputMode == UTF8Mode {
			nativeFlags |= FlagUTF8
			if flagMask&0x40 != 0 {
				nativeFlags |= FlagUCP
			}
		}

		rules := []Rule{
			{ID: 1, Expr: patterns[int(patternChoice)%len(patterns)], Flags: outputFlags | nativeFlags},
			{ID: 2, Expr: "b+", Flags: FlagQuiet | nativeFlags&FlagCaseless},
			{ID: 3, Expr: "ab", Flags: FlagSingleMatch | nativeFlags&FlagCaseless},
		}
		if inputMode == UTF8Mode {
			rules[1].Expr = `中+`
			rules[2].Expr = `é`
			rules[1].Flags |= FlagUTF8
			rules[2].Flags |= FlagUTF8
		}

		matchModes := []MatchMode{
			FindAny,
			FindAllNonOverlapping,
			FindAllOverlapping,
		}
		options := Options{
			InputMode: inputMode,
			MatchMode: matchModes[int(flagMask)%len(matchModes)],
			EnableDFA: true,
		}
		native, err := CompileSet(rules, options)
		if err != nil {
			t.Fatalf("compile native: %v", err)
		}
		baselineOptions := options
		baselineOptions.disableExecutionShards = true
		baselineOptions.disableOrderedExecution = true
		baseline, err := CompileSet(rules, baselineOptions)
		if err != nil {
			t.Fatalf("compile baseline: %v", err)
		}

		chunks := splitPlanCompatibilityBytes(data)
		gotOneShot, err := scanPlanMatrixOneShot(native, data)
		if err != nil {
			t.Fatalf("native one-shot: %v", err)
		}
		wantOneShot, err := scanPlanMatrixOneShot(baseline, data)
		if err != nil {
			t.Fatalf("baseline one-shot: %v", err)
		}
		if !reflect.DeepEqual(gotOneShot, wantOneShot) {
			t.Fatalf("one-shot matches=%v want=%v", gotOneShot, wantOneShot)
		}

		gotChunks, err := scanPlanMatrixChunks(native, chunks)
		if err != nil {
			t.Fatalf("native chunks: %v", err)
		}
		wantChunks, err := scanPlanMatrixChunks(baseline, chunks)
		if err != nil {
			t.Fatalf("baseline chunks: %v", err)
		}
		if !reflect.DeepEqual(gotChunks, wantChunks) {
			t.Fatalf("chunked matches=%v want=%v", gotChunks, wantChunks)
		}

		gotVectored, err := scanPlanMatrixVectored(native, chunks)
		if err != nil {
			t.Fatalf("native vectored: %v", err)
		}
		wantVectored, err := scanPlanMatrixVectored(baseline, chunks)
		if err != nil {
			t.Fatalf("baseline vectored: %v", err)
		}
		if !reflect.DeepEqual(gotVectored, wantVectored) {
			t.Fatalf("vectored matches=%v want=%v", gotVectored, wantVectored)
		}

		gotReader, err := scanPlanMatrixReader(native, data)
		if err != nil {
			t.Fatalf("native reader: %v", err)
		}
		wantReader, err := scanPlanMatrixReader(baseline, data)
		if err != nil {
			t.Fatalf("baseline reader: %v", err)
		}
		if !reflect.DeepEqual(gotReader, wantReader) {
			t.Fatalf("reader matches=%v want=%v", gotReader, wantReader)
		}

		gotReset := collectPlanResetLifecycle(t, native, data, chunks)
		wantReset := collectPlanResetLifecycle(t, baseline, data, chunks)
		if !reflect.DeepEqual(gotReset, wantReset) {
			t.Fatalf("Reset matches=%v want=%v", gotReset, wantReset)
		}
	})
}

func collectPlanResetLifecycle(
	t *testing.T,
	program *Program,
	data []byte,
	chunks [][]byte,
) []Match {
	t.Helper()
	scanner := program.NewScanner()
	if scanner == nil {
		t.Fatal("NewScanner returned nil")
	}
	for _, chunk := range chunks {
		if err := scanner.ScanBytes(chunk, false, nil); err != nil {
			t.Fatalf("lifecycle non-final scan: %v", err)
		}
	}
	if err := scanner.ScanBytes(nil, true, nil); err != nil {
		t.Fatalf("lifecycle final scan: %v", err)
	}
	if err := scanner.ScanBytes(nil, true, nil); !errors.Is(err, ErrClosedStream) {
		t.Fatalf("lifecycle close error=%v", err)
	}
	scanner.Reset()
	var matches []Match
	if err := scanner.ScanBytes(data, true, func(match Match) bool {
		matches = append(matches, match)
		return true
	}); err != nil {
		t.Fatalf("lifecycle scan after Reset: %v", err)
	}
	return matches
}

func TestPlanNativeRuleFlagsRetainExecutionShards(t *testing.T) {
	rules := []Rule{
		{ID: 20, Expr: `a`, Flags: FlagCaseless, Priority: 20},
		{ID: 10, Expr: `ab`, Priority: 10},
		{ID: 30, Expr: `ba`, Priority: 30},
	}
	options := Options{
		MatchMode: FindAllNonOverlapping,
		Limits:    Limits{MaxShardNFAStates: 2},
	}
	baselineOptions := options
	baselineOptions.disableExecutionShards = true
	baselineOptions.disableOrderedExecution = true
	baseline, err := CompileSet(rules, baselineOptions)
	if err != nil {
		t.Fatal(err)
	}
	sharded, err := CompileSet(rules, options)
	if err != nil {
		t.Fatal(err)
	}
	if len(sharded.executionSources) < 2 {
		t.Fatalf("native flagged plan did not retain execution shards: %d", len(sharded.executionSources))
	}
	data := [][]byte{[]byte("A"), []byte("b"), []byte("aba")}
	if got, want := collectPlanScan(t, sharded, data), collectPlanScan(t, baseline, data); !reflect.DeepEqual(got, want) {
		t.Fatalf("native flagged shard results=%v want=%v", got, want)
	}
	if stats := sharded.NewScanner().Stats(); !stats.ExecutionSharded {
		t.Fatalf("native flagged scanner did not use execution shards: %+v", stats)
	}
}

type planCaptureSurface struct {
	oneShot  []CaptureMatch
	chunks   []CaptureMatch
	vectored []CaptureMatch
	reader   []CaptureMatch
	reset    []CaptureMatch
	closed   error
}

func collectPlanCaptureSurface(
	t *testing.T,
	program *Program,
	data []byte,
	chunks [][]byte,
) planCaptureSurface {
	t.Helper()
	surface := planCaptureSurface{
		oneShot: captureResults(t, program, data),
	}
	scanner := program.NewCaptureScanner()
	if scanner == nil {
		t.Fatal("NewCaptureScanner returned nil")
	}
	emit := func(dst *[]CaptureMatch) func(CaptureMatch) bool {
		return func(match CaptureMatch) bool {
			*dst = append(*dst, match)
			return true
		}
	}
	for _, chunk := range chunks {
		if err := scanner.ScanBytes(chunk, false, emit(&surface.chunks)); err != nil {
			t.Fatalf("capture chunk scan: %v", err)
		}
	}
	if err := scanner.ScanBytes(nil, true, emit(&surface.chunks)); err != nil {
		t.Fatalf("capture chunk finalization: %v", err)
	}
	surface.closed = scanner.ScanBytes(nil, true, nil)
	if !errors.Is(surface.closed, ErrClosedStream) {
		t.Fatalf("capture scanner close error=%v", surface.closed)
	}

	scanner.Reset()
	if stats := scanner.Stats(); stats.BufferedBytes != 0 ||
		stats.PeakBufferedBytes != 0 ||
		stats.TerminationReason != ScanTerminationNone {
		t.Fatalf("capture scanner Reset stats=%+v", stats)
	}
	if err := scanner.ScanReader(
		iotest.OneByteReader(bytes.NewReader(data)),
		emit(&surface.reader),
	); err != nil {
		t.Fatalf("capture reader scan: %v", err)
	}

	scanner.Reset()
	if err := scanner.ScanVectored(chunks, emit(&surface.vectored)); err != nil {
		t.Fatalf("capture vectored scan: %v", err)
	}

	scanner.Reset()
	if err := scanner.ScanBytes(data, true, emit(&surface.reset)); err != nil {
		t.Fatalf("capture scan after Reset: %v", err)
	}
	return surface
}

func assertPlanCaptureSurfaceEqual(t *testing.T, got, want planCaptureSurface) {
	t.Helper()
	for name, pair := range map[string]struct {
		actual, expected []CaptureMatch
	}{
		"one-shot": {actual: got.oneShot, expected: want.oneShot},
		"chunks":   {actual: got.chunks, expected: want.chunks},
		"vectored": {actual: got.vectored, expected: want.vectored},
		"reader":   {actual: got.reader, expected: want.reader},
		"reset":    {actual: got.reset, expected: want.reset},
	} {
		if !reflect.DeepEqual(pair.actual, pair.expected) {
			t.Fatalf("%s capture results=%v want=%v", name, pair.actual, pair.expected)
		}
	}
	if !errors.Is(got.closed, ErrClosedStream) || !errors.Is(want.closed, ErrClosedStream) {
		t.Fatalf("capture close errors got=%v want=%v", got.closed, want.closed)
	}
}

func TestPlanNativeRuleFlagsCaptureReaderAndLifecycle(t *testing.T) {
	tests := []struct {
		name           string
		mode           InputMode
		flags          Flags
		expr           string
		data           []byte
		chunks         [][]byte
		requireNative  bool
		wantMatchCount int
	}{
		{
			name:           "caseless",
			flags:          FlagCaseless,
			expr:           `(?P<word>a+b)`,
			data:           []byte("xAAb"),
			chunks:         [][]byte{[]byte("xA"), []byte("Ab")},
			requireNative:  true,
			wantMatchCount: 1,
		},
		{
			name:           "dotall",
			flags:          FlagDotAll,
			expr:           `(?P<word>a.b)`,
			data:           []byte("a\nb"),
			chunks:         [][]byte{[]byte("a"), []byte("\nb")},
			requireNative:  true,
			wantMatchCount: 1,
		},
		{
			name:           "multiline",
			flags:          FlagMultiline,
			expr:           `^(?P<word>foo)$`,
			data:           []byte("x\nfoo\ny"),
			chunks:         [][]byte{[]byte("x\nf"), []byte("oo\ny")},
			requireNative:  true,
			wantMatchCount: 1,
		},
		{
			name:           "caseless-dotall-multiline",
			flags:          FlagCaseless | FlagDotAll | FlagMultiline,
			expr:           `^(?P<word>a.b)$`,
			data:           []byte("x\nA\nB\ny"),
			chunks:         [][]byte{[]byte("x\nA"), []byte("\nB\ny")},
			requireNative:  true,
			wantMatchCount: 1,
		},
		{
			name:           "utf8-ucp-caseless",
			mode:           UTF8Mode,
			flags:          FlagUCP | FlagCaseless,
			expr:           `(?P<word>\w+)`,
			data:           []byte("xÉ_中!"),
			chunks:         [][]byte{[]byte("x\xc3"), []byte("\x89_中!")},
			requireNative:  true,
			wantMatchCount: 1,
		},
		{
			name:           "literal-caseless",
			flags:          FlagLiteral | FlagCaseless,
			expr:           "a.B",
			data:           []byte("xA.b aab"),
			chunks:         [][]byte{[]byte("xA."), []byte("b aab")},
			wantMatchCount: 1,
		},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			options := Options{
				InputMode: tc.mode,
				MatchMode: FindAllNonOverlapping,
				EnableDFA: true,
			}
			native, err := CompileSet([]Rule{{
				ID:    1,
				Expr:  tc.expr,
				Flags: tc.flags,
			}}, options)
			if err != nil {
				t.Fatal(err)
			}
			if tc.requireNative &&
				native.ordered == nil && len(native.executionSources) == 0 {
				t.Fatalf("native flags did not retain ordered/shard execution: ordered=%v shards=%d",
					native.ordered != nil, len(native.executionSources))
			}

			baselineOptions := options
			baselineOptions.disableExecutionShards = true
			baselineOptions.disableOrderedExecution = true
			baseline, err := CompileSet([]Rule{{
				ID:    1,
				Expr:  tc.expr,
				Flags: tc.flags,
			}}, baselineOptions)
			if err != nil {
				t.Fatal(err)
			}
			got := collectPlanCaptureSurface(t, native, tc.data, tc.chunks)
			want := collectPlanCaptureSurface(t, baseline, tc.data, tc.chunks)
			assertPlanCaptureSurfaceEqual(t, got, want)
			if len(got.oneShot) != tc.wantMatchCount {
				t.Fatalf("capture match count=%d want=%d; captures=%v",
					len(got.oneShot), tc.wantMatchCount, got.oneShot)
			}
		})
	}
}

func TestPlanRuleFlagsValidateModeAndShape(t *testing.T) {
	tests := []struct {
		name    string
		rule    Rule
		options Options
		target  error
	}{
		{
			name:   "unknown",
			rule:   Rule{ID: 7, Expr: "a", Flags: Flags(1 << 31)},
			target: ErrInvalidProgram,
		},
		{
			name:   "utf8-in-byte",
			rule:   Rule{ID: 8, Expr: "a", Flags: FlagUTF8},
			target: ErrInvalidProgram,
		},
		{
			name:   "ucp-without-utf8",
			rule:   Rule{ID: 9, Expr: "a", Flags: FlagUCP},
			target: ErrInvalidProgram,
		},
		{
			name:   "literal-combination",
			rule:   Rule{ID: 10, Expr: "1", Flags: FlagLiteral | FlagCombination},
			target: ErrInvalidProgram,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := CompileSet([]Rule{tc.rule}, tc.options); err == nil {
				t.Fatalf("expected validation error")
			} else {
				var compileErr *CompileError
				if !errors.As(err, &compileErr) {
					t.Fatalf("error=%v is not a CompileError", err)
				}
			}
		})
	}
}
