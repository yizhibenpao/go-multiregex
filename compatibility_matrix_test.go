package acregexp

import (
	"bytes"
	"math/rand"
	"reflect"
	"strconv"
	"testing"
	"testing/iotest"
)

func TestPlanInputMatchAPICompatibilityMatrix(t *testing.T) {
	tests := []struct {
		name   string
		mode   InputMode
		rules  []Rule
		data   []byte
		chunks [][]byte
	}{
		{
			name: "byte",
			mode: ByteMode,
			rules: []Rule{
				{ID: 1, Expr: "ab", Priority: 5},
				{ID: 2, Expr: "a.", Priority: 10},
				{ID: 3, Expr: `(?i:cd)`, Priority: 2},
				{ID: 4, Expr: `(?:xy|x)`, Priority: 20},
			},
			data: []byte("zabxcdXYxyab"),
			chunks: [][]byte{
				[]byte("z"),
				nil,
				[]byte("abx"),
				[]byte("cdXY"),
				[]byte("xyab"),
			},
		},
		{
			name: "utf8",
			mode: UTF8Mode,
			rules: []Rule{
				{ID: 11, Expr: "é+", Priority: 5},
				{ID: 12, Expr: `\p{L}+`, Priority: 10},
				{ID: 13, Expr: `(?i:k)`, Priority: 2},
				{ID: 14, Expr: `(?:界|é)`, Priority: 20},
			},
			data: []byte("xééK界é"),
			chunks: [][]byte{
				[]byte("x\xc3"),
				nil,
				[]byte("\xa9\xc3"),
				[]byte("\xa9K\xe7"),
				[]byte("\x95\x8c\xc3\xa9"),
			},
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
				matchMode := matchMode
				t.Run(matchModeName(matchMode), func(t *testing.T) {
					for _, optimized := range []bool{false, true} {
						optimized := optimized
						name := "baseline"
						if optimized {
							name = "optimized"
						}
						t.Run(name, func(t *testing.T) {
							options := Options{
								InputMode: tc.mode,
								MatchMode: matchMode,
							}
							if optimized {
								options.EnableDFA = true
								options.EnableWM = true
							} else {
								options.DisablePrefilter = true
							}
							program, err := CompileSet(tc.rules, options)
							if err != nil {
								t.Fatal(err)
							}

							want, err := scanPlanMatrixOneShot(program, tc.data)
							if err != nil {
								t.Fatalf("one-shot scan failed: %v", err)
							}
							got, err := scanPlanMatrixChunks(program, tc.chunks)
							if err != nil {
								t.Fatalf("chunked scan failed: %v", err)
							}
							if !reflect.DeepEqual(got, want) {
								t.Fatalf("chunked results=%v, one-shot=%v", got, want)
							}

							got, err = scanPlanMatrixVectored(program, tc.chunks)
							if err != nil {
								t.Fatalf("vectored scan failed: %v", err)
							}
							if !reflect.DeepEqual(got, want) {
								t.Fatalf("vectored results=%v, one-shot=%v", got, want)
							}

							got, err = scanPlanMatrixReader(program, tc.data)
							if err != nil {
								t.Fatalf("reader scan failed: %v", err)
							}
							if !reflect.DeepEqual(got, want) {
								t.Fatalf("reader results=%v, one-shot=%v", got, want)
							}
						})
					}
				})
			}
		})
	}
}

func TestPlanSupportedSyntaxMatrixAcrossAllMatchModes(t *testing.T) {
	tests := []struct {
		name string
		mode InputMode
		expr string
		data []byte
	}{
		{name: "byte-literal", mode: ByteMode, expr: `abc`, data: []byte("zabcabc")},
		{name: "byte-quoted", mode: ByteMode, expr: `\Q(a+b)\E`, data: []byte("x(a+b)y")},
		{name: "byte-escape", mode: ByteMode, expr: `\x41\101`, data: []byte("xAAy")},
		{name: "byte-class", mode: ByteMode, expr: `[a-c]{1,2}`, data: []byte("xabc")},
		{name: "byte-alternation", mode: ByteMode, expr: `(?:ab|cd)`, data: []byte("xxcdab")},
		{name: "byte-lazy", mode: ByteMode, expr: `a.+?b`, data: []byte("a12bxxa3b")},
		{name: "byte-anchor", mode: ByteMode, expr: `^abc$`, data: []byte("abc")},
		{name: "byte-boundary", mode: ByteMode, expr: `\bcat\b`, data: []byte("a cat!")},
		{name: "byte-linebreak", mode: ByteMode, expr: `\R`, data: []byte("a\r\nb\nc")},
		{name: "byte-capture", mode: ByteMode, expr: `(?P<word>abc)`, data: []byte("xabc")},
		{name: "byte-scoped-dotall", mode: ByteMode, expr: `(?s:a.b)`, data: []byte("a\nb")},
		{name: "utf8-property", mode: UTF8Mode, expr: `\p{L}+`, data: []byte("xΩ界")},
		{name: "utf8-caseless", mode: UTF8Mode, expr: `(?i)é+`, data: []byte("xÉéy")},
		{name: "utf8-class", mode: UTF8Mode, expr: `[\u4E00-\u4E01]+`, data: []byte("x一丁y")},
		{name: "utf8-codepoint", mode: UTF8Mode, expr: `\N{U+1F600}`, data: []byte("x😀y")},
		{name: "utf8-control-prefix", mode: UTF8Mode, expr: `(*UTF)\p{L}+`, data: []byte("xΩy")},
		{name: "utf8-boundary", mode: UTF8Mode, expr: `\bcat\b`, data: []byte("é cat!")},
	}

	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			for _, matchMode := range []MatchMode{
				FindAny,
				FindAllNonOverlapping,
				FindAllOverlapping,
			} {
				matchMode := matchMode
				t.Run(matchModeName(matchMode), func(t *testing.T) {
					rules := []Rule{{ID: 1, Expr: tc.expr}}
					baseline, err := CompileSet(rules, Options{
						InputMode:        tc.mode,
						MatchMode:        matchMode,
						DisablePrefilter: true,
					})
					if err != nil {
						t.Fatalf("baseline compile %q: %v", tc.expr, err)
					}
					want, err := scanPlanMatrixOneShot(baseline, tc.data)
					if err != nil {
						t.Fatalf("baseline scan %q: %v", tc.expr, err)
					}

					optimized, err := CompileSet(rules, Options{
						InputMode: tc.mode,
						MatchMode: matchMode,
						EnableDFA: true,
						EnableWM:  true,
					})
					if err != nil {
						t.Fatalf("optimized compile %q: %v", tc.expr, err)
					}
					for name, scan := range map[string]func() ([]Match, error){
						"one-shot": func() ([]Match, error) {
							return scanPlanMatrixOneShot(optimized, tc.data)
						},
						"chunked": func() ([]Match, error) {
							return scanPlanMatrixChunks(optimized, splitPlanCompatibilityBytes(tc.data))
						},
						"vectored": func() ([]Match, error) {
							return scanPlanMatrixVectored(optimized, splitPlanCompatibilityBytes(tc.data))
						},
						"reader": func() ([]Match, error) {
							return scanPlanMatrixReader(optimized, tc.data)
						},
					} {
						got, err := scan()
						if err != nil {
							t.Fatalf("%s scan %q: %v", name, tc.expr, err)
						}
						if !reflect.DeepEqual(got, want) {
							t.Fatalf("%s result %q=%v, baseline=%v",
								name, tc.expr, got, want)
						}
					}
				})
			}
		})
	}
}

func TestPlanRandomSyntaxAPIDifferential(t *testing.T) {
	rng := rand.New(rand.NewSource(20261102))
	for iteration := 0; iteration < 32; iteration++ {
		for _, inputMode := range []InputMode{ByteMode, UTF8Mode} {
			inputMode := inputMode
			unicodeMode := inputMode == UTF8Mode
			rules := make([]Rule, 3)
			for i := range rules {
				rules[i] = Rule{
					ID:       uint32(i + 1),
					Expr:     generatedSupportedPattern(rng, 2, unicodeMode),
					Priority: i,
				}
			}
			data := generatedSupportedInput(rng, unicodeMode)
			chunks := splitPlanCompatibilityBytes(data)
			t.Run(testPlanMatrixName(iteration, inputMode), func(t *testing.T) {
				for _, matchMode := range []MatchMode{
					FindAny,
					FindAllNonOverlapping,
					FindAllOverlapping,
				} {
					matchMode := matchMode
					t.Run(matchModeName(matchMode), func(t *testing.T) {
						baselineOptions := Options{
							InputMode:        inputMode,
							MatchMode:        matchMode,
							DisablePrefilter: true,
						}
						baseline, err := CompileSet(rules, baselineOptions)
						if err != nil {
							t.Fatalf("baseline compile failed: %v; rules=%v", err, rules)
						}
						want, err := scanPlanMatrixOneShot(baseline, data)
						if err != nil {
							t.Fatalf("baseline scan failed: %v; data=%q", err, data)
						}

						profiles := []struct {
							name    string
							options Options
						}{
							{name: "baseline", options: baselineOptions},
							{
								name: "optimized",
								options: Options{
									InputMode: inputMode,
									MatchMode: matchMode,
									EnableDFA: true,
									EnableWM:  true,
								},
							},
						}
						for _, profile := range profiles {
							profile := profile
							t.Run(profile.name, func(t *testing.T) {
								program, err := CompileSet(rules, profile.options)
								if err != nil {
									t.Fatalf("compile failed: %v; rules=%v", err, rules)
								}
								got, err := scanPlanMatrixOneShot(program, data)
								if err != nil {
									t.Fatalf("one-shot scan failed: %v; data=%q", err, data)
								}
								if !reflect.DeepEqual(got, want) {
									t.Fatalf("one-shot differs from baseline: got=%v want=%v rules=%v",
										got, want, rules)
								}
								for name, scan := range map[string]func() ([]Match, error){
									"chunked": func() ([]Match, error) {
										return scanPlanMatrixChunks(program, chunks)
									},
									"vectored": func() ([]Match, error) {
										return scanPlanMatrixVectored(program, chunks)
									},
									"reader": func() ([]Match, error) {
										return scanPlanMatrixReader(program, data)
									},
								} {
									got, err := scan()
									if err != nil {
										t.Fatalf("%s scan failed: %v", name, err)
									}
									if !reflect.DeepEqual(got, want) {
										t.Fatalf("%s differs from baseline: got=%v want=%v rules=%v",
											name, got, want, rules)
									}
								}
							})
						}
					})
				}
			})
		}
	}
}

func matchModeName(mode MatchMode) string {
	switch mode {
	case FindAny:
		return "find-any"
	case FindAllNonOverlapping:
		return "find-all-non-overlapping"
	case FindAllOverlapping:
		return "find-all-overlapping"
	default:
		return "unknown"
	}
}

func testPlanMatrixName(iteration int, inputMode InputMode) string {
	mode := "byte"
	if inputMode == UTF8Mode {
		mode = "utf8"
	}
	return "case-" + strconv.Itoa(iteration) + "-" + mode
}

func splitPlanCompatibilityBytes(data []byte) [][]byte {
	if len(data) == 0 {
		return [][]byte{nil}
	}
	chunks := make([][]byte, 0, len(data)+1)
	for i := range data {
		chunks = append(chunks, data[i:i+1])
		if i == 0 {
			chunks = append(chunks, nil)
		}
	}
	return chunks
}

func scanPlanMatrixOneShot(program *Program, data []byte) ([]Match, error) {
	var matches []Match
	err := program.NewScanner().ScanBytes(data, true, func(match Match) bool {
		matches = append(matches, match)
		return true
	})
	return matches, err
}

func scanPlanMatrixChunks(program *Program, chunks [][]byte) ([]Match, error) {
	var matches []Match
	scanner := program.NewScanner()
	for i, chunk := range chunks {
		if err := scanner.ScanBytes(chunk, i == len(chunks)-1, func(match Match) bool {
			matches = append(matches, match)
			return true
		}); err != nil {
			return nil, err
		}
	}
	return matches, nil
}

func scanPlanMatrixVectored(program *Program, chunks [][]byte) ([]Match, error) {
	var matches []Match
	err := program.NewScanner().ScanVectored(chunks, func(match Match) bool {
		matches = append(matches, match)
		return true
	})
	return matches, err
}

func scanPlanMatrixReader(program *Program, data []byte) ([]Match, error) {
	var matches []Match
	err := program.NewScanner().ScanReader(
		iotest.OneByteReader(bytes.NewReader(data)),
		func(match Match) bool {
			matches = append(matches, match)
			return true
		},
	)
	return matches, err
}
