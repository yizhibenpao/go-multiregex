package acregexp

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"
)

func executionShardMultiFallbackRules() []Rule {
	return []Rule{
		{ID: 90, Expr: `(?P<head>界{1,2})\B`, Priority: 0},
		{ID: 10, Expr: `é|é界`, Priority: 1},
		{ID: 20, Expr: `é{1,2}?`, Priority: 2},
		{ID: 30, Expr: `x{1,3}`, Priority: 10},
		{ID: 40, Expr: `y{1,3}`, Priority: 11},
		{ID: 50, Expr: `z{1,3}`, Priority: 12},
	}
}

func executionShardMultiFallbackData() []byte {
	return []byte("éé界界xxxyyyzzzé界")
}

func executionShardMultiFallbackOptions(mode MatchMode) Options {
	return Options{
		InputMode: UTF8Mode,
		MatchMode: mode,
		Limits:    Limits{MaxShardNFAStates: 8},
	}
}

func TestExecutionShardMultiFallbackUTF8Lifecycle(t *testing.T) {
	data := executionShardMultiFallbackData()
	chunks := splitPlanCompatibilityBytes(data)
	for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
		t.Run(matchModeName(mode), func(t *testing.T) {
			options := executionShardMultiFallbackOptions(mode)
			baselineOptions := options
			baselineOptions.disableExecutionShards = true
			baseline, err := CompileSet(executionShardMultiFallbackRules(), baselineOptions)
			if err != nil {
				t.Fatal(err)
			}
			sharded, err := CompileSet(executionShardMultiFallbackRules(), options)
			if err != nil {
				t.Fatal(err)
			}
			if len(sharded.executionSources) < 2 ||
				len(sharded.orderedFallbacks) < 2 {
				t.Fatalf("expected multiple UTF-8 endpoint/fallback groups, sources=%d fallbacks=%d plan=%+v",
					len(sharded.executionSources), len(sharded.orderedFallbacks),
					sharded.executionPlan)
			}

			wantOneShot, err := scanPlanMatrixOneShot(baseline, data)
			if err != nil {
				t.Fatalf("baseline one-shot scan: %v", err)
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
					expected := wantOneShot
					if name != "one-shot" {
						expected, err = scan(baseline)
						if err != nil {
							t.Fatalf("baseline %s scan: %v", name, err)
						}
					}
					got, err := scan(sharded)
					if err != nil {
						t.Fatalf("sharded %s scan: %v", name, err)
					}
					if !reflect.DeepEqual(got, expected) {
						t.Fatalf("%s results differ:\n got=%v\nwant=%v",
							name, got, expected)
					}
				})
			}

			wantCaptures := captureResults(t, baseline, data)
			gotCaptures := captureResults(t, sharded, data)
			if !reflect.DeepEqual(gotCaptures, wantCaptures) {
				t.Fatalf("UTF-8 multi-fallback captures differ:\n got=%v\nwant=%v",
					gotCaptures, wantCaptures)
			}

			scanner := sharded.NewScanner()
			if scanner == nil || len(scanner.orderedFallbacks) < 2 {
				t.Fatalf("scanner did not open all fallback groups: scanner=%p fallbacks=%d",
					scanner, len(scanner.orderedFallbacks))
			}
			if err := scanner.ScanVectored(chunks, nil); err != nil {
				t.Fatalf("vectored lifecycle scan: %v", err)
			}
			stats := scanner.Stats()
			if !stats.ExecutionSharded || !stats.Ordered ||
				stats.ExecutionShardCount != len(sharded.executionSources) ||
				stats.ScanSteps == 0 || stats.NFAStateVisits == 0 {
				t.Fatalf("multi-fallback UTF-8 stats are incomplete: %+v", stats)
			}
			scanner.Reset()
			var resetMatches []Match
			if err := scanner.ScanBytes(data, true, func(match Match) bool {
				resetMatches = append(resetMatches, match)
				return true
			}); err != nil {
				t.Fatalf("one-shot scan after Reset: %v", err)
			}
			if !reflect.DeepEqual(resetMatches, wantOneShot) {
				t.Fatalf("one-shot after Reset differs:\n got=%v\nwant=%v",
					resetMatches, wantOneShot)
			}
		})
	}
}

func TestExecutionShardMultiFallbackCancellationLifecycle(t *testing.T) {
	options := executionShardMultiFallbackOptions(FindAllNonOverlapping)
	program, err := CompileSet(executionShardMultiFallbackRules(), options)
	if err != nil {
		t.Fatal(err)
	}
	if len(program.executionSources) < 2 || len(program.orderedFallbacks) < 2 {
		t.Fatalf("cancellation fixture lost multiple fallback groups: sources=%d fallbacks=%d",
			len(program.executionSources), len(program.orderedFallbacks))
	}

	scanner := program.NewScanner()
	ctx := &captureStepContext{Context: context.Background(), allow: 2}
	data := bytes.Repeat([]byte("é界x"), scanContextChunkBytes)
	err = scanner.ScanBytesContext(ctx, data, true, nil)
	if !errors.Is(err, ErrScanCanceled) || !errors.Is(err, context.Canceled) {
		t.Fatalf("multi-fallback cancellation error=%v", err)
	}
	if ctx.calls <= ctx.allow {
		t.Fatalf("cancellation context was not checked between chunks: calls=%d", ctx.calls)
	}
	if got := scanner.Stats().TerminationReason; got != ScanTerminationCanceled {
		t.Fatalf("cancellation termination reason=%v", got)
	}
	if err := scanner.ScanBytes([]byte("é"), true, nil); !errors.Is(err, ErrScanCanceled) {
		t.Fatalf("cancellation was not sticky across fallback groups: %v", err)
	}

	scanner.Reset()
	if err := scanner.ScanBytes([]byte("é界xx"), true, nil); err != nil {
		t.Fatalf("multi-fallback scan after Reset: %v", err)
	}
	if got := scanner.Stats().TerminationReason; got != ScanTerminationNone {
		t.Fatalf("Reset did not clear cancellation reason: %v", got)
	}
}

func executionShardRuntimeBytes(scanner *Scanner) int64 {
	if scanner == nil {
		return 0
	}
	var total int64
	for _, fallback := range scanner.orderedFallbacks {
		input, workspace, dfa, replay := fallback.runtimeUsage()
		total = budgetAdd(total, input)
		total = budgetAdd(total, workspace)
		total = budgetAdd(total, dfa)
		total = budgetAdd(total, replay)
	}
	if scanner.execution != nil {
		total = budgetAdd(total, scanner.execution.runtimeBytes())
	}
	return total
}

func TestExecutionShardMultiFallbackRuntimeBudget(t *testing.T) {
	options := executionShardMultiFallbackOptions(FindAllNonOverlapping)
	program, err := CompileSet(executionShardMultiFallbackRules(), options)
	if err != nil {
		t.Fatal(err)
	}
	scanner := program.NewScanner()
	if scanner == nil || len(scanner.orderedFallbacks) < 2 {
		t.Fatalf("runtime budget fixture lost fallback groups: scanner=%p fallbacks=%d",
			scanner, scannerCountFallbacks(scanner))
	}
	initial := scanner.RuntimeStats()
	expected := executionShardRuntimeBytes(scanner)
	if initial.Bytes != expected {
		t.Fatalf("initial runtime budget undercounted multi-fallback state: got=%d want=%d stats=%+v",
			initial.Bytes, expected, initial)
	}

	if err := scanner.ScanBytes(executionShardMultiFallbackData(), true, nil); err != nil {
		t.Fatalf("unlimited multi-fallback runtime scan: %v", err)
	}
	after := scanner.RuntimeStats()
	expected = executionShardRuntimeBytes(scanner)
	if after.Bytes != expected {
		t.Fatalf("runtime budget did not include all live fallback groups: got=%d want=%d stats=%+v",
			after.Bytes, expected, after)
	}

	limitedOptions := options
	limitedOptions.Limits.MaxRuntimeBytes = expected - 1
	limited, err := CompileSet(executionShardMultiFallbackRules(), limitedOptions)
	if err != nil {
		t.Fatal(err)
	}
	limitedScanner := limited.NewScanner()
	if limitedScanner == nil {
		t.Fatal("limited NewScanner returned nil")
	}
	if err := limitedScanner.ScanBytes(executionShardMultiFallbackData(), true, nil); !errors.Is(err, ErrResourceLimit) {
		t.Fatalf("runtime budget admitted multi-fallback state at limit=%d: %v",
			limitedOptions.Limits.MaxRuntimeBytes, err)
	}
	if stats := limitedScanner.RuntimeStats(); !stats.BudgetExceeded ||
		stats.BudgetResource == "" {
		t.Fatalf("runtime budget rejection was not auditable: %+v", stats)
	}
}

func scannerCountFallbacks(scanner *Scanner) int {
	if scanner == nil {
		return 0
	}
	return len(scanner.orderedFallbacks)
}

func FuzzExecutionShardMultiFallbackLifecycle(f *testing.F) {
	for _, seed := range [][]byte{
		[]byte("aaabxx"),
		[]byte(""),
		{0, 'a', 'b', 'x'},
		[]byte("aabbccxyz"),
	} {
		f.Add(seed, uint8(0), uint8(0))
	}
	rules := executionShardMultiFallbackRules()
	var programs [2][2]*Program
	for index, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
		options := executionShardMultiFallbackOptions(mode)
		options.InputMode = ByteMode
		baselineOptions := options
		baselineOptions.disableExecutionShards = true
		var err error
		programs[index][0], err = CompileSet(rules, baselineOptions)
		if err != nil {
			f.Fatal(err)
		}
		programs[index][1], err = CompileSet(rules, options)
		if err != nil {
			f.Fatal(err)
		}
		if len(programs[index][1].executionSources) < 2 ||
			len(programs[index][1].orderedFallbacks) < 2 {
			f.Fatalf("fuzz fixture lost multiple fallback groups: mode=%s sources=%d fallbacks=%d",
				matchModeName(mode), len(programs[index][1].executionSources),
				len(programs[index][1].orderedFallbacks))
		}
	}

	f.Fuzz(func(t *testing.T, data []byte, modeValue, split uint8) {
		if len(data) > 4096 {
			data = data[:4096]
		}
		modeIndex := int(modeValue & 1)
		width := int(split%17) + 1
		var chunks [][]byte
		if len(data) == 0 {
			chunks = [][]byte{nil}
		} else {
			for offset := 0; offset < len(data); offset += width {
				end := offset + width
				if end > len(data) {
					end = len(data)
				}
				chunks = append(chunks, data[offset:end])
				if len(chunks) == 1 && split&0x80 != 0 {
					chunks = append(chunks, nil)
				}
			}
		}

		baseline := programs[modeIndex][0]
		sharded := programs[modeIndex][1]
		wantOneShot, err := scanPlanMatrixOneShot(baseline, data)
		if err != nil {
			t.Fatalf("baseline one-shot scan: %v", err)
		}
		gotOneShot, err := scanPlanMatrixOneShot(sharded, data)
		if err != nil {
			t.Fatalf("sharded one-shot scan: %v", err)
		}
		if !reflect.DeepEqual(gotOneShot, wantOneShot) {
			t.Fatalf("one-shot differential mismatch:\n got=%v\nwant=%v",
				gotOneShot, wantOneShot)
		}

		wantChunks, err := scanPlanMatrixChunks(baseline, chunks)
		if err != nil {
			t.Fatalf("baseline chunked scan: %v", err)
		}
		gotChunks, err := scanPlanMatrixChunks(sharded, chunks)
		if err != nil {
			t.Fatalf("sharded chunked scan: %v", err)
		}
		if !reflect.DeepEqual(gotChunks, wantChunks) {
			t.Fatalf("chunked differential mismatch:\n got=%v\nwant=%v",
				gotChunks, wantChunks)
		}

		scanner := sharded.NewScanner()
		if err := scanner.ScanVectored(chunks, nil); err != nil {
			t.Fatalf("sharded vectored lifecycle scan: %v", err)
		}
		scanner.Reset()
		var resetMatches []Match
		if err := scanner.ScanBytes(data, true, func(match Match) bool {
			resetMatches = append(resetMatches, match)
			return true
		}); err != nil {
			t.Fatalf("sharded scan after Reset: %v", err)
		}
		if !reflect.DeepEqual(resetMatches, wantOneShot) {
			t.Fatalf("reset differential mismatch:\n got=%v\nwant=%v",
				resetMatches, wantOneShot)
		}
	})
}
