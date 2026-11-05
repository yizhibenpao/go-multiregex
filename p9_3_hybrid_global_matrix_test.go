package acregexp

import (
	"reflect"
	"testing"
)

func TestExecutionShardHybridGlobalSelectionMatrix(t *testing.T) {
	rules := []Rule{
		{ID: 90, Expr: `(?P<head>b{1,2})\B`, Priority: 0},
		{ID: 10, Expr: `a|ab`, Priority: 1},
		{ID: 20, Expr: `a{1,2}?`, Priority: 2},
		{ID: 30, Expr: `x{1,3}`, Priority: 10},
		{ID: 40, Expr: `y{1,3}`, Priority: 11},
		{ID: 50, Expr: `z{1,3}`, Priority: 12},
	}
	data := []byte("aabbbxxxyyyzzzab")
	chunks := [][]byte{
		data[:1],
		nil,
		data[1:3],
		data[3:6],
		data[6:9],
		data[9:12],
		data[12:],
	}

	for _, mode := range []MatchMode{FindAny, FindAllNonOverlapping} {
		t.Run(matchModeName(mode), func(t *testing.T) {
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
			if len(sharded.executionSources) < 2 ||
				sharded.orderedFallback == nil {
				t.Fatalf("expected multiple endpoint shards plus ordered fallback, sources=%d fallback=%t plan=%+v",
					len(sharded.executionSources), sharded.orderedFallback != nil,
					sharded.executionPlan)
			}
			if len(sharded.orderedFallbacks) < 2 {
				t.Fatalf("expected multiple ordered fallback groups, got %d plan=%+v",
					len(sharded.orderedFallbacks), sharded.executionPlan)
			}

			want, err := scanPlanMatrixOneShot(baseline, data)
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
					expected := want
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
				t.Fatalf("capture results differ:\n got=%v\nwant=%v",
					gotCaptures, wantCaptures)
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
			if !reflect.DeepEqual(resetMatches, want) {
				t.Fatalf("chunked reset run differs:\n got=%v\nwant=%v",
					resetMatches, want)
			}
			stats := scanner.Stats()
			if !stats.ExecutionSharded ||
				stats.ExecutionShardCount != len(sharded.executionSources) ||
				!stats.Ordered || stats.ScanSteps == 0 ||
				stats.NFAStateVisits == 0 {
				t.Fatalf("hybrid global scheduler stats are incomplete: %+v", stats)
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

func TestExecutionShardHybridOverlapGlobalSelection(t *testing.T) {
	rules := []Rule{
		{ID: 90, Expr: `(?P<head>b{1,2})\B`, Priority: 0},
		{ID: 10, Expr: `a|ab`, Priority: 1},
		{ID: 20, Expr: `a{1,2}?`, Priority: 2},
		{ID: 30, Expr: `x{1,3}`, Priority: 10},
		{ID: 40, Expr: `y{1,3}`, Priority: 11},
		{ID: 50, Expr: `z{1,3}`, Priority: 12},
	}
	data := []byte("aabbbxxxyyyzzzab")
	chunks := [][]byte{
		data[:1],
		nil,
		data[1:3],
		data[3:6],
		data[6:9],
		data[9:12],
		data[12:],
	}
	options := Options{
		MatchMode: FindAllOverlapping,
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
		t.Fatalf("expected multiple overlap endpoint shards, got %d plan=%+v",
			len(sharded.executionSources), sharded.executionPlan)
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
				t.Fatalf("baseline %s scan: %v", name, err)
			}
			got, err := scan(sharded)
			if err != nil {
				t.Fatalf("sharded %s scan: %v", name, err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("%s results differ:\n got=%v\nwant=%v",
					name, got, want)
			}
		})
	}

	wantCaptures := captureResults(t, baseline, data)
	gotCaptures := captureResults(t, sharded, data)
	if !reflect.DeepEqual(gotCaptures, wantCaptures) {
		t.Fatalf("capture results differ:\n got=%v\nwant=%v",
			gotCaptures, wantCaptures)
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
		t.Fatalf("chunked reset run differs:\n got=%v\nwant=%v",
			resetMatches, want)
	}
	stats := scanner.Stats()
	if !stats.ExecutionSharded ||
		stats.ExecutionShardCount != len(sharded.executionSources) ||
		stats.ExecutionShardDispatches == 0 ||
		stats.ExecutionCandidates == 0 {
		t.Fatalf("overlap scheduler stats are incomplete: %+v", stats)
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
}
