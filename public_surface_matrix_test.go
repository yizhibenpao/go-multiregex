package acregexp

import (
	"reflect"
	"testing"
)

func TestPlanPublicSurfaceMatrixAcrossModes(t *testing.T) {
	tests := []struct {
		name string
		mode InputMode
		rule Rule
		data []byte
	}{
		{
			name: "byte",
			mode: ByteMode,
			rule: Rule{
				ID:       101,
				Expr:     `(?i:(?P<word>ab+))`,
				Priority: 3,
			},
			data: []byte("xABBBab"),
		},
		{
			name: "utf8",
			mode: UTF8Mode,
			rule: Rule{
				ID:       102,
				Expr:     `(?i:(?P<word>é+))`,
				Priority: 4,
			},
			data: []byte("xÉéy"),
		},
		{
			name: "byte-rule-flags",
			mode: ByteMode,
			rule: Rule{
				ID:       103,
				Expr:     `(?P<word>ab+)`,
				Flags:    FlagCaseless,
				Priority: 5,
			},
			data: []byte("xABBBab"),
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
					options := Options{
						InputMode:        tc.mode,
						MatchMode:        matchMode,
						EnableDFA:        true,
						EnableWM:         true,
						DisablePrefilter: false,
					}
					rules := []Rule{tc.rule}
					program, err := CompileSet(rules, options)
					if err != nil {
						t.Fatal(err)
					}
					wantExplain, wantPlan :=
						assertPublicSurfaceMetadata(t, program, rules)

					wantMatches, wantStats := scanPublicSurface(t, program, tc.data)
					wantCaptures := captureResults(t, program, tc.data)
					if len(wantCaptures) != len(wantMatches) {
						t.Fatalf("capture count=%d match count=%d captures=%v matches=%v",
							len(wantCaptures), len(wantMatches), wantCaptures, wantMatches)
					}

					wire, err := program.MarshalBinary()
					if err != nil {
						t.Fatal(err)
					}
					info, err := SerializedProgramInfo(wire)
					if err != nil {
						t.Fatal(err)
					}
					size, err := SerializedProgramSize(wire)
					if err != nil {
						t.Fatal(err)
					}
					if info.TotalBytes != len(wire) || size != len(wire) {
						t.Fatalf("serialized size info=%d size=%d wire=%d",
							info.TotalBytes, size, len(wire))
					}

					restored, err := DeserializeProgram(wire)
					if err != nil {
						t.Fatal(err)
					}
					assertPublicSurfaceMetadataEqual(t, restored, rules,
						wantExplain, wantPlan)
					assertPublicSurfaceResults(t, restored, tc.data,
						wantMatches, wantCaptures, wantStats)

					targetVersion := ProgramFormatV2
					if tc.rule.Flags != 0 {
						targetVersion = ProgramFormatV3
					}
					v2Wire, err := MigrateProgram(wire, targetVersion)
					if err != nil {
						t.Fatal(err)
					}
					v2, err := DeserializeProgram(v2Wire)
					if err != nil {
						t.Fatal(err)
					}
					assertPublicSurfaceMetadataEqual(t, v2, rules,
						wantExplain, wantPlan)
					assertPublicSurfaceResults(t, v2, tc.data,
						wantMatches, wantCaptures, wantStats)
				})
			}
		})
	}
}

func assertPublicSurfaceMetadata(
	t *testing.T,
	program *Program,
	rules []Rule,
) ([]RuleAnalysis, ExecutionPlan) {
	t.Helper()
	if program == nil {
		t.Fatal("nil program")
	}
	explain := program.Explain()
	if len(explain) != len(rules) {
		t.Fatalf("Explain rules=%d want=%d", len(explain), len(rules))
	}
	plan := program.ExplainExecutionPlan()
	if len(plan.Rules) != len(rules) || plan.EstimatedProgramBytes <= 0 {
		t.Fatalf("invalid execution plan=%+v", plan)
	}
	return explain, plan
}

func assertPublicSurfaceMetadataEqual(
	t *testing.T,
	program *Program,
	rules []Rule,
	wantExplain []RuleAnalysis,
	wantPlan ExecutionPlan,
) {
	t.Helper()
	gotExplain, gotPlan := assertPublicSurfaceMetadata(t, program, rules)
	if !reflect.DeepEqual(gotExplain, wantExplain) {
		t.Fatalf("Explain differs: got=%v want=%v", gotExplain, wantExplain)
	}
	if !reflect.DeepEqual(gotPlan, wantPlan) {
		t.Fatalf("execution plan differs: got=%+v want=%+v", gotPlan, wantPlan)
	}
}

func scanPublicSurface(t *testing.T, program *Program, data []byte) ([]Match, ScannerStats) {
	t.Helper()
	scanner := program.NewScanner()
	if scanner == nil {
		t.Fatal("NewScanner returned nil")
	}
	var matches []Match
	if err := scanner.ScanBytes(data, true, func(match Match) bool {
		matches = append(matches, match)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	stats := scanner.Stats()
	if stats.EmittedMatches != uint64(len(matches)) ||
		stats.TerminationReason != ScanTerminationNone {
		t.Fatalf("invalid scanner stats=%+v matches=%v", stats, matches)
	}
	runtimeStats := scanner.RuntimeStats()
	if runtimeStats.PeakBytes < runtimeStats.Bytes {
		t.Fatalf("runtime stats peak=%+v", runtimeStats)
	}
	return matches, stats
}

func assertPublicSurfaceResults(
	t *testing.T,
	program *Program,
	data []byte,
	wantMatches []Match,
	wantCaptures []CaptureMatch,
	wantStats ScannerStats,
) {
	t.Helper()
	gotMatches, gotStats := scanPublicSurface(t, program, data)
	if !reflect.DeepEqual(gotMatches, wantMatches) {
		t.Fatalf("matches=%v want=%v", gotMatches, wantMatches)
	}
	if gotStats.EmittedMatches != wantStats.EmittedMatches ||
		gotStats.TerminationReason != wantStats.TerminationReason {
		t.Fatalf("stats=%+v want emitted/termination from %+v",
			gotStats, wantStats)
	}
	gotCaptures := captureResults(t, program, data)
	if !reflect.DeepEqual(gotCaptures, wantCaptures) {
		t.Fatalf("captures=%v want=%v", gotCaptures, wantCaptures)
	}
}
