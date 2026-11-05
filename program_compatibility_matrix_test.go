package acregexp

import (
	"bytes"
	"reflect"
	"testing"
)

func TestProgramSerializationAcrossInputMatchAPIs(t *testing.T) {
	tests := []struct {
		name  string
		mode  InputMode
		rules []Rule
		data  []byte
	}{
		{
			name: "byte",
			mode: ByteMode,
			rules: []Rule{
				{ID: 1, Expr: "ab", Priority: 2},
				{ID: 2, Expr: "a+", Priority: 1},
				{ID: 3, Expr: `(?i:cd)`, Priority: 0},
			},
			data: []byte("zabAAcdab"),
		},
		{
			name: "utf8",
			mode: UTF8Mode,
			rules: []Rule{
				{ID: 11, Expr: "é+", Priority: 2},
				{ID: 12, Expr: `\p{L}+`, Priority: 1},
				{ID: 13, Expr: `(?i:k)`, Priority: 0},
			},
			data: []byte("xééK界é"),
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
						InputMode: tc.mode,
						MatchMode: matchMode,
						EnableDFA: true,
						EnableWM:  true,
					}
					program, err := CompileSet(tc.rules, options)
					if err != nil {
						t.Fatal(err)
					}
					want, err := scanPlanMatrixOneShot(program, tc.data)
					if err != nil {
						t.Fatal(err)
					}

					wire, err := program.MarshalBinary()
					if err != nil {
						t.Fatal(err)
					}
					info, err := SerializedProgramInfo(wire)
					if err != nil {
						t.Fatal(err)
					}
					if info.FormatVersion != ProgramFormatV1 {
						t.Fatalf("format version=%d want=%d", info.FormatVersion, ProgramFormatV1)
					}
					restored, err := DeserializeProgram(wire)
					if err != nil {
						t.Fatal(err)
					}
					if !reflect.DeepEqual(restored.ExplainExecutionPlan(),
						program.ExplainExecutionPlan()) {
						t.Fatal("restored execution plan differs")
					}
					assertProgramMatrixResults(t, restored, tc.data, want)

					v2Wire, err := MigrateProgram(wire, ProgramFormatV2)
					if err != nil {
						t.Fatal(err)
					}
					v2, err := DeserializeProgram(v2Wire)
					if err != nil {
						t.Fatal(err)
					}
					assertProgramMatrixResults(t, v2, tc.data, want)
					v1Again, err := MigrateProgram(v2Wire, ProgramFormatV1)
					if err != nil {
						t.Fatal(err)
					}
					if !bytes.Equal(v1Again, wire) {
						t.Fatal("v1->v2->v1 migration changed canonical bytes")
					}
				})
			}
		})
	}
}

func assertProgramMatrixResults(t *testing.T, program *Program, data []byte, want []Match) {
	t.Helper()
	oneShot, err := scanPlanMatrixOneShot(program, data)
	if err != nil {
		t.Fatalf("one-shot scan failed: %v", err)
	}
	if !reflect.DeepEqual(oneShot, want) {
		t.Fatalf("one-shot results=%v want=%v", oneShot, want)
	}
	chunks := splitPlanCompatibilityBytes(data)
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
			t.Fatalf("%s results=%v want=%v", name, got, want)
		}
	}
}
