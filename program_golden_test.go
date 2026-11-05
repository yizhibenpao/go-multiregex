package acregexp

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"testing"
)

func TestProgramV1Golden(t *testing.T) {
	const (
		goldenPath = "testdata/serialization/program_v1.golden"
		goldenSize = 6032
		goldenHash = "73B6DB02DEB613CC9CF8A20995C626BC45B7FD83424E98CA5A111AA3FC7238F8"
	)
	golden, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(golden) != goldenSize {
		t.Fatalf("golden size=%d want=%d", len(golden), goldenSize)
	}
	if got := fmtHash(golden); got != goldenHash {
		t.Fatalf("golden hash=%s want=%s", got, goldenHash)
	}
	if err := ValidateProgram(golden); err != nil {
		t.Fatal(err)
	}
	restored, err := DeserializeProgram(golden)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := restored.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(encoded, golden) {
		t.Fatal("golden Program is not stable after load")
	}
	expected, err := serializableTestProgram(t).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(expected, golden) {
		t.Fatal("current Program v1 encoding diverged from the golden fixture")
	}
	got := scanSerializableProgram(t, restored, []byte("xxaaabcxaabyy"))
	want := scanSerializableProgram(t, serializableTestProgram(t), []byte("xxaaabcxaabyy"))
	if !bytes.Equal(matchBytes(got), matchBytes(want)) {
		t.Fatalf("golden scan=%v want=%v", got, want)
	}
}

func TestProgramV2Golden(t *testing.T) {
	const (
		goldenPath = "testdata/serialization/program_v2.golden"
		goldenSize = 1163
		goldenHash = "64059DEE2DDFA3AB5EAE06162C2E7B7941C2D3BF106A04071E32E8393879D80C"
	)
	golden, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(golden) != goldenSize {
		t.Fatalf("golden size=%d want=%d", len(golden), goldenSize)
	}
	if got := fmtHash(golden); got != goldenHash {
		t.Fatalf("golden hash=%s want=%s", got, goldenHash)
	}
	info, err := SerializedProgramInfo(golden)
	if err != nil {
		t.Fatal(err)
	}
	if info.FormatVersion != ProgramFormatV2 ||
		info.Capabilities != programCapabilitiesV2 {
		t.Fatalf("golden info=%+v", info)
	}
	restored, err := DeserializeProgram(golden)
	if err != nil {
		t.Fatal(err)
	}
	if got := restored.options.Limits.MaxOutputMatches; got != 1 {
		t.Fatalf("golden output budget=%d want=1", got)
	}
	encoded, err := restored.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(encoded, golden) {
		t.Fatal("golden Program v2 is not stable after load")
	}
	expectedProgram, err := CompileSet([]Rule{
		{ID: 1, Name: "budget", Expr: `(?P<x>a)`},
	}, Options{
		MatchMode: FindAllNonOverlapping,
		Limits:    Limits{MaxOutputMatches: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	expected, err := expectedProgram.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(expected, golden) {
		t.Fatal("current Program v2 encoding diverged from the golden fixture")
	}
	calls := 0
	scanner := restored.NewScanner()
	err = scanner.ScanBytes([]byte("aa"), true, func(Match) bool {
		calls++
		return true
	})
	if !errors.Is(err, ErrResourceLimit) || calls != 1 {
		t.Fatalf("golden output budget error=%v calls=%d", err, calls)
	}
}

func TestProgramV3Golden(t *testing.T) {
	const (
		goldenPath = "testdata/serialization/program_v3.golden"
		goldenSize = 1545
		goldenHash = "C0B8036A8720CD48EB9EF6F4B9A5F6D3155F7F3A1622E3C823C7AFAADFEE99B7"
	)
	golden, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(golden) != goldenSize {
		t.Fatalf("golden size=%d want=%d", len(golden), goldenSize)
	}
	if got := fmtHash(golden); got != goldenHash {
		t.Fatalf("golden hash=%s want=%s", got, goldenHash)
	}
	info, err := SerializedProgramInfo(golden)
	if err != nil {
		t.Fatal(err)
	}
	if info.FormatVersion != ProgramFormatV3 ||
		info.Capabilities != programCapabilitiesV3 {
		t.Fatalf("golden info=%+v", info)
	}
	restored, err := DeserializeProgram(golden)
	if err != nil {
		t.Fatal(err)
	}
	if len(restored.rules) != 2 || restored.rules[0].rule.Flags != FlagCaseless ||
		restored.rules[1].rule.Flags != 0 {
		t.Fatalf("golden rule flags=%+v", restored.rules)
	}
	encoded, err := restored.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(encoded, golden) {
		t.Fatal("golden Program v3 is not stable after load")
	}
	expected, err := serializableLegacyFlagsTestProgram(t).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(expected, golden) {
		t.Fatal("legacy-compatible Program v3 encoding diverged from the golden fixture")
	}
	got := scanSerializableProgram(t, restored, []byte("xxABcxaabyy"))
	want := scanSerializableProgram(t, serializableLegacyFlagsTestProgram(t), []byte("xxABcxaabyy"))
	if !bytes.Equal(matchBytes(got), matchBytes(want)) {
		t.Fatalf("golden scan=%v want=%v", got, want)
	}
}

func fmtHash(data []byte) string {
	sum := sha256.Sum256(data)
	const hex = "0123456789ABCDEF"
	out := make([]byte, len(sum)*2)
	for i, value := range sum {
		out[i*2] = hex[value>>4]
		out[i*2+1] = hex[value&0x0f]
	}
	return string(out)
}

func matchBytes(matches []Match) []byte {
	data := make([]byte, 0, len(matches)*40)
	for _, match := range matches {
		data = append(data,
			byte(match.RuleID>>24), byte(match.RuleID>>16),
			byte(match.RuleID>>8), byte(match.RuleID),
			byte(match.Start>>56), byte(match.Start>>48),
			byte(match.Start>>40), byte(match.Start>>32),
			byte(match.Start>>24), byte(match.Start>>16),
			byte(match.Start>>8), byte(match.Start),
			byte(match.End>>56), byte(match.End>>48),
			byte(match.End>>40), byte(match.End>>32),
			byte(match.End>>24), byte(match.End>>16),
			byte(match.End>>8), byte(match.End),
		)
	}
	return data
}
