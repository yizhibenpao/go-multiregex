package acregexp

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"reflect"
	"strconv"
	"testing"
)

func serializableTestProgram(t testing.TB) *Program {
	t.Helper()
	program, err := CompileSet([]Rule{
		{ID: 10, Name: "literal", Expr: "abc", Priority: 2},
		{ID: 20, Name: "regex", Expr: "a+b", Priority: 1},
	}, Options{
		InputMode:              ByteMode,
		MatchMode:              FindAllNonOverlapping,
		EnableDFA:              true,
		disableExecutionShards: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return program
}

func serializableFlagsTestProgram(t testing.TB) *Program {
	t.Helper()
	program, err := CompileSet([]Rule{
		{ID: 10, Name: "caseless", Expr: "abc", Flags: FlagCaseless, Priority: 2},
		{ID: 20, Name: "regex", Expr: "a+b", Priority: 1},
	}, Options{
		InputMode: ByteMode,
		MatchMode: FindAllNonOverlapping,
		EnableDFA: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return program
}

func serializableLegacyFlagsTestProgram(t testing.TB) *Program {
	t.Helper()
	program, err := CompileSet([]Rule{
		{ID: 10, Name: "caseless", Expr: "abc", Flags: FlagCaseless, Priority: 2},
		{ID: 20, Name: "regex", Expr: "a+b", Priority: 1},
	}, Options{
		InputMode:               ByteMode,
		MatchMode:               FindAllNonOverlapping,
		EnableDFA:               true,
		disableExecutionShards:  true,
		disableOrderedExecution: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return program
}

func scanSerializableProgram(t *testing.T, program *Program, data []byte) []Match {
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
	return matches
}

type programMetadataOffsets struct {
	inputMode     int
	matchMode     int
	planRuleGroup int
	planRuleInput int
	groupKind     int
	groupRuleID   int
}

func serializedProgramMetadataOffsets(t *testing.T, wire []byte) programMetadataOffsets {
	t.Helper()
	info, payload, err := parseProgramHeader(wire)
	if err != nil {
		t.Fatal(err)
	}
	r := &binaryReader{data: payload}
	ruleCount := r.count(maxSerializedProgramRules)
	offsets := programMetadataOffsets{
		inputMode: r.off,
	}
	_ = readProgramOptions(r)
	offsets.matchMode = offsets.inputMode + 1
	for i := 0; i < ruleCount; i++ {
		r.u32()
		r.u64()
		_ = r.bytes(maxSerializedProgramStringBytes)
		_ = r.bytes(maxSerializedProgramStringBytes)
		if info.FormatVersion >= ProgramFormatV3 {
			r.u32()
		}
	}
	planRuleCount := r.count(maxSerializedProgramRules)
	for i := 0; i < planRuleCount; i++ {
		r.u32()
		_ = r.bytes(maxSerializedProgramStringBytes)
		r.u64()
		if i == 0 {
			offsets.planRuleGroup = r.off
		}
		r.u8()
		if i == 0 {
			offsets.planRuleInput = r.off
		}
		r.u8()
		r.u8()
		r.u64()
		r.u64()
		for j := 0; j < 5; j++ {
			r.u8()
		}
		for j := 0; j < 8; j++ {
			r.u64()
		}
		r.u8()
		r.u8()
	}
	groupCount := r.count(maxSerializedProgramRules)
	if groupCount > 0 {
		r.u32()
		offsets.groupKind = r.off
		r.u8()
		ruleIDCount := r.count(maxSerializedProgramRules)
		if ruleIDCount > 0 {
			offsets.groupRuleID = r.off
		}
		for i := 0; i < ruleIDCount; i++ {
			r.u32()
		}
	}
	if r.err != nil ||
		offsets.inputMode == 0 ||
		offsets.planRuleGroup == 0 ||
		offsets.planRuleInput == 0 ||
		offsets.groupKind == 0 ||
		offsets.groupRuleID == 0 {
		t.Fatalf("failed to locate serialized metadata offsets: offsets=%+v err=%v",
			offsets, r.err)
	}
	return offsets
}

type databaseMetadataOffsets struct {
	firstStart           int
	firstStateOut        int
	firstCombinationRoot int
	firstCombinationKind int
	firstCombinationLeft int
	firstACNext          int
	firstACFail          int
	firstACOutput        int
}

func serializedDatabaseMetadataOffsets(t *testing.T, wire []byte) databaseMetadataOffsets {
	t.Helper()
	if len(wire) < len(databaseMagic) {
		t.Fatal("database wire is truncated")
	}
	r := &binaryReader{data: wire[len(databaseMagic):]}
	if r.u16() != databaseFormatVersion {
		t.Fatal("unexpected database version")
	}
	r.u8()
	r.u32()
	stateCount := r.count(maxSerializedStates)
	startCount := r.count(maxSerializedStates)
	byteStartCount := r.count(maxSerializedStates)
	patternCount := r.count(maxSerializedPatterns)
	hasAC := r.u8()
	offsets := databaseMetadataOffsets{
		firstStart:           -1,
		firstStateOut:        -1,
		firstCombinationRoot: -1,
		firstCombinationKind: -1,
		firstCombinationLeft: -1,
		firstACNext:          -1,
		firstACFail:          -1,
		firstACOutput:        -1,
	}
	for i := 0; i < startCount; i++ {
		if i == 0 {
			offsets.firstStart = len(databaseMagic) + r.off
		}
		r.i32()
	}
	for i := 0; i < byteStartCount; i++ {
		if i == 0 && offsets.firstStart < 0 {
			offsets.firstStart = len(databaseMagic) + r.off
		}
		r.i32()
	}
	for i := 0; i < stateCount; i++ {
		r.u8()
		if i == 0 {
			offsets.firstStateOut = len(databaseMagic) + r.off
		}
		r.i32()
		r.i32()
		r.i32()
		r.u8()
		r.i32()
		r.u8()
		r.i32()
		rangeCount := r.count(maxSerializedStates * 2)
		for j := 0; j < rangeCount; j++ {
			r.i32()
		}
	}
	for i := 0; i < patternCount; i++ {
		r.u32()
		r.u32()
		r.u8()
		for j := 0; j < 4; j++ {
			r.u64()
		}
		r.u32()
		r.u32()
		r.i32()
		r.u8()
		r.i32()
		_ = r.bytes(maxSerializedBytes)
	}
	combinationCount := r.count(maxSerializedPatterns)
	for i := 0; i < combinationCount; i++ {
		r.i32()
		if i == 0 {
			offsets.firstCombinationRoot = len(databaseMagic) + r.off
		}
		r.i32()
		nodeCount := r.count(maxCombinationNodes)
		for j := 0; j < nodeCount; j++ {
			if i == 0 && j == 0 {
				offsets.firstCombinationKind = len(databaseMagic) + r.off
			}
			r.u8()
			if i == 0 && j == 0 {
				offsets.firstCombinationLeft = len(databaseMagic) + r.off
			}
			r.i32()
			r.i32()
			r.i32()
		}
		operandCount := r.count(maxSerializedPatterns)
		for j := 0; j < operandCount; j++ {
			r.i32()
		}
	}
	if hasAC == 1 {
		nodeCount := r.count(maxSerializedNodes)
		for i := 0; i < nodeCount; i++ {
			if i == 0 {
				offsets.firstACNext = len(databaseMagic) + r.off
			}
			for j := 0; j < 256; j++ {
				r.i32()
			}
			if i == 0 {
				offsets.firstACFail = len(databaseMagic) + r.off
			}
			r.i32()
			outputCount := r.count(maxSerializedPatterns)
			if outputCount > 0 && offsets.firstACOutput < 0 {
				offsets.firstACOutput = len(databaseMagic) + r.off
			}
			for j := 0; j < outputCount; j++ {
				r.i32()
			}
		}
	}
	if r.err != nil {
		t.Fatalf("failed to locate database metadata offsets: offsets=%+v err=%v",
			offsets, r.err)
	}
	return offsets
}

func mutateProgramPayload(t *testing.T, wire []byte, mutate func([]byte)) []byte {
	t.Helper()
	payloadOffset := len(programMagic) + 2 + 4 + 8 + sha256.Size
	malformed := append([]byte(nil), wire...)
	payload := malformed[payloadOffset:]
	mutate(payload)
	checksum := sha256.Sum256(payload)
	copy(malformed[len(programMagic)+2+4+8:], checksum[:])
	return malformed
}

func mutateEmbeddedDatabase(t *testing.T, wire, database []byte, mutate func([]byte)) []byte {
	t.Helper()
	payloadOffset := len(programMagic) + 2 + 4 + 8 + sha256.Size
	version := binary.LittleEndian.Uint16(wire[len(programMagic):])
	trailerBytes := 0
	if version >= uint16(ProgramFormatV2) {
		trailerBytes = 8
	}
	databaseOffset := len(wire) - trailerBytes - len(database)
	if databaseOffset < payloadOffset {
		t.Fatal("embedded database offset precedes program payload")
	}
	malformed := append([]byte(nil), wire...)
	mutate(malformed[databaseOffset:])
	payload := malformed[payloadOffset:]
	checksum := sha256.Sum256(payload)
	copy(malformed[len(programMagic)+2+4+8:], checksum[:])
	return malformed
}

func mutateEmbeddedDatabaseLength(t *testing.T, wire, database []byte) []byte {
	t.Helper()
	payloadOffset := len(programMagic) + 2 + 4 + 8 + sha256.Size
	version := binary.LittleEndian.Uint16(wire[len(programMagic):])
	trailerBytes := 0
	if version >= uint16(ProgramFormatV2) {
		trailerBytes = 8
	}
	databaseOffset := len(wire) - trailerBytes - len(database)
	lengthOffset := databaseOffset - 4
	if lengthOffset < payloadOffset {
		t.Fatal("embedded database length offset precedes program payload")
	}
	malformed := append([]byte(nil), wire...)
	binary.LittleEndian.PutUint32(malformed[lengthOffset:], ^uint32(0))
	payload := malformed[payloadOffset:]
	checksum := sha256.Sum256(payload)
	copy(malformed[len(programMagic)+2+4+8:], checksum[:])
	return malformed
}

func TestProgramSerializationRoundTrip(t *testing.T) {
	program := serializableTestProgram(t)
	wire, err := program.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	aliasWire, err := program.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(wire, aliasWire) {
		t.Fatal("Serialize and MarshalBinary produced different program images")
	}
	if err := ValidateProgram(wire); err != nil {
		t.Fatal(err)
	}
	if !IsValidProgram(wire) {
		t.Fatal("IsValidProgram rejected a valid image")
	}

	restored, err := DeserializeProgram(wire)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := scanSerializableProgram(t, restored, []byte("xxaaabcxaabyy")),
		scanSerializableProgram(t, program, []byte("xxaaabcxaabyy")); !reflect.DeepEqual(got, want) {
		t.Fatalf("restored matches=%v want=%v", got, want)
	}
	restoredWire, err := restored.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(restoredWire, wire) {
		t.Fatal("restored program image is not deterministic")
	}
	if !reflect.DeepEqual(restored.ExplainExecutionPlan(), program.ExplainExecutionPlan()) {
		t.Fatal("restored execution plan differs")
	}
}

func TestProgramSerializationV2RestoresOutputBudget(t *testing.T) {
	program, err := CompileSet([]Rule{{ID: 1, Expr: `(?P<x>a)`}}, Options{
		MatchMode: FindAllNonOverlapping,
		Limits:    Limits{MaxOutputMatches: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := program.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.LittleEndian.Uint16(wire[len(programMagic):]); got != programFormatVersionV2 {
		t.Fatalf("program version=%d want=%d", got, programFormatVersionV2)
	}
	if got := binary.LittleEndian.Uint32(wire[len(programMagic)+2:]); got != programCapabilitiesV2 {
		t.Fatalf("program capabilities=0x%x want=0x%x", got, programCapabilitiesV2)
	}

	restored, err := DeserializeProgram(wire)
	if err != nil {
		t.Fatal(err)
	}
	if got := restored.options.Limits.MaxOutputMatches; got != 1 {
		t.Fatalf("restored output budget=%d want=1", got)
	}
	calls := 0
	err = restored.ScanCaptures([]byte("aa"), func(CaptureMatch) bool {
		calls++
		return true
	})
	if !errors.Is(err, ErrResourceLimit) || calls != 1 {
		t.Fatalf("restored output budget error=%v calls=%d", err, calls)
	}
	restoredWire, err := restored.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(restoredWire, wire) {
		t.Fatal("restored v2 program image is not deterministic")
	}

	malformed := append([]byte(nil), wire...)
	payloadLengthOffset := len(programMagic) + 2 + 4
	payloadOffset := payloadLengthOffset + 8 + sha256.Size
	payload := append([]byte(nil), malformed[payloadOffset:]...)
	payload = payload[:len(payload)-1]
	binary.LittleEndian.PutUint64(malformed[payloadLengthOffset:], uint64(len(payload)))
	checksum := sha256.Sum256(payload)
	copy(malformed[payloadLengthOffset+8:], checksum[:])
	malformed = append(malformed[:payloadOffset], payload...)
	if err := ValidateProgram(malformed); !errors.Is(err, ErrInvalidProgramData) {
		t.Fatalf("v2 framing error=%v", err)
	}
}

func TestProgramSerializationV3PreservesRuleFlags(t *testing.T) {
	program, err := CompileSet([]Rule{
		{ID: 1, Name: "caseless", Expr: "abc", Flags: FlagCaseless},
		{ID: 2, Name: "literal", Expr: `a.b`, Flags: FlagLiteral},
		{
			ID:    3,
			Name:  "output-policy",
			Expr:  "a",
			Flags: FlagSingleMatch | FlagQuiet | FlagSOMLeftmost | FlagPrefilter,
		},
	}, Options{MatchMode: FindAllOverlapping})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := program.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.LittleEndian.Uint16(wire[len(programMagic):]); got != programFormatVersionV3 {
		t.Fatalf("program version=%d want=%d", got, programFormatVersionV3)
	}
	if got := binary.LittleEndian.Uint32(wire[len(programMagic)+2:]); got != programCapabilitiesV3 {
		t.Fatalf("program capabilities=0x%x want=%x", got, programCapabilitiesV3)
	}
	restored, err := DeserializeProgram(wire)
	if err != nil {
		t.Fatal(err)
	}
	if len(restored.rules) != 3 ||
		restored.rules[0].rule.Flags != FlagCaseless ||
		restored.rules[1].rule.Flags != FlagLiteral ||
		restored.rules[2].rule.Flags !=
			FlagSingleMatch|FlagQuiet|FlagSOMLeftmost|FlagPrefilter {
		t.Fatalf("restored rule flags=%+v", restored.rules)
	}
	input := []byte("ABC a.b")
	if got, want := scanSerializableProgram(t, restored, input),
		scanSerializableProgram(t, program, input); !reflect.DeepEqual(got, want) {
		t.Fatalf("restored flagged matches=%v want=%v", got, want)
	}
	roundTrip, err := MigrateProgram(wire, ProgramFormatV3)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(roundTrip, wire) {
		t.Fatal("v3->v3 migration changed canonical bytes")
	}
	if _, err := MigrateProgram(wire, ProgramFormatV2); !errors.Is(
		err, ErrProgramMigrationUnsupported) {
		t.Fatalf("v3->v2 rule-flag migration error=%v", err)
	}
}

func TestProgramSerializationExplicitMigrationMatrix(t *testing.T) {
	v1Program := serializableTestProgram(t)
	v1Wire, err := v1Program.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.LittleEndian.Uint16(v1Wire[len(programMagic):]); got != programFormatVersion {
		t.Fatalf("v1 version=%d want=%d", got, programFormatVersion)
	}

	v2Wire, err := MigrateProgram(v1Wire, ProgramFormatV2)
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.LittleEndian.Uint16(v2Wire[len(programMagic):]); got != programFormatVersionV2 {
		t.Fatalf("migrated v2 version=%d want=%d", got, programFormatVersionV2)
	}
	v2Program, err := DeserializeProgram(v2Wire)
	if err != nil {
		t.Fatal(err)
	}
	if got := scanSerializableProgram(t, v2Program, []byte("xxaaabcxaabyy")); !reflect.DeepEqual(
		got, scanSerializableProgram(t, v1Program, []byte("xxaaabcxaabyy"))) {
		t.Fatalf("v1->v2 matches=%v", got)
	}

	roundTripV1, err := MigrateProgram(v2Wire, ProgramFormatV1)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(roundTripV1, v1Wire) {
		t.Fatal("v2->v1 migration did not restore canonical v1 bytes")
	}

	budgeted, err := CompileSet([]Rule{{ID: 1, Expr: `a`}}, Options{
		Limits: Limits{MaxOutputMatches: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	budgetedWire, err := budgeted.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := MigrateProgram(budgetedWire, ProgramFormatV1); !errors.Is(
		err, ErrProgramMigrationUnsupported) {
		t.Fatalf("v2->v1 budget migration error=%v", err)
	}
	if _, err := MigrateProgram(v1Wire, ProgramFormatVersion(99)); !errors.Is(
		err, ErrUnsupportedProgramVersion) {
		t.Fatalf("invalid target migration error=%v", err)
	}

	v2Same, err := MigrateProgram(v2Wire, ProgramFormatV2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(v2Same, v2Wire) {
		t.Fatal("v2->v2 migration changed canonical bytes")
	}

	budgetedV2, err := MigrateProgram(budgetedWire, ProgramFormatV2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(budgetedV2, budgetedWire) {
		t.Fatal("budgeted v2->v2 migration changed canonical bytes")
	}
}

func TestProgramSerializedInfoAndSize(t *testing.T) {
	program := serializableTestProgram(t)
	v1Wire, err := program.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	v1Info, err := SerializedProgramInfo(v1Wire)
	if err != nil {
		t.Fatal(err)
	}
	if v1Info.FormatVersion != ProgramFormatV1 {
		t.Fatalf("v1 info version=%d want=%d", v1Info.FormatVersion, ProgramFormatV1)
	}
	if v1Info.Capabilities != programCapabilities {
		t.Fatalf("v1 info capabilities=0x%x want=0x%x",
			v1Info.Capabilities, programCapabilities)
	}
	if v1Info.TotalBytes != len(v1Wire) {
		t.Fatalf("v1 info total bytes=%d want=%d", v1Info.TotalBytes, len(v1Wire))
	}
	if v1Info.PayloadBytes != len(v1Wire)-len(programMagic)-2-4-8-sha256.Size {
		t.Fatalf("v1 info payload bytes=%d", v1Info.PayloadBytes)
	}
	payload := v1Wire[len(programMagic)+2+4+8+sha256.Size:]
	payloadHash := sha256.Sum256(payload)
	if !bytes.Equal(v1Info.PayloadSHA256[:], payloadHash[:]) {
		t.Fatal("v1 info checksum does not describe payload")
	}
	if got, err := SerializedProgramSize(v1Wire); err != nil || got != len(v1Wire) {
		t.Fatalf("v1 serialized size=%d err=%v", got, err)
	}

	v2Wire, err := MigrateProgram(v1Wire, ProgramFormatV2)
	if err != nil {
		t.Fatal(err)
	}
	v2Info, err := SerializedProgramInfoWithOptions(v2Wire, ProgramDeserializeOptions{
		MaxBytes: len(v2Wire),
	})
	if err != nil {
		t.Fatal(err)
	}
	if v2Info.FormatVersion != ProgramFormatV2 ||
		v2Info.Capabilities != programCapabilitiesV2 {
		t.Fatalf("v2 info=%+v", v2Info)
	}
	if v2Info.PayloadBytes != v1Info.PayloadBytes+8 {
		t.Fatalf("v2 payload bytes=%d want=%d", v2Info.PayloadBytes, v1Info.PayloadBytes+8)
	}

	for name, data := range map[string][]byte{
		"truncated": v1Wire[:len(v1Wire)-1],
		"corrupted": func() []byte {
			corrupted := append([]byte(nil), v1Wire...)
			corrupted[len(corrupted)-1] ^= 0x80
			return corrupted
		}(),
	} {
		if _, err := SerializedProgramInfo(data); err == nil {
			t.Fatalf("%s info unexpectedly accepted malformed image", name)
		}
	}
	unsupportedVersion := append([]byte(nil), v1Wire...)
	binary.LittleEndian.PutUint16(unsupportedVersion[len(programMagic):], programFormatVersionV3+1)
	if _, err := SerializedProgramInfo(unsupportedVersion); !errors.Is(
		err, ErrUnsupportedProgramVersion) {
		t.Fatalf("program info unsupported version error=%v", err)
	}
	unsupportedCapabilities := append([]byte(nil), v1Wire...)
	binary.LittleEndian.PutUint32(unsupportedCapabilities[len(programMagic)+2:],
		programCapabilities|(1<<31))
	if _, err := SerializedProgramInfo(unsupportedCapabilities); !errors.Is(
		err, ErrProgramCapabilityMismatch) {
		t.Fatalf("program info unsupported capabilities error=%v", err)
	}
	if _, err := SerializedProgramInfoWithOptions(v1Wire, ProgramDeserializeOptions{
		MaxBytes: len(v1Wire) - 1,
	}); !errors.Is(err, ErrInvalidProgramData) {
		t.Fatalf("program info MaxBytes error=%v", err)
	}
}

func TestProgramSerializationRestoresCaptureMetadata(t *testing.T) {
	program, err := CompileSet([]Rule{
		{ID: 7, Name: "capture", Expr: `(?P<head>a+)(b)`},
	}, Options{
		MatchMode: FindAllNonOverlapping,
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
	want := captureResults(t, program, []byte("aaab"))
	got := captureResults(t, restored, []byte("aaab"))
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("restored captures=%v want=%v", got, want)
	}
}

func TestProgramSerializationRejectsCorruptionAndUnsupportedHeaders(t *testing.T) {
	program := serializableTestProgram(t)
	wire, err := program.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	corrupted := append([]byte(nil), wire...)
	corrupted[len(corrupted)-1] ^= 0x80
	if err := ValidateProgram(corrupted); !errors.Is(err, ErrProgramChecksumMismatch) {
		t.Fatalf("bit-flipped program error=%v", err)
	}

	unsupportedVersion := append([]byte(nil), wire...)
	binary.LittleEndian.PutUint16(unsupportedVersion[len(programMagic):], programFormatVersionV3+1)
	if err := ValidateProgram(unsupportedVersion); !errors.Is(err, ErrUnsupportedProgramVersion) {
		t.Fatalf("unsupported version error=%v", err)
	}

	unsupportedCapabilities := append([]byte(nil), wire...)
	binary.LittleEndian.PutUint32(unsupportedCapabilities[len(programMagic)+2:], programCapabilities|(1<<31))
	if err := ValidateProgram(unsupportedCapabilities); !errors.Is(err, ErrProgramCapabilityMismatch) {
		t.Fatalf("unsupported capability error=%v", err)
	}

	if err := ValidateProgram(wire[:len(wire)-1]); !errors.Is(err, ErrInvalidProgramData) {
		t.Fatalf("truncated program error=%v", err)
	}

	database, err := program.db.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	planMismatch := append([]byte(nil), wire...)
	payloadOffset := len(programMagic) + 2 + 4 + 8 + sha256.Size
	payload := planMismatch[payloadOffset:]
	planEnd := len(payload) - len(database) - 4
	if planEnd <= 0 {
		t.Fatal("program payload has no execution plan")
	}
	// Keep the plan structurally valid while changing a derived estimate.
	// The final fields are EstimatedProgramBytes, HasUnboundedRule and
	// ShardCount, so the estimate begins 25 bytes before planEnd.
	payload[planEnd-25] ^= 1
	checksum := sha256.Sum256(payload)
	copy(planMismatch[len(programMagic)+2+4+8:], checksum[:])
	if err := ValidateProgram(planMismatch); !errors.Is(err, ErrProgramCapabilityMismatch) {
		t.Fatalf("execution plan mismatch error=%v", err)
	}
}

func TestProgramSerializationRejectsUnknownRuleFlags(t *testing.T) {
	program := serializableFlagsTestProgram(t)
	wire, err := program.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	payloadOffset := len(programMagic) + 2 + 4 + 8 + sha256.Size
	payload := wire[payloadOffset:]
	offset := 4 + 4 + 8
	offset += 4 + len(program.rules[0].rule.Name)
	offset += 4 + len(program.rules[0].rule.Expr)
	if offset+4 > len(payload) {
		t.Fatalf("v3 flags offset=%d payload=%d", offset, len(payload))
	}
	binary.LittleEndian.PutUint32(payload[offset:], uint32(1<<31))
	checksum := sha256.Sum256(payload)
	copy(wire[len(programMagic)+2+4+8:], checksum[:])
	if err := ValidateProgram(wire); !errors.Is(err, ErrProgramCapabilityMismatch) {
		t.Fatalf("unknown rule flags error=%v", err)
	}
	if _, err := DeserializeProgram(wire); !errors.Is(err, ErrProgramCapabilityMismatch) {
		t.Fatalf("unknown rule flags deserialize error=%v", err)
	}
}

func TestProgramDeserializeOptionsAndReceiverRollback(t *testing.T) {
	wire, err := serializableTestProgram(t).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DeserializeProgramWithOptions(wire, ProgramDeserializeOptions{
		MaxBytes: len(wire) - 1,
	}); !errors.Is(err, ErrInvalidProgramData) {
		t.Fatalf("MaxBytes error=%v", err)
	}
	if _, err := DeserializeProgramWithOptions(wire, ProgramDeserializeOptions{
		MaxRules: 1,
	}); !errors.Is(err, ErrInvalidProgramData) {
		t.Fatalf("MaxRules error=%v", err)
	}
	if _, err := DeserializeProgramWithOptions(wire, ProgramDeserializeOptions{
		MaxStringBytes: 2,
	}); !errors.Is(err, ErrInvalidProgramData) {
		t.Fatalf("MaxStringBytes error=%v", err)
	}
	if _, err := DeserializeProgramWithOptions(wire, ProgramDeserializeOptions{
		Database: DeserializeOptions{MaxPatterns: 1},
	}); !errors.Is(err, ErrInvalidProgramData) {
		t.Fatalf("database budget error=%v", err)
	}
	if _, err := DeserializeProgramWithOptions(wire, ProgramDeserializeOptions{
		MaxRules: -1,
	}); !errors.Is(err, ErrInvalidDeserializeOptions) {
		t.Fatalf("negative program option error=%v", err)
	}
	if _, err := DeserializeProgramWithOptions(wire, ProgramDeserializeOptions{
		MaxStringBytes: maxSerializedProgramStringBytes + 1,
	}); !errors.Is(err, ErrInvalidDeserializeOptions) {
		t.Fatalf("over-hard program option error=%v", err)
	}

	target, err := DeserializeProgram(wire)
	if err != nil {
		t.Fatal(err)
	}
	before, err := target.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if err := target.UnmarshalBinary(wire[:len(wire)-1]); err == nil {
		t.Fatal("truncated image unexpectedly loaded")
	}
	after, err := target.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("failed program load changed receiver")
	}
}

func TestProgramDeserializeCombinationBudgets(t *testing.T) {
	program, err := CompileSet([]Rule{
		{ID: 1, Expr: "foo"},
		{ID: 2, Expr: "bar"},
		{ID: 3, Expr: "1&(2|1)", Flags: FlagCombination},
	}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := program.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	for name, options := range map[string]ProgramDeserializeOptions{
		"combination nodes": {
			Database: DeserializeOptions{MaxCombinationNodes: 2},
		},
		"combination depth": {
			Database: DeserializeOptions{MaxCombinationDepth: 1},
		},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := DeserializeProgramWithOptions(wire, options); !errors.Is(
				err, ErrInvalidProgramData) {
				t.Fatalf("options=%+v error=%v", options, err)
			}
		})
	}
}

func TestPortableProgramIntegerAndBooleanDecoding(t *testing.T) {
	maxInt := int(^uint(0) >> 1)
	values := []struct {
		name  string
		value int64
		want  int
	}{
		{name: "minimum", value: int64(-maxInt - 1), want: -maxInt - 1},
		{name: "maximum", value: int64(maxInt), want: maxInt},
	}
	for _, tc := range values {
		t.Run(tc.name, func(t *testing.T) {
			var encoded [8]byte
			binary.LittleEndian.PutUint64(encoded[:], uint64(tc.value))
			reader := &binaryReader{data: encoded[:]}
			if got := programReadInt(reader); got != tc.want || reader.err != nil {
				t.Fatalf("decoded int=%d err=%v want=%d", got, reader.err, tc.want)
			}
		})
	}

	if strconv.IntSize == 32 {
		var overflow [8]byte
		binary.LittleEndian.PutUint64(overflow[:], uint64(int64(maxInt))+1)
		reader := &binaryReader{data: overflow[:]}
		_ = programReadInt(reader)
		if reader.err == nil {
			t.Fatal("integer overflow was accepted")
		}
	}

	var signedOverflow [8]byte
	binary.LittleEndian.PutUint64(signedOverflow[:], uint64(1)<<63)
	signedReader := &binaryReader{data: signedOverflow[:]}
	_ = programReadInt64(signedReader)
	if signedReader.err == nil {
		t.Fatal("signed int64 overflow was accepted")
	}

	for _, value := range []byte{2, 255} {
		reader := &binaryReader{data: []byte{value}}
		_ = programReadBool(reader)
		if reader.err == nil {
			t.Fatalf("invalid boolean %d was accepted", value)
		}
	}
}

func TestProgramSerializationRejectsSignedInt64Overflow(t *testing.T) {
	program := serializableTestProgram(t)
	wire, err := program.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}

	const (
		ruleCountBytes    = 4
		optionBytes       = 1 + 1 + 1 + 1 + 4 + 1
		precedingIntBytes = 11 * 8
	)
	payloadOffset := len(programMagic) + 2 + 4 + 8 + sha256.Size
	payload := append([]byte(nil), wire[payloadOffset:]...)
	maxACOffset := ruleCountBytes + optionBytes + precedingIntBytes
	if maxACOffset+8 > len(payload) {
		t.Fatalf("MaxACBytes offset=%d payload=%d", maxACOffset, len(payload))
	}
	binary.LittleEndian.PutUint64(payload[maxACOffset:], uint64(1)<<63)
	checksum := sha256.Sum256(payload)
	malformed := append([]byte(nil), wire[:payloadOffset]...)
	copy(malformed[len(programMagic)+2+4+8:], checksum[:])
	malformed = append(malformed, payload...)

	if err := ValidateProgram(malformed); !errors.Is(err, ErrInvalidProgramData) {
		t.Fatalf("signed int64 overflow validation error=%v", err)
	}
	if _, err := DeserializeProgram(malformed); !errors.Is(err, ErrInvalidProgramData) {
		t.Fatalf("signed int64 overflow deserialize error=%v", err)
	}

	target, err := DeserializeProgram(wire)
	if err != nil {
		t.Fatal(err)
	}
	before, err := target.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if err := target.UnmarshalBinary(malformed); !errors.Is(err, ErrInvalidProgramData) {
		t.Fatalf("signed int64 overflow receiver error=%v", err)
	}
	after, err := target.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("signed int64 overflow changed receiver")
	}
}

func TestProgramSerializationRejectsInvalidMetadataEnumsAndIndexes(t *testing.T) {
	wire, err := serializableTestProgram(t).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	offsets := serializedProgramMetadataOffsets(t, wire)
	tests := []struct {
		name   string
		mutate func([]byte)
	}{
		{
			name: "input mode",
			mutate: func(payload []byte) {
				payload[offsets.inputMode] = 99
			},
		},
		{
			name: "match mode",
			mutate: func(payload []byte) {
				payload[offsets.matchMode] = 99
			},
		},
		{
			name: "rule group",
			mutate: func(payload []byte) {
				payload[offsets.planRuleGroup] = 99
			},
		},
		{
			name: "rule input mode",
			mutate: func(payload []byte) {
				payload[offsets.planRuleInput] = 99
			},
		},
		{
			name: "group kind",
			mutate: func(payload []byte) {
				payload[offsets.groupKind] = 99
			},
		},
		{
			name: "unknown group rule id",
			mutate: func(payload []byte) {
				binary.LittleEndian.PutUint32(payload[offsets.groupRuleID:], ^uint32(0))
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			malformed := mutateProgramPayload(t, wire, tc.mutate)
			if err := ValidateProgram(malformed); !errors.Is(err, ErrInvalidProgramData) {
				t.Fatalf("validation error=%v", err)
			}
			if _, err := DeserializeProgram(malformed); !errors.Is(
				err, ErrInvalidProgramData) {
				t.Fatalf("deserialize error=%v", err)
			}
		})
	}
}

func TestProgramSerializationRejectsEmbeddedDatabaseStateEdges(t *testing.T) {
	program := serializableTestProgram(t)
	wire, err := program.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	database, err := program.db.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	offsets := serializedDatabaseMetadataOffsets(t, database)
	if offsets.firstStart < 0 ||
		offsets.firstStateOut < 0 ||
		offsets.firstACNext < 0 ||
		offsets.firstACFail < 0 {
		t.Fatalf("missing NFA/AC offsets: %+v", offsets)
	}
	tests := []struct {
		name   string
		offset int
	}{
		{name: "nfa start", offset: offsets.firstStart},
		{name: "nfa edge", offset: offsets.firstStateOut},
		{name: "ac transition", offset: offsets.firstACNext},
		{name: "ac failure", offset: offsets.firstACFail},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			malformed := mutateEmbeddedDatabase(t, wire, database, func(data []byte) {
				binary.LittleEndian.PutUint32(data[tc.offset:], uint32(1<<31-1))
			})
			if err := ValidateProgram(malformed); !errors.Is(err, ErrInvalidProgramData) {
				t.Fatalf("validation error=%v", err)
			}
			if _, err := DeserializeProgram(malformed); !errors.Is(
				err, ErrInvalidProgramData) {
				t.Fatalf("deserialize error=%v", err)
			}

			target, err := DeserializeProgram(wire)
			if err != nil {
				t.Fatal(err)
			}
			before, err := target.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			if err := target.UnmarshalBinary(malformed); !errors.Is(
				err, ErrInvalidProgramData) {
				t.Fatalf("receiver error=%v", err)
			}
			after, err := target.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) {
				t.Fatal("failed embedded database load changed receiver")
			}
		})
	}
}

func TestProgramSerializationRejectsEmbeddedCombinationAndACOutputIndexes(t *testing.T) {
	program, err := CompileSet([]Rule{
		{ID: 1, Expr: "foo"},
		{ID: 2, Expr: "bar"},
		{ID: 3, Expr: "1&2", Flags: FlagCombination},
	}, Options{MatchMode: FindAllNonOverlapping})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := program.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	database, err := program.db.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	offsets := serializedDatabaseMetadataOffsets(t, database)
	if offsets.firstCombinationRoot < 0 ||
		offsets.firstCombinationKind < 0 ||
		offsets.firstCombinationLeft < 0 ||
		offsets.firstACOutput < 0 {
		t.Fatalf("missing combination/AC offsets: %+v", offsets)
	}
	tests := []struct {
		name   string
		offset int
		value  uint32
	}{
		{name: "combination root", offset: offsets.firstCombinationRoot, value: uint32(1<<31 - 1)},
		{name: "combination node kind", offset: offsets.firstCombinationKind, value: 99},
		{name: "combination node edge", offset: offsets.firstCombinationLeft, value: uint32(1<<31 - 1)},
		{name: "AC output index", offset: offsets.firstACOutput, value: uint32(1<<31 - 1)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			malformed := mutateEmbeddedDatabase(t, wire, database, func(data []byte) {
				binary.LittleEndian.PutUint32(data[tc.offset:], tc.value)
			})
			if err := ValidateProgram(malformed); !errors.Is(err, ErrInvalidProgramData) {
				t.Fatalf("validation error=%v", err)
			}
			if _, err := DeserializeProgram(malformed); !errors.Is(
				err, ErrInvalidProgramData) {
				t.Fatalf("deserialize error=%v", err)
			}
		})
	}
}

func TestProgramSerializationRejectsEmbeddedDatabaseLengthOverflow(t *testing.T) {
	tests := []struct {
		name    string
		program *Program
	}{
		{name: "v1", program: serializableTestProgram(t)},
		{name: "v3", program: serializableFlagsTestProgram(t)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			wire, err := tc.program.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			database, err := tc.program.db.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			malformed := mutateEmbeddedDatabaseLength(t, wire, database)
			if err := ValidateProgram(malformed); !errors.Is(err, ErrInvalidProgramData) {
				t.Fatalf("validation error=%v", err)
			}
			if _, err := DeserializeProgram(malformed); !errors.Is(
				err, ErrInvalidProgramData) {
				t.Fatalf("deserialize error=%v", err)
			}
		})
	}
}

func FuzzDeserializeProgramMalformed(f *testing.F) {
	wire, err := serializableTestProgram(f).MarshalBinary()
	if err != nil {
		f.Fatal(err)
	}
	v2Program, err := CompileSet([]Rule{{ID: 1, Expr: `(?P<x>a)`}}, Options{
		Limits: Limits{MaxOutputMatches: 1},
	})
	if err != nil {
		f.Fatal(err)
	}
	v2Wire, err := v2Program.MarshalBinary()
	if err != nil {
		f.Fatal(err)
	}
	v3Wire, err := serializableFlagsTestProgram(f).MarshalBinary()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(wire)
	f.Add(v2Wire)
	f.Add(v3Wire)
	f.Add([]byte{})
	f.Add([]byte("ACRXPRG\x01"))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		program, err := DeserializeProgramWithOptions(data, ProgramDeserializeOptions{
			MaxBytes:       1 << 20,
			MaxRules:       64,
			MaxStringBytes: 1 << 12,
			Database:       DeserializeOptions{MaxBytes: 1 << 20, MaxStates: 4096, MaxPatterns: 64, MaxACNodes: 4096, MaxCombinationNodes: 4096, MaxCombinationDepth: 64, MaxLiteralBytes: 1 << 16},
		})
		if err != nil {
			return
		}
		_ = program.Explain()
		_ = scanSerializableProgram(t, program, []byte("abc"))
	})
}

func FuzzProgramMetadataMalformedLifecycle(f *testing.F) {
	v1Wire, err := serializableTestProgram(f).MarshalBinary()
	if err != nil {
		f.Fatal(err)
	}
	v2Program, err := CompileSet([]Rule{{ID: 1, Expr: `(?P<x>a)`}}, Options{
		Limits: Limits{MaxOutputMatches: 1},
	})
	if err != nil {
		f.Fatal(err)
	}
	v2Wire, err := v2Program.MarshalBinary()
	if err != nil {
		f.Fatal(err)
	}
	v3Wire, err := serializableFlagsTestProgram(f).MarshalBinary()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(v1Wire)
	f.Add(v2Wire)
	f.Add(v3Wire)
	f.Add([]byte{})
	f.Add([]byte("ACRXPRG\x01"))
	prefix := v1Wire
	if len(prefix) > 32 {
		prefix = prefix[:32]
	}
	f.Add(append([]byte(nil), prefix...))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		options := ProgramDeserializeOptions{
			MaxBytes:       1 << 20,
			MaxRules:       64,
			MaxStringBytes: 1 << 12,
			Database: DeserializeOptions{
				MaxBytes:            1 << 20,
				MaxStates:           4096,
				MaxPatterns:         64,
				MaxACNodes:          4096,
				MaxCombinationNodes: 4096,
				MaxCombinationDepth: 64,
				MaxLiteralBytes:     1 << 16,
			},
		}
		_, _ = SerializedProgramInfoWithOptions(data, options)
		_, _ = SerializedProgramSizeWithOptions(data, options)
		_, _ = MigrateProgram(data, ProgramFormatV1)
		_, _ = MigrateProgram(data, ProgramFormatV2)
		_, _ = MigrateProgram(data, ProgramFormatV3)
	})
}
