package acregexp

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"reflect"
)

var programMagic = []byte("ACRXPRG\x01")

// ProgramFormatVersion identifies a supported serialized Program wire format.
// Formats are architecture-independent and must be migrated explicitly.
type ProgramFormatVersion uint16

const (
	ProgramFormatV1 ProgramFormatVersion = 1
	ProgramFormatV2 ProgramFormatVersion = 2
	ProgramFormatV3 ProgramFormatVersion = 3
)

const (
	// ProgramCapabilityRules indicates that the image contains canonical
	// user rules.
	ProgramCapabilityRules uint32 = 1 << 0
	// ProgramCapabilityDatabase indicates that the image contains the
	// validated compiled Database image.
	ProgramCapabilityDatabase uint32 = 1 << 1
	// ProgramCapabilityCompileOptions indicates that the image contains the
	// compile options needed to rebuild the Program.
	ProgramCapabilityCompileOptions uint32 = 1 << 2
	// ProgramCapabilityOutputBudget indicates that the image contains the
	// v2 output callback budget field.
	ProgramCapabilityOutputBudget uint32 = 1 << 3
	// ProgramCapabilityRuleFlags indicates that each serialized rule carries
	// its expression-level Flags value.
	ProgramCapabilityRuleFlags uint32 = 1 << 4
)

const (
	programFormatVersion            uint16 = uint16(ProgramFormatV1)
	programFormatVersionV2          uint16 = uint16(ProgramFormatV2)
	programFormatVersionV3          uint16 = uint16(ProgramFormatV3)
	programCapabilityRules                 = ProgramCapabilityRules
	programCapabilityDatabase              = ProgramCapabilityDatabase
	programCapabilityCompileOptions        = ProgramCapabilityCompileOptions
	programCapabilityOutputBudget          = ProgramCapabilityOutputBudget
	programCapabilityRuleFlags             = ProgramCapabilityRuleFlags
	programCapabilities                    = programCapabilityRules | programCapabilityDatabase | programCapabilityCompileOptions
	programCapabilitiesV2                  = programCapabilities | programCapabilityOutputBudget
	programCapabilitiesV3                  = programCapabilitiesV2 | programCapabilityRuleFlags
	maxSerializedProgramBytes              = maxSerializedBytes
	maxSerializedProgramRules              = maxSerializedPatterns
	maxSerializedProgramStringBytes        = 1 << 24
)

// ProgramSerializedInfo describes the validated framing of a serialized
// Program without retaining a decoded Program.
type ProgramSerializedInfo struct {
	FormatVersion ProgramFormatVersion
	Capabilities  uint32
	PayloadBytes  int
	TotalBytes    int
	PayloadSHA256 [sha256.Size]byte
}

// ProgramDeserializeOptions bounds work and retained decoded storage for one
// serialized Program load. Zero values select fixed implementation defaults.
type ProgramDeserializeOptions struct {
	MaxBytes       int
	MaxRules       int
	MaxStringBytes int
	Database       DeserializeOptions
}

func normalizeProgramDeserializeOptions(options ProgramDeserializeOptions) (ProgramDeserializeOptions, error) {
	if options.MaxBytes < 0 || options.MaxRules < 0 || options.MaxStringBytes < 0 {
		return ProgramDeserializeOptions{}, fmt.Errorf("%w: program limits cannot be negative",
			ErrInvalidDeserializeOptions)
	}
	if options.MaxBytes == 0 {
		options.MaxBytes = maxSerializedProgramBytes
	}
	if options.MaxRules == 0 {
		options.MaxRules = maxSerializedProgramRules
	}
	if options.MaxStringBytes == 0 {
		options.MaxStringBytes = maxSerializedProgramStringBytes
	}
	if options.MaxBytes > maxSerializedProgramBytes ||
		options.MaxRules > maxSerializedProgramRules ||
		options.MaxStringBytes > maxSerializedProgramStringBytes {
		return ProgramDeserializeOptions{}, fmt.Errorf("%w: program limits exceed hard safety bounds",
			ErrInvalidDeserializeOptions)
	}
	var err error
	options.Database, err = normalizeDeserializeOptions(options.Database)
	if err != nil {
		return ProgramDeserializeOptions{}, err
	}
	return options, nil
}

func programWriteInt(w *binaryWriter, value int) {
	w.u64(uint64(int64(value)))
}

func programWriteInt64(w *binaryWriter, value int64) {
	w.u64(uint64(value))
}

func programWriteBool(w *binaryWriter, value bool) {
	if value {
		w.u8(1)
		return
	}
	w.u8(0)
}

func programWriteString(w *binaryWriter, value string) error {
	if len(value) > maxSerializedProgramStringBytes {
		return fmt.Errorf("%w: serialized program string exceeds limit",
			ErrInvalidProgram)
	}
	w.bytes([]byte(value))
	return nil
}

func programReadInt(r *binaryReader) int {
	value := int64(r.u64())
	if r.err != nil {
		return 0
	}
	converted := int(value)
	if int64(converted) != value {
		r.err = fmt.Errorf("serialized program integer overflows int")
		return 0
	}
	return converted
}

func programReadInt64(r *binaryReader) int64 {
	value := r.u64()
	if r.err != nil {
		return 0
	}
	if value > math.MaxInt64 {
		r.err = fmt.Errorf("serialized program int64 overflows")
		return 0
	}
	return int64(value)
}

func programReadBool(r *binaryReader) bool {
	value := r.u8()
	if value > 1 {
		r.err = fmt.Errorf("invalid serialized program boolean")
		return false
	}
	return value == 1
}

func programReadString(r *binaryReader, max int) string {
	value := r.bytes(max)
	if r.err != nil {
		return ""
	}
	return string(value)
}

func writeProgramLimits(w *binaryWriter, limits Limits) {
	programWriteInt(w, limits.MaxPatternBytes)
	programWriteInt(w, limits.MaxASTDepth)
	programWriteInt(w, limits.MaxASTNodes)
	programWriteInt(w, limits.MaxAlternationBranches)
	programWriteInt(w, limits.MaxRepeatCount)
	programWriteInt(w, limits.MaxCharClassRanges)
	programWriteInt(w, limits.MaxGuardNodes)
	programWriteInt(w, limits.MaxGuardClauses)
	programWriteInt(w, limits.MaxLiteralsPerClause)
	programWriteInt(w, limits.MaxLiteralBytes)
	programWriteInt(w, limits.MaxProofStates)
	programWriteInt64(w, limits.MaxACBytes)
	programWriteInt(w, limits.MaxActivationWindow)
	programWriteInt(w, limits.MaxNFAStates)
	programWriteInt(w, limits.MaxDFAStates)
	programWriteInt64(w, limits.MaxDFABytes)
	programWriteInt(w, limits.MaxShardNFAStates)
	programWriteInt64(w, limits.MaxShardACBytes)
	programWriteInt(w, limits.MaxTotalNFAStates)
	programWriteInt64(w, limits.MaxTotalACBytes)
	programWriteInt64(w, limits.MaxTotalBytes)
	programWriteInt64(w, limits.MaxRuntimeBytes)
	programWriteInt(w, limits.MaxBufferedBytes)
	programWriteInt64(w, limits.MaxReplayBytes)
	programWriteInt64(w, limits.MaxCaptureBytes)
	programWriteInt64(w, limits.MaxCaptureInputBytes)
}

func readProgramLimits(r *binaryReader) Limits {
	return Limits{
		MaxPatternBytes:        programReadInt(r),
		MaxASTDepth:            programReadInt(r),
		MaxASTNodes:            programReadInt(r),
		MaxAlternationBranches: programReadInt(r),
		MaxRepeatCount:         programReadInt(r),
		MaxCharClassRanges:     programReadInt(r),
		MaxGuardNodes:          programReadInt(r),
		MaxGuardClauses:        programReadInt(r),
		MaxLiteralsPerClause:   programReadInt(r),
		MaxLiteralBytes:        programReadInt(r),
		MaxProofStates:         programReadInt(r),
		MaxACBytes:             programReadInt64(r),
		MaxActivationWindow:    programReadInt(r),
		MaxNFAStates:           programReadInt(r),
		MaxDFAStates:           programReadInt(r),
		MaxDFABytes:            programReadInt64(r),
		MaxShardNFAStates:      programReadInt(r),
		MaxShardACBytes:        programReadInt64(r),
		MaxTotalNFAStates:      programReadInt(r),
		MaxTotalACBytes:        programReadInt64(r),
		MaxTotalBytes:          programReadInt64(r),
		MaxRuntimeBytes:        programReadInt64(r),
		MaxBufferedBytes:       programReadInt(r),
		MaxReplayBytes:         programReadInt64(r),
		MaxCaptureBytes:        programReadInt64(r),
		MaxCaptureInputBytes:   programReadInt64(r),
	}
}

func writeProgramOptions(w *binaryWriter, options Options) {
	w.u8(uint8(options.InputMode))
	w.u8(uint8(options.MatchMode))
	programWriteBool(w, options.EnableWM)
	programWriteBool(w, options.EnableDFA)
	w.u32(options.DFAPromoteAfter)
	programWriteBool(w, options.DisablePrefilter)
	writeProgramLimits(w, options.Limits)
}

func readProgramOptions(r *binaryReader) Options {
	return Options{
		InputMode:        InputMode(r.u8()),
		MatchMode:        MatchMode(r.u8()),
		EnableWM:         programReadBool(r),
		EnableDFA:        programReadBool(r),
		DFAPromoteAfter:  r.u32(),
		DisablePrefilter: programReadBool(r),
		Limits:           readProgramLimits(r),
	}
}

func writeExecutionPlan(w *binaryWriter, plan ExecutionPlan) error {
	if len(plan.Rules) > maxSerializedProgramRules ||
		len(plan.Groups) > maxSerializedProgramRules {
		return fmt.Errorf("%w: execution plan count exceeds limit", ErrInvalidProgram)
	}
	w.u32(uint32(len(plan.Rules)))
	for _, rule := range plan.Rules {
		w.u32(rule.RuleID)
		if err := programWriteString(w, rule.Name); err != nil {
			return err
		}
		programWriteInt(w, rule.Priority)
		w.u8(uint8(rule.Group))
		w.u8(uint8(rule.InputMode))
		programWriteBool(w, rule.Nullable)
		w.u64(rule.MinLen)
		w.u64(rule.MaxLen)
		programWriteBool(w, rule.HasAssertions)
		programWriteBool(w, rule.HasCaptures)
		programWriteBool(w, rule.HasMatchStartReset)
		programWriteBool(w, rule.HasApproximate)
		programWriteBool(w, rule.HasCombination)
		programWriteInt(w, rule.NFAStates)
		programWriteInt(w, rule.EpsilonBranches)
		programWriteInt(w, rule.RepeatDepth)
		programWriteInt(w, rule.MaxAlternateWidth)
		programWriteInt(w, rule.RequiredLiteralCount)
		programWriteInt(w, rule.RequiredLiteralBytes)
		programWriteInt(w, rule.FixedPrefixBytes)
		programWriteInt(w, rule.FixedSuffixBytes)
		programWriteBool(w, rule.DFAEligible)
		programWriteBool(w, rule.WindowEligible)
	}
	w.u32(uint32(len(plan.Groups)))
	for _, group := range plan.Groups {
		if len(group.RuleIDs) > maxSerializedProgramRules ||
			len(group.Shards) > maxSerializedProgramRules {
			return fmt.Errorf("%w: execution group count exceeds limit", ErrInvalidProgram)
		}
		w.u32(group.ID)
		w.u8(uint8(group.Kind))
		writeProgramUint32s(w, group.RuleIDs)
		programWriteInt(w, group.EstimatedNFAStates)
		programWriteInt64(w, group.EstimatedACBytes)
		w.u64(group.MaxMatchLen)
		programWriteBool(w, group.HasUnboundedRule)
		writeProgramLimits(w, group.Limits)
		w.u32(uint32(len(group.Shards)))
		for _, shard := range group.Shards {
			if len(shard.RuleIDs) > maxSerializedProgramRules {
				return fmt.Errorf("%w: execution shard rule count exceeds limit",
					ErrInvalidProgram)
			}
			w.u32(shard.ID)
			writeProgramUint32s(w, shard.RuleIDs)
			programWriteInt(w, shard.EstimatedNFAStates)
			programWriteInt64(w, shard.EstimatedACBytes)
			writeProgramLimits(w, shard.Limits)
		}
	}
	programWriteInt(w, plan.TotalRuleCount)
	programWriteInt(w, plan.EstimatedNFAStates)
	programWriteInt64(w, plan.EstimatedACBytes)
	programWriteInt64(w, plan.EstimatedNFABytes)
	programWriteInt64(w, plan.EstimatedIndexBytes)
	programWriteInt64(w, plan.EstimatedMetadataBytes)
	programWriteInt64(w, plan.EstimatedShardBytes)
	programWriteInt64(w, plan.EstimatedProgramBytes)
	programWriteInt64(w, plan.MaxProgramBytes)
	programWriteBool(w, plan.HasUnboundedRule)
	programWriteInt(w, plan.ShardCount)
	return nil
}

func writeProgramUint32s(w *binaryWriter, values []uint32) {
	w.u32(uint32(len(values)))
	for _, value := range values {
		w.u32(value)
	}
}

func readProgramUint32s(r *binaryReader, max int) []uint32 {
	count := r.count(max)
	if r.err != nil {
		return nil
	}
	values := make([]uint32, count)
	for i := range values {
		values[i] = r.u32()
	}
	return values
}

func readExecutionPlan(r *binaryReader, options ProgramDeserializeOptions) ExecutionPlan {
	plan := ExecutionPlan{}
	ruleCount := r.count(options.MaxRules)
	plan.Rules = make([]RuleComplexity, ruleCount)
	for i := range plan.Rules {
		rule := &plan.Rules[i]
		rule.RuleID = r.u32()
		rule.Name = programReadString(r, options.MaxStringBytes)
		rule.Priority = programReadInt(r)
		rule.Group = ExecutionGroupKind(r.u8())
		rule.InputMode = InputMode(r.u8())
		rule.Nullable = programReadBool(r)
		rule.MinLen = r.u64()
		rule.MaxLen = r.u64()
		rule.HasAssertions = programReadBool(r)
		rule.HasCaptures = programReadBool(r)
		rule.HasMatchStartReset = programReadBool(r)
		rule.HasApproximate = programReadBool(r)
		rule.HasCombination = programReadBool(r)
		rule.NFAStates = programReadInt(r)
		rule.EpsilonBranches = programReadInt(r)
		rule.RepeatDepth = programReadInt(r)
		rule.MaxAlternateWidth = programReadInt(r)
		rule.RequiredLiteralCount = programReadInt(r)
		rule.RequiredLiteralBytes = programReadInt(r)
		rule.FixedPrefixBytes = programReadInt(r)
		rule.FixedSuffixBytes = programReadInt(r)
		rule.DFAEligible = programReadBool(r)
		rule.WindowEligible = programReadBool(r)
	}
	groupCount := r.count(options.MaxRules)
	plan.Groups = make([]ExecutionGroupPlan, groupCount)
	for i := range plan.Groups {
		group := &plan.Groups[i]
		group.ID = r.u32()
		group.Kind = ExecutionGroupKind(r.u8())
		group.RuleIDs = readProgramUint32s(r, options.MaxRules)
		group.EstimatedNFAStates = programReadInt(r)
		group.EstimatedACBytes = programReadInt64(r)
		group.MaxMatchLen = r.u64()
		group.HasUnboundedRule = programReadBool(r)
		group.Limits = readProgramLimits(r)
		shardCount := r.count(options.MaxRules)
		group.Shards = make([]ExecutionShardPlan, shardCount)
		for j := range group.Shards {
			shard := &group.Shards[j]
			shard.ID = r.u32()
			shard.RuleIDs = readProgramUint32s(r, options.MaxRules)
			shard.EstimatedNFAStates = programReadInt(r)
			shard.EstimatedACBytes = programReadInt64(r)
			shard.Limits = readProgramLimits(r)
		}
	}
	plan.TotalRuleCount = programReadInt(r)
	plan.EstimatedNFAStates = programReadInt(r)
	plan.EstimatedACBytes = programReadInt64(r)
	plan.EstimatedNFABytes = programReadInt64(r)
	plan.EstimatedIndexBytes = programReadInt64(r)
	plan.EstimatedMetadataBytes = programReadInt64(r)
	plan.EstimatedShardBytes = programReadInt64(r)
	plan.EstimatedProgramBytes = programReadInt64(r)
	plan.MaxProgramBytes = programReadInt64(r)
	plan.HasUnboundedRule = programReadBool(r)
	plan.ShardCount = programReadInt(r)
	return plan
}

func programExpressions(rules []Rule, options Options) []Expression {
	expressions := make([]Expression, len(rules))
	for i, rule := range rules {
		expressions[i] = Expression{
			ID:      rule.ID,
			Pattern: rule.Expr,
			Flags:   planRuleFlags(rule, options),
		}
		if options.MatchMode == FindAllOverlapping {
			expressions[i].Extensions = &ExpressionExtensions{HasMinLength: true}
		}
	}
	return expressions
}

func programHasPlanRuleFlags(rules []planRule) bool {
	for _, rule := range rules {
		if rule.rule.Flags != 0 {
			return true
		}
	}
	return false
}

// MarshalBinary serializes an immutable Program with an explicit,
// architecture-independent format. The payload contains user rules,
// compile options, and the validated Database image. A loader rebuilds the
// optimizer metadata from those canonical inputs and verifies that the
// resulting Database image is identical before accepting the Program.
func (p *Program) marshalBinaryAs(versionOverride ProgramFormatVersion) ([]byte, error) {
	if p == nil || p.db == nil {
		return nil, ErrInvalidProgram
	}
	if len(p.rules) == 0 || len(p.rules) > maxSerializedProgramRules {
		return nil, fmt.Errorf("%w: invalid serialized rule count", ErrInvalidProgram)
	}
	database, err := p.db.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("%w: serialize database: %v", ErrInvalidProgram, err)
	}
	payload := binaryWriter{data: make([]byte, 0, len(database)+256)}
	hasRuleFlags := programHasPlanRuleFlags(p.rules)
	writeRuleFlags := hasRuleFlags || versionOverride == ProgramFormatV3
	payload.u32(uint32(len(p.rules)))
	writeProgramOptions(&payload, p.options)
	seen := make(map[uint32]struct{}, len(p.rules))
	for _, item := range p.rules {
		if _, exists := seen[item.rule.ID]; exists {
			return nil, fmt.Errorf("%w: duplicate serialized rule id %d",
				ErrInvalidProgram, item.rule.ID)
		}
		seen[item.rule.ID] = struct{}{}
		payload.u32(item.rule.ID)
		programWriteInt(&payload, item.rule.Priority)
		if err := programWriteString(&payload, item.rule.Name); err != nil {
			return nil, err
		}
		if err := programWriteString(&payload, item.rule.Expr); err != nil {
			return nil, err
		}
		if writeRuleFlags {
			payload.u32(uint32(item.rule.Flags))
		}
	}
	if err := writeExecutionPlan(&payload, p.executionPlan); err != nil {
		return nil, err
	}
	payload.bytes(database)
	version := programFormatVersion
	capabilities := programCapabilities
	if hasRuleFlags || p.options.Limits.MaxOutputMatches != 0 {
		version = programFormatVersionV2
		capabilities = programCapabilitiesV2
		programWriteInt64(&payload, p.options.Limits.MaxOutputMatches)
		if hasRuleFlags {
			version = programFormatVersionV3
			capabilities = programCapabilitiesV3
		}
	}
	if versionOverride != 0 {
		switch versionOverride {
		case ProgramFormatV1:
			if p.options.Limits.MaxOutputMatches != 0 || hasRuleFlags {
				return nil, fmt.Errorf("%w: v1 cannot preserve output budget or rule flags",
					ErrProgramMigrationUnsupported)
			}
			version = programFormatVersion
			capabilities = programCapabilities
		case ProgramFormatV2:
			if hasRuleFlags {
				return nil, fmt.Errorf("%w: v2 cannot preserve rule flags",
					ErrProgramMigrationUnsupported)
			}
			if p.options.Limits.MaxOutputMatches == 0 {
				programWriteInt64(&payload, 0)
			}
			version = programFormatVersionV2
			capabilities = programCapabilitiesV2
		case ProgramFormatV3:
			if !hasRuleFlags {
				// v3 still carries an explicit zero output budget and the
				// rule-flag capability, so add only the missing budget field.
				if p.options.Limits.MaxOutputMatches == 0 {
					programWriteInt64(&payload, 0)
				}
			}
			version = programFormatVersionV3
			capabilities = programCapabilitiesV3
		default:
			return nil, fmt.Errorf("%w: %d", ErrUnsupportedProgramVersion, versionOverride)
		}
	}
	if len(payload.data) > maxSerializedProgramBytes {
		return nil, fmt.Errorf("%w: serialized program exceeds limit", ErrInvalidProgram)
	}
	checksum := sha256.Sum256(payload.data)
	out := binaryWriter{data: make([]byte, 0, len(programMagic)+2+4+8+len(checksum)+len(payload.data))}
	out.data = append(out.data, programMagic...)
	out.u16(version)
	out.u32(capabilities)
	out.u64(uint64(len(payload.data)))
	out.data = append(out.data, checksum[:]...)
	out.data = append(out.data, payload.data...)
	return out.data, nil
}

// MarshalBinary serializes an immutable Program with its canonical current
// format selection.
func (p *Program) MarshalBinary() ([]byte, error) {
	return p.marshalBinaryAs(0)
}

// Serialize is an idiomatic alias for MarshalBinary.
func (p *Program) Serialize() ([]byte, error) {
	return p.MarshalBinary()
}

func parseProgramHeader(data []byte) (ProgramSerializedInfo, []byte, error) {
	headerSize := len(programMagic) + 2 + 4 + 8 + sha256.Size
	if len(data) < headerSize {
		return ProgramSerializedInfo{}, nil, fmt.Errorf("%w: truncated header",
			ErrInvalidProgramData)
	}
	if !bytes.Equal(data[:len(programMagic)], programMagic) {
		return ProgramSerializedInfo{}, nil, fmt.Errorf("%w: bad magic",
			ErrInvalidProgramData)
	}
	header := data[len(programMagic):]
	version := binary.LittleEndian.Uint16(header)
	if version != programFormatVersion &&
		version != programFormatVersionV2 &&
		version != programFormatVersionV3 {
		return ProgramSerializedInfo{}, nil, fmt.Errorf("%w: %d",
			ErrUnsupportedProgramVersion, version)
	}
	capabilities := binary.LittleEndian.Uint32(header[2:])
	wantCapabilities := uint32(programCapabilities)
	if version == programFormatVersionV2 {
		wantCapabilities = uint32(programCapabilitiesV2)
	} else if version == programFormatVersionV3 {
		wantCapabilities = uint32(programCapabilitiesV3)
	}
	if capabilities&^wantCapabilities != 0 || capabilities != wantCapabilities {
		return ProgramSerializedInfo{}, nil, fmt.Errorf("%w: 0x%x",
			ErrProgramCapabilityMismatch, capabilities)
	}
	payloadLength := binary.LittleEndian.Uint64(header[6:])
	if payloadLength > uint64(len(data)-headerSize) ||
		payloadLength > uint64(math.MaxInt) ||
		payloadLength != uint64(len(data)-headerSize) {
		return ProgramSerializedInfo{}, nil, fmt.Errorf("%w: invalid payload framing",
			ErrInvalidProgramData)
	}
	var payloadSHA256 [sha256.Size]byte
	copy(payloadSHA256[:], header[14:14+sha256.Size])
	payload := data[headerSize:]
	checksum := sha256.Sum256(payload)
	if !bytes.Equal(payloadSHA256[:], checksum[:]) {
		return ProgramSerializedInfo{}, nil, ErrProgramChecksumMismatch
	}
	return ProgramSerializedInfo{
		FormatVersion: ProgramFormatVersion(version),
		Capabilities:  capabilities,
		PayloadBytes:  len(payload),
		TotalBytes:    len(data),
		PayloadSHA256: payloadSHA256,
	}, payload, nil
}

// SerializedProgramInfo validates data and returns its format metadata
// without retaining a decoded Program.
func SerializedProgramInfo(data []byte) (ProgramSerializedInfo, error) {
	return SerializedProgramInfoWithOptions(data, ProgramDeserializeOptions{})
}

// SerializedProgramInfoWithOptions validates data with explicit resource
// limits and returns its format metadata without retaining a decoded Program.
func SerializedProgramInfoWithOptions(
	data []byte,
	options ProgramDeserializeOptions,
) (ProgramSerializedInfo, error) {
	if err := ValidateProgramWithOptions(data, options); err != nil {
		return ProgramSerializedInfo{}, err
	}
	info, _, err := parseProgramHeader(data)
	if err != nil {
		return ProgramSerializedInfo{}, err
	}
	return info, nil
}

// SerializedProgramSize validates data and returns its serialized byte size.
func SerializedProgramSize(data []byte) (int, error) {
	return SerializedProgramSizeWithOptions(data, ProgramDeserializeOptions{})
}

// SerializedProgramSizeWithOptions validates data with explicit resource
// limits and returns its serialized byte size.
func SerializedProgramSizeWithOptions(
	data []byte,
	options ProgramDeserializeOptions,
) (int, error) {
	info, err := SerializedProgramInfoWithOptions(data, options)
	if err != nil {
		return 0, err
	}
	return info.TotalBytes, nil
}

// MigrateProgram validates a serialized Program and rewrites it to one of the
// supported wire formats. Migration is explicit: unknown formats are rejected.
// Rule flags require v3 because v1/v2 do not carry a per-rule flag field.
func MigrateProgram(data []byte, target ProgramFormatVersion) ([]byte, error) {
	if target != ProgramFormatV1 &&
		target != ProgramFormatV2 &&
		target != ProgramFormatV3 {
		return nil, fmt.Errorf("%w: %d", ErrUnsupportedProgramVersion, target)
	}
	program, err := DeserializeProgram(data)
	if err != nil {
		return nil, err
	}
	return program.marshalBinaryAs(target)
}

func decodeProgramPayload(
	data []byte,
	options ProgramDeserializeOptions,
	version uint16,
) ([]Rule, Options, ExecutionPlan, []byte, error) {
	r := &binaryReader{data: data}
	ruleCount := r.count(options.MaxRules)
	if r.err != nil {
		return nil, Options{}, ExecutionPlan{}, nil, r.err
	}
	compileOptions := readProgramOptions(r)
	if r.err != nil {
		return nil, Options{}, ExecutionPlan{}, nil, r.err
	}
	rules := make([]Rule, ruleCount)
	for i := range rules {
		rules[i].ID = r.u32()
		rules[i].Priority = programReadInt(r)
		rules[i].Name = programReadString(r, options.MaxStringBytes)
		rules[i].Expr = programReadString(r, options.MaxStringBytes)
		if version >= uint16(ProgramFormatV3) {
			rules[i].Flags = Flags(r.u32())
		}
		if r.err != nil {
			return nil, Options{}, ExecutionPlan{}, nil, r.err
		}
	}
	plan := readExecutionPlan(r, options)
	if r.err != nil {
		return nil, Options{}, ExecutionPlan{}, nil, r.err
	}
	database := r.bytes(options.Database.MaxBytes)
	if r.err != nil {
		return nil, Options{}, ExecutionPlan{}, nil, r.err
	}
	if version >= 2 {
		if r.remaining() != 8 {
			return nil, Options{}, ExecutionPlan{}, nil, fmt.Errorf("serialized program output budget framing")
		}
		compileOptions.Limits.MaxOutputMatches = programReadInt64(r)
		for i := range plan.Groups {
			plan.Groups[i].Limits.MaxOutputMatches = compileOptions.Limits.MaxOutputMatches
			for j := range plan.Groups[i].Shards {
				plan.Groups[i].Shards[j].Limits.MaxOutputMatches =
					compileOptions.Limits.MaxOutputMatches
			}
		}
	}
	if r.remaining() != 0 {
		return nil, Options{}, ExecutionPlan{}, nil, fmt.Errorf("serialized program has trailing data")
	}
	return rules, compileOptions, plan, database, nil
}

func validateSerializedProgramLimits(limits Limits) error {
	if limits.MaxPatternBytes < 0 ||
		limits.MaxASTDepth < 0 ||
		limits.MaxASTNodes < 0 ||
		limits.MaxAlternationBranches < 0 ||
		limits.MaxRepeatCount < 0 ||
		limits.MaxCharClassRanges < 0 ||
		limits.MaxGuardNodes < 0 ||
		limits.MaxGuardClauses < 0 ||
		limits.MaxLiteralsPerClause < 0 ||
		limits.MaxLiteralBytes < 0 ||
		limits.MaxProofStates < 0 ||
		limits.MaxActivationWindow < 0 ||
		limits.MaxNFAStates < 0 ||
		limits.MaxDFAStates < 0 ||
		limits.MaxShardNFAStates < 0 ||
		limits.MaxTotalNFAStates < 0 ||
		limits.MaxBufferedBytes < 0 ||
		limits.MaxACBytes < 0 ||
		limits.MaxDFABytes < 0 ||
		limits.MaxShardACBytes < 0 ||
		limits.MaxTotalACBytes < 0 ||
		limits.MaxTotalBytes < 0 ||
		limits.MaxRuntimeBytes < 0 ||
		limits.MaxReplayBytes < 0 ||
		limits.MaxCaptureBytes < 0 ||
		limits.MaxCaptureInputBytes < 0 ||
		limits.MaxOutputMatches < 0 {
		return fmt.Errorf("serialized program contains negative resource limit")
	}
	return nil
}

func validateDecodedProgramMetadata(
	rules []Rule,
	options Options,
	plan ExecutionPlan,
) error {
	if options.InputMode != ByteMode && options.InputMode != UTF8Mode {
		return fmt.Errorf("serialized program contains invalid input mode")
	}
	if options.MatchMode != FindAny &&
		options.MatchMode != FindAllNonOverlapping &&
		options.MatchMode != FindAllOverlapping {
		return fmt.Errorf("serialized program contains invalid match mode")
	}
	if err := validateSerializedProgramLimits(options.Limits); err != nil {
		return err
	}
	if len(plan.Rules) != len(rules) {
		return fmt.Errorf("serialized execution plan rule count mismatch")
	}
	if plan.TotalRuleCount != len(rules) || plan.TotalRuleCount < 0 {
		return fmt.Errorf("serialized execution plan total rule count mismatch")
	}
	if plan.EstimatedNFAStates < 0 ||
		plan.EstimatedACBytes < 0 ||
		plan.EstimatedNFABytes < 0 ||
		plan.EstimatedIndexBytes < 0 ||
		plan.EstimatedMetadataBytes < 0 ||
		plan.EstimatedShardBytes < 0 ||
		plan.EstimatedProgramBytes < 0 ||
		plan.MaxProgramBytes < 0 ||
		plan.ShardCount < 0 {
		return fmt.Errorf("serialized execution plan contains negative estimate")
	}

	ruleIDs := make(map[uint32]struct{}, len(rules))
	for _, rule := range rules {
		if _, exists := ruleIDs[rule.ID]; exists {
			return fmt.Errorf("serialized program contains duplicate rule id %d", rule.ID)
		}
		ruleIDs[rule.ID] = struct{}{}
	}
	complexities := make(map[uint32]RuleComplexity, len(plan.Rules))
	for _, complexity := range plan.Rules {
		if complexity.Group > SupersetGroup {
			return fmt.Errorf("serialized execution plan contains invalid rule group %d",
				complexity.Group)
		}
		if complexity.InputMode != options.InputMode {
			return fmt.Errorf("serialized execution plan rule %d input mode mismatch",
				complexity.RuleID)
		}
		if _, exists := ruleIDs[complexity.RuleID]; !exists {
			return fmt.Errorf("serialized execution plan references unknown rule id %d",
				complexity.RuleID)
		}
		if _, exists := complexities[complexity.RuleID]; exists {
			return fmt.Errorf("serialized execution plan contains duplicate rule id %d",
				complexity.RuleID)
		}
		if complexity.MaxLen != MaxInf && complexity.MinLen > complexity.MaxLen {
			return fmt.Errorf("serialized execution plan rule %d has invalid width",
				complexity.RuleID)
		}
		if complexity.NFAStates < 0 ||
			complexity.EpsilonBranches < 0 ||
			complexity.RepeatDepth < 0 ||
			complexity.MaxAlternateWidth < 0 ||
			complexity.RequiredLiteralCount < 0 ||
			complexity.RequiredLiteralBytes < 0 ||
			complexity.FixedPrefixBytes < 0 ||
			complexity.FixedSuffixBytes < 0 {
			return fmt.Errorf("serialized execution plan rule %d has negative estimate",
				complexity.RuleID)
		}
		complexities[complexity.RuleID] = complexity
	}

	groupKinds := make(map[ExecutionGroupKind]struct{}, len(plan.Groups))
	groupIDs := make(map[uint32]struct{}, len(plan.Groups))
	groupedRuleIDs := make(map[uint32]struct{}, len(rules))
	totalShards := 0
	for _, group := range plan.Groups {
		if group.Kind > SupersetGroup {
			return fmt.Errorf("serialized execution plan contains invalid group kind %d",
				group.Kind)
		}
		if group.ID == 0 {
			return fmt.Errorf("serialized execution plan contains zero group id")
		}
		if _, exists := groupKinds[group.Kind]; exists {
			return fmt.Errorf("serialized execution plan contains duplicate group kind %d",
				group.Kind)
		}
		if _, exists := groupIDs[group.ID]; exists {
			return fmt.Errorf("serialized execution plan contains duplicate group id %d",
				group.ID)
		}
		if len(group.RuleIDs) == 0 || len(group.Shards) == 0 {
			return fmt.Errorf("serialized execution plan contains empty group")
		}
		if group.EstimatedNFAStates < 0 || group.EstimatedACBytes < 0 {
			return fmt.Errorf("serialized execution group %d has negative estimate", group.ID)
		}
		if err := validateSerializedProgramLimits(group.Limits); err != nil {
			return fmt.Errorf("group %d: %v", group.ID, err)
		}
		groupRuleIDs := make(map[uint32]struct{}, len(group.RuleIDs))
		for _, ruleID := range group.RuleIDs {
			complexity, exists := complexities[ruleID]
			if !exists {
				return fmt.Errorf("group %d references unknown rule id %d",
					group.ID, ruleID)
			}
			if complexity.Group != group.Kind {
				return fmt.Errorf("group %d rule %d has mismatched group kind",
					group.ID, ruleID)
			}
			if _, exists := groupRuleIDs[ruleID]; exists {
				return fmt.Errorf("group %d contains duplicate rule id %d",
					group.ID, ruleID)
			}
			if _, exists := groupedRuleIDs[ruleID]; exists {
				return fmt.Errorf("serialized execution plan groups rule id %d more than once",
					ruleID)
			}
			groupRuleIDs[ruleID] = struct{}{}
			groupedRuleIDs[ruleID] = struct{}{}
		}

		shardIDs := make(map[uint32]struct{}, len(group.Shards))
		shardedRuleIDs := make(map[uint32]struct{}, len(group.RuleIDs))
		for _, shard := range group.Shards {
			if shard.ID == 0 {
				return fmt.Errorf("group %d contains zero shard id", group.ID)
			}
			if _, exists := shardIDs[shard.ID]; exists {
				return fmt.Errorf("group %d contains duplicate shard id %d",
					group.ID, shard.ID)
			}
			if len(shard.RuleIDs) == 0 {
				return fmt.Errorf("group %d contains empty shard %d", group.ID, shard.ID)
			}
			if shard.EstimatedNFAStates < 0 || shard.EstimatedACBytes < 0 {
				return fmt.Errorf("group %d shard %d has negative estimate",
					group.ID, shard.ID)
			}
			if err := validateSerializedProgramLimits(shard.Limits); err != nil {
				return fmt.Errorf("group %d shard %d: %v", group.ID, shard.ID, err)
			}
			for _, ruleID := range shard.RuleIDs {
				if _, exists := groupRuleIDs[ruleID]; !exists {
					return fmt.Errorf("group %d shard %d references rule outside group",
						group.ID, shard.ID)
				}
				if _, exists := shardedRuleIDs[ruleID]; exists {
					return fmt.Errorf("group %d shards contain duplicate rule id %d",
						group.ID, ruleID)
				}
				shardedRuleIDs[ruleID] = struct{}{}
			}
			shardIDs[shard.ID] = struct{}{}
			totalShards++
		}
		if len(shardedRuleIDs) != len(groupRuleIDs) {
			return fmt.Errorf("group %d shard rule coverage mismatch", group.ID)
		}
		groupKinds[group.Kind] = struct{}{}
		groupIDs[group.ID] = struct{}{}
	}
	if len(groupedRuleIDs) != len(ruleIDs) {
		return fmt.Errorf("serialized execution plan group rule coverage mismatch")
	}
	if plan.ShardCount != totalShards {
		return fmt.Errorf("serialized execution plan shard count mismatch")
	}
	return nil
}

func decodeProgram(data []byte, options ProgramDeserializeOptions) ([]Rule, Options, ExecutionPlan, *Database, error) {
	if len(data) > options.MaxBytes {
		return nil, Options{}, ExecutionPlan{}, nil, fmt.Errorf("%w: serialized program exceeds limit",
			ErrInvalidProgramData)
	}
	info, payload, err := parseProgramHeader(data)
	if err != nil {
		return nil, Options{}, ExecutionPlan{}, nil, err
	}
	rules, compileOptions, plan, databaseBytes, err := decodeProgramPayload(
		payload, options, uint16(info.FormatVersion))
	if err != nil {
		return nil, Options{}, ExecutionPlan{}, nil, fmt.Errorf("%w: %v", ErrInvalidProgramData, err)
	}
	if err := validateDecodedProgramMetadata(rules, compileOptions, plan); err != nil {
		return nil, Options{}, ExecutionPlan{}, nil, fmt.Errorf("%w: %v",
			ErrInvalidProgramData, err)
	}
	database, err := DeserializeWithOptions(databaseBytes, options.Database)
	if err != nil {
		return nil, Options{}, ExecutionPlan{}, nil, fmt.Errorf("%w: embedded database: %v",
			ErrInvalidProgramData, err)
	}
	if len(rules) == 0 {
		return nil, Options{}, ExecutionPlan{}, nil, fmt.Errorf("%w: empty program", ErrInvalidProgramData)
	}
	if database.mode != ModeStream || len(database.patterns) != len(rules) {
		return nil, Options{}, ExecutionPlan{}, nil, fmt.Errorf("%w: embedded database metadata mismatch",
			ErrProgramCapabilityMismatch)
	}
	for i, rule := range rules {
		if database.patterns[i].ID != rule.ID {
			return nil, Options{}, ExecutionPlan{}, nil, fmt.Errorf("%w: rule %d does not match database pattern",
				ErrProgramCapabilityMismatch, rule.ID)
		}
	}
	return rules, compileOptions, plan, database, nil
}

func rebuildProgramForSerializedPlan(
	rules []Rule,
	options Options,
	serializedPlan ExecutionPlan,
) (*Program, error) {
	legacyOptions := options
	legacyOptions.disableExecutionShards = true
	compatibilityOptions := legacyOptions
	compatibilityOptions.disableOrderedExecution = true
	candidates := []Options{options, legacyOptions, compatibilityOptions}
	var lastErr error
	for _, candidate := range candidates {
		rebuilt, err := CompileSet(rules, candidate)
		if err != nil {
			lastErr = err
			continue
		}
		if reflect.DeepEqual(rebuilt.executionPlan, serializedPlan) {
			return rebuilt, nil
		}
		lastErr = ErrProgramCapabilityMismatch
	}
	if lastErr == nil {
		lastErr = ErrProgramCapabilityMismatch
	}
	return nil, lastErr
}

// UnmarshalBinary replaces p with a validated Program.
func (p *Program) UnmarshalBinary(data []byte) error {
	return p.UnmarshalBinaryWithOptions(data, ProgramDeserializeOptions{})
}

// UnmarshalBinaryWithOptions replaces p with a validated Program while
// applying explicit limits to the untrusted serialized payload.
func (p *Program) UnmarshalBinaryWithOptions(data []byte, limits ProgramDeserializeOptions) error {
	if p == nil {
		return ErrInvalidProgram
	}
	limits, err := normalizeProgramDeserializeOptions(limits)
	if err != nil {
		return err
	}
	rules, options, serializedPlan, database, err := decodeProgram(data, limits)
	if err != nil {
		return err
	}
	rebuilt, err := rebuildProgramForSerializedPlan(rules, options, serializedPlan)
	if err != nil {
		if errors.Is(err, ErrProgramCapabilityMismatch) {
			return fmt.Errorf("%w: embedded execution plan differs from rules/options",
				ErrProgramCapabilityMismatch)
		}
		return fmt.Errorf("%w: rebuild: %v", ErrInvalidProgramData, err)
	}
	rebuiltDatabase, err := rebuilt.db.MarshalBinary()
	if err != nil {
		return fmt.Errorf("%w: rebuild database: %v", ErrInvalidProgramData, err)
	}
	serializedDatabase, err := database.MarshalBinary()
	if err != nil {
		return fmt.Errorf("%w: embedded database: %v", ErrInvalidProgramData, err)
	}
	if !bytes.Equal(rebuiltDatabase, serializedDatabase) {
		return fmt.Errorf("%w: embedded database differs from rules/options",
			ErrProgramCapabilityMismatch)
	}
	database.captureExpressions = cloneExpressionMetadata(programExpressions(rules, options))
	database.reportAllStarts = options.MatchMode == FindAllOverlapping
	rebuilt.db = database
	*p = *rebuilt
	return nil
}

// Deserialize replaces p with a validated serialized Program.
func (p *Program) Deserialize(data []byte) error {
	return p.UnmarshalBinary(data)
}

// DeserializeWithOptions replaces p with a validated serialized Program
// while applying explicit limits to the untrusted payload.
func (p *Program) DeserializeWithOptions(data []byte, options ProgramDeserializeOptions) error {
	return p.UnmarshalBinaryWithOptions(data, options)
}

// DeserializeProgram decodes a serialized Program.
func DeserializeProgram(data []byte) (*Program, error) {
	return DeserializeProgramWithOptions(data, ProgramDeserializeOptions{})
}

// DeserializeProgramWithOptions decodes a serialized Program with explicit
// resource limits.
func DeserializeProgramWithOptions(data []byte, options ProgramDeserializeOptions) (*Program, error) {
	var program Program
	if err := program.UnmarshalBinaryWithOptions(data, options); err != nil {
		return nil, err
	}
	return &program, nil
}

// ValidateProgram validates a serialized Program without retaining it.
func ValidateProgram(data []byte) error {
	return ValidateProgramWithOptions(data, ProgramDeserializeOptions{})
}

// ValidateProgramWithOptions validates a serialized Program with explicit
// resource limits without retaining it.
func ValidateProgramWithOptions(data []byte, options ProgramDeserializeOptions) error {
	_, err := DeserializeProgramWithOptions(data, options)
	return err
}

// IsValidProgram reports whether data is a valid serialized Program.
func IsValidProgram(data []byte) bool {
	return ValidateProgram(data) == nil
}
