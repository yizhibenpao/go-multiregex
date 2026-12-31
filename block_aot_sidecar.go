package acregexp

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

// ErrInvalidBlockAOTPlan identifies an absent, incompatible, or corrupt optional
// plan. WithBlockAOT validates the source database first, so this error permits
// falling back to that source. A source database error must not be ignored.
var ErrInvalidBlockAOTPlan = errors.New("acregexp: invalid block AOT plan")

const (
	blockAOTMagic = "ACBAOT\r\n"
	// This version covers both wire layout and compiler boolean semantics.
	// Change it when either changes, even if the v8 database stays compatible.
	blockAOTFormatVersion  = 1
	blockAOTHeaderBytes    = 120
	blockAOTChecksumOffset = 88
	blockAOTTarget         = "generic\x00"
	blockAOTPlanBudget     = 16 << 20
	blockAOTPlanOverhead   = 352

	// MaxBlockAOTSidecarBytes bounds a v1 generic sidecar before reading it.
	// The compiler's 16 MiB plan budget includes 352 bytes of overhead;
	// the serialized header and byte-class map together occupy 376 bytes.
	MaxBlockAOTSidecarBytes = blockAOTPlanBudget + blockAOTHeaderBytes + 256 - blockAOTPlanOverhead
)

// blockAOTAttachment is private, immutable execution data. The pattern identity
// prevents a plan surviving an in-place Database.UnmarshalBinary replacement.
type blockAOTAttachment struct {
	plan     *BlockAOTPlan
	pattern  *patternMeta
	patterns int
}

func (a *blockAOTAttachment) validFor(db *Database) bool {
	if a == nil || db.trackAllStarts || db.reportAllStarts || len(db.patterns) != a.patterns {
		return false
	}
	return a.patterns == 0 || a.pattern == &db.patterns[0]
}

// BlockAOTBackend reports "generic" when Any and AnyString use a validated
// scalar Go AOT plan, or "" when they use the original exact execution path.
// The generic backend has no SIMD, assembly, runtime compilation, or CPU probe.
func (db *Database) BlockAOTBackend() string {
	if db != nil && db.blockAOT.validFor(db) {
		return "generic"
	}
	return ""
}

// MarshalBinary serializes a complete generic plan bound to the exact v8
// serialization of db. It rejects any database other than the immutable source
// used by CompileBlockAOT, including that source after in-place UnmarshalBinary.
// No proof or compilation is performed here or at load time.
// Checksums detect accidental corruption and identity mismatches; they do not
// authenticate an untrusted publisher.
func (p *BlockAOTPlan) MarshalBinary(db *Database) ([]byte, error) {
	source, err := blockAOTSourceBytes(db)
	if err != nil {
		return nil, err
	}
	if !blockAOTSourceEligible(db) {
		return nil, fmt.Errorf("%w: unsupported source semantics", ErrInvalidBlockAOTPlan)
	}
	if p == nil || p.source != db || p.sourcePatterns != len(db.patterns) ||
		len(db.patterns) != 0 && p.sourcePattern != &db.patterns[0] {
		return nil, fmt.Errorf("%w: plan compilation source mismatch", ErrInvalidBlockAOTPlan)
	}
	if err := validateBlockAOTPlan(p); err != nil {
		return nil, err
	}
	size := blockAOTHeaderBytes + 256 + len(p.next)*2 + len(p.eof)
	data := make([]byte, size)
	copy(data, blockAOTMagic)
	binary.LittleEndian.PutUint16(data[8:], blockAOTFormatVersion)
	binary.LittleEndian.PutUint16(data[10:], blockAOTHeaderBytes)
	copy(data[12:20], blockAOTTarget)
	data[20], data[21] = 1, 16 // little endian, 16-bit state indexes
	binary.LittleEndian.PutUint16(data[22:], databaseFormatVersion)
	binary.LittleEndian.PutUint16(data[24:], uint16(p.classCount))
	binary.LittleEndian.PutUint32(data[28:], uint32(len(p.eof)))
	binary.LittleEndian.PutUint16(data[32:], p.start)
	binary.LittleEndian.PutUint16(data[34:], p.hit)
	binary.LittleEndian.PutUint32(data[36:], 256)
	binary.LittleEndian.PutUint32(data[40:], uint32(len(p.next)*2))
	binary.LittleEndian.PutUint32(data[44:], uint32(len(p.eof)))
	binary.LittleEndian.PutUint64(data[48:], uint64(size))
	digest := sha256.Sum256(source)
	copy(data[56:88], digest[:])
	copy(data[blockAOTHeaderBytes:], p.class[:])
	offset := blockAOTHeaderBytes + 256
	for _, next := range p.next {
		binary.LittleEndian.PutUint16(data[offset:], next)
		offset += 2
	}
	for q, yes := range p.eof {
		if yes {
			data[offset+q] = 1
		}
	}
	checksum := blockAOTChecksum(data)
	copy(data[blockAOTChecksumOffset:], checksum[:])
	return data, nil
}

// WithBlockAOT returns an independent clone of db with a validated generic
// boolean plan. db is unchanged. Scratch objects belong to the returned database;
// scratch allocated for db is rejected even though its semantics are identical.
//
// An invalid source returns ErrInvalidDatabase. Only ErrInvalidBlockAOTPlan
// permits falling back to db. Missing optional files can be represented by nil.
// Loading validates data and identities without recompiling any regex or proof.
func (db *Database) WithBlockAOT(sidecar []byte) (*Database, error) {
	source, err := blockAOTSourceBytes(db)
	if err != nil {
		return nil, err
	}
	if !blockAOTSourceEligible(db) {
		return nil, fmt.Errorf("%w: unsupported source semantics", ErrInvalidBlockAOTPlan)
	}
	plan, err := unmarshalBlockAOT(sidecar, sha256.Sum256(source))
	if err != nil {
		return nil, err
	}
	clone, err := Deserialize(source)
	if err != nil {
		return nil, err
	}
	clone.captureExpressions = cloneExpressionMetadata(db.captureExpressions)
	clone.blockAOT = &blockAOTAttachment{plan: plan, patterns: len(clone.patterns)}
	if len(clone.patterns) != 0 {
		clone.blockAOT.pattern = &clone.patterns[0]
	}
	return clone, nil
}

func blockAOTSourceBytes(db *Database) ([]byte, error) {
	source, err := db.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("%w: block AOT source: %v", ErrInvalidDatabase, err)
	}
	return source, nil
}

// This is a metadata/graph-kind check, not witness discovery, proof replay, or
// determinization. The serialized digest binds the offline compiler's result.
func blockAOTSourceEligible(db *Database) bool {
	if db.mode != ModeBlock || db.requiresUTF8 || db.requiresEndBeforeFinalNL ||
		len(db.starts) != 0 || len(db.combinations) != 0 || db.trackAllStarts || db.reportAllStarts {
		return false
	}
	for _, p := range db.patterns {
		const allowed = FlagCaseless | FlagDotAll | FlagMultiline | FlagAllowEmpty | FlagSOMLeftmost | FlagLiteral
		if p.Flags & ^allowed != 0 || p.Ext != (ExpressionExtensions{}) || p.Quiet || p.Single || p.Combination {
			return false
		}
	}
	for _, s := range db.states {
		switch s.Kind {
		case stateChar:
			if s.Special != 0 && s.Special != specialAnyByte {
				return false
			}
		case stateAssert:
			if s.Assert != assertBeginLine && s.Assert != assertEndLine {
				return false
			}
		}
	}
	// maxActiveStarts is only charged by state sets with trackAll=true. All
	// such sources were rejected above; an AOT call cannot hide that error.
	return true
}

func blockAOTChecksum(data []byte) [sha256.Size]byte {
	h := sha256.New()
	h.Write(data[:blockAOTChecksumOffset])
	var zero [sha256.Size]byte
	h.Write(zero[:])
	h.Write(data[blockAOTChecksumOffset+sha256.Size:])
	var checksum [sha256.Size]byte
	h.Sum(checksum[:0])
	return checksum
}

func unmarshalBlockAOT(data []byte, sourceDigest [sha256.Size]byte) (*BlockAOTPlan, error) {
	invalid := func(reason string) (*BlockAOTPlan, error) {
		return nil, fmt.Errorf("%w: %s", ErrInvalidBlockAOTPlan, reason)
	}
	if len(data) < blockAOTHeaderBytes {
		return invalid("missing or truncated header")
	}
	if len(data) > MaxBlockAOTSidecarBytes {
		return invalid("plan byte budget")
	}
	if string(data[:8]) != blockAOTMagic ||
		binary.LittleEndian.Uint16(data[8:]) != blockAOTFormatVersion ||
		binary.LittleEndian.Uint16(data[10:]) != blockAOTHeaderBytes {
		return invalid("magic, version, or header length")
	}
	if string(data[12:20]) != blockAOTTarget || data[20] != 1 || data[21] != 16 ||
		binary.LittleEndian.Uint16(data[22:]) != databaseFormatVersion ||
		binary.LittleEndian.Uint16(data[26:]) != 0 {
		return invalid("target, byte order, index width, or semantic version")
	}
	classes := uint64(binary.LittleEndian.Uint16(data[24:]))
	states := uint64(binary.LittleEndian.Uint32(data[28:]))
	if classes == 0 || classes > 256 || states == 0 || states > 65536 {
		return invalid("class or state count")
	}
	// Arithmetic is bounded in uint64 before conversion or allocation, also
	// on 32-bit hosts. All sections have fixed, exact lengths and no padding.
	nextBytes := classes * states * 2
	if nextBytes+states+blockAOTPlanOverhead > blockAOTPlanBudget {
		return invalid("plan byte budget")
	}
	size := uint64(blockAOTHeaderBytes+256) + nextBytes + states
	if binary.LittleEndian.Uint32(data[36:]) != 256 ||
		uint64(binary.LittleEndian.Uint32(data[40:])) != nextBytes ||
		uint64(binary.LittleEndian.Uint32(data[44:])) != states ||
		binary.LittleEndian.Uint64(data[48:]) != size || uint64(len(data)) != size {
		return invalid("section or total length")
	}
	var digest [sha256.Size]byte
	copy(digest[:], data[56:88])
	if digest != sourceDigest {
		return invalid("source database digest mismatch")
	}
	copy(digest[:], data[blockAOTChecksumOffset:blockAOTHeaderBytes])
	if digest != blockAOTChecksum(data) {
		return invalid("checksum mismatch")
	}
	p := &BlockAOTPlan{
		classCount: int(classes),
		next:       make([]uint16, int(nextBytes/2)),
		eof:        make([]bool, int(states)),
		start:      binary.LittleEndian.Uint16(data[32:]),
		hit:        binary.LittleEndian.Uint16(data[34:]),
	}
	copy(p.class[:], data[blockAOTHeaderBytes:blockAOTHeaderBytes+256])
	offset := blockAOTHeaderBytes + 256
	for i := range p.next {
		p.next[i] = binary.LittleEndian.Uint16(data[offset:])
		offset += 2
	}
	for q := range p.eof {
		if data[offset+q] > 1 {
			return invalid("invalid EOF flag")
		}
		p.eof[q] = data[offset+q] == 1
	}
	if err := validateBlockAOTPlan(p); err != nil {
		return nil, err
	}
	return p, nil
}

func validateBlockAOTPlan(p *BlockAOTPlan) error {
	if p == nil || p.classCount < 1 || p.classCount > 256 || len(p.eof) < 1 ||
		len(p.eof) > 65536 || len(p.next) != len(p.eof)*p.classCount {
		return fmt.Errorf("%w: invalid table dimensions", ErrInvalidBlockAOTPlan)
	}
	if int64(len(p.next))*2+int64(len(p.eof))+blockAOTPlanOverhead > blockAOTPlanBudget {
		return fmt.Errorf("%w: plan byte budget", ErrInvalidBlockAOTPlan)
	}
	if int(p.start) >= len(p.eof) || int(p.hit) >= len(p.eof) || !p.eof[p.hit] {
		return fmt.Errorf("%w: invalid start, HIT, or HIT EOF", ErrInvalidBlockAOTPlan)
	}
	var seen [256]bool
	for _, class := range p.class {
		if int(class) >= p.classCount {
			return fmt.Errorf("%w: invalid byte class", ErrInvalidBlockAOTPlan)
		}
		seen[class] = true
	}
	for _, used := range seen[:p.classCount] {
		if !used {
			return fmt.Errorf("%w: unused byte class", ErrInvalidBlockAOTPlan)
		}
	}
	for _, next := range p.next {
		if int(next) >= len(p.eof) {
			return fmt.Errorf("%w: invalid transition index", ErrInvalidBlockAOTPlan)
		}
	}
	for _, next := range p.next[int(p.hit)*p.classCount : (int(p.hit)+1)*p.classCount] {
		if next != p.hit {
			return fmt.Errorf("%w: HIT must self-loop", ErrInvalidBlockAOTPlan)
		}
	}
	return nil
}
