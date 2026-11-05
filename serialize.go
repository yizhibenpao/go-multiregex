package acregexp

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
)

var databaseMagic = []byte("ACRXGO\x01")

const (
	databaseFormatVersion uint16 = 8
	maxSerializedStates          = 10_000_000
	maxSerializedPatterns        = 1_000_000
	maxSerializedNodes           = 10_000_000
	maxSerializedBytes           = 1 << 30
)

// DeserializeOptions bounds work and retained decoded storage for one
// serialized database load. Zero values select fixed implementation defaults;
// negative values and values above the hard safety limits are rejected.
type DeserializeOptions struct {
	MaxBytes            int
	MaxStates           int
	MaxPatterns         int
	MaxACNodes          int
	MaxCombinationNodes int
	MaxCombinationDepth int
	MaxLiteralBytes     int
}

func normalizeDeserializeOptions(options DeserializeOptions) (DeserializeOptions, error) {
	if options.MaxBytes < 0 ||
		options.MaxStates < 0 ||
		options.MaxPatterns < 0 ||
		options.MaxACNodes < 0 ||
		options.MaxCombinationNodes < 0 ||
		options.MaxCombinationDepth < 0 ||
		options.MaxLiteralBytes < 0 {
		return DeserializeOptions{}, fmt.Errorf("%w: limits cannot be negative",
			ErrInvalidDeserializeOptions)
	}
	if options.MaxBytes == 0 {
		options.MaxBytes = maxSerializedBytes
	}
	if options.MaxStates == 0 {
		options.MaxStates = maxSerializedStates
	}
	if options.MaxPatterns == 0 {
		options.MaxPatterns = maxSerializedPatterns
	}
	if options.MaxACNodes == 0 {
		options.MaxACNodes = maxSerializedNodes
	}
	if options.MaxCombinationNodes == 0 {
		options.MaxCombinationNodes = maxCombinationNodes
	}
	if options.MaxCombinationDepth == 0 {
		options.MaxCombinationDepth = maxCombinationDepth
	}
	if options.MaxLiteralBytes == 0 {
		options.MaxLiteralBytes = maxSerializedBytes
	}
	if options.MaxBytes > maxSerializedBytes ||
		options.MaxStates > maxSerializedStates ||
		options.MaxPatterns > maxSerializedPatterns ||
		options.MaxACNodes > maxSerializedNodes ||
		options.MaxCombinationNodes > maxCombinationNodes ||
		options.MaxCombinationDepth > maxCombinationDepth ||
		options.MaxLiteralBytes > maxSerializedBytes {
		return DeserializeOptions{}, fmt.Errorf("%w: limits exceed hard safety bounds",
			ErrInvalidDeserializeOptions)
	}
	return options, nil
}

type databaseWire struct {
	Mode            Mode
	MaxActiveStarts int
	States          []nfaState
	Starts          []int
	ByteStarts      []int
	Patterns        []patternMeta
	AC              *acWire
	Combinations    []combinationSpec
}

type acWire struct {
	Nodes []acNode
}

type binaryWriter struct {
	data []byte
}

func (w *binaryWriter) u8(value uint8) {
	w.data = append(w.data, value)
}

func (w *binaryWriter) u16(value uint16) {
	var buf [2]byte
	binary.LittleEndian.PutUint16(buf[:], value)
	w.data = append(w.data, buf[:]...)
}

func (w *binaryWriter) u32(value uint32) {
	var buf [4]byte
	binary.LittleEndian.PutUint32(buf[:], value)
	w.data = append(w.data, buf[:]...)
}

func (w *binaryWriter) i32(value int32) {
	w.u32(uint32(value))
}

func (w *binaryWriter) u64(value uint64) {
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], value)
	w.data = append(w.data, buf[:]...)
}

func (w *binaryWriter) bytes(value []byte) {
	w.u32(uint32(len(value)))
	w.data = append(w.data, value...)
}

type binaryReader struct {
	data []byte
	off  int
	err  error
}

func (r *binaryReader) take(size int) []byte {
	if r.err != nil {
		return nil
	}
	if size < 0 || size > len(r.data)-r.off {
		r.err = fmt.Errorf("truncated database")
		return nil
	}
	value := r.data[r.off : r.off+size]
	r.off += size
	return value
}

func (r *binaryReader) remaining() int {
	if r.off >= len(r.data) {
		return 0
	}
	return len(r.data) - r.off
}

func (r *binaryReader) u8() uint8 {
	value := r.take(1)
	if value == nil {
		return 0
	}
	return value[0]
}

func (r *binaryReader) u16() uint16 {
	value := r.take(2)
	if value == nil {
		return 0
	}
	return binary.LittleEndian.Uint16(value)
}

func (r *binaryReader) u32() uint32 {
	value := r.take(4)
	if value == nil {
		return 0
	}
	return binary.LittleEndian.Uint32(value)
}

func (r *binaryReader) i32() int32 {
	return int32(r.u32())
}

func (r *binaryReader) u64() uint64 {
	value := r.take(8)
	if value == nil {
		return 0
	}
	return binary.LittleEndian.Uint64(value)
}

func (r *binaryReader) bytes(max int) []byte {
	length := r.count(max)
	if r.err != nil {
		return nil
	}
	return append([]byte(nil), r.take(length)...)
}

func (r *binaryReader) count(max int) int {
	value := r.u32()
	if r.err != nil {
		return 0
	}
	if uint64(value) > uint64(max) || uint64(value) > uint64(math.MaxInt) {
		r.err = fmt.Errorf("database count exceeds limit")
		return 0
	}
	return int(value)
}

// MarshalBinary serializes an immutable database using an explicit,
// versioned, little-endian format. It contains no pointers or architecture-
// sized fields and is safe to transfer between supported Go architectures.
func (d *Database) MarshalBinary() ([]byte, error) {
	if d == nil {
		return nil, ErrInvalidDatabase
	}
	wire := databaseWire{
		Mode:            d.mode,
		MaxActiveStarts: d.maxActiveStarts,
		States:          d.states,
		Starts:          d.starts,
		ByteStarts:      d.byteStarts,
		Patterns:        d.patterns,
		Combinations:    d.combinations,
	}
	if d.ac != nil {
		wire.AC = &acWire{Nodes: d.ac.nodes}
	}
	if err := validateWire(wire); err != nil {
		return nil, fmt.Errorf("acregexp: serialize invalid database: %w", err)
	}
	w := binaryWriter{data: make([]byte, 0, 256)}
	w.data = append(w.data, databaseMagic...)
	w.u16(databaseFormatVersion)
	w.u8(uint8(wire.Mode))
	w.u32(uint32(wire.MaxActiveStarts))
	w.u32(uint32(len(wire.States)))
	w.u32(uint32(len(wire.Starts)))
	w.u32(uint32(len(wire.ByteStarts)))
	w.u32(uint32(len(wire.Patterns)))
	if wire.AC == nil {
		w.u8(0)
	} else {
		w.u8(1)
	}
	for _, start := range wire.Starts {
		w.i32(int32(start))
	}
	for _, start := range wire.ByteStarts {
		w.i32(int32(start))
	}
	for _, state := range wire.States {
		w.u8(state.Kind)
		w.i32(int32(state.Out1))
		w.i32(int32(state.Out2))
		w.i32(int32(state.Rune))
		var stateFlags uint8
		if state.Any {
			stateFlags |= 1 << 0
		}
		if state.AnyNoNL {
			stateFlags |= 1 << 1
		}
		if state.Fold {
			stateFlags |= 1 << 2
		}
		w.u8(stateFlags)
		w.i32(int32(state.Special))
		w.u8(state.Assert)
		w.i32(int32(state.Pattern))
		w.u32(uint32(len(state.Ranges)))
		for _, value := range state.Ranges {
			w.i32(int32(value))
		}
	}
	for _, pattern := range wire.Patterns {
		w.u32(pattern.ID)
		w.u32(uint32(pattern.Flags))
		var bounds uint8
		if pattern.Ext.HasMinOffset {
			bounds |= 1 << 0
		}
		if pattern.Ext.HasMaxOffset {
			bounds |= 1 << 1
		}
		if pattern.Ext.HasMinLength {
			bounds |= 1 << 2
		}
		if pattern.Ext.HasMaxLength {
			bounds |= 1 << 3
		}
		if pattern.Ext.HasEditDistance {
			bounds |= 1 << 4
		}
		if pattern.Ext.HasHammingDistance {
			bounds |= 1 << 5
		}
		w.u8(bounds)
		w.u64(pattern.Ext.MinOffset)
		w.u64(pattern.Ext.MaxOffset)
		w.u64(pattern.Ext.MinLength)
		w.u64(pattern.Ext.MaxLength)
		w.u32(pattern.Ext.EditDistance)
		w.u32(pattern.Ext.HammingDistance)
		w.i32(int32(pattern.Accept))
		var patternFlags uint8
		if pattern.Fast {
			patternFlags |= 1 << 0
		}
		if pattern.Quiet {
			patternFlags |= 1 << 1
		}
		if pattern.Single {
			patternFlags |= 1 << 2
		}
		if pattern.Combination {
			patternFlags |= 1 << 3
		}
		w.u8(patternFlags)
		w.i32(int32(pattern.CombinationIndex))
		w.bytes(pattern.Literal)
	}
	w.u32(uint32(len(wire.Combinations)))
	for _, combination := range wire.Combinations {
		w.i32(int32(combination.Pattern))
		w.i32(int32(combination.Root))
		w.u32(uint32(len(combination.Nodes)))
		for _, node := range combination.Nodes {
			w.u8(node.Kind)
			w.i32(int32(node.Left))
			w.i32(int32(node.Right))
			w.i32(int32(node.Index))
		}
		w.u32(uint32(len(combination.Operands)))
		for _, operand := range combination.Operands {
			w.i32(int32(operand))
		}
	}
	if wire.AC != nil {
		w.u32(uint32(len(wire.AC.Nodes)))
		for _, node := range wire.AC.Nodes {
			for _, next := range node.Next {
				w.i32(next)
			}
			w.i32(node.Fail)
			w.u32(uint32(len(node.Output)))
			for _, pattern := range node.Output {
				w.i32(int32(pattern))
			}
		}
	}
	if len(w.data) > maxSerializedBytes {
		return nil, fmt.Errorf("acregexp: serialized database exceeds limit")
	}
	return w.data, nil
}

// UnmarshalBinary replaces d with a validated database.
func (d *Database) UnmarshalBinary(data []byte) error {
	return d.UnmarshalBinaryWithOptions(data, DeserializeOptions{})
}

// UnmarshalBinaryWithOptions replaces d with a validated database while
// applying explicit resource limits to the untrusted serialized payload.
func (d *Database) UnmarshalBinaryWithOptions(data []byte, options DeserializeOptions) error {
	if d == nil {
		return ErrInvalidDatabase
	}
	var err error
	options, err = normalizeDeserializeOptions(options)
	if err != nil {
		return err
	}
	if len(data) > options.MaxBytes {
		return fmt.Errorf("%w: serialized database exceeds limit", ErrInvalidDatabase)
	}
	if len(data) < len(databaseMagic) || !bytes.Equal(data[:len(databaseMagic)], databaseMagic) {
		return fmt.Errorf("%w: bad magic or version", ErrInvalidDatabase)
	}
	r := &binaryReader{data: data[len(databaseMagic):]}
	if r.u16() != databaseFormatVersion {
		return fmt.Errorf("%w: unsupported database version", ErrInvalidDatabase)
	}
	wire := databaseWire{
		Mode:            Mode(r.u8()),
		MaxActiveStarts: int(r.u32()),
	}
	stateCount := r.count(options.MaxStates)
	startCount := r.count(options.MaxStates)
	byteStartCount := r.count(options.MaxStates)
	patternCount := r.count(options.MaxPatterns)
	hasAC := r.u8()
	if r.err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidDatabase, r.err)
	}
	if startCount > r.remaining()/4 || byteStartCount > r.remaining()/4 ||
		stateCount > r.remaining()/27 || patternCount > r.remaining()/62 {
		return fmt.Errorf("%w: serialized counts exceed payload", ErrInvalidDatabase)
	}
	wire.Starts = make([]int, startCount)
	for i := range wire.Starts {
		wire.Starts[i] = int(r.i32())
	}
	wire.ByteStarts = make([]int, byteStartCount)
	for i := range wire.ByteStarts {
		wire.ByteStarts[i] = int(r.i32())
	}
	wire.States = make([]nfaState, stateCount)
	for i := range wire.States {
		state := &wire.States[i]
		state.Kind = r.u8()
		state.Out1 = int(r.i32())
		state.Out2 = int(r.i32())
		state.Rune = rune(r.i32())
		stateFlags := r.u8()
		if stateFlags&^uint8(0x07) != 0 {
			r.err = fmt.Errorf("invalid state flags")
		}
		state.Any = stateFlags&(1<<0) != 0
		state.AnyNoNL = stateFlags&(1<<1) != 0
		state.Fold = stateFlags&(1<<2) != 0
		state.Special = rune(r.i32())
		state.Assert = r.u8()
		state.Pattern = int(r.i32())
		rangeCount := r.count(options.MaxStates * 2)
		if rangeCount > r.remaining()/4 {
			r.err = fmt.Errorf("character ranges exceed payload")
			break
		}
		state.Ranges = make([]rune, rangeCount)
		for j := range state.Ranges {
			state.Ranges[j] = rune(r.i32())
		}
	}
	wire.Patterns = make([]patternMeta, patternCount)
	for i := range wire.Patterns {
		pattern := &wire.Patterns[i]
		pattern.ID = r.u32()
		pattern.Flags = Flags(r.u32())
		bounds := r.u8()
		if bounds&^uint8(0x3f) != 0 {
			r.err = fmt.Errorf("invalid pattern bounds")
		}
		pattern.Ext.HasMinOffset = bounds&(1<<0) != 0
		pattern.Ext.HasMaxOffset = bounds&(1<<1) != 0
		pattern.Ext.HasMinLength = bounds&(1<<2) != 0
		pattern.Ext.HasMaxLength = bounds&(1<<3) != 0
		pattern.Ext.HasEditDistance = bounds&(1<<4) != 0
		pattern.Ext.HasHammingDistance = bounds&(1<<5) != 0
		pattern.Ext.MinOffset = r.u64()
		pattern.Ext.MaxOffset = r.u64()
		pattern.Ext.MinLength = r.u64()
		pattern.Ext.MaxLength = r.u64()
		pattern.Ext.EditDistance = r.u32()
		pattern.Ext.HammingDistance = r.u32()
		pattern.Accept = int(r.i32())
		patternFlags := r.u8()
		if patternFlags&^uint8(0x0f) != 0 {
			r.err = fmt.Errorf("invalid pattern flags")
		}
		pattern.Fast = patternFlags&(1<<0) != 0
		pattern.Quiet = patternFlags&(1<<1) != 0
		pattern.Single = patternFlags&(1<<2) != 0
		pattern.Combination = patternFlags&(1<<3) != 0
		pattern.CombinationIndex = int(r.i32())
		pattern.Literal = r.bytes(options.MaxLiteralBytes)
	}
	combinationCount := r.count(options.MaxPatterns)
	if r.err == nil && combinationCount > r.remaining()/16 {
		return fmt.Errorf("%w: combination count exceeds payload", ErrInvalidDatabase)
	}
	wire.Combinations = make([]combinationSpec, combinationCount)
	for i := range wire.Combinations {
		combination := &wire.Combinations[i]
		combination.Pattern = int(r.i32())
		combination.Root = int(r.i32())
		nodeCount := r.count(options.MaxCombinationNodes)
		if r.err != nil {
			break
		}
		if nodeCount > r.remaining()/13 {
			r.err = fmt.Errorf("combination nodes exceed payload")
			break
		}
		combination.Nodes = make([]combinationNode, nodeCount)
		for j := range combination.Nodes {
			node := &combination.Nodes[j]
			node.Kind = r.u8()
			node.Left = int(r.i32())
			node.Right = int(r.i32())
			node.Index = int(r.i32())
		}
		operandCount := r.count(options.MaxPatterns)
		if r.err != nil {
			break
		}
		if operandCount > r.remaining()/4 {
			r.err = fmt.Errorf("combination operands exceed payload")
			break
		}
		combination.Operands = make([]int, operandCount)
		for j := range combination.Operands {
			combination.Operands[j] = int(r.i32())
		}
	}
	if hasAC > 1 {
		r.err = fmt.Errorf("invalid AC presence flag")
	}
	if hasAC == 1 && r.err == nil {
		nodeCount := r.count(options.MaxACNodes)
		if nodeCount > r.remaining()/1032 {
			return fmt.Errorf("%w: AC node count exceeds payload", ErrInvalidDatabase)
		}
		wire.AC = &acWire{Nodes: make([]acNode, nodeCount)}
		for i := range wire.AC.Nodes {
			node := &wire.AC.Nodes[i]
			for j := range node.Next {
				node.Next[j] = r.i32()
			}
			node.Fail = r.i32()
			outputCount := r.count(options.MaxPatterns)
			node.Output = make([]int, outputCount)
			for j := range node.Output {
				node.Output[j] = int(r.i32())
			}
		}
	}
	if r.err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidDatabase, r.err)
	}
	if r.off != len(r.data) {
		return fmt.Errorf("%w: trailing data", ErrInvalidDatabase)
	}
	if err := validateWireWithLimits(wire, options); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidDatabase, err)
	}
	d.mode = wire.Mode
	d.maxActiveStarts = wire.MaxActiveStarts
	d.states = wire.States
	d.starts = wire.Starts
	d.byteStarts = wire.ByteStarts
	d.patterns = wire.Patterns
	d.combinations = wire.Combinations
	d.captureExpressions = nil
	d.comboRefs = make([][]int, len(d.patterns))
	for combinationIndex, combination := range d.combinations {
		for _, operand := range combination.Operands {
			d.comboRefs[operand] = append(d.comboRefs[operand], combinationIndex)
		}
	}
	d.trackAllStarts = false
	for _, pattern := range d.patterns {
		if pattern.Ext.HasMinLength || pattern.Ext.HasMaxLength ||
			pattern.Ext.HasEditDistance || pattern.Ext.HasHammingDistance {
			d.trackAllStarts = true
			break
		}
	}
	d.ac = nil
	d.acCaseless = false
	d.requiresUTF8 = false
	d.requiresEndBeforeFinalNL = false
	if wire.AC != nil {
		d.ac = &acAutomaton{nodes: wire.AC.Nodes}
		d.acCaseless = caselessACPatterns(d.patterns)
	}
	for _, pattern := range d.patterns {
		if !pattern.Combination && pattern.Flags&FlagUTF8 != 0 {
			d.requiresUTF8 = true
			break
		}
	}
	for _, state := range d.states {
		if state.Kind == stateAssert && state.Assert == assertEndBeforeFinalNL {
			d.requiresEndBeforeFinalNL = true
			break
		}
	}
	d.buildStartFilters()
	return nil
}

func Deserialize(data []byte) (*Database, error) {
	return DeserializeWithOptions(data, DeserializeOptions{})
}

// DeserializeWithOptions decodes a database with explicit resource limits.
func DeserializeWithOptions(data []byte, options DeserializeOptions) (*Database, error) {
	var db Database
	if err := db.UnmarshalBinaryWithOptions(data, options); err != nil {
		return nil, err
	}
	return &db, nil
}

// Serialize is an idiomatic alias for MarshalBinary.
func (d *Database) Serialize() ([]byte, error) {
	return d.MarshalBinary()
}

// Deserialize replaces d with a validated serialized database.
func (d *Database) Deserialize(data []byte) error {
	return d.UnmarshalBinary(data)
}

// DeserializeWithOptions replaces d with a validated serialized database
// while applying explicit resource limits.
func (d *Database) DeserializeWithOptions(data []byte, options DeserializeOptions) error {
	return d.UnmarshalBinaryWithOptions(data, options)
}

// DeserializeDatabase is an API-shaped alias for Deserialize.
func DeserializeDatabase(data []byte) (*Database, error) {
	return Deserialize(data)
}

// DeserializeDatabaseWithOptions is an API-shaped alias for
// DeserializeWithOptions.
func DeserializeDatabaseWithOptions(data []byte, options DeserializeOptions) (*Database, error) {
	return DeserializeWithOptions(data, options)
}

// Clone returns an independent database object with the same compiled state.
func (d *Database) Clone() (*Database, error) {
	if d == nil {
		return nil, ErrInvalidDatabase
	}
	data, err := d.MarshalBinary()
	if err != nil {
		return nil, err
	}
	clone, err := Deserialize(data)
	if err != nil {
		return nil, err
	}
	clone.captureExpressions = cloneExpressionMetadata(d.captureExpressions)
	return clone, nil
}

// ValidateDatabase checks a serialized database without retaining it.
func ValidateDatabase(data []byte) error {
	return ValidateDatabaseWithOptions(data, DeserializeOptions{})
}

// ValidateDatabaseWithOptions validates a serialized database with explicit
// resource limits without retaining the decoded database.
func ValidateDatabaseWithOptions(data []byte, options DeserializeOptions) error {
	var db Database
	return db.UnmarshalBinaryWithOptions(data, options)
}

// IsValidDatabase reports whether data is a valid serialized database.
func IsValidDatabase(data []byte) bool {
	return ValidateDatabase(data) == nil
}

// SerializedDatabaseInfo validates data and returns the same metadata exposed
// by Database.Info without retaining the decoded database.
func SerializedDatabaseInfo(data []byte) (Info, error) {
	return SerializedDatabaseInfoWithOptions(data, DeserializeOptions{})
}

// SerializedDatabaseInfoWithOptions validates data and returns metadata while
// applying explicit resource limits.
func SerializedDatabaseInfoWithOptions(data []byte, options DeserializeOptions) (Info, error) {
	var db Database
	if err := db.UnmarshalBinaryWithOptions(data, options); err != nil {
		return Info{}, err
	}
	return db.Info(), nil
}

// SerializedDatabaseSize validates data and returns its serialized byte size.
func SerializedDatabaseSize(data []byte) (int, error) {
	return SerializedDatabaseSizeWithOptions(data, DeserializeOptions{})
}

// SerializedDatabaseSizeWithOptions validates data and returns its byte size
// while applying explicit resource limits.
func SerializedDatabaseSizeWithOptions(data []byte, options DeserializeOptions) (int, error) {
	if err := ValidateDatabaseWithOptions(data, options); err != nil {
		return 0, err
	}
	return len(data), nil
}

func (d *Database) Size() int {
	data, err := d.MarshalBinary()
	if err != nil {
		return 0
	}
	return len(data)
}

// SerializedSize is an explicit alias for the serialized database size.
func (d *Database) SerializedSize() int {
	return d.Size()
}

func validateWire(wire databaseWire) error {
	return validateWireWithLimits(wire, DeserializeOptions{
		MaxBytes:            maxSerializedBytes,
		MaxStates:           maxSerializedStates,
		MaxPatterns:         maxSerializedPatterns,
		MaxACNodes:          maxSerializedNodes,
		MaxCombinationNodes: maxCombinationNodes,
		MaxCombinationDepth: maxCombinationDepth,
		MaxLiteralBytes:     maxSerializedBytes,
	})
}

func validateWireWithLimits(wire databaseWire, limits DeserializeOptions) error {
	if wire.Mode != ModeBlock && wire.Mode != ModeStream && wire.Mode != ModeVectored {
		return fmt.Errorf("invalid mode")
	}
	if wire.MaxActiveStarts <= 0 || wire.MaxActiveStarts > maxActiveStartsLimit {
		return fmt.Errorf("invalid MaxActiveStarts")
	}
	if len(wire.States) > limits.MaxStates || len(wire.Patterns) > limits.MaxPatterns {
		return fmt.Errorf("database exceeds serialized limits")
	}
	if len(wire.Starts) > limits.MaxStates || len(wire.ByteStarts) > limits.MaxStates {
		return fmt.Errorf("database start table exceeds serialized limits")
	}
	seenIDs := make(map[uint32]struct{}, len(wire.Patterns))
	utf8NFAStarts := 0
	byteNFAStarts := 0
	for i, pattern := range wire.Patterns {
		if _, exists := seenIDs[pattern.ID]; exists {
			return fmt.Errorf("duplicate expression id at pattern %d", i)
		}
		seenIDs[pattern.ID] = struct{}{}
		if pattern.Flags&^knownFlags != 0 {
			return fmt.Errorf("unknown expression flags at pattern %d", i)
		}
		if pattern.Flags&FlagUCP != 0 && pattern.Flags&FlagUTF8 == 0 {
			return fmt.Errorf("UCP without UTF8 at pattern %d", i)
		}
		if pattern.Quiet != (pattern.Flags&FlagQuiet != 0) {
			return fmt.Errorf("quiet flag mismatch at pattern %d", i)
		}
		if pattern.Single != (pattern.Flags&FlagSingleMatch != 0) {
			return fmt.Errorf("single-match flag mismatch at pattern %d", i)
		}
		if pattern.Combination != (pattern.Flags&FlagCombination != 0) {
			return fmt.Errorf("combination flag mismatch at pattern %d", i)
		}
		if pattern.Ext.HasMinOffset && pattern.Ext.HasMaxOffset && pattern.Ext.MinOffset > pattern.Ext.MaxOffset {
			return fmt.Errorf("invalid offset bounds at pattern %d", i)
		}
		if pattern.Ext.HasMinLength && pattern.Ext.HasMaxLength && pattern.Ext.MinLength > pattern.Ext.MaxLength {
			return fmt.Errorf("invalid length bounds at pattern %d", i)
		}
		if pattern.Ext.HasEditDistance && pattern.Ext.HasHammingDistance {
			return fmt.Errorf("edit and Hamming distance both enabled at pattern %d", i)
		}
		if pattern.Ext.HasEditDistance && pattern.Ext.EditDistance > maxApproxDistance {
			return fmt.Errorf("edit distance exceeds limit at pattern %d", i)
		}
		if pattern.Ext.HasHammingDistance && pattern.Ext.HammingDistance > maxApproxDistance {
			return fmt.Errorf("Hamming distance exceeds limit at pattern %d", i)
		}
		if (pattern.Ext.HasEditDistance || pattern.Ext.HasHammingDistance) &&
			pattern.Flags&FlagUTF8 != 0 {
			return fmt.Errorf("approximate matching requires byte mode at pattern %d", i)
		}
		if pattern.Fast && len(pattern.Literal) == 0 {
			return fmt.Errorf("empty fast literal at pattern %d", i)
		}
		if len(pattern.Literal) > limits.MaxLiteralBytes {
			return fmt.Errorf("literal payload exceeds limit at pattern %d", i)
		}
		if pattern.Combination {
			if pattern.Fast || len(pattern.Literal) != 0 || pattern.Accept != -1 {
				return fmt.Errorf("invalid combination pattern at pattern %d", i)
			}
			continue
		}
		if pattern.CombinationIndex != -1 {
			return fmt.Errorf("non-combination pattern has a combination index at pattern %d", i)
		}
		if pattern.Fast {
			if pattern.Ext.HasEditDistance || pattern.Ext.HasHammingDistance {
				return fmt.Errorf("approximate pattern cannot be fast at pattern %d", i)
			}
			continue
		}
		if len(pattern.Literal) != 0 {
			return fmt.Errorf("non-fast pattern has literal payload at pattern %d", i)
		}
		if pattern.Flags&FlagUTF8 != 0 {
			utf8NFAStarts++
		} else {
			byteNFAStarts++
		}
		if !pattern.Fast && (pattern.Accept < 0 || pattern.Accept >= len(wire.States)) {
			return fmt.Errorf("invalid accept state at pattern %d", i)
		}
		if !pattern.Fast {
			accept := wire.States[pattern.Accept]
			if accept.Kind != stateMatch || accept.Pattern != i {
				return fmt.Errorf("accept state does not identify pattern %d", i)
			}
		}
	}
	if utf8NFAStarts != len(wire.Starts) {
		return fmt.Errorf("UTF-8 NFA start count does not match patterns")
	}
	if byteNFAStarts != len(wire.ByteStarts) {
		return fmt.Errorf("byte NFA start count does not match patterns")
	}
	if len(wire.Combinations) > limits.MaxPatterns || len(wire.Combinations) > len(wire.Patterns) {
		return fmt.Errorf("too many logical combinations")
	}
	comboByPattern := make(map[int]struct{}, len(wire.Combinations))
	for i, combination := range wire.Combinations {
		if len(combination.Nodes) > limits.MaxCombinationNodes ||
			len(combination.Operands) > limits.MaxPatterns {
			return fmt.Errorf("logical combination exceeds serialized limits")
		}
		if combination.Pattern < 0 || combination.Pattern >= len(wire.Patterns) ||
			!wire.Patterns[combination.Pattern].Combination ||
			wire.Patterns[combination.Pattern].CombinationIndex != i {
			return fmt.Errorf("invalid logical combination pattern %d", i)
		}
		if _, exists := comboByPattern[combination.Pattern]; exists {
			return fmt.Errorf("duplicate logical combination pattern %d", i)
		}
		comboByPattern[combination.Pattern] = struct{}{}
		if combination.Root < 0 || combination.Root >= len(combination.Nodes) {
			return fmt.Errorf("invalid logical combination root %d", i)
		}
		seenOperands := make(map[int]struct{}, len(combination.Operands))
		for _, operand := range combination.Operands {
			if operand < 0 || operand >= len(wire.Patterns) || wire.Patterns[operand].Combination {
				return fmt.Errorf("invalid logical combination operand %d", i)
			}
			if _, exists := seenOperands[operand]; exists {
				return fmt.Errorf("duplicate logical combination operand %d", i)
			}
			seenOperands[operand] = struct{}{}
		}
		nodeOperands := make(map[int]struct{}, len(combination.Operands))
		depths := make([]int, len(combination.Nodes))
		for nodeIndex, node := range combination.Nodes {
			if node.Kind > combinationOr {
				return fmt.Errorf("invalid logical combination node %d", i)
			}
			if node.Kind == combinationOperand {
				if node.Index < 0 || node.Index >= len(wire.Patterns) ||
					wire.Patterns[node.Index].Combination {
					return fmt.Errorf("invalid logical combination node operand %d", i)
				}
				if node.Left != -1 || node.Right != -1 {
					return fmt.Errorf("invalid logical combination operand edges %d", i)
				}
				nodeOperands[node.Index] = struct{}{}
				depths[nodeIndex] = 1
			} else {
				if node.Left < 0 || node.Left >= nodeIndex {
					return fmt.Errorf("invalid logical combination left edge %d", i)
				}
				depth := depths[node.Left] + 1
				if node.Kind == combinationNot {
					if node.Right != -1 {
						return fmt.Errorf("invalid logical combination not edge %d", i)
					}
				} else if node.Right < 0 || node.Right >= nodeIndex {
					return fmt.Errorf("invalid logical combination right edge %d", i)
				} else if depths[node.Right]+1 > depth {
					depth = depths[node.Right] + 1
				}
				if depth > limits.MaxCombinationDepth {
					return fmt.Errorf("logical combination nesting exceeds limit %d", limits.MaxCombinationDepth)
				}
				depths[nodeIndex] = depth
			}
		}
		if len(nodeOperands) != len(seenOperands) {
			return fmt.Errorf("logical combination operand table mismatch %d", i)
		}
		for operand := range seenOperands {
			if _, exists := nodeOperands[operand]; !exists {
				return fmt.Errorf("logical combination operand table mismatch %d", i)
			}
		}
	}
	for i, pattern := range wire.Patterns {
		if pattern.Combination && pattern.CombinationIndex < 0 {
			return fmt.Errorf("combination pattern has no specification at pattern %d", i)
		}
		if pattern.Combination && pattern.CombinationIndex >= len(wire.Combinations) {
			return fmt.Errorf("combination index out of range at pattern %d", i)
		}
		if pattern.Combination {
			if _, exists := comboByPattern[i]; !exists {
				return fmt.Errorf("logical combination table does not cover pattern %d", i)
			}
		}
	}
	for _, start := range append(append([]int(nil), wire.Starts...), wire.ByteStarts...) {
		if start < 0 || start >= len(wire.States) {
			return fmt.Errorf("invalid start state")
		}
	}
	for i, state := range wire.States {
		if state.Kind > stateFail {
			return fmt.Errorf("invalid state kind at state %d", i)
		}
		if state.Out1 < -1 || state.Out1 >= len(wire.States) || state.Out2 < -1 || state.Out2 >= len(wire.States) {
			return fmt.Errorf("invalid state edge at state %d", i)
		}
		if state.Kind == stateAssert && state.Assert > assertGraphemeStart {
			return fmt.Errorf("invalid assertion at state %d", i)
		}
		if state.Kind == stateAssert &&
			(state.Assert == assertGraphemeBoundary ||
				state.Assert == assertNotGraphemeBoundary) &&
			(state.Rune < grAny || state.Rune > grRIEven) {
			return fmt.Errorf("invalid grapheme parser state at state %d", i)
		}
		if state.Kind != stateChar && state.Special != 0 {
			return fmt.Errorf("special predicate on non-character state %d", i)
		}
		if state.Kind != stateChar && (state.Any || state.AnyNoNL || len(state.Ranges) != 0) {
			return fmt.Errorf("character payload on non-character state %d", i)
		}
		if state.Any && state.AnyNoNL {
			return fmt.Errorf("conflicting wildcard flags at state %d", i)
		}
		if state.Special != 0 && (state.Any || state.AnyNoNL || len(state.Ranges) != 0) {
			return fmt.Errorf("special predicate with character payload at state %d", i)
		}
		if !validSpecial(state.Special) {
			return fmt.Errorf("invalid special predicate at state %d", i)
		}
		if state.Kind == stateMatch {
			if state.Pattern < 0 || state.Pattern >= len(wire.Patterns) {
				return fmt.Errorf("invalid match pattern at state %d", i)
			}
			if wire.Patterns[state.Pattern].Fast {
				return fmt.Errorf("NFA match state points to fast pattern at state %d", i)
			}
		}
		if len(state.Ranges)%2 != 0 {
			return fmt.Errorf("odd character range count at state %d", i)
		}
		if len(state.Ranges) > limits.MaxStates*2 {
			return fmt.Errorf("character ranges exceed serialized limits at state %d", i)
		}
	}
	if wire.AC == nil {
		for _, pattern := range wire.Patterns {
			if pattern.Fast {
				return fmt.Errorf("fast pattern without AC automaton")
			}
		}
		return nil
	}
	if len(wire.AC.Nodes) == 0 || len(wire.AC.Nodes) > limits.MaxACNodes {
		return fmt.Errorf("invalid AC node count")
	}
	for i, node := range wire.AC.Nodes {
		if node.Fail < 0 || int(node.Fail) >= len(wire.AC.Nodes) {
			return fmt.Errorf("invalid AC failure edge at node %d", i)
		}
		for _, next := range node.Next {
			if next < 0 || int(next) >= len(wire.AC.Nodes) {
				return fmt.Errorf("invalid AC transition at node %d", i)
			}
		}
		for _, pattern := range node.Output {
			if pattern < 0 || pattern >= len(wire.Patterns) || !wire.Patterns[pattern].Fast {
				return fmt.Errorf("invalid AC output at node %d", i)
			}
		}
		if len(node.Output) > limits.MaxPatterns {
			return fmt.Errorf("AC output exceeds serialized limits at node %d", i)
		}
	}
	return nil
}

func validSpecial(special rune) bool {
	if special >= specialGraphemePropertyBase &&
		special <= specialGraphemePropertyBase+prExtendedPictographic {
		return true
	}
	switch special {
	case 0, specialHorizontal, specialNotHorizontal, specialVertical,
		specialNotVertical, specialCRNotLF, specialAnyByte, specialResetStart:
		return true
	default:
		return false
	}
}
