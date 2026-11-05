package acregexp

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"fmt"
	"io"
	"slices"
	"unicode/utf8"
)

var streamMagic = []byte("ACRXSTRM\x01")
var compressedStreamMagic = []byte("ACRXCMP\x01")

const (
	streamFormatVersion           uint16 = 1
	compressedStreamFormatVersion uint16 = 1

	streamFlagPendingFinalNL   = 1 << 0
	streamFlagHasPrev          = 1 << 1
	streamFlagTerminated       = 1 << 2
	streamFlagResourceExceeded = 1 << 3
	streamFlagHasByteNFA       = 1 << 4
	streamStateFlags           = streamFlagPendingFinalNL |
		streamFlagHasPrev |
		streamFlagTerminated |
		streamFlagResourceExceeded |
		streamFlagHasByteNFA
)

// MarshalBinary serializes an open stream's portable scan state. The state is
// tied to the exact compiled database fingerprint and can be restored on any
// architecture supported by Go.
func (s *Stream) MarshalBinary() ([]byte, error) {
	if s == nil || s.rt == nil || s.rt.finished {
		return nil, ErrClosedStream
	}
	rt := s.rt
	if rt.db == nil || rt.db.mode != ModeStream {
		return nil, ErrInvalidMode
	}
	if rt.acState < 0 || (rt.db.ac == nil && rt.acState != 0) ||
		(rt.db.ac != nil && rt.acState >= int32(len(rt.db.ac.nodes))) {
		return nil, fmt.Errorf("%w: invalid AC state", ErrInvalidDatabase)
	}
	fingerprint, err := databaseFingerprint(rt.db)
	if err != nil {
		return nil, err
	}
	w := binaryWriter{data: make([]byte, 0, 256)}
	w.data = append(w.data, streamMagic...)
	w.u16(streamFormatVersion)
	w.data = append(w.data, fingerprint[:]...)

	var flags uint8
	if rt.pendingFinalNL {
		flags |= streamFlagPendingFinalNL
	}
	if rt.hasPrev {
		flags |= streamFlagHasPrev
	}
	if rt.terminated {
		flags |= streamFlagTerminated
	}
	if rt.resourceExceeded {
		flags |= streamFlagResourceExceeded
	}
	if rt.byteNFA != nil {
		flags |= streamFlagHasByteNFA
	}
	w.u8(flags)
	w.u64(rt.pos)
	w.i32(int32(rt.prev))
	w.i32(rt.acState)
	w.bytes(rt.pendingUTF8)
	writeStreamBoolVector(&w, rt.reported)
	writeStreamBoolVector(&w, rt.comboMatched)
	if err := writeStreamStateSet(&w, rt.raw, rt.pos, rt.db); err != nil {
		return nil, err
	}
	if rt.byteNFA != nil {
		w.u64(rt.byteNFA.pos)
		w.i32(int32(rt.byteNFA.prev))
		if rt.byteNFA.hasPrev {
			w.u8(1)
		} else {
			w.u8(0)
		}
		if err := writeStreamStateSet(&w, rt.byteNFA.raw, rt.byteNFA.pos, rt.db); err != nil {
			return nil, err
		}
	}
	if len(w.data) > maxSerializedBytes {
		return nil, fmt.Errorf("acregexp: serialized stream exceeds limit")
	}
	return w.data, nil
}

// Serialize is an idiomatic alias for MarshalBinary.
func (s *Stream) Serialize() ([]byte, error) {
	return s.MarshalBinary()
}

// Copy returns an independent copy of an open stream.
// It is an API-shaped alias for Clone.
func (s *Stream) Copy() (*Stream, error) {
	return s.Clone()
}

// Compress returns a zlib-compressed portable representation of an open
// stream. The compressed form is owned by the caller and does not close the
// stream.
func (s *Stream) Compress() ([]byte, error) {
	state, err := s.MarshalBinary()
	if err != nil {
		return nil, err
	}
	var compressed bytes.Buffer
	compressed.Write(compressedStreamMagic)
	var version [2]byte
	version[0] = byte(compressedStreamFormatVersion)
	version[1] = byte(compressedStreamFormatVersion >> 8)
	compressed.Write(version[:])
	writer, err := zlib.NewWriterLevel(&compressed, zlib.BestSpeed)
	if err != nil {
		return nil, fmt.Errorf("acregexp: create compressed stream: %w", err)
	}
	if _, err := writer.Write(state); err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("acregexp: compress stream: %w", err)
	}
	if err := writer.Close(); err != nil {
		return nil, fmt.Errorf("acregexp: finish compressed stream: %w", err)
	}
	if compressed.Len() > maxSerializedBytes {
		return nil, fmt.Errorf("acregexp: compressed stream exceeds limit")
	}
	return compressed.Bytes(), nil
}

// ExpandStream restores a stream from Compress output.
func ExpandStream(db *Database, data []byte) (*Stream, error) {
	state, err := expandCompressedStream(data)
	if err != nil {
		return nil, err
	}
	return DeserializeStream(db, state)
}

// ResetAndExpand replaces an open stream with a compressed stream state.
// The receiver remains unchanged if the compressed state is invalid.
func (s *Stream) ResetAndExpand(data []byte) error {
	if s == nil || s.rt == nil || s.rt.finished {
		return ErrClosedStream
	}
	if s.rt.db == nil || s.rt.db.mode != ModeStream {
		return ErrInvalidMode
	}
	state, err := expandCompressedStream(data)
	if err != nil {
		return err
	}
	rt, err := decodeStreamState(s.rt.db, state)
	if err != nil {
		return err
	}
	s.rt = rt
	return nil
}

// ResetAndCopyFrom replaces an open stream with an independent copy of
// another open stream using the same compiled database.
func (s *Stream) ResetAndCopyFrom(source *Stream) error {
	if s == nil || s.rt == nil || s.rt.finished ||
		source == nil || source.rt == nil || source.rt.finished {
		return ErrClosedStream
	}
	if s.rt.db == nil || source.rt.db == nil ||
		s.rt.db.mode != ModeStream || source.rt.db.mode != ModeStream {
		return ErrInvalidMode
	}
	if s.rt.db != source.rt.db {
		return fmt.Errorf("%w: streams use different databases", ErrInvalidDatabase)
	}
	s.rt = source.rt.clone()
	return nil
}

// UnmarshalBinary replaces an open stream with a validated portable state.
// The state must have been produced for the same compiled database.
func (s *Stream) UnmarshalBinary(data []byte) error {
	if s == nil || s.rt == nil || s.rt.finished {
		return ErrClosedStream
	}
	if s.rt.db == nil || s.rt.db.mode != ModeStream {
		return ErrInvalidMode
	}
	rt, err := decodeStreamState(s.rt.db, data)
	if err != nil {
		return err
	}
	s.rt = rt
	return nil
}

// Deserialize is an idiomatic alias for UnmarshalBinary.
func (s *Stream) Deserialize(data []byte) error {
	return s.UnmarshalBinary(data)
}

// DeserializeStream restores an open stream for db from a portable state.
func DeserializeStream(db *Database, data []byte) (*Stream, error) {
	if db == nil || db.mode != ModeStream {
		return nil, ErrInvalidMode
	}
	rt, err := decodeStreamState(db, data)
	if err != nil {
		return nil, err
	}
	return &Stream{rt: rt}, nil
}

func expandCompressedStream(data []byte) ([]byte, error) {
	if len(data) > maxSerializedBytes {
		return nil, fmt.Errorf("%w: compressed stream exceeds limit", ErrInvalidDatabase)
	}
	if len(data) < len(compressedStreamMagic)+2 ||
		!bytes.Equal(data[:len(compressedStreamMagic)], compressedStreamMagic) {
		return nil, fmt.Errorf("%w: bad compressed stream magic", ErrInvalidDatabase)
	}
	versionOffset := len(compressedStreamMagic)
	version := uint16(data[versionOffset]) |
		uint16(data[versionOffset+1])<<8
	if version != compressedStreamFormatVersion {
		return nil, fmt.Errorf("%w: unsupported compressed stream version", ErrInvalidDatabase)
	}
	reader, err := zlib.NewReader(bytes.NewReader(data[versionOffset+2:]))
	if err != nil {
		return nil, fmt.Errorf("%w: invalid compressed stream: %v", ErrInvalidDatabase, err)
	}
	state, readErr := io.ReadAll(io.LimitReader(reader, int64(maxSerializedBytes)+1))
	closeErr := reader.Close()
	if readErr != nil {
		return nil, fmt.Errorf("%w: read compressed stream: %v", ErrInvalidDatabase, readErr)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("%w: close compressed stream: %v", ErrInvalidDatabase, closeErr)
	}
	if len(state) > maxSerializedBytes {
		return nil, fmt.Errorf("%w: expanded stream exceeds limit", ErrInvalidDatabase)
	}
	return state, nil
}

func databaseFingerprint(db *Database) ([sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	if db == nil {
		return zero, ErrInvalidDatabase
	}
	data, err := db.MarshalBinary()
	if err != nil {
		return zero, err
	}
	return sha256.Sum256(data), nil
}

func writeStreamBoolVector(w *binaryWriter, values []bool) {
	w.u32(uint32(len(values)))
	for _, value := range values {
		if value {
			w.u8(1)
		} else {
			w.u8(0)
		}
	}
}

func writeStreamStateSet(w *binaryWriter, set *stateSet, pos uint64, db *Database) error {
	if set == nil || db == nil {
		return fmt.Errorf("%w: missing stream state set", ErrInvalidDatabase)
	}
	if set.trackAll != db.trackAllStarts {
		return fmt.Errorf("%w: stream state tracking mode mismatch", ErrInvalidDatabase)
	}
	if len(set.states) > maxSerializedStates || len(set.states) > len(db.states) {
		return fmt.Errorf("%w: stream state count exceeds limit", ErrInvalidDatabase)
	}
	w.u32(uint32(len(set.states)))
	for _, stateIndex := range set.states {
		if stateIndex < 0 || stateIndex >= len(db.states) {
			return fmt.Errorf("%w: invalid stream state index", ErrInvalidDatabase)
		}
		w.i32(int32(stateIndex))
		if set.trackAll {
			if stateIndex >= len(set.allStarts) || len(set.allStarts[stateIndex]) == 0 ||
				len(set.allStarts[stateIndex]) > maxSerializedStates {
				return fmt.Errorf("%w: invalid stream start set", ErrInvalidDatabase)
			}
			starts := set.allStarts[stateIndex]
			// NFA traversal need not discover starts in offset order. The
			// existing stream format requires a strictly ordered start set;
			// canonicalize a copy, never the live scanner's workspace.
			if !slices.IsSorted(starts) {
				starts = append([]uint64(nil), starts...)
				slices.Sort(starts)
			}
			w.u32(uint32(len(starts)))
			for _, start := range starts {
				if start > pos {
					return fmt.Errorf("%w: stream start is ahead of stream position", ErrInvalidDatabase)
				}
				w.u64(start)
			}
			continue
		}
		w.u32(1)
		if set.start[stateIndex] > pos {
			return fmt.Errorf("%w: stream start is ahead of stream position", ErrInvalidDatabase)
		}
		w.u64(set.start[stateIndex])
	}
	return nil
}

func decodeStreamState(db *Database, data []byte) (*runtimeState, error) {
	if db == nil || db.mode != ModeStream {
		return nil, ErrInvalidMode
	}
	if len(data) > maxSerializedBytes {
		return nil, fmt.Errorf("%w: serialized stream exceeds limit", ErrInvalidDatabase)
	}
	if len(data) < len(streamMagic)+2+sha256.Size {
		return nil, fmt.Errorf("%w: truncated stream header", ErrInvalidDatabase)
	}
	if !bytes.Equal(data[:len(streamMagic)], streamMagic) {
		return nil, fmt.Errorf("%w: bad stream magic", ErrInvalidDatabase)
	}
	r := &binaryReader{data: data[len(streamMagic):]}
	if r.u16() != streamFormatVersion {
		return nil, fmt.Errorf("%w: unsupported stream version", ErrInvalidDatabase)
	}
	fingerprint := r.take(sha256.Size)
	if r.err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidDatabase, r.err)
	}
	expectedFingerprint, err := databaseFingerprint(db)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(fingerprint, expectedFingerprint[:]) {
		return nil, fmt.Errorf("%w: stream database fingerprint mismatch", ErrInvalidDatabase)
	}

	flags := r.u8()
	if flags&^uint8(streamStateFlags) != 0 {
		return nil, fmt.Errorf("%w: unknown stream flags", ErrInvalidDatabase)
	}
	pos := r.u64()
	prev := rune(r.i32())
	acState := r.i32()
	pendingUTF8 := r.bytes(utf8.UTFMax - 1)
	if r.err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidDatabase, r.err)
	}
	if len(pendingUTF8) != 0 && !db.requiresUTF8 {
		return nil, fmt.Errorf("%w: UTF-8 pending state in byte-only database", ErrInvalidDatabase)
	}
	if len(pendingUTF8) != 0 && !validUTF8Prefix(pendingUTF8) {
		return nil, fmt.Errorf("%w: pending UTF-8 state is complete", ErrInvalidDatabase)
	}
	if flags&streamFlagHasPrev != 0 && !utf8.ValidRune(prev) {
		return nil, fmt.Errorf("%w: invalid previous rune", ErrInvalidDatabase)
	}
	if flags&streamFlagHasPrev == 0 && prev != 0 {
		return nil, fmt.Errorf("%w: previous rune without previous input", ErrInvalidDatabase)
	}
	if db.ac == nil {
		if acState != 0 {
			return nil, fmt.Errorf("%w: AC state in database without AC", ErrInvalidDatabase)
		}
	} else if acState < 0 || acState >= int32(len(db.ac.nodes)) {
		return nil, fmt.Errorf("%w: invalid AC state", ErrInvalidDatabase)
	}

	rt := newRuntime(db)
	rt.pos = pos
	rt.prev = prev
	rt.acState = acState
	rt.pendingUTF8 = pendingUTF8
	rt.pendingFinalNL = flags&streamFlagPendingFinalNL != 0
	rt.hasPrev = flags&streamFlagHasPrev != 0
	rt.terminated = flags&streamFlagTerminated != 0
	rt.resourceExceeded = flags&streamFlagResourceExceeded != 0

	if rt.pendingFinalNL && !db.requiresEndBeforeFinalNL {
		return nil, fmt.Errorf("%w: pending final newline in incompatible database", ErrInvalidDatabase)
	}
	if err := readStreamBoolVector(r, rt.reported); err != nil {
		return nil, err
	}
	if err := readStreamBoolVector(r, rt.comboMatched); err != nil {
		return nil, err
	}
	raw, err := readStreamStateSet(r, rt.raw.trackAll, pos, db, rt.budget)
	if err != nil {
		return nil, err
	}
	rt.raw = raw

	hasByteNFA := flags&streamFlagHasByteNFA != 0
	if hasByteNFA != (rt.byteNFA != nil) {
		return nil, fmt.Errorf("%w: byte NFA state mismatch", ErrInvalidDatabase)
	}
	if rt.byteNFA != nil {
		bytePos := r.u64()
		bytePrev := rune(r.i32())
		byteHasPrev := r.u8()
		if r.err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidDatabase, r.err)
		}
		if byteHasPrev > 1 {
			return nil, fmt.Errorf("%w: invalid byte NFA previous-rune flag", ErrInvalidDatabase)
		}
		if byteHasPrev == 0 && bytePrev != 0 {
			return nil, fmt.Errorf("%w: byte previous rune without previous input", ErrInvalidDatabase)
		}
		if byteHasPrev != 0 && (bytePrev < 0 || bytePrev > 0xff) {
			return nil, fmt.Errorf("%w: invalid byte previous rune", ErrInvalidDatabase)
		}
		if bytePos != pos {
			return nil, fmt.Errorf("%w: byte NFA position mismatch", ErrInvalidDatabase)
		}
		rt.byteNFA.pos = bytePos
		rt.byteNFA.prev = bytePrev
		rt.byteNFA.hasPrev = byteHasPrev != 0
		byteRaw, err := readStreamStateSet(r, rt.byteNFA.raw.trackAll, bytePos, db, rt.budget)
		if err != nil {
			return nil, err
		}
		rt.byteNFA.raw = byteRaw
		rt.byteNFA.observe = rt.observeMatch
	}
	if r.err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidDatabase, r.err)
	}
	if r.off != len(r.data) {
		return nil, fmt.Errorf("%w: trailing stream data", ErrInvalidDatabase)
	}
	if rt.budget.exceeded {
		return nil, fmt.Errorf("%w: stream active-start state exceeds limit", ErrInvalidDatabase)
	}
	for _, matched := range rt.comboMatched {
		if matched {
			rt.comboMatchedAny = true
			break
		}
	}
	// Read old multi-start states in full before enabling runtime dominance;
	// wire validation must not reject or silently discard their valid starts.
	rt.useStartDominance()
	return rt, nil
}

func readStreamBoolVector(r *binaryReader, dst []bool) error {
	count := r.count(maxSerializedPatterns)
	if r.err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidDatabase, r.err)
	}
	if count != len(dst) {
		return fmt.Errorf("%w: stream boolean vector length mismatch", ErrInvalidDatabase)
	}
	if count > r.remaining() {
		return fmt.Errorf("%w: stream boolean vector exceeds payload", ErrInvalidDatabase)
	}
	for i := range dst {
		value := r.u8()
		if r.err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidDatabase, r.err)
		}
		if value > 1 {
			return fmt.Errorf("%w: invalid stream boolean value", ErrInvalidDatabase)
		}
		dst[i] = value != 0
	}
	return nil
}

func readStreamStateSet(r *binaryReader, trackAll bool, pos uint64, db *Database, budget *activeStartBudget) (*stateSet, error) {
	count := r.count(maxSerializedStates)
	if r.err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidDatabase, r.err)
	}
	if count > len(db.states) || count > r.remaining()/8 {
		return nil, fmt.Errorf("%w: stream state count exceeds payload", ErrInvalidDatabase)
	}
	set := newStateSetPtr(len(db.states), trackAll, budget)
	seenStates := make([]bool, len(db.states))
	for i := 0; i < count; i++ {
		stateIndex := int(r.i32())
		startCount := r.count(maxSerializedStates)
		if r.err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidDatabase, r.err)
		}
		if stateIndex < 0 || stateIndex >= len(db.states) {
			return nil, fmt.Errorf("%w: invalid stream state index", ErrInvalidDatabase)
		}
		if seenStates[stateIndex] {
			return nil, fmt.Errorf("%w: duplicate stream state index", ErrInvalidDatabase)
		}
		seenStates[stateIndex] = true
		if startCount == 0 || (!trackAll && startCount != 1) {
			return nil, fmt.Errorf("%w: invalid stream state start count", ErrInvalidDatabase)
		}
		if startCount > r.remaining()/8 {
			return nil, fmt.Errorf("%w: stream starts exceed payload", ErrInvalidDatabase)
		}
		var previous uint64
		for j := 0; j < startCount; j++ {
			start := r.u64()
			if r.err != nil {
				return nil, fmt.Errorf("%w: %v", ErrInvalidDatabase, r.err)
			}
			if start > pos || (j != 0 && start <= previous) {
				return nil, fmt.Errorf("%w: invalid stream start ordering", ErrInvalidDatabase)
			}
			if !set.add(stateIndex, start) {
				return nil, fmt.Errorf("%w: duplicate or excessive stream start", ErrInvalidDatabase)
			}
			previous = start
		}
	}
	return set, nil
}

func validUTF8Prefix(data []byte) bool {
	if len(data) == 0 || len(data) >= utf8.UTFMax {
		return false
	}
	first := data[0]
	var width int
	switch {
	case first >= 0xc2 && first <= 0xdf:
		width = 2
	case first >= 0xe0 && first <= 0xef:
		width = 3
	case first >= 0xf0 && first <= 0xf4:
		width = 4
	default:
		return false
	}
	if len(data) >= width {
		return false
	}
	for _, b := range data[1:] {
		if b < 0x80 || b > 0xbf {
			return false
		}
	}
	if len(data) == 2 && data[0] == 0xe0 && data[1] < 0xa0 {
		return false
	}
	if len(data) == 2 && data[0] == 0xed && data[1] >= 0xa0 {
		return false
	}
	if len(data) == 2 && data[0] == 0xf0 && data[1] < 0x90 {
		return false
	}
	if len(data) == 2 && data[0] == 0xf4 && data[1] >= 0x90 {
		return false
	}
	return true
}
