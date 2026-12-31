package acregexp

import (
	"errors"
	"fmt"
	"unicode/utf8"
)

var errAnyMatch = errors.New("acregexp: internal any match")

// Any reports whether a block-mode database has a visible match. A nil
// scratch allocates a workspace for this call.
func (d *Database) Any(data []byte, scratch *Scratch) (bool, error) {
	if d == nil || d.mode != ModeBlock {
		return false, ErrInvalidMode
	}
	var err error
	scratch, err = prepareAnyScratch(d, scratch)
	if err != nil {
		return false, err
	}
	return databaseAny(d, scratch, data, func() error {
		if d.requiresUTF8 {
			return scanAnyUTF8String(scratch.rt, string(data))
		}
		return scratch.rt.scan(data, nil, true)
	})
}

// AnyString is Any for string input. It reads the original string directly.
func (d *Database) AnyString(data string, scratch *Scratch) (bool, error) {
	if d == nil || d.mode != ModeBlock {
		return false, ErrInvalidMode
	}
	var err error
	scratch, err = prepareAnyScratch(d, scratch)
	if err != nil {
		return false, err
	}
	return databaseAny(d, scratch, data, func() error {
		if d.requiresUTF8 {
			return scanAnyUTF8String(scratch.rt, data)
		}
		return scratch.rt.scanString(data, nil, true)
	})
}

func prepareAnyScratch(db *Database, scratch *Scratch) (*Scratch, error) {
	if scratch == nil {
		var err error
		scratch, err = AllocateScratch(db)
		if err != nil {
			return nil, err
		}
	} else if scratch.db != db {
		return nil, ErrInvalidMode
	}
	if err := scratch.Reset(); err != nil {
		return nil, err
	}
	return scratch, nil
}

func databaseAny[T ~string | ~[]byte](
	db *Database,
	scratch *Scratch,
	data T,
	legacyScan func() error,
) (bool, error) {
	if db.blockAOT.validFor(db) {
		return blockAOTAny(db.blockAOT.plan, data), nil
	}

	if !db.requiresUTF8 && anyACMatch(db, data) {
		return true, nil
	}

	if blockGateDatabaseEligible(db) {
		starts := db.byteStarts
		if db.blockGate != nil {
			starts = blockCandidates(db.blockGate, &scratch.blockGateScratch, data)
			if len(starts) == 0 {
				scratch.blockGateScratch.misses++
				return false, nil
			}
			scratch.blockGateScratch.hits++
		} else {
			scratch.blockGateScratch.fallbacks++
		}
		matched := verifyBlock(db, &scratch.blockVerifier, data, starts)
		if matched {
			return true, nil
		}
		if scratch.blockVerifier.rt != nil && scratch.blockVerifier.rt.resourceExceeded {
			return false, ErrResourceLimit
		}
		return false, nil
	}

	scratch.blockGateScratch.fallbacks++
	scratch.rt.anyMode = true
	err := legacyScan()
	if err == errAnyMatch {
		return true, nil
	}
	if scratch.rt.anyMatched {
		return true, nil
	}
	return false, err
}

func anyACMatch[T ~string | ~[]byte](db *Database, data T) bool {
	if db.ac == nil {
		return false
	}
	state := int32(0)
	var pos uint64
	for i := 0; i < len(data); i++ {
		b := data[i]
		if db.acCaseless {
			b = foldByte(b)
		}
		state = db.ac.nodes[state].Next[b]
		pos++
		for _, patternIndex := range db.ac.nodes[state].Output {
			pattern := &db.patterns[patternIndex]
			if pattern.Quiet {
				continue
			}
			length := uint64(len(pattern.Literal))
			if pos < length || !matchWithin(&pattern.Ext, pos-length, pos) {
				continue
			}
			return true
		}
	}
	return false
}

func scanAnyUTF8String(rt *runtimeState, data string) error {
	for offset := 0; offset < len(data); {
		if data[offset] < utf8.RuneSelf {
			start := offset
			for offset < len(data) && data[offset] < utf8.RuneSelf {
				offset++
			}
			if err := rt.scanString(data[start:offset], nil, false); err != nil {
				return err
			}
			continue
		}
		r, width := utf8.DecodeRuneInString(data[offset:])
		if r == utf8.RuneError && width == 1 {
			if !utf8.FullRuneInString(data[offset:]) {
				return fmt.Errorf("acregexp: incomplete UTF-8 sequence at byte offset %d", offset)
			}
			return fmt.Errorf("acregexp: invalid UTF-8 input at byte offset %d", offset)
		}
		if err := rt.scanString(data[offset:offset+width], nil, false); err != nil {
			return err
		}
		offset += width
	}
	return rt.scanString("", nil, true)
}
