package acregexp

import (
	"errors"
	"fmt"
)

// Mode selects the input model accepted by a compiled database.
type Mode uint8

const (
	ModeBlock Mode = 1 << iota
	ModeStream
	ModeVectored
)

// Flags are expression-level options. The flags intentionally mirror the
// useful, architecture-independent part of the Hyperscan flag model.
type Flags uint32

const (
	FlagCaseless Flags = 1 << iota
	FlagDotAll
	FlagMultiline
	FlagSingleMatch
	FlagAllowEmpty
	FlagUTF8
	FlagUCP
	// FlagPrefilter permits a bounded lowering of selected non-regular
	// constructs to a regular-language superset. False positives are
	// permitted by this flag; ordinary matching remains exact.
	FlagPrefilter
	FlagSOMLeftmost
	FlagQuiet
	// FlagCombination interprets Expression.Pattern as a logical expression
	// over expression IDs using !, &, |, and parentheses.
	FlagCombination
	// FlagLiteral treats Expression.Pattern as literal input rather than
	// regular-expression syntax. It can be mixed with ordinary expressions
	// in the same database, but not with FlagCombination.
	FlagLiteral
)

// Expression is one member of a multi-pattern database.
type Expression struct {
	ID         uint32
	Pattern    string
	Flags      Flags
	Extensions *ExpressionExtensions
}

// ExpressionExtensions are optional match constraints. A false Has* field
// means that the corresponding bound is not applied.
type ExpressionExtensions struct {
	HasMinOffset bool
	MinOffset    uint64
	HasMaxOffset bool
	MaxOffset    uint64
	HasMinLength bool
	MinLength    uint64
	HasMaxLength bool
	MaxLength    uint64
	// HasEditDistance enables bounded Levenshtein matching for a byte-mode
	// regular expression without assertions or match-start resets (distance <= 64).
	HasEditDistance bool
	EditDistance    uint32
	// HasHammingDistance enables bounded substitution-only matching for a
	// byte-mode regular expression without assertions or match-start resets
	// (distance <= 64).
	HasHammingDistance bool
	HammingDistance    uint32
}

// UnboundedWidth is returned by ExpressionInfo.MaxWidth when an expression
// has no finite maximum input width.
const UnboundedWidth = ^uint64(0)

// ExpressionInfo describes one expression without constructing a database.
// Widths are byte widths for UTF-8 literals/classes where the bound is known;
// an unbounded maximum is reported as UnboundedWidth.
type ExpressionInfo struct {
	ID            uint32
	Flags         Flags
	MinWidth      uint64
	MaxWidth      uint64
	CanMatchEmpty bool
	Literal       bool
	Combination   bool
	// UnorderedMatches is conservatively true when assertions or match-start
	// resets can affect the order in which matches become observable.
	UnorderedMatches bool
	// MatchesAtEOD is a conservative indication that the expression may
	// produce a match at end of data.
	MatchesAtEOD bool
	// MatchesOnlyAtEOD is true only when every match path is proven to end at
	// the end-of-data assertion.
	MatchesOnlyAtEOD bool
}

// CompileOptions controls database construction.
type CompileOptions struct {
	Mode      Mode
	MaxStates int
	// MaxACNodes bounds the dense Aho–Corasick automaton. A non-positive
	// value selects the implementation default.
	MaxACNodes int
	// MaxActiveStarts bounds the total number of tracked NFA start positions
	// for expressions with length constraints or approximate matching. A
	// non-positive value selects the implementation default.
	MaxActiveStarts int
	// The shape limits bound parser/AST work before NFA construction. Zero
	// values select implementation defaults.
	MaxPatternBytes        int
	MaxASTDepth            int
	MaxASTNodes            int
	MaxAlternationBranches int
	MaxRepeatCount         int
	MaxCharClassRanges     int
}

// Match is delivered to a MatchHandler. Offsets are byte offsets in the
// logical input stream and To is exclusive.
type Match struct {
	ID    uint32
	From  uint64
	To    uint64
	Flags uint32
	// RuleID, Start, and End are populated by the plan-level Program/
	// Scanner API. The legacy Database API continues to use ID/From/To.
	RuleID uint32
	Start  int64
	End    int64
}

// MatchHandler returns nil to continue scanning. Returning ErrScanTerminated
// stops the current scan without treating it as a database failure.
type MatchHandler func(Match) error

// Info describes a compiled database without exposing implementation details.
type Info struct {
	Mode             Mode
	Expressions      int
	NFAStates        int
	ACNodes          int
	FastLiteralCount int
	SerializedSize   int
	MaxActiveStarts  int
}

var (
	ErrInvalidMode                 = errors.New("acregexp: invalid scan mode")
	ErrInvalidCompileOptions       = errors.New("acregexp: invalid compile options")
	ErrUnsupportedSyntax           = errors.New("acregexp: unsupported regular-expression syntax")
	ErrClosedStream                = errors.New("acregexp: stream is closed")
	ErrScanTerminated              = errors.New("acregexp: scan terminated by callback")
	ErrInvalidDatabase             = errors.New("acregexp: invalid database")
	ErrInvalidDeserializeOptions   = errors.New("acregexp: invalid deserialize options")
	ErrInvalidProgramData          = errors.New("acregexp: invalid serialized program")
	ErrUnsupportedProgramVersion   = errors.New("acregexp: unsupported serialized program version")
	ErrProgramMigrationUnsupported = errors.New("acregexp: serialized program migration unsupported")
	ErrProgramCapabilityMismatch   = errors.New("acregexp: serialized program capability mismatch")
	ErrProgramChecksumMismatch     = errors.New("acregexp: serialized program checksum mismatch")
	ErrResourceLimit               = errors.New("acregexp: runtime resource limit exceeded")
	ErrCompileCanceled             = errors.New("acregexp: compilation canceled")
	ErrScanCanceled                = errors.New("acregexp: scan canceled")
	ErrInvalidCaptureScanner       = errors.New("acregexp: invalid capture scanner")
	ErrCaptureUnavailable          = errors.New("acregexp: capture metadata unavailable")
)

// CompileError identifies an expression that could not be compiled.
type CompileError struct {
	Index int
	ID    uint32
	Err   error
}

func (e *CompileError) Error() string {
	if e == nil {
		return "acregexp: compile error"
	}
	return fmt.Sprintf("acregexp: expression %d (id=%d): %v", e.Index, e.ID, e.Err)
}

func (e *CompileError) Unwrap() error { return e.Err }
