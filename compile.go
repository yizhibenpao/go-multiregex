package acregexp

import (
	"context"
	"fmt"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

const (
	stateEpsilon uint8 = iota
	stateChar
	stateAssert
	stateMatch
	stateFail
)

const (
	assertBeginLine uint8 = iota
	assertEndLine
	assertBeginText
	assertEndText
	assertWordBoundary
	assertNoWordBoundary
	assertWordBoundaryUCP
	assertNoWordBoundaryUCP
	assertNextNotLF
	assertResetStart
	assertEndBeforeFinalNL
	assertGraphemeBoundary
	assertNotGraphemeBoundary
	assertGraphemeStart
)

const (
	specialHorizontal       rune = '\ue000'
	specialNotHorizontal    rune = '\ue001'
	specialVertical         rune = '\ue002'
	specialNotVertical      rune = '\ue003'
	specialCRNotLF          rune = '\ue004'
	specialAnyByte          rune = '\ue005'
	specialResetStart       rune = '\ue006'
	specialEndBeforeFinalNL rune = '\ue007'
)

const (
	specialGraphemePropertyBase rune = '\ue100'
	specialGraphemeToken        rune = -1
)

type specialTokens struct {
	horizontal       rune
	notHorizontal    rune
	vertical         rune
	notVertical      rune
	crNotLF          rune
	anyByte          rune
	resetStart       rune
	endBeforeFinalNL rune
	grapheme         rune
}

func chooseSpecialTokens(pattern string) specialTokens {
	used := make(map[rune]struct{}, len(pattern))
	for _, r := range pattern {
		used[r] = struct{}{}
	}
	for i := 0; i+1 < len(pattern); i++ {
		if pattern[i] != '\\' {
			continue
		}
		switch pattern[i+1] {
		case 'u':
			end := i + 5
			if end < len(pattern) {
				if value, err := strconv.ParseUint(pattern[i+2:end+1], 16, 32); err == nil && value <= utf8.MaxRune {
					used[rune(value)] = struct{}{}
				}
			}
		case 'U':
			end := i + 9
			if end < len(pattern) {
				if value, err := strconv.ParseUint(pattern[i+2:end+1], 16, 32); err == nil && value <= utf8.MaxRune {
					used[rune(value)] = struct{}{}
				}
			}
		case 'x':
			if i+2 < len(pattern) && pattern[i+2] == '{' {
				end := strings.IndexByte(pattern[i+3:], '}')
				if end >= 0 {
					end += i + 3
					if value, err := strconv.ParseUint(pattern[i+3:end], 16, 32); err == nil && value <= utf8.MaxRune {
						used[rune(value)] = struct{}{}
					}
					i = end
				}
			}
		case 'o':
			if i+2 < len(pattern) && pattern[i+2] == '{' {
				end := strings.IndexByte(pattern[i+3:], '}')
				if end >= 0 {
					end += i + 3
					if value, err := strconv.ParseUint(pattern[i+3:end], 8, 32); err == nil && value <= utf8.MaxRune {
						used[rune(value)] = struct{}{}
					}
					i = end
				}
			}
		case 'N':
			if i+3 < len(pattern) && pattern[i+2] == '{' {
				end := strings.IndexByte(pattern[i+3:], '}')
				if end >= 0 {
					end += i + 3
					name := pattern[i+3 : end]
					if len(name) >= 3 && (name[0] == 'U' || name[0] == 'u') && name[1] == '+' {
						if value, err := strconv.ParseUint(name[2:], 16, 32); err == nil && value <= utf8.MaxRune {
							used[rune(value)] = struct{}{}
						}
					}
					i = end
				}
			}
		}
	}
	next := rune(0xf0000)
	take := func() rune {
		for next <= utf8.MaxRune {
			candidate := next
			next++
			if _, exists := used[candidate]; exists {
				continue
			}
			used[candidate] = struct{}{}
			return candidate
		}
		for next = 1; next < 0xf0000; next++ {
			if _, exists := used[next]; exists {
				continue
			}
			used[next] = struct{}{}
			return next
		}
		return utf8.RuneError
	}
	return specialTokens{
		horizontal:       take(),
		notHorizontal:    take(),
		vertical:         take(),
		notVertical:      take(),
		crNotLF:          take(),
		anyByte:          take(),
		resetStart:       take(),
		endBeforeFinalNL: take(),
		grapheme:         take(),
	}
}

func (s specialTokens) is(r rune) bool {
	return r == s.horizontal || r == s.notHorizontal || r == s.vertical ||
		r == s.notVertical || r == s.crNotLF || r == s.anyByte ||
		r == s.resetStart || r == s.endBeforeFinalNL || r == s.grapheme
}

func (s specialTokens) kind(r rune) rune {
	switch r {
	case s.horizontal:
		return specialHorizontal
	case s.notHorizontal:
		return specialNotHorizontal
	case s.vertical:
		return specialVertical
	case s.notVertical:
		return specialNotVertical
	case s.crNotLF:
		return specialCRNotLF
	case s.anyByte:
		return specialAnyByte
	case s.resetStart:
		return specialResetStart
	case s.endBeforeFinalNL:
		return specialEndBeforeFinalNL
	case s.grapheme:
		return specialGraphemeToken
	default:
		return 0
	}
}

const knownFlags = FlagCaseless | FlagDotAll | FlagMultiline | FlagSingleMatch |
	FlagAllowEmpty | FlagUTF8 | FlagUCP | FlagPrefilter | FlagSOMLeftmost | FlagQuiet | FlagCombination | FlagLiteral

const (
	defaultMaxActiveStarts        = 1_000_000
	maxActiveStartsLimit          = 100_000_000
	maxNFAStatesLimit             = 10_000_000
	defaultMaxACNodes             = 1_000_000
	maxACNodesLimit               = 100_000_000
	maxApproxDistance             = 64
	defaultMaxPatternBytes        = 1 << 20
	maxPatternBytesLimit          = 64 << 20
	defaultMaxASTDepth            = 256
	maxASTDepthLimit              = 4096
	defaultMaxASTNodes            = 1 << 20
	maxASTNodesLimit              = 10_000_000
	defaultMaxAlternationBranches = 1 << 16
	maxAlternationBranchesLimit   = 1_000_000
	defaultMaxRepeatCount         = 1 << 16
	maxRepeatCountLimit           = 1_000_000
	defaultMaxCharClassRanges     = 1 << 16
	maxCharClassRangesLimit       = 1_000_000
)

type nfaState struct {
	Kind    uint8
	Out1    int
	Out2    int
	Rune    rune
	Ranges  []rune
	Any     bool
	AnyNoNL bool
	Fold    bool
	Special rune
	Assert  uint8
	Pattern int
}

type patternMeta struct {
	ID               uint32
	Flags            Flags
	Ext              ExpressionExtensions
	Accept           int
	Literal          []byte
	Fast             bool
	Quiet            bool
	Single           bool
	Combination      bool
	CombinationIndex int
	combinationExpr  string
}

type startFilter struct {
	enabled  bool
	nullable bool
	ranges   []rune
}

func (f startFilter) allows(next rune, hasNext, end bool) bool {
	if !f.enabled || f.nullable {
		return true
	}
	if !hasNext || end {
		return false
	}
	return charInRanges(next, f.ranges)
}

// Database is immutable after Compile and may be used concurrently.
type Database struct {
	mode                      Mode
	states                    []nfaState
	starts                    []int
	byteStarts                []int
	startFilters              []startFilter
	byteStartFilters          []startFilter
	patterns                  []patternMeta
	ac                        *acAutomaton
	acCaseless                bool
	blockGate                 *blockGate
	blockAOT                  *blockAOTAttachment
	blockGateEligible         bool
	blockGateEligibilityReady bool
	combinations              []combinationSpec
	comboRefs                 [][]int
	trackAllStarts            bool
	reportAllStarts           bool
	maxActiveStarts           int
	requiresUTF8              bool
	requiresEndBeforeFinalNL  bool
	captureExpressions        []Expression
}

type fragment struct {
	start int
	outs  []patch
}

type patch struct {
	state int
	slot  uint8
}

type nfaCompiler struct {
	ctx         context.Context
	states      []nfaState
	unicodeWord bool
	special     specialTokens
	ordered     bool
	capture     *captureCompile
}

var ucpClassCache struct {
	once     sync.Once
	white    string
	notWhite string
	word     string
	notWord  string
}

func Compile(expressions []Expression, options CompileOptions) (*Database, error) {
	return CompileContext(context.Background(), expressions, options)
}

// CompileContext compiles expressions while observing ctx between bounded
// compilation phases and inside NFA construction. A nil context is treated
// as context.Background().
func CompileContext(ctx context.Context, expressions []Expression, options CompileOptions) (db *Database, err error) {
	ctx = normalizeCompileContext(ctx)
	defer func() {
		if recovered := recover(); recovered != nil {
			db = nil
			err = fmt.Errorf("acregexp: compile panic prevented: %v", recovered)
		}
	}()
	if err := checkCompileContext(ctx); err != nil {
		return nil, err
	}
	if len(expressions) == 0 {
		return nil, fmt.Errorf("acregexp: no expressions")
	}
	var normalizeErr error
	options, normalizeErr = normalizeCompileOptions(options)
	if normalizeErr != nil {
		return nil, normalizeErr
	}
	mode := options.Mode

	db = &Database{
		mode:               mode,
		maxActiveStarts:    options.MaxActiveStarts,
		captureExpressions: cloneExpressionMetadata(expressions),
	}
	seenIDs := make(map[uint32]struct{}, len(expressions))
	compiler := &nfaCompiler{ctx: ctx}
	for i, expression := range expressions {
		if err := checkCompileContext(ctx); err != nil {
			return nil, &CompileError{Index: i, ID: expression.ID, Err: err}
		}
		if _, exists := seenIDs[expression.ID]; exists {
			return nil, &CompileError{Index: i, ID: expression.ID, Err: fmt.Errorf("duplicate expression id")}
		}
		seenIDs[expression.ID] = struct{}{}

		flags := expression.Flags
		if flags&^knownFlags != 0 {
			return nil, &CompileError{Index: i, ID: expression.ID, Err: fmt.Errorf("unknown expression flags: %#x", flags&^knownFlags)}
		}
		pattern := expression.Pattern
		if len(pattern) > options.MaxPatternBytes {
			return nil, &CompileError{
				Index: i,
				ID:    expression.ID,
				Err: fmt.Errorf("%w: pattern bytes %d exceed MaxPatternBytes=%d",
					ErrResourceLimit, len(pattern), options.MaxPatternBytes),
			}
		}
		sourcePatternBytes := len(pattern)
		if flags&FlagLiteral != 0 {
			if flags&FlagCombination != 0 {
				return nil, &CompileError{Index: i, ID: expression.ID, Err: fmt.Errorf("FlagLiteral cannot be combined with FlagCombination")}
			}
			var literalErr error
			pattern, literalErr = literalExpressionPattern(pattern, flags)
			if literalErr != nil {
				return nil, &CompileError{Index: i, ID: expression.ID, Err: literalErr}
			}
		}
		if flags&FlagCombination != 0 {
			meta := patternMeta{
				ID:               expression.ID,
				Flags:            flags,
				Quiet:            flags&FlagQuiet != 0,
				Single:           flags&FlagSingleMatch != 0,
				Combination:      true,
				CombinationIndex: -1,
				Accept:           -1,
				combinationExpr:  pattern,
			}
			db.patterns = append(db.patterns, meta)
			continue
		}
		rx, flags, special, err :=
			preparePatternWithSourceLimitsContext(ctx, pattern, sourcePatternBytes, flags, options)
		if err != nil {
			return nil, &CompileError{Index: i, ID: expression.ID, Err: err}
		}
		if flags&FlagUTF8 != 0 {
			db.requiresUTF8 = true
		}
		if regexpContainsRune(rx, special.endBeforeFinalNL) {
			db.requiresEndBeforeFinalNL = true
		}
		if nullable(rx, special) && flags&FlagAllowEmpty == 0 {
			return nil, &CompileError{Index: i, ID: expression.ID, Err: fmt.Errorf("expression can match the empty string; use FlagAllowEmpty")}
		}
		meta := patternMeta{
			ID:               expression.ID,
			Flags:            flags,
			Quiet:            flags&FlagQuiet != 0,
			Single:           flags&FlagSingleMatch != 0,
			CombinationIndex: -1,
		}
		if expression.Extensions != nil {
			meta.Ext = *expression.Extensions
		}
		if meta.Ext.HasMinOffset && meta.Ext.HasMaxOffset && meta.Ext.MinOffset > meta.Ext.MaxOffset {
			return nil, &CompileError{Index: i, ID: expression.ID, Err: fmt.Errorf("MinOffset exceeds MaxOffset")}
		}
		if meta.Ext.HasMinLength && meta.Ext.HasMaxLength && meta.Ext.MinLength > meta.Ext.MaxLength {
			return nil, &CompileError{Index: i, ID: expression.ID, Err: fmt.Errorf("MinLength exceeds MaxLength")}
		}
		if meta.Ext.HasEditDistance && meta.Ext.HasHammingDistance {
			return nil, &CompileError{Index: i, ID: expression.ID, Err: fmt.Errorf("edit and Hamming distance cannot both be enabled")}
		}
		if meta.Ext.HasEditDistance && meta.Ext.EditDistance > maxApproxDistance {
			return nil, &CompileError{Index: i, ID: expression.ID, Err: fmt.Errorf("EditDistance exceeds limit %d", maxApproxDistance)}
		}
		if meta.Ext.HasHammingDistance && meta.Ext.HammingDistance > maxApproxDistance {
			return nil, &CompileError{Index: i, ID: expression.ID, Err: fmt.Errorf("HammingDistance exceeds limit %d", maxApproxDistance)}
		}
		if meta.Ext.HasMinLength || meta.Ext.HasMaxLength {
			db.trackAllStarts = true
		}

		approximate := meta.Ext.HasEditDistance || meta.Ext.HasHammingDistance
		literal, literalOK := fastLiteral(rx, meta, special)
		if approximate {
			if flags&FlagUTF8 != 0 {
				return nil, &CompileError{Index: i, ID: expression.ID, Err: fmt.Errorf("approximate matching currently requires byte-mode expressions")}
			}
			if literalOK && meta.Ext.HasEditDistance && int(meta.Ext.EditDistance) >= len(literal) && flags&FlagAllowEmpty == 0 {
				return nil, &CompileError{Index: i, ID: expression.ID, Err: fmt.Errorf("approximate expression can match the empty string; use FlagAllowEmpty")}
			}
			db.trackAllStarts = true
		}
		if literalOK && !approximate {
			meta.Literal = literal
			meta.Fast = true
			db.patterns = append(db.patterns, meta)
			continue
		}
		if err := checkCompileContext(ctx); err != nil {
			return nil, &CompileError{Index: i, ID: expression.ID, Err: err}
		}
		remainingStates := options.MaxStates - len(db.states)
		if remainingStates <= 0 || estimateStates(rx, remainingStates, special) > remainingStates {
			return nil, &CompileError{Index: i, ID: expression.ID, Err: fmt.Errorf("expression exceeds MaxStates=%d", options.MaxStates)}
		}

		compiler.states = db.states
		compiler.unicodeWord = flags&FlagUCP != 0
		compiler.special = special
		var part fragment
		var accept int
		if approximate {
			distance := meta.Ext.EditDistance
			hamming := meta.Ext.HasHammingDistance
			if hamming {
				distance = meta.Ext.HammingDistance
			}
			if literalOK {
				if estimateApproxStates(len(literal), int(distance), hamming, remainingStates) > remainingStates {
					return nil, &CompileError{Index: i, ID: expression.ID, Err: fmt.Errorf("approximate expression exceeds MaxStates=%d", options.MaxStates)}
				}
				accept = compiler.newState(nfaState{Kind: stateMatch, Out1: -1, Out2: -1, Pattern: len(db.patterns)})
				part, err = compiler.compileApproxLiteral(literal, int(distance), hamming, accept)
				if err != nil {
					return nil, &CompileError{Index: i, ID: expression.ID, Err: err}
				}
			} else {
				part, accept, err = compiler.compileApproxRegexp(rx, int(distance), hamming, len(db.patterns), remainingStates)
				if err != nil {
					return nil, &CompileError{Index: i, ID: expression.ID, Err: err}
				}
				if flags&FlagAllowEmpty == 0 && approximateAcceptsEmpty(compiler.states, part.start, accept) {
					return nil, &CompileError{Index: i, ID: expression.ID, Err: fmt.Errorf("approximate expression can match the empty string; use FlagAllowEmpty")}
				}
			}
		} else {
			part, err = compiler.compile(rx)
			if err != nil {
				return nil, &CompileError{Index: i, ID: expression.ID, Err: err}
			}
			accept = compiler.newState(nfaState{Kind: stateMatch, Out1: -1, Out2: -1, Pattern: len(db.patterns)})
			compiler.patch(part.outs, accept)
		}
		meta.Accept = accept
		db.states = compiler.states
		if flags&FlagUTF8 != 0 {
			db.starts = append(db.starts, part.start)
		} else {
			db.byteStarts = append(db.byteStarts, part.start)
		}
		db.patterns = append(db.patterns, meta)
		if len(db.states) > options.MaxStates {
			return nil, &CompileError{Index: i, ID: expression.ID, Err: fmt.Errorf("compiled NFA exceeds MaxStates=%d", options.MaxStates)}
		}
	}
	if err := checkCompileContext(ctx); err != nil {
		return nil, err
	}
	for i := range db.patterns {
		if err := checkCompileContext(ctx); err != nil {
			return nil, err
		}
		if db.patterns[i].Fast || db.patterns[i].Combination {
			continue
		}
		// Accept state pattern indexes are assigned before fast expressions are
		// inserted, so fix them after the complete expression list is known.
		if db.patterns[i].Accept >= 0 {
			db.states[db.patterns[i].Accept].Pattern = i
		}
	}
	idToIndex := make(map[uint32]int, len(db.patterns))
	for i, pattern := range db.patterns {
		idToIndex[pattern.ID] = i
	}
	db.combinations = nil
	db.comboRefs = make([][]int, len(db.patterns))
	for i := range db.patterns {
		if err := checkCompileContext(ctx); err != nil {
			return nil, err
		}
		if !db.patterns[i].Combination {
			continue
		}
		spec, err := parseCombination(db.patterns[i].combinationExpr, idToIndex)
		if err != nil {
			return nil, &CompileError{Index: i, ID: db.patterns[i].ID, Err: err}
		}
		for _, operand := range spec.Operands {
			if db.patterns[operand].Combination {
				return nil, &CompileError{
					Index: i,
					ID:    db.patterns[i].ID,
					Err:   fmt.Errorf("logical combinations cannot reference combination expressions"),
				}
			}
			if operand == i {
				return nil, &CompileError{Index: i, ID: db.patterns[i].ID, Err: fmt.Errorf("logical combination cannot reference itself")}
			}
		}
		db.patterns[i].CombinationIndex = len(db.combinations)
		spec.Pattern = i
		db.combinations = append(db.combinations, spec)
		for _, operand := range spec.Operands {
			db.comboRefs[operand] = append(db.comboRefs[operand], db.patterns[i].CombinationIndex)
		}
	}
	fast := make([]literalPattern, 0)
	for i := range db.patterns {
		if err := checkCompileContext(ctx); err != nil {
			return nil, err
		}
		if db.patterns[i].Fast {
			fast = append(fast, literalPattern{Pattern: i, Bytes: db.patterns[i].Literal})
		}
	}
	if len(fast) != 0 {
		var err error
		db.ac, err = buildACContext(ctx, fast, options.MaxACNodes)
		if err != nil {
			return nil, err
		}
	}
	if err := checkCompileContext(ctx); err != nil {
		return nil, err
	}
	if err := db.buildStartFiltersContext(ctx); err != nil {
		return nil, err
	}
	return db, nil
}

func normalizeCompileContext(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func checkCompileContext(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", ErrCompileCanceled, err)
	}
	return nil
}

func normalizeCompileOptions(options CompileOptions) (CompileOptions, error) {
	if options.Mode != 0 &&
		options.Mode != ModeBlock &&
		options.Mode != ModeStream &&
		options.Mode != ModeVectored {
		return CompileOptions{}, ErrInvalidMode
	}
	if options.MaxStates < 0 ||
		options.MaxACNodes < 0 ||
		options.MaxActiveStarts < 0 ||
		options.MaxPatternBytes < 0 ||
		options.MaxASTDepth < 0 ||
		options.MaxASTNodes < 0 ||
		options.MaxAlternationBranches < 0 ||
		options.MaxRepeatCount < 0 ||
		options.MaxCharClassRanges < 0 {
		return CompileOptions{}, fmt.Errorf("%w: resource limits cannot be negative",
			ErrInvalidCompileOptions)
	}
	if options.Mode == 0 {
		options.Mode = ModeBlock
	}
	if options.MaxStates == 0 {
		options.MaxStates = 1_000_000
	}
	if options.MaxStates > maxNFAStatesLimit {
		return CompileOptions{}, fmt.Errorf("%w: MaxStates exceeds limit %d",
			ErrInvalidCompileOptions, maxNFAStatesLimit)
	}
	if options.MaxACNodes == 0 {
		options.MaxACNodes = defaultMaxACNodes
	}
	if options.MaxACNodes > maxACNodesLimit {
		return CompileOptions{}, fmt.Errorf("%w: MaxACNodes exceeds limit %d",
			ErrInvalidCompileOptions, maxACNodesLimit)
	}
	if options.MaxActiveStarts == 0 {
		options.MaxActiveStarts = defaultMaxActiveStarts
	}
	if options.MaxActiveStarts > maxActiveStartsLimit {
		return CompileOptions{}, fmt.Errorf("%w: MaxActiveStarts exceeds limit %d",
			ErrInvalidCompileOptions, maxActiveStartsLimit)
	}
	if options.MaxPatternBytes == 0 {
		options.MaxPatternBytes = defaultMaxPatternBytes
	}
	if options.MaxPatternBytes > maxPatternBytesLimit {
		return CompileOptions{}, fmt.Errorf("%w: MaxPatternBytes exceeds limit %d",
			ErrInvalidCompileOptions, maxPatternBytesLimit)
	}
	if options.MaxASTDepth == 0 {
		options.MaxASTDepth = defaultMaxASTDepth
	}
	if options.MaxASTDepth > maxASTDepthLimit {
		return CompileOptions{}, fmt.Errorf("%w: MaxASTDepth exceeds limit %d",
			ErrInvalidCompileOptions, maxASTDepthLimit)
	}
	if options.MaxASTNodes == 0 {
		options.MaxASTNodes = defaultMaxASTNodes
	}
	if options.MaxASTNodes > maxASTNodesLimit {
		return CompileOptions{}, fmt.Errorf("%w: MaxASTNodes exceeds limit %d",
			ErrInvalidCompileOptions, maxASTNodesLimit)
	}
	if options.MaxAlternationBranches == 0 {
		options.MaxAlternationBranches = defaultMaxAlternationBranches
	}
	if options.MaxAlternationBranches > maxAlternationBranchesLimit {
		return CompileOptions{}, fmt.Errorf("%w: MaxAlternationBranches exceeds limit %d",
			ErrInvalidCompileOptions, maxAlternationBranchesLimit)
	}
	if options.MaxRepeatCount == 0 {
		options.MaxRepeatCount = defaultMaxRepeatCount
	}
	if options.MaxRepeatCount > maxRepeatCountLimit {
		return CompileOptions{}, fmt.Errorf("%w: MaxRepeatCount exceeds limit %d",
			ErrInvalidCompileOptions, maxRepeatCountLimit)
	}
	if options.MaxCharClassRanges == 0 {
		options.MaxCharClassRanges = defaultMaxCharClassRanges
	}
	if options.MaxCharClassRanges > maxCharClassRangesLimit {
		return CompileOptions{}, fmt.Errorf("%w: MaxCharClassRanges exceeds limit %d",
			ErrInvalidCompileOptions, maxCharClassRangesLimit)
	}
	return options, nil
}

func validateRegexpShapeLimits(root *syntax.Regexp, options CompileOptions) error {
	return validateRegexpShapeLimitsContext(context.Background(), root, options)
}

func validateRegexpShapeLimitsContext(ctx context.Context, root *syntax.Regexp, options CompileOptions) error {
	if root == nil {
		return fmt.Errorf("%w: nil regexp AST", ErrResourceLimit)
	}
	type item struct {
		rx    *syntax.Regexp
		depth int
	}
	stack := []item{{rx: root, depth: 1}}
	nodes := 0
	for len(stack) != 0 {
		if err := checkCompileContext(ctx); err != nil {
			return err
		}
		last := len(stack) - 1
		current := stack[last]
		stack = stack[:last]
		if current.rx == nil {
			continue
		}
		nodes++
		if nodes > options.MaxASTNodes {
			return fmt.Errorf("%w: regexp AST nodes %d exceed MaxASTNodes=%d",
				ErrResourceLimit, nodes, options.MaxASTNodes)
		}
		if current.depth > options.MaxASTDepth {
			return fmt.Errorf("%w: regexp AST depth %d exceed MaxASTDepth=%d",
				ErrResourceLimit, current.depth, options.MaxASTDepth)
		}
		switch current.rx.Op {
		case syntax.OpAlternate:
			if len(current.rx.Sub) > options.MaxAlternationBranches {
				return fmt.Errorf("%w: regexp alternation branches %d exceed MaxAlternationBranches=%d",
					ErrResourceLimit, len(current.rx.Sub), options.MaxAlternationBranches)
			}
		case syntax.OpRepeat:
			if current.rx.Min > options.MaxRepeatCount ||
				current.rx.Max > options.MaxRepeatCount {
				bound := current.rx.Max
				if bound < current.rx.Min {
					bound = current.rx.Min
				}
				return fmt.Errorf("%w: regexp repeat bound %d exceed MaxRepeatCount=%d",
					ErrResourceLimit, bound, options.MaxRepeatCount)
			}
		case syntax.OpCharClass:
			ranges := len(current.rx.Rune) / 2
			if ranges > options.MaxCharClassRanges {
				return fmt.Errorf("%w: regexp character-class ranges %d exceed MaxCharClassRanges=%d",
					ErrResourceLimit, ranges, options.MaxCharClassRanges)
			}
		}
		for i := len(current.rx.Sub) - 1; i >= 0; i-- {
			stack = append(stack, item{
				rx:    current.rx.Sub[i],
				depth: current.depth + 1,
			})
		}
	}
	return nil
}

func literalExpressionPattern(pattern string, flags Flags) (string, error) {
	if flags&FlagUTF8 != 0 {
		if !utf8.ValidString(pattern) {
			return "", fmt.Errorf("literal UTF-8 expression contains invalid UTF-8")
		}
		return regexp.QuoteMeta(pattern), nil
	}
	return encodeLiteralPattern([]byte(pattern)), nil
}

func (d *Database) buildStartFilters() {
	_ = d.buildStartFiltersContext(context.Background())
}

func buildStartFilters(states []nfaState, starts []int) []startFilter {
	filters, _ := buildStartFiltersContext(context.Background(), states, starts)
	return filters
}

func (d *Database) buildStartFiltersContext(ctx context.Context) error {
	eligible := computeBlockGateDatabaseEligible(d)
	d.blockGateEligible = false
	d.blockGateEligibilityReady = false
	var err error
	d.startFilters, err = buildStartFiltersContext(ctx, d.states, d.starts)
	if err != nil {
		d.blockGate = nil
		return err
	}
	d.byteStartFilters, err = buildStartFiltersContext(ctx, d.states, d.byteStarts)
	if err != nil {
		d.blockGate = nil
		return err
	}
	d.blockGate = nil
	if !eligible {
		d.blockGateEligibilityReady = true
		return nil
	}
	d.blockGate, err = buildBlockGate(ctx, d)
	if err != nil {
		return err
	}
	d.blockGateEligible = true
	d.blockGateEligibilityReady = true
	return err
}

func blockGateDatabaseEligible(db *Database) bool {
	if db == nil {
		return false
	}
	if db.blockGateEligibilityReady {
		return db.blockGateEligible
	}
	// Internal callers and tests may construct a Database without running the
	// derived-metadata phase. Keep those values correct without mutating a
	// potentially incomplete object.
	return computeBlockGateDatabaseEligible(db)
}

func computeBlockGateDatabaseEligible(db *Database) bool {
	if db == nil || db.mode != ModeBlock || db.requiresUTF8 ||
		len(db.starts) != 0 || len(db.combinations) != 0 {
		return false
	}
	for _, pattern := range db.patterns {
		if pattern.Combination ||
			pattern.Flags&(FlagUTF8|FlagUCP|FlagPrefilter|FlagCombination) != 0 ||
			pattern.Ext != (ExpressionExtensions{}) {
			return false
		}
	}
	for _, state := range db.states {
		if state.Kind == stateAssert &&
			(state.Assert == assertGraphemeBoundary ||
				state.Assert == assertNotGraphemeBoundary ||
				state.Assert == assertGraphemeStart) {
			return false
		}
		if state.Special == specialGraphemeToken ||
			state.Special >= specialGraphemePropertyBase &&
				state.Special <= specialGraphemePropertyBase+prExtendedPictographic {
			return false
		}
	}
	return true
}

func buildStartFiltersContext(ctx context.Context, states []nfaState, starts []int) ([]startFilter, error) {
	ctx = normalizeCompileContext(ctx)
	filters := make([]startFilter, len(starts))
	if len(starts) == 0 {
		return filters, nil
	}
	seen := make([]uint8, len(states))
	var stamp uint8
	pending := []int{0}
	for i, start := range starts {
		if err := checkCompileContext(ctx); err != nil {
			return nil, err
		}
		if start < 0 || start >= len(states) {
			continue
		}
		stamp++
		if stamp == 0 {
			clear(seen)
			stamp = 1
		}
		pending = append(pending[:0], start)
		var ranges []rune
		hasChar, unknown, nullable := false, false, false
		for len(pending) != 0 {
			if err := checkCompileContext(ctx); err != nil {
				return nil, err
			}
			index := pending[len(pending)-1]
			pending = pending[:len(pending)-1]
			if index < 0 || index >= len(states) || seen[index] == stamp || unknown || nullable {
				continue
			}
			seen[index] = stamp
			state := &states[index]
			switch state.Kind {
			case stateEpsilon, stateAssert:
				pending = append(pending, state.Out1, state.Out2)
			case stateMatch:
				nullable = true
			case stateChar:
				hasChar = true
				if state.Special != 0 || state.Any || state.AnyNoNL || state.Fold {
					unknown = true
					continue
				}
				if len(state.Ranges) != 0 {
					ranges = unionRuneRanges(ranges, state.Ranges)
				} else {
					ranges = unionRuneRanges(ranges, []rune{state.Rune, state.Rune})
				}
			}
		}
		if hasChar && !unknown && !nullable && len(ranges) != 0 {
			filters[i] = startFilter{enabled: true, ranges: ranges}
		}
	}
	return filters, nil
}

func CompileMulti(patterns []string, ids []uint32, flags []Flags, options CompileOptions) (*Database, error) {
	return CompileMultiContext(context.Background(), patterns, ids, flags, options)
}

// CompileMultiContext is the context-aware multi-expression compiler.
func CompileMultiContext(ctx context.Context, patterns []string, ids []uint32, flags []Flags, options CompileOptions) (*Database, error) {
	if len(patterns) != len(ids) || len(patterns) != len(flags) {
		return nil, fmt.Errorf("acregexp: patterns, ids and flags must have equal length")
	}
	expressions := make([]Expression, len(patterns))
	for i := range patterns {
		expressions[i] = Expression{ID: ids[i], Pattern: patterns[i], Flags: flags[i]}
	}
	return CompileContext(ctx, expressions, options)
}

// CompileSingle is the single-expression counterpart of CompileMulti.
// It mirrors the shape of a single-pattern Hyperscan compile call while
// retaining the Go Database API and error model.
func CompileSingle(pattern string, id uint32, flags Flags, options CompileOptions) (*Database, error) {
	return CompileSingleContext(context.Background(), pattern, id, flags, options)
}

// CompileSingleContext is the context-aware single-expression compiler.
func CompileSingleContext(ctx context.Context, pattern string, id uint32, flags Flags, options CompileOptions) (*Database, error) {
	return CompileContext(ctx, []Expression{{ID: id, Pattern: pattern, Flags: flags}}, options)
}

// CompileMultiWithExtensions is the extended multi-expression compiler.
// Each extension entry may be nil when that expression has no extensions.
func CompileMultiWithExtensions(patterns []string, ids []uint32, flags []Flags, extensions []*ExpressionExtensions, options CompileOptions) (*Database, error) {
	return CompileMultiWithExtensionsContext(context.Background(), patterns, ids, flags, extensions, options)
}

// CompileMultiWithExtensionsContext is the context-aware extended compiler.
func CompileMultiWithExtensionsContext(ctx context.Context, patterns []string, ids []uint32, flags []Flags, extensions []*ExpressionExtensions, options CompileOptions) (*Database, error) {
	if len(patterns) != len(ids) || len(patterns) != len(flags) || len(patterns) != len(extensions) {
		return nil, fmt.Errorf("acregexp: patterns, ids, flags and extensions must have equal length")
	}
	expressions := make([]Expression, len(patterns))
	for i := range patterns {
		expressions[i] = Expression{
			ID:         ids[i],
			Pattern:    patterns[i],
			Flags:      flags[i],
			Extensions: extensions[i],
		}
	}
	return CompileContext(ctx, expressions, options)
}

// CompileExtMulti is an API-shaped alias for CompileMultiWithExtensions.
func CompileExtMulti(patterns []string, ids []uint32, flags []Flags, extensions []*ExpressionExtensions, options CompileOptions) (*Database, error) {
	return CompileExtMultiContext(context.Background(), patterns, ids, flags, extensions, options)
}

// CompileExtMultiContext is the context-aware alias for
// CompileMultiWithExtensionsContext.
func CompileExtMultiContext(ctx context.Context, patterns []string, ids []uint32, flags []Flags, extensions []*ExpressionExtensions, options CompileOptions) (*Database, error) {
	return CompileMultiWithExtensionsContext(ctx, patterns, ids, flags, extensions, options)
}

// CompileLiteral compiles one pure byte literal without interpreting regular
// expression metacharacters.
func CompileLiteral(literal []byte, id uint32, flags Flags, options CompileOptions) (*Database, error) {
	return CompileLiteralContext(context.Background(), literal, id, flags, options)
}

// CompileLiteralContext is the context-aware single-literal compiler.
func CompileLiteralContext(ctx context.Context, literal []byte, id uint32, flags Flags, options CompileOptions) (*Database, error) {
	return CompileLiteralMultiContext(ctx, [][]byte{literal}, []uint32{id}, []Flags{flags}, options)
}

// CompileLiteralMulti compiles pure byte literals. The supported flags match
// the literal-specific Hyperscan API: caseless, single-match, and
// leftmost-start reporting.
func CompileLiteralMulti(literals [][]byte, ids []uint32, flags []Flags, options CompileOptions) (db *Database, err error) {
	return CompileLiteralMultiContext(context.Background(), literals, ids, flags, options)
}

// CompileLiteralMultiContext is the context-aware literal compiler.
func CompileLiteralMultiContext(ctx context.Context, literals [][]byte, ids []uint32, flags []Flags, options CompileOptions) (db *Database, err error) {
	ctx = normalizeCompileContext(ctx)
	defer func() {
		if recovered := recover(); recovered != nil {
			db = nil
			err = fmt.Errorf("acregexp: literal compile panic prevented: %v", recovered)
		}
	}()
	if err := checkCompileContext(ctx); err != nil {
		return nil, err
	}
	if len(literals) != len(ids) || len(literals) != len(flags) {
		return nil, fmt.Errorf("acregexp: literals, ids and flags must have equal length")
	}
	if len(literals) == 0 {
		return nil, fmt.Errorf("acregexp: no literals")
	}
	const literalFlags = FlagCaseless | FlagSingleMatch | FlagSOMLeftmost
	caseless := false
	for i, literal := range literals {
		if err := checkCompileContext(ctx); err != nil {
			return nil, &CompileError{Index: i, ID: ids[i], Err: err}
		}
		if len(literal) == 0 {
			return nil, &CompileError{Index: i, ID: ids[i], Err: fmt.Errorf("empty literal is not supported")}
		}
		if flags[i]&^literalFlags != 0 {
			return nil, &CompileError{
				Index: i,
				ID:    ids[i],
				Err:   fmt.Errorf("unsupported literal flags: %#x", flags[i]&^literalFlags),
			}
		}
		if flags[i]&FlagCaseless != 0 {
			caseless = true
		}
	}
	if caseless {
		allCaseless := true
		for _, value := range flags {
			if value&FlagCaseless == 0 {
				allCaseless = false
				break
			}
		}
		if !allCaseless {
			expressions := make([]Expression, len(literals))
			for i, literal := range literals {
				expressions[i] = Expression{
					ID:      ids[i],
					Pattern: encodeLiteralPattern(literal),
					Flags:   flags[i],
				}
			}
			return CompileContext(ctx, expressions, options)
		}
	}

	normalized, err := normalizeCompileOptions(options)
	if err != nil {
		return nil, err
	}
	mode := normalized.Mode
	maxACNodes := normalized.MaxACNodes
	maxActiveStarts := normalized.MaxActiveStarts

	seenIDs := make(map[uint32]struct{}, len(literals))
	patterns := make([]literalPattern, len(literals))
	db = &Database{
		mode:               mode,
		maxActiveStarts:    maxActiveStarts,
		patterns:           make([]patternMeta, len(literals)),
		acCaseless:         caseless,
		captureExpressions: make([]Expression, len(literals)),
	}
	for i, literal := range literals {
		if err := checkCompileContext(ctx); err != nil {
			return nil, &CompileError{Index: i, ID: ids[i], Err: err}
		}
		if _, exists := seenIDs[ids[i]]; exists {
			return nil, &CompileError{Index: i, ID: ids[i], Err: fmt.Errorf("duplicate expression id")}
		}
		seenIDs[ids[i]] = struct{}{}
		db.patterns[i] = patternMeta{
			ID:               ids[i],
			Flags:            flags[i],
			Fast:             true,
			Single:           flags[i]&FlagSingleMatch != 0,
			CombinationIndex: -1,
			Accept:           -1,
			Literal:          append([]byte(nil), literal...),
		}
		db.captureExpressions[i] = Expression{
			ID:      ids[i],
			Pattern: string(literal),
			Flags:   flags[i] | FlagLiteral,
		}
		automatonBytes := db.patterns[i].Literal
		if caseless {
			automatonBytes = foldLiteralBytes(automatonBytes)
		}
		patterns[i] = literalPattern{Pattern: i, Bytes: automatonBytes}
	}
	db.ac, err = buildACContext(ctx, patterns, maxACNodes)
	if err != nil {
		return nil, err
	}
	if err := checkCompileContext(ctx); err != nil {
		return nil, err
	}
	if err := db.buildStartFiltersContext(ctx); err != nil {
		return nil, err
	}
	return db, nil
}

func encodeLiteralPattern(literal []byte) string {
	const hex = "0123456789ABCDEF"
	var pattern strings.Builder
	pattern.Grow(len(literal) * 4)
	for _, value := range literal {
		pattern.WriteString(`\x`)
		pattern.WriteByte(hex[value>>4])
		pattern.WriteByte(hex[value&0x0f])
	}
	return pattern.String()
}

func (d *Database) Mode() Mode {
	if d == nil {
		return 0
	}
	return d.mode
}

func (d *Database) Info() Info {
	if d == nil {
		return Info{}
	}
	info := Info{
		Mode:        d.mode,
		Expressions: len(d.patterns),
		NFAStates:   len(d.states),
	}
	for _, p := range d.patterns {
		if p.Fast {
			info.FastLiteralCount++
		}
	}
	info.ACNodes = 0
	if d.ac != nil {
		info.ACNodes = len(d.ac.nodes)
	}
	info.MaxActiveStarts = d.maxActiveStarts
	if data, err := d.MarshalBinary(); err == nil {
		info.SerializedSize = len(data)
	}
	return info
}

func addInlineFlags(pattern string, flags Flags) string {
	var prefix strings.Builder
	if flags&FlagCaseless != 0 {
		prefix.WriteString("(?i)")
	}
	if flags&FlagDotAll != 0 {
		prefix.WriteString("(?s)")
	}
	if flags&FlagMultiline != 0 {
		prefix.WriteString("(?m)")
	}
	return prefix.String() + pattern
}

func preparePattern(pattern string, flags Flags) (*syntax.Regexp, Flags, specialTokens, error) {
	return preparePatternContext(context.Background(), pattern, flags)
}

func preparePatternContext(
	ctx context.Context,
	pattern string,
	flags Flags,
) (*syntax.Regexp, Flags, specialTokens, error) {
	ctx = normalizeCompileContext(ctx)
	rx, flags, special, err := parsePatternContext(ctx, pattern, flags)
	if err != nil {
		return nil, flags, special, err
	}
	if err := checkCompileContext(ctx); err != nil {
		return nil, flags, special, err
	}
	return rx.Simplify(), flags, special, nil
}

func preparePatternWithLimits(pattern string, flags Flags, options CompileOptions) (*syntax.Regexp, Flags, specialTokens, error) {
	return preparePatternWithLimitsContext(context.Background(), pattern, flags, options)
}

func preparePatternWithLimitsContext(ctx context.Context, pattern string, flags Flags, options CompileOptions) (*syntax.Regexp, Flags, specialTokens, error) {
	return preparePatternWithSourceLimitsContext(ctx, pattern, len(pattern), flags, options)
}

func preparePatternWithSourceLimitsContext(
	ctx context.Context,
	pattern string,
	sourcePatternBytes int,
	flags Flags,
	options CompileOptions,
) (*syntax.Regexp, Flags, specialTokens, error) {
	if err := checkCompileContext(ctx); err != nil {
		return nil, flags, specialTokens{}, err
	}
	if options.MaxPatternBytes > 0 && sourcePatternBytes > options.MaxPatternBytes {
		return nil, flags, specialTokens{}, fmt.Errorf(
			"%w: pattern bytes %d exceed MaxPatternBytes=%d",
			ErrResourceLimit, sourcePatternBytes, options.MaxPatternBytes,
		)
	}
	if err := validatePatternLexicalLimitsContext(ctx, pattern, options); err != nil {
		return nil, flags, specialTokens{}, err
	}
	rx, flags, special, err := parsePatternContext(ctx, pattern, flags)
	if err != nil {
		return nil, flags, special, err
	}
	if err := checkCompileContext(ctx); err != nil {
		return nil, flags, special, err
	}
	if err := validateRegexpShapeLimitsContext(ctx, rx, options); err != nil {
		return nil, flags, special, err
	}
	if err := checkCompileContext(ctx); err != nil {
		return nil, flags, special, err
	}
	simplified := rx.Simplify()
	if err := checkCompileContext(ctx); err != nil {
		return nil, flags, special, err
	}
	return simplified, flags, special, nil
}

// validatePatternLexicalLimitsContext rejects only bounds that can be proven
// from the source text before regexp/syntax.Parse runs. The AST walk remains
// authoritative for the final limits; this pass exists to keep obviously
// hostile nesting and repeat counts out of the standard-library parser.
func validatePatternLexicalLimitsContext(
	ctx context.Context,
	pattern string,
	options CompileOptions,
) error {
	type scope struct {
		branches int
		ast      bool
	}
	scopes := []scope{{branches: 1}}
	astDepth := 0
	inClass := false
	classFirst := false
	quoted := false

	for i := 0; i < len(pattern); i++ {
		if i&1023 == 0 {
			if err := checkCompileContext(ctx); err != nil {
				return err
			}
		}
		ch := pattern[i]
		if ch == '\\' {
			if i+1 < len(pattern) {
				next := pattern[i+1]
				if next == 'Q' && !inClass {
					quoted = true
				} else if next == 'E' && quoted && !inClass {
					quoted = false
				}
				if inClass {
					classFirst = false
				}
				if quoted && next != 'E' {
					i++
				} else {
					i = lexicalEscapeEnd(pattern, i)
				}
			}
			continue
		}
		if quoted {
			continue
		}
		if ch == '[' && !inClass {
			inClass = true
			classFirst = true
			continue
		}
		if ch == ']' && inClass && !classFirst {
			inClass = false
			continue
		}
		if inClass {
			if ch != '^' || !classFirst {
				classFirst = false
			}
			continue
		}
		switch ch {
		case '(':
			addsASTNode := patternGroupAddsASTNode(pattern, i)
			if addsASTNode {
				astDepth++
				if options.MaxASTDepth > 0 && astDepth+1 > options.MaxASTDepth {
					return fmt.Errorf("%w: regexp lexical depth %d exceed MaxASTDepth=%d",
						ErrResourceLimit, astDepth+1, options.MaxASTDepth)
				}
			}
			scopes = append(scopes, scope{branches: 1, ast: addsASTNode})
		case ')':
			if len(scopes) > 1 {
				if scopes[len(scopes)-1].ast {
					astDepth--
				}
				scopes = scopes[:len(scopes)-1]
			}
		case '|':
			current := &scopes[len(scopes)-1]
			current.branches++
			if options.MaxAlternationBranches > 0 &&
				current.branches > options.MaxAlternationBranches {
				return fmt.Errorf("%w: regexp lexical alternation branches %d exceed MaxAlternationBranches=%d",
					ErrResourceLimit, current.branches, options.MaxAlternationBranches)
			}
		case '{':
			end := patternRepeatEnd(pattern, i+1)
			if end < 0 {
				continue
			}
			minimum, maximum, bounded := patternRepeatBounds(pattern[i+1 : end])
			if !bounded {
				continue
			}
			bound := maximum
			if minimum > bound {
				bound = minimum
			}
			if options.MaxRepeatCount > 0 &&
				(minimum > uint64(options.MaxRepeatCount) ||
					maximum != MaxInf && maximum > uint64(options.MaxRepeatCount)) {
				return fmt.Errorf("%w: regexp lexical repeat bound %d exceed MaxRepeatCount=%d",
					ErrResourceLimit, bound, options.MaxRepeatCount)
			}
			i = end
		}
	}
	if err := checkCompileContext(ctx); err != nil {
		return err
	}
	return validatePatternLexicalShapeLowerBoundsContext(ctx, pattern, options)
}

// validatePatternLexicalShapeLowerBoundsContext rejects only shape costs that
// can be conservatively proven from the source text. The parsed AST remains
// authoritative; this pass exists to keep obviously oversized ASTs and
// character classes out of regexp/syntax.Parse.
func validatePatternLexicalShapeLowerBoundsContext(
	ctx context.Context,
	pattern string,
	options CompileOptions,
) error {
	// Match the source-level rewrites that remove control prefixes and
	// extended-mode comments before the standard-library parser sees them.
	rewritten, _, err := rewriteControlVerbs(pattern, 0)
	if err != nil {
		return err
	}
	rewritten = rewriteExtendedSyntax(rewritten)

	nodes := 0
	literalPending := false
	quoted := false
	flushLiteral := func() error {
		if !literalPending {
			return nil
		}
		literalPending = false
		nodes++
		if options.MaxASTNodes > 0 && nodes > options.MaxASTNodes {
			return fmt.Errorf("%w: regexp lexical AST node lower bound %d exceed MaxASTNodes=%d",
				ErrResourceLimit, nodes, options.MaxASTNodes)
		}
		return nil
	}
	addNode := func() error {
		nodes++
		if options.MaxASTNodes > 0 && nodes > options.MaxASTNodes {
			return fmt.Errorf("%w: regexp lexical AST node lower bound %d exceed MaxASTNodes=%d",
				ErrResourceLimit, nodes, options.MaxASTNodes)
		}
		return nil
	}

	for i := 0; i < len(rewritten); i++ {
		if i&1023 == 0 {
			if err := checkCompileContext(ctx); err != nil {
				return err
			}
		}
		ch := rewritten[i]
		if quoted {
			if ch == '\\' && i+1 < len(rewritten) && rewritten[i+1] == 'E' {
				quoted = false
				i++
				continue
			}
			literalPending = true
			if ch == '\\' && i+1 < len(rewritten) {
				i++
			}
			continue
		}
		if ch == '\\' {
			if err := flushLiteral(); err != nil {
				return err
			}
			if i+1 >= len(rewritten) {
				if err := addNode(); err != nil {
					return err
				}
				continue
			}
			switch rewritten[i+1] {
			case 'Q':
				quoted = true
			case 'E':
				literalPending = true
			default:
				if err := addNode(); err != nil {
					return err
				}
			}
			i = lexicalEscapeEnd(rewritten, i)
			continue
		}

		if ch == '[' {
			if err := flushLiteral(); err != nil {
				return err
			}
			end := findCharacterClassEnd(rewritten, i)
			if end < 0 {
				if err := addNode(); err != nil {
					return err
				}
				continue
			}
			if err := addNode(); err != nil {
				return err
			}
			if options.MaxCharClassRanges > 0 {
				ranges := lexicalCharacterClassRangeLowerBound(rewritten[i : end+1])
				if ranges > options.MaxCharClassRanges {
					return fmt.Errorf("%w: regexp lexical character-class ranges %d exceed MaxCharClassRanges=%d",
						ErrResourceLimit, ranges, options.MaxCharClassRanges)
				}
			}
			i = end
			continue
		}

		if ch == '(' {
			if err := flushLiteral(); err != nil {
				return err
			}
			if patternGroupAddsASTNode(rewritten, i) {
				if err := addNode(); err != nil {
					return err
				}
			}
			if end := lexicalGroupPrefixEnd(rewritten, i); end > i {
				i = end - 1
			}
			continue
		}

		switch ch {
		case ')':
			if err := flushLiteral(); err != nil {
				return err
			}
		case '|':
			if err := flushLiteral(); err != nil {
				return err
			}
			if err := addNode(); err != nil {
				return err
			}
		case '.', '^', '$':
			if err := flushLiteral(); err != nil {
				return err
			}
			if err := addNode(); err != nil {
				return err
			}
		case '*', '+':
			if err := flushLiteral(); err != nil {
				return err
			}
			if err := addNode(); err != nil {
				return err
			}
		case '?':
			if err := flushLiteral(); err != nil {
				return err
			}
			// Group control prefixes are skipped by lexicalGroupPrefixEnd.
			if i == 0 || rewritten[i-1] != '(' {
				if err := addNode(); err != nil {
					return err
				}
			}
		case '{':
			end := patternRepeatEnd(rewritten, i+1)
			if end >= 0 {
				if err := flushLiteral(); err != nil {
					return err
				}
				if err := addNode(); err != nil {
					return err
				}
				i = end
				continue
			}
			literalPending = true
		default:
			literalPending = true
		}
	}
	if err := flushLiteral(); err != nil {
		return err
	}
	return checkCompileContext(ctx)
}

// lexicalGroupPrefixEnd returns the first source position after a (?...)
// control prefix. It is intentionally conservative and is used only for
// resource preflight, not syntax validation.
func lexicalGroupPrefixEnd(pattern string, start int) int {
	if start+1 >= len(pattern) || pattern[start] != '(' || pattern[start+1] != '?' {
		return -1
	}
	for i := start + 2; i < len(pattern); i++ {
		switch pattern[i] {
		case '\\':
			if i+1 < len(pattern) {
				i++
			}
		case ':', ')', '>', '\'', '|':
			return i + 1
		}
	}
	return len(pattern)
}

func lexicalCharacterClassRangeLowerBound(class string) int {
	if len(class) < 2 {
		return 0
	}
	ranges := 0
	haveAtom := false
	pendingRange := false
	first := true
	for i := 1; i < len(class)-1; i++ {
		if class[i] == '\\' {
			if i+1 < len(class)-1 {
				i++
				if i+1 < len(class)-1 &&
					(class[i] == 'p' || class[i] == 'P' ||
						class[i] == 'x' || class[i] == 'X' ||
						class[i] == 'u' || class[i] == 'U' ||
						class[i] == 'o' || class[i] == 'O' ||
						class[i] == 'N') &&
					class[i+1] == '{' {
					for i += 2; i < len(class)-1 && class[i] != '}'; i++ {
					}
				}
			}
			if pendingRange && haveAtom {
				pendingRange = false
				haveAtom = true
				continue
			}
			ranges++
			haveAtom = true
			first = false
			continue
		}
		if first && class[i] == '^' {
			first = false
			continue
		}
		if class[i] == '[' && i+1 < len(class)-1 &&
			(class[i+1] == ':' || class[i+1] == '.' || class[i+1] == '=') {
			end := i + 2
			for end+1 < len(class) &&
				!(class[end] == class[i+1] && class[end+1] == ']') {
				end++
			}
			if end+1 < len(class) {
				i = end + 1
			} else {
				i = len(class) - 2
			}
			if pendingRange && haveAtom {
				pendingRange = false
				haveAtom = true
				continue
			}
			ranges++
			haveAtom = true
			first = false
			continue
		}
		if class[i] == '-' && haveAtom && i+1 < len(class)-1 && class[i+1] != ']' {
			pendingRange = true
			continue
		}
		if pendingRange && haveAtom {
			pendingRange = false
			haveAtom = true
			continue
		}
		if class[i] == ']' {
			continue
		}
		ranges++
		haveAtom = true
		first = false
	}
	return ranges
}

func patternGroupAddsASTNode(pattern string, index int) bool {
	if index+2 >= len(pattern) || pattern[index+1] != '?' {
		return true
	}
	switch pattern[index+2] {
	case 'P', '<', '=', '!', '|':
		return true
	default:
		// Non-capturing groups, inline-flag scopes, comments and the
		// package's other source-level control groups are flattened or
		// rewritten before regexp/syntax validates the final AST.
		return false
	}
}

func patternRepeatEnd(pattern string, start int) int {
	for i := start; i < len(pattern); i++ {
		switch pattern[i] {
		case '\\':
			if i+1 < len(pattern) {
				i++
			}
		case '}':
			return i
		case '{', '[', '(', ')', '|':
			return -1
		}
	}
	return -1
}

func isHexDigit(value byte) bool {
	return value >= '0' && value <= '9' ||
		value >= 'a' && value <= 'f' ||
		value >= 'A' && value <= 'F'
}

func lexicalEscapeEnd(pattern string, slash int) int {
	if slash < 0 || slash >= len(pattern) || pattern[slash] != '\\' ||
		slash+1 >= len(pattern) {
		return slash
	}
	next := pattern[slash+1]
	switch next {
	case 'x':
		if slash+2 < len(pattern) && pattern[slash+2] == '{' {
			if close := strings.IndexByte(pattern[slash+3:], '}'); close >= 0 {
				return slash + 3 + close
			}
		} else if slash+3 < len(pattern) &&
			isHexDigit(pattern[slash+2]) && isHexDigit(pattern[slash+3]) {
			return slash + 3
		}
	case 'u':
		if slash+5 < len(pattern) {
			valid := true
			for i := slash + 2; i <= slash+5; i++ {
				if !isHexDigit(pattern[i]) {
					valid = false
					break
				}
			}
			if valid {
				return slash + 5
			}
		}
	case 'U':
		if slash+9 < len(pattern) {
			valid := true
			for i := slash + 2; i <= slash+9; i++ {
				if !isHexDigit(pattern[i]) {
					valid = false
					break
				}
			}
			if valid {
				return slash + 9
			}
		}
	case 'N', 'O', 'P', 'o', 'p':
		if slash+2 < len(pattern) && pattern[slash+2] == '{' {
			if close := strings.IndexByte(pattern[slash+3:], '}'); close >= 0 {
				return slash + 3 + close
			}
		}
	case 'g', 'k':
		if end := findBackreferenceEnd(pattern, slash); end >= 0 {
			return end
		}
	default:
		if next >= '0' && next <= '7' {
			if end := prefilterOctalEscapeEnd(pattern, slash); end >= 0 {
				return end
			}
		}
	}
	return slash + 1
}

func isPatternByteEscaped(pattern string, index int) bool {
	backslashes := 0
	for i := index - 1; i >= 0 && pattern[i] == '\\'; i-- {
		backslashes++
	}
	return backslashes&1 != 0
}

func isPortableBracedEscape(pattern string, brace int) bool {
	if brace < 2 || pattern[brace-2] != '\\' ||
		isPatternByteEscaped(pattern, brace-2) {
		return false
	}
	switch pattern[brace-1] {
	case 'g', 'k', 'N', 'O', 'P', 'X', 'o', 'p', 'x':
		return true
	default:
		return false
	}
}

func isPrefilterBoundedRepeatEnd(pattern string, end int) bool {
	if end <= 0 || end >= len(pattern) || pattern[end] != '}' {
		return false
	}
	start := strings.LastIndexByte(pattern[:end], '{')
	if start < 0 || isPatternByteEscaped(pattern, start) ||
		isPortableBracedEscape(pattern, start) ||
		patternRepeatEnd(pattern, start+1) != end {
		return false
	}
	_, _, bounded := patternRepeatBounds(pattern[start+1 : end])
	return bounded
}

func patternRepeatBounds(body string) (minimum, maximum uint64, bounded bool) {
	if body == "" {
		return 0, 0, false
	}
	comma := strings.IndexByte(body, ',')
	if comma < 0 {
		value, ok := parseBoundedDecimal(body)
		return value, value, ok
	}
	if comma != strings.LastIndexByte(body, ',') {
		return 0, 0, false
	}
	left, right := body[:comma], body[comma+1:]
	if left == "" {
		minimum = 0
	} else {
		var ok bool
		minimum, ok = parseBoundedDecimal(left)
		if !ok {
			return 0, 0, false
		}
	}
	if right == "" {
		return minimum, MaxInf, true
	}
	var ok bool
	maximum, ok = parseBoundedDecimal(right)
	if !ok {
		return 0, 0, false
	}
	return minimum, maximum, true
}

func parseBoundedDecimal(value string) (uint64, bool) {
	if value == "" {
		return 0, false
	}
	var result uint64
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return 0, false
		}
		digit := uint64(value[i] - '0')
		if result > (^uint64(0)-digit)/10 {
			return ^uint64(0), true
		}
		result = result*10 + digit
	}
	return result, true
}

// Capture metadata must be read before Simplify removes zero-repeat groups.
func parsePattern(pattern string, flags Flags) (*syntax.Regexp, Flags, specialTokens, error) {
	return parsePatternContext(context.Background(), pattern, flags)
}

// parsePatternContext keeps cancellation checks at the boundaries of the
// repository's rewrite phases. regexp/syntax.Parse itself remains a single
// standard-library call; lexical and AST limits bound the work around it.
func parsePatternContext(
	ctx context.Context,
	pattern string,
	flags Flags,
) (*syntax.Regexp, Flags, specialTokens, error) {
	ctx = normalizeCompileContext(ctx)
	if err := checkCompileContext(ctx); err != nil {
		return nil, flags, specialTokens{}, err
	}
	originalPattern := pattern
	rewritten, flags, err := rewriteControlVerbs(pattern, flags)
	if err != nil {
		return nil, flags, specialTokens{}, err
	}
	if err := checkCompileContext(ctx); err != nil {
		return nil, flags, specialTokens{}, err
	}
	if flags&FlagUCP != 0 && flags&FlagUTF8 == 0 {
		return nil, flags, specialTokens{}, fmt.Errorf("UCP requires UTF8")
	}
	if flags&FlagPrefilter != 0 {
		rewritten, err = rewritePrefilterUnsupportedSyntax(rewritten, flags&FlagUTF8 != 0)
		if err != nil {
			return nil, flags, specialTokens{}, err
		}
		if err := checkCompileContext(ctx); err != nil {
			return nil, flags, specialTokens{}, err
		}
	}
	rewritten = rewriteExtendedSyntax(rewritten)
	if err := checkCompileContext(ctx); err != nil {
		return nil, flags, specialTokens{}, err
	}
	special := chooseSpecialTokens(rewritten)
	if err := checkCompileContext(ctx); err != nil {
		return nil, flags, special, err
	}
	rewritten, err = rewritePortableSyntax(rewritten, special)
	if err != nil {
		return nil, flags, specialTokens{}, err
	}
	if err := checkCompileContext(ctx); err != nil {
		return nil, flags, special, err
	}
	rewritten = rewriteDollarSyntax(rewritten, flags&FlagMultiline != 0, special)
	if err := checkCompileContext(ctx); err != nil {
		return nil, flags, special, err
	}
	if flags&FlagUCP != 0 {
		rewritten = rewriteUCPShorthands(rewritten)
		if err := checkCompileContext(ctx); err != nil {
			return nil, flags, special, err
		}
	}
	rewritten, err = rewriteSpecialEscapes(rewritten, flags&FlagUTF8 != 0, special)
	if err != nil {
		return nil, flags, special, err
	}
	if err := checkCompileContext(ctx); err != nil {
		return nil, flags, special, err
	}
	rewritten = addInlineFlags(rewritten, flags)
	if err := checkCompileContext(ctx); err != nil {
		return nil, flags, special, err
	}
	rx, err := syntax.Parse(rewritten, syntax.Perl)
	if err != nil {
		if looksLikeUnsupportedSyntax(originalPattern) {
			return nil, flags, special, fmt.Errorf("%w: %v", ErrUnsupportedSyntax, err)
		}
		return nil, flags, special, err
	}
	if err := checkCompileContext(ctx); err != nil {
		return nil, flags, special, err
	}
	return rx, flags, special, nil
}

func unsupportedSyntaxf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrUnsupportedSyntax, fmt.Sprintf(format, args...))
}

func looksLikeUnsupportedSyntax(pattern string) bool {
	quoted := false
	inClass := false
	for i := 0; i < len(pattern); i++ {
		if pattern[i] == '\\' {
			if i+1 >= len(pattern) {
				continue
			}
			next := pattern[i+1]
			switch {
			case next == 'Q':
				quoted = true
			case next == 'E':
				quoted = false
			case !quoted && !inClass && next >= '0' && next <= '9':
				if prefilterOctalEscapeEnd(pattern, i) < 0 {
					return true
				}
			case !quoted && !inClass && (next == 'k' || next == 'g'):
				return true
			}
			i++
			continue
		}
		if quoted {
			continue
		}
		if i == 0 && strings.HasPrefix(pattern[i:], "(*UTF8)") {
			i += len("(*UTF8)") - 1
			continue
		}
		if i == 0 && strings.HasPrefix(pattern[i:], "(*UTF)") {
			i += len("(*UTF)") - 1
			continue
		}
		if i == 0 && strings.HasPrefix(pattern[i:], "(*UCP)") {
			i += len("(*UCP)") - 1
			continue
		}
		if pattern[i] == '[' && !inClass {
			inClass = true
			continue
		}
		if pattern[i] == ']' && inClass {
			inClass = false
			continue
		}
		if inClass || pattern[i] != '(' || i+2 >= len(pattern) || pattern[i+1] != '?' {
			if !inClass && pattern[i] == '(' && i+1 < len(pattern) && pattern[i+1] == '*' {
				return true
			}
			continue
		}
		switch pattern[i+2] {
		case '=', '!', '>':
			return true
		case '<':
			if i+3 < len(pattern) && (pattern[i+3] == '=' || pattern[i+3] == '!') {
				return true
			}
		case 'P':
			if i+3 < len(pattern) && (pattern[i+3] == '=' || pattern[i+3] == '>') {
				return true
			}
		case '&':
			return true
		case 'R':
			return true
		case '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
			if i+3 < len(pattern) && (pattern[i+3] == ')' || pattern[i+3] >= '0' && pattern[i+3] <= '9') {
				return true
			}
		case '+', '-':
			if i+3 < len(pattern) && pattern[i+3] >= '0' && pattern[i+3] <= '9' {
				return true
			}
		case '(':
			return true
		}
	}
	return false
}

// rewritePrefilterUnsupportedSyntax lowers a bounded set of non-regular
// constructs to a regular-language superset. It is only used for the
// explicit FlagPrefilter contract; the normal compiler continues to reject
// these constructs rather than changing their meaning silently.
func rewritePrefilterUnsupportedSyntax(pattern string, utf8Mode bool) (string, error) {
	var out strings.Builder
	out.Grow(len(pattern))
	inClass := false
	quoted := false
	for i := 0; i < len(pattern); i++ {
		ch := pattern[i]

		if ch == '\\' {
			if i+1 >= len(pattern) {
				out.WriteByte(ch)
				continue
			}
			next := pattern[i+1]
			if next == 'Q' {
				quoted = true
				out.WriteString(pattern[i : i+2])
				i++
				continue
			}
			if next == 'E' {
				quoted = false
				out.WriteString(pattern[i : i+2])
				i++
				continue
			}
			if quoted || inClass {
				out.WriteString(pattern[i : i+2])
				i++
				continue
			}
			switch {
			case next >= '0' && next <= '9':
				if end := prefilterOctalEscapeEnd(pattern, i); end >= 0 {
					out.WriteString(pattern[i : end+1])
					i = end
					continue
				}
				// Numeric backreferences and ambiguous numeric escapes are
				// replaced by an arbitrary non-newline span. A valid
				// three-digit octal escape stays literal so FlagPrefilter
				// cannot change an already supported byte expression.
				out.WriteString(`(?s:.)*`)
				i++
				for i+1 < len(pattern) && pattern[i+1] >= '0' && pattern[i+1] <= '9' {
					i++
				}
				i = skipPrefilterQuantifier(pattern, i)
				continue
			case next == 'X':
				// A grapheme cluster may contain multiple runes, so a
				// dot-span superset is required rather than a single dot.
				replacement, end := prefilterAnySpan(pattern, i+1)
				out.WriteString(replacement)
				i = end
				continue
			case next == 'G':
				// \G is a zero-width start-of-match assertion.
				i++
				continue
			case next == 'C' && utf8Mode:
				out.WriteString(`(?s:.)*`)
				i++
				i = skipPrefilterQuantifier(pattern, i)
				continue
			case next == 'k' || next == 'g':
				if end := findBackreferenceEnd(pattern, i); end >= 0 {
					out.WriteString(`(?s:.)*`)
					i = skipPrefilterQuantifier(pattern, end)
					continue
				}
			}
			out.WriteString(pattern[i : i+2])
			i++
			continue
		}

		if quoted {
			out.WriteByte(ch)
			continue
		}
		if ch == '[' && !inClass {
			if end := findCharacterClassEnd(pattern, i); end >= 0 &&
				prefilterClassNeedsLowering(pattern[i:end+1]) {
				replacement, replacementEnd := prefilterAnySpan(pattern, end)
				out.WriteString(replacement)
				i = replacementEnd
				continue
			}
			inClass = true
			out.WriteByte(ch)
			continue
		}
		if ch == ']' && inClass {
			inClass = false
			out.WriteByte(ch)
			continue
		}
		if inClass {
			out.WriteByte(ch)
			continue
		}

		if ch == '(' && i+2 < len(pattern) && pattern[i+1] == '?' {
			switch {
			case strings.HasPrefix(pattern[i:], "(?="),
				strings.HasPrefix(pattern[i:], "(?!"),
				strings.HasPrefix(pattern[i:], "(?<="),
				strings.HasPrefix(pattern[i:], "(?<!"):
				end := findGroupEnd(pattern, i)
				if end < 0 {
					return "", unsupportedSyntaxf("unterminated look-around assertion")
				}
				// Look-around is zero-width. Removing the whole assertion
				// preserves every original consuming span.
				out.WriteString("(?:)")
				i = end
				continue
			case strings.HasPrefix(pattern[i:], "(?>"):
				// Atomic grouping changes backtracking, not the regular
				// language accepted by the group.
				out.WriteString("(?:")
				i += 2
				continue
			case strings.HasPrefix(pattern[i:], "(?P="):
				end := findGroupEnd(pattern, i)
				if end < 0 {
					return "", unsupportedSyntaxf("unterminated named backreference")
				}
				out.WriteString(`(?s:.)*`)
				i = skipPrefilterQuantifier(pattern, end)
				continue
			case strings.HasPrefix(pattern[i:], "(?("):
				conditionEnd := findGroupEnd(pattern, i+2)
				if conditionEnd < 0 {
					return "", unsupportedSyntaxf("unterminated conditional assertion")
				}
				// Keep both conditional branches and discard only the
				// zero-width condition prefix.
				out.WriteString("(?:")
				i = conditionEnd
				continue
			case strings.HasPrefix(pattern[i:], "(?R)"),
				strings.HasPrefix(pattern[i:], "(?0)"),
				isNumericSubroutine(pattern, i),
				strings.HasPrefix(pattern[i:], "(?&"),
				strings.HasPrefix(pattern[i:], "(?P>"):
				end := findGroupEnd(pattern, i)
				if end < 0 {
					return "", unsupportedSyntaxf("unterminated subroutine reference")
				}
				out.WriteString(`(?s:.)*`)
				i = skipPrefilterQuantifier(pattern, end)
				continue
			}
		}
		if ch == '(' && i+1 < len(pattern) && pattern[i+1] == '*' {
			end := findGroupEnd(pattern, i)
			if end < 0 {
				return "", unsupportedSyntaxf("unterminated control verb")
			}
			// Backtracking control verbs do not consume input. Dropping one
			// broadens the language and keeps the result regular.
			i = end
			continue
		}

		if ch == '+' || ch == '*' || ch == '?' {
			if i+1 < len(pattern) && pattern[i+1] == '+' {
				out.WriteByte(ch)
				i++
				continue
			}
		}
		if ch == '+' && i > 0 && pattern[i-1] == '}' &&
			isPrefilterBoundedRepeatEnd(pattern, i-1) {
			// {m,n}+ is possessive; the preceding bounded repeat is already
			// a regular superset when the final '+' is removed.
			continue
		}
		out.WriteByte(ch)
	}
	return out.String(), nil
}

func prefilterClassNeedsLowering(class string) bool {
	quoted := false
	for i := 1; i+1 < len(class); i++ {
		if class[i] != '\\' || i+1 >= len(class)-1 {
			continue
		}
		next := class[i+1]
		switch next {
		case 'Q':
			quoted = true
		case 'E':
			quoted = false
		default:
			if !quoted {
				switch next {
				case 'C', 'G', 'H', 'K', 'N', 'R', 'V', 'X', 'g', 'k':
					return true
				}
			}
		}
		i++
	}
	return false
}

func skipPrefilterQuantifier(pattern string, end int) int {
	next := end + 1
	if next >= len(pattern) {
		return end
	}
	switch pattern[next] {
	case '*', '+', '?':
		end = next
		if end+1 < len(pattern) && pattern[end+1] == '?' {
			end++
		}
	case '{':
		if close := strings.IndexByte(pattern[next+1:], '}'); close >= 0 {
			end = next + 1 + close
			if end+1 < len(pattern) && pattern[end+1] == '?' {
				end++
			}
		}
	}
	return end
}

func prefilterAnySpan(pattern string, end int) (string, int) {
	next := end + 1
	if next >= len(pattern) {
		return `(?s:.)+`, end
	}
	switch pattern[next] {
	case '+':
		return `(?s:.)+`, skipPrefilterQuantifier(pattern, end)
	case '*', '?':
		return `(?s:.)*`, skipPrefilterQuantifier(pattern, end)
	case '{':
		if close := strings.IndexByte(pattern[next+1:], '}'); close >= 0 {
			close += next + 1
			quantifier := pattern[next+1 : close]
			if strings.HasPrefix(quantifier, "0") || strings.HasPrefix(quantifier, ",") {
				return `(?s:.)*`, skipPrefilterQuantifier(pattern, end)
			}
			return `(?s:.)+`, skipPrefilterQuantifier(pattern, end)
		}
	}
	return `(?s:.)+`, end
}

func prefilterOctalEscapeEnd(pattern string, slash int) int {
	if slash+3 >= len(pattern) {
		return -1
	}
	for i := slash + 1; i <= slash+3; i++ {
		if pattern[i] < '0' || pattern[i] > '7' {
			return -1
		}
	}
	return slash + 3
}

func findBackreferenceEnd(pattern string, slash int) int {
	if slash+2 >= len(pattern) {
		return -1
	}
	open := pattern[slash+2]
	var close byte
	switch open {
	case '<':
		close = '>'
	case '\'':
		close = '\''
	case '{':
		close = '}'
	default:
		return -1
	}
	end := strings.IndexByte(pattern[slash+3:], close)
	if end < 0 {
		return -1
	}
	return slash + 3 + end
}

func isNumericSubroutine(pattern string, start int) bool {
	if start+2 >= len(pattern) || pattern[start:start+2] != "(?" {
		return false
	}
	pos := start + 2
	if pos < len(pattern) && (pattern[pos] == '+' || pattern[pos] == '-') {
		pos++
	}
	if pos >= len(pattern) || pattern[pos] < '0' || pattern[pos] > '9' {
		return false
	}
	for pos < len(pattern) && pattern[pos] >= '0' && pattern[pos] <= '9' {
		pos++
	}
	return pos < len(pattern) && pattern[pos] == ')'
}

func findGroupEnd(pattern string, start int) int {
	if start < 0 || start >= len(pattern) || pattern[start] != '(' {
		return -1
	}
	depth := 0
	quoted := false
	for i := start; i < len(pattern); i++ {
		if pattern[i] == '\\' && i+1 < len(pattern) {
			next := pattern[i+1]
			if next == 'Q' {
				quoted = true
			} else if next == 'E' {
				quoted = false
			}
			i++
			continue
		}
		if quoted {
			continue
		}
		if pattern[i] == '[' {
			if end := findCharacterClassEnd(pattern, i); end >= 0 {
				i = end
			}
			continue
		}
		switch pattern[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func rewriteControlVerbs(pattern string, flags Flags) (string, Flags, error) {
	for {
		switch {
		case strings.HasPrefix(pattern, "(*UTF8)"):
			flags |= FlagUTF8
			pattern = pattern[len("(*UTF8)"):]
		case strings.HasPrefix(pattern, "(*UTF)"):
			flags |= FlagUTF8
			pattern = pattern[len("(*UTF)"):]
		case strings.HasPrefix(pattern, "(*UCP)"):
			flags |= FlagUTF8 | FlagUCP
			pattern = pattern[len("(*UCP)"):]
		default:
			return pattern, flags, nil
		}
	}
}

func rewriteExtendedSyntax(pattern string) string {
	var out strings.Builder
	out.Grow(len(pattern))
	extended := false
	quoted := false
	inClass := false
	modeStack := make([]bool, 0, 8)
	for i := 0; i < len(pattern); i++ {
		ch := pattern[i]
		if ch == '\\' && i+1 < len(pattern) {
			next := pattern[i+1]
			if next == 'Q' {
				quoted = true
			} else if next == 'E' {
				quoted = false
			}
			out.WriteByte(ch)
			out.WriteByte(next)
			i++
			continue
		}
		if quoted {
			out.WriteByte(ch)
			continue
		}
		if !inClass && strings.HasPrefix(pattern[i:], "(?#") {
			if end := strings.IndexByte(pattern[i+3:], ')'); end >= 0 {
				i += end + 3
				continue
			}
			out.WriteString(pattern[i:])
			break
		}
		if !inClass && extended {
			if unicode.IsSpace(rune(ch)) {
				continue
			}
			if ch == '#' {
				for i+1 < len(pattern) && pattern[i+1] != '\n' {
					i++
				}
				continue
			}
		}
		if ch == '[' {
			inClass = true
			out.WriteByte(ch)
			continue
		}
		if ch == ']' && inClass {
			inClass = false
			out.WriteByte(ch)
			continue
		}
		if !inClass && ch == '(' {
			if strings.HasPrefix(pattern[i:], "(?x)") {
				extended = true
				i += 3
				continue
			}
			if strings.HasPrefix(pattern[i:], "(?-x)") {
				extended = false
				i += 4
				continue
			}
			if strings.HasPrefix(pattern[i:], "(?x:") {
				out.WriteString("(?:")
				modeStack = append(modeStack, extended)
				extended = true
				i += 3
				continue
			}
			if strings.HasPrefix(pattern[i:], "(?-x:") {
				out.WriteString("(?:")
				modeStack = append(modeStack, extended)
				extended = false
				i += 4
				continue
			}
			modeStack = append(modeStack, extended)
			out.WriteByte(ch)
			continue
		}
		if !inClass && ch == ')' {
			out.WriteByte(ch)
			if len(modeStack) != 0 {
				extended = modeStack[len(modeStack)-1]
				modeStack = modeStack[:len(modeStack)-1]
			}
			continue
		}
		out.WriteByte(ch)
	}
	return out.String()
}

func rewritePortableSyntax(pattern string, special specialTokens) (string, error) {
	var out strings.Builder
	out.Grow(len(pattern))
	inClass := false
	quoted := false
	for i := 0; i < len(pattern); i++ {
		ch := pattern[i]
		if ch == '\\' {
			if i+1 >= len(pattern) {
				out.WriteByte(ch)
				continue
			}
			next := pattern[i+1]
			if next == 'Q' {
				quoted = true
			} else if next == 'E' {
				quoted = false
			} else if next == 'Z' && !quoted && !inClass {
				// Keep this zero-width token out of character-class factoring.
				out.WriteByte('(')
				out.WriteRune(special.endBeforeFinalNL)
				out.WriteByte(')')
				i++
				continue
			}
			out.WriteByte(ch)
			out.WriteByte(next)
			i++
			continue
		}
		if quoted {
			out.WriteByte(ch)
			continue
		}
		if !inClass && ch == '[' {
			if end := findCharacterClassEnd(pattern, i); end >= 0 {
				out.WriteString(pattern[i : end+1])
				i = end
				continue
			}
			inClass = true
			out.WriteByte(ch)
			continue
		}
		if ch == ']' && inClass {
			inClass = false
			out.WriteByte(ch)
			continue
		}
		if !inClass && ch == '(' && i+2 < len(pattern) && pattern[i+1] == '?' && pattern[i+2] == '>' {
			return "", unsupportedSyntaxf("atomic groups are not supported")
		}
		if !inClass && ch == '(' && i+2 < len(pattern) && pattern[i+1] == '?' && pattern[i+2] == '|' {
			out.WriteString("(?:")
			i += 2
			continue
		}
		if !inClass && strings.HasPrefix(pattern[i:], "(?#") {
			end := strings.IndexByte(pattern[i+3:], ')')
			if end >= 0 {
				i += end + 3
				continue
			}
		}
		if !inClass {
			switch {
			case strings.HasPrefix(pattern[i:], "(?n)"),
				strings.HasPrefix(pattern[i:], "(?-n)"),
				strings.HasPrefix(pattern[i:], "(?J)"),
				strings.HasPrefix(pattern[i:], "(?-J)"):
				end := strings.IndexByte(pattern[i:], ')')
				i += end
				continue
			case strings.HasPrefix(pattern[i:], "(?n:"):
				out.WriteString("(?:")
				i += 3
				continue
			}
		}
		if !inClass && ch == '(' && i+3 < len(pattern) && pattern[i+1] == '?' && pattern[i+2] == '<' &&
			pattern[i+3] != '=' && pattern[i+3] != '!' {
			end := strings.IndexByte(pattern[i+3:], '>')
			if end >= 0 {
				end += i + 3
				out.WriteString("(?P<")
				out.WriteString(pattern[i+3 : end])
				out.WriteByte('>')
				i = end
				continue
			}
		}
		if !inClass && ch == '(' && i+3 < len(pattern) && pattern[i+1] == '?' && pattern[i+2] == '\'' {
			end := strings.IndexByte(pattern[i+3:], '\'')
			if end >= 0 {
				end += i + 3
				out.WriteString("(?P<")
				out.WriteString(pattern[i+3 : end])
				out.WriteByte('>')
				i = end
				continue
			}
		}
		if !inClass && (ch == '+' || ch == '*' || ch == '?') &&
			i+1 < len(pattern) && pattern[i+1] == '+' {
			return "", unsupportedSyntaxf("possessive quantifiers are not supported")
		}
		out.WriteByte(ch)
	}
	return out.String(), nil
}

func rewriteDollarSyntax(pattern string, multiline bool, special specialTokens) string {
	var out strings.Builder
	out.Grow(len(pattern))
	inClass := false
	quoted := false
	modeStack := make([]bool, 0, 8)
	groupStack := make([]bool, 0, 8)
	for i := 0; i < len(pattern); i++ {
		ch := pattern[i]
		if ch == '\\' && i+1 < len(pattern) {
			next := pattern[i+1]
			if next == 'Q' {
				quoted = true
			} else if next == 'E' {
				quoted = false
			}
			out.WriteByte(ch)
			out.WriteByte(next)
			i++
			continue
		}
		if quoted {
			out.WriteByte(ch)
			continue
		}
		if !inClass && ch == '[' {
			if end := findCharacterClassEnd(pattern, i); end >= 0 {
				out.WriteString(pattern[i : end+1])
				i = end
				continue
			}
			inClass = true
			out.WriteByte(ch)
			continue
		}
		if ch == ']' && inClass {
			inClass = false
			out.WriteByte(ch)
			continue
		}
		if !inClass && ch == '(' {
			if nextMode, scoped, recognized := inlineMultilineMode(pattern, i, multiline); recognized {
				if scoped {
					modeStack = append(modeStack, multiline)
					groupStack = append(groupStack, true)
				} else {
					groupStack = append(groupStack, false)
				}
				multiline = nextMode
			} else {
				modeStack = append(modeStack, multiline)
				groupStack = append(groupStack, true)
			}
			out.WriteByte(ch)
			continue
		}
		if !inClass && ch == ')' {
			out.WriteByte(ch)
			if len(groupStack) != 0 {
				pushed := groupStack[len(groupStack)-1]
				groupStack = groupStack[:len(groupStack)-1]
				if !pushed {
					continue
				}
				multiline = modeStack[len(modeStack)-1]
				modeStack = modeStack[:len(modeStack)-1]
			}
			continue
		}
		if !inClass && ch == '$' && !multiline {
			// A noncapturing wrapper is erased before alternatives are folded.
			out.WriteByte('(')
			out.WriteRune(special.endBeforeFinalNL)
			out.WriteByte(')')
			continue
		}
		out.WriteByte(ch)
	}
	return out.String()
}

func inlineMultilineMode(pattern string, start int, current bool) (next bool, scoped, recognized bool) {
	if start+2 >= len(pattern) || pattern[start+1] != '?' {
		return current, false, false
	}
	next = current
	set := true
	seenOption := false
	for i := start + 2; i < len(pattern); i++ {
		switch pattern[i] {
		case ':', ')':
			if !seenOption {
				return current, false, false
			}
			return next, pattern[i] == ':', true
		case '-':
			set = false
		case 'i', 'm', 's', 'x', 'n', 'J':
			seenOption = true
			if pattern[i] == 'm' {
				next = set
			}
		default:
			return current, false, false
		}
	}
	return current, false, false
}

func rewriteSpecialEscapes(pattern string, utf8Mode bool, special specialTokens) (string, error) {
	var out strings.Builder
	out.Grow(len(pattern))
	inClass := false
	quoted := false
	for i := 0; i < len(pattern); i++ {
		ch := pattern[i]
		if ch == '[' && !inClass && !quoted {
			end := findCharacterClassEnd(pattern, i)
			if end >= 0 && characterClassHasPortableSpecial(pattern[i:end+1]) {
				rewritten, err := rewriteSpecialCharacterClass(pattern[i:end+1], utf8Mode)
				if err != nil {
					return "", err
				}
				out.WriteString(rewritten)
				i = end
				continue
			}
		}
		if ch == '\\' {
			if i+1 >= len(pattern) {
				out.WriteByte(ch)
				continue
			}
			if pattern[i+1] == 'Q' {
				quoted = true
				out.WriteByte(ch)
				out.WriteByte(pattern[i+1])
				i++
				continue
			}
			if pattern[i+1] == 'E' {
				quoted = false
				out.WriteByte(ch)
				out.WriteByte(pattern[i+1])
				i++
				continue
			}
			if quoted {
				out.WriteByte(ch)
				out.WriteByte(pattern[i+1])
				i++
				continue
			}
			next := pattern[i+1]
			switch next {
			case 'e':
				out.WriteString(`\x{001b}`)
				i++
				continue
			case 'u', 'U':
				digits := 4
				if next == 'U' {
					digits = 8
				}
				if i+2+digits > len(pattern) {
					return "", fmt.Errorf(`\%c requires exactly %d hexadecimal digits`, next, digits)
				}
				value, err := strconv.ParseUint(pattern[i+2:i+2+digits], 16, 32)
				if err != nil || !utf8.ValidRune(rune(value)) {
					return "", fmt.Errorf(`invalid \%c escape`, next)
				}
				fmt.Fprintf(&out, `\x{%x}`, value)
				i += 1 + digits
				continue
			case 'o':
				if i+2 >= len(pattern) || pattern[i+2] != '{' {
					return "", fmt.Errorf(`\o requires a braced octal value`)
				}
				end := strings.IndexByte(pattern[i+3:], '}')
				if end < 0 {
					return "", fmt.Errorf(`unterminated \o{...} escape`)
				}
				end += i + 3
				value, err := strconv.ParseUint(pattern[i+3:end], 8, 32)
				if err != nil || value > uint64(utf8.MaxRune) {
					return "", fmt.Errorf(`invalid \o{...} escape`)
				}
				fmt.Fprintf(&out, `\x{%x}`, value)
				i = end
				continue
			case 'c':
				if i+2 >= len(pattern) {
					return "", fmt.Errorf(`\c requires a control character`)
				}
				control := pattern[i+2]
				if control >= utf8.RuneSelf {
					return "", fmt.Errorf(`\c requires an ASCII control character`)
				}
				out.WriteRune(rune(control & 0x1f))
				i += 2
				continue
			case 'N':
				if i+2 >= len(pattern) || pattern[i+2] != '{' {
					if inClass {
						return "", unsupportedSyntaxf(`\N inside a character class is not supported`)
					}
					out.WriteString(`(?-s:.)`)
					i++
					continue
				}
				end := strings.IndexByte(pattern[i+3:], '}')
				if end < 0 {
					return "", fmt.Errorf(`unterminated \N{...} escape`)
				}
				end += i + 3
				name := pattern[i+3 : end]
				if len(name) < 3 || (name[0] != 'U' && name[0] != 'u') || name[1] != '+' {
					return "", fmt.Errorf(`only \N{U+hex} is supported`)
				}
				value, err := strconv.ParseUint(name[2:], 16, 32)
				if err != nil || value > uint64(utf8.MaxRune) {
					return "", fmt.Errorf(`invalid \N{U+hex} escape`)
				}
				fmt.Fprintf(&out, `\x{%x}`, value)
				i = end
				continue
			case 'h':
				if inClass {
					out.WriteString(`\t \x{00a0}\x{1680}\x{180e}\x{2000}-\x{200a}\x{202f}\x{205f}\x{3000}`)
					i++
					continue
				}
				out.WriteRune(special.horizontal)
				i++
				continue
			case 'H':
				if inClass {
					return "", unsupportedSyntaxf(`\H inside a character class is not supported`)
				}
				out.WriteRune(special.notHorizontal)
				i++
				continue
			case 'v':
				if inClass {
					out.WriteString(`\n\r\f\v\x{0085}\x{2028}\x{2029}`)
					i++
					continue
				}
				out.WriteRune(special.vertical)
				i++
				continue
			case 'V':
				if inClass {
					return "", unsupportedSyntaxf(`\V inside a character class is not supported`)
				}
				out.WriteRune(special.notVertical)
				i++
				continue
			case 'R':
				if inClass {
					return "", unsupportedSyntaxf(`\R inside a character class is not supported`)
				}
				out.WriteString(`(?:\r\n|\r`)
				out.WriteRune(special.crNotLF)
				out.WriteString(`|[\n\v\f\x{0085}\x{2028}\x{2029}])`)
				i++
				continue
			case 'C':
				if inClass {
					return "", unsupportedSyntaxf(`\C inside a character class is not supported`)
				}
				if utf8Mode {
					return "", unsupportedSyntaxf(`\C is not supported with FlagUTF8`)
				}
				out.WriteRune(special.anyByte)
				i++
				continue
			case 'X':
				if inClass {
					return "", unsupportedSyntaxf(`\X inside a character class is not supported`)
				}
				if !utf8Mode {
					return "", unsupportedSyntaxf(`\X requires FlagUTF8`)
				}
				out.WriteRune(special.grapheme)
				i++
				continue
			case 'K':
				if inClass {
					return "", unsupportedSyntaxf(`\K inside a character class is not supported`)
				}
				// Preserve this zero-width action across parser factoring:
				// a noncapturing wrapper would be erased, allowing \K|b to
				// become a consuming character class. Captures emit no IR.
				out.WriteByte('(')
				out.WriteRune(special.resetStart)
				out.WriteByte(')')
				i++
				continue
			default:
				out.WriteByte(ch)
				out.WriteByte(next)
				i++
				continue
			}
		}
		if quoted {
			out.WriteByte(ch)
			continue
		}
		if ch == '[' {
			inClass = true
		} else if ch == ']' && inClass {
			inClass = false
		}
		out.WriteByte(ch)
	}
	return out.String(), nil
}

func findCharacterClassEnd(pattern string, start int) int {
	first := true
	posix := false
	for i := start + 1; i < len(pattern); i++ {
		if pattern[i] == '\\' {
			if i+1 < len(pattern) {
				i++
			}
			first = false
			continue
		}
		if !posix && pattern[i] == '[' && i+1 < len(pattern) &&
			(pattern[i+1] == ':' || pattern[i+1] == '.' || pattern[i+1] == '=') {
			posix = true
			i++
			first = false
			continue
		}
		if posix {
			if pattern[i] == ']' && i > start+1 &&
				(pattern[i-1] == ':' || pattern[i-1] == '.' || pattern[i-1] == '=') {
				posix = false
			}
			continue
		}
		if pattern[i] == ']' && !first {
			return i
		}
		if pattern[i] != '^' || !first {
			first = false
		}
	}
	return -1
}

func characterClassHasPortableSpecial(class string) bool {
	quoted := false
	for i := 1; i+1 < len(class); i++ {
		if class[i] != '\\' {
			continue
		}
		if i+1 >= len(class)-1 {
			break
		}
		switch class[i+1] {
		case 'Q':
			quoted = true
		case 'E':
			quoted = false
		case 'C', 'H', 'K', 'N', 'R', 'V', 'X':
			if !quoted {
				return true
			}
		}
		i++
	}
	return false
}

func rewriteSpecialCharacterClass(class string, utf8Mode bool) (string, error) {
	if len(class) < 2 {
		return class, nil
	}
	var normal strings.Builder
	normal.WriteByte('[')
	quoted := false
	hasH := false
	hasV := false
	changed := false
	for i := 1; i < len(class)-1; i++ {
		if class[i] != '\\' {
			normal.WriteByte(class[i])
			continue
		}
		if i+1 >= len(class)-1 {
			return "", fmt.Errorf("unterminated character-class escape")
		}
		next := class[i+1]
		if next == 'Q' {
			quoted = true
			normal.WriteByte('\\')
			normal.WriteByte(next)
			i++
			continue
		}
		if next == 'E' {
			quoted = false
			normal.WriteByte('\\')
			normal.WriteByte(next)
			i++
			continue
		}
		if quoted {
			normal.WriteByte('\\')
			normal.WriteByte(next)
			i++
			continue
		}
		switch next {
		case 'H':
			hasH = true
			changed = true
			i++
			continue
		case 'V':
			hasV = true
			changed = true
			i++
			continue
		case 'h':
			const horizontal = `\t \x{00a0}\x{1680}\x{180e}\x{2000}-\x{200a}\x{202f}\x{205f}\x{3000}`
			normal.WriteString(horizontal)
			i++
			continue
		case 'v':
			const vertical = `\n\r\f\v\x{0085}\x{2028}\x{2029}`
			normal.WriteString(vertical)
			i++
			continue
		case 'C':
			if utf8Mode {
				return "", unsupportedSyntaxf(`\C is not supported with FlagUTF8`)
			}
			changed = true
			normal.WriteString(explicitRuneClassBody([]rune{0, 0xff}))
			i++
			continue
		case 'N':
			changed = true
			maxRune := rune(0xff)
			if utf8Mode {
				maxRune = utf8.MaxRune
			}
			normal.WriteString(explicitRuneClassBody(notNewlineRuneRanges(maxRune)))
			i++
			continue
		case 'R':
			changed = true
			maxRune := rune(0xff)
			if utf8Mode {
				maxRune = utf8.MaxRune
			}
			normal.WriteString(explicitRuneClassBody(clipRanges(verticalRuneRanges(), maxRune)))
			i++
			continue
		case 'K':
			return "", unsupportedSyntaxf(`\K inside a character class is not supported`)
		case 'X':
			return "", unsupportedSyntaxf(`\X inside a character class is not supported`)
		default:
			normal.WriteByte('\\')
			normal.WriteByte(next)
			i++
		}
	}
	normal.WriteByte(']')
	if !changed {
		return class, nil
	}
	maxRune := utf8.MaxRune
	if !utf8Mode {
		maxRune = 0xff
	}
	normalBody := normal.String()[1 : len(normal.String())-1]
	negated := strings.HasPrefix(normalBody, "^")
	if negated {
		normalBody = normalBody[1:]
	}
	var normalRanges []rune
	if normalBody == "" {
		if negated {
			normalRanges = []rune{0, maxRune}
		}
	} else {
		normalClass := "[" + func() string {
			if negated {
				return "^" + normalBody
			}
			return normalBody
		}() + "]"
		rx, err := syntax.Parse(normalClass, syntax.Perl)
		if err != nil {
			return "", fmt.Errorf("invalid character class: %w", err)
		}
		normalRanges = clipRanges(rx.Rune, maxRune)
	}
	var specialRanges []rune
	if hasH {
		specialRanges = unionRuneRanges(specialRanges, complementRuneRanges(horizontalRuneRanges(), maxRune))
	}
	if hasV {
		specialRanges = unionRuneRanges(specialRanges, complementRuneRanges(verticalRuneRanges(), maxRune))
	}
	var result []rune
	if negated {
		result = subtractRuneRanges(normalRanges, specialRanges)
	} else {
		result = unionRuneRanges(normalRanges, specialRanges)
	}
	return explicitRuneClass(result), nil
}

func horizontalRuneRanges() []rune {
	return []rune{
		'\t', '\t',
		' ', ' ',
		'\u00a0', '\u00a0',
		'\u1680', '\u1680',
		'\u180e', '\u180e',
		'\u2000', '\u200a',
		'\u202f', '\u202f',
		'\u205f', '\u205f',
		'\u3000', '\u3000',
	}
}

func verticalRuneRanges() []rune {
	return []rune{
		'\n', '\n',
		'\v', '\v',
		'\f', '\f',
		'\r', '\r',
		'\u0085', '\u0085',
		'\u2028', '\u2028',
		'\u2029', '\u2029',
	}
}

func clipRanges(ranges []rune, maxRune rune) []rune {
	out := make([]rune, 0, len(ranges))
	for i := 0; i+1 < len(ranges); i += 2 {
		start, end := ranges[i], ranges[i+1]
		if end < 0 || start > maxRune {
			continue
		}
		if start < 0 {
			start = 0
		}
		if end > maxRune {
			end = maxRune
		}
		if start <= end {
			out = append(out, start, end)
		}
	}
	return out
}

func complementRuneRanges(ranges []rune, maxRune rune) []rune {
	ranges = clipRanges(ranges, maxRune)
	out := make([]rune, 0, len(ranges)+2)
	next := rune(0)
	for i := 0; i+1 < len(ranges); i += 2 {
		if next < ranges[i] {
			out = append(out, next, ranges[i]-1)
		}
		if ranges[i+1] == maxRune {
			return out
		}
		next = ranges[i+1] + 1
	}
	if next <= maxRune {
		out = append(out, next, maxRune)
	}
	return out
}

func unionRuneRanges(left, right []rune) []rune {
	all := append(append([]rune(nil), left...), right...)
	if len(all) == 0 {
		return nil
	}
	for i := 0; i+1 < len(all); i += 2 {
		for j := i + 2; j+1 < len(all); j += 2 {
			if all[j] < all[i] {
				all[i], all[j] = all[j], all[i]
				all[i+1], all[j+1] = all[j+1], all[i+1]
			}
		}
	}
	out := make([]rune, 0, len(all))
	start, end := all[0], all[1]
	for i := 2; i+1 < len(all); i += 2 {
		if all[i] <= end+1 {
			if all[i+1] > end {
				end = all[i+1]
			}
			continue
		}
		out = append(out, start, end)
		start, end = all[i], all[i+1]
	}
	return append(out, start, end)
}

func subtractRuneRanges(left, right []rune) []rune {
	left = clipRanges(left, utf8.MaxRune)
	right = clipRanges(right, utf8.MaxRune)
	out := make([]rune, 0, len(left))
	for i := 0; i+1 < len(left); i += 2 {
		start, end := left[i], left[i+1]
		for j := 0; j+1 < len(right) && start <= end; j += 2 {
			if right[j+1] < start {
				continue
			}
			if right[j] > end {
				break
			}
			if right[j] > start {
				out = append(out, start, right[j]-1)
			}
			if right[j+1] >= end {
				start = end + 1
				break
			}
			start = right[j+1] + 1
		}
		if start <= end {
			out = append(out, start, end)
		}
	}
	return out
}

func explicitRuneClass(ranges []rune) string {
	if len(ranges) == 0 {
		return `(?:\b\B)`
	}
	var out strings.Builder
	out.WriteByte('[')
	out.WriteString(explicitRuneClassBody(ranges))
	out.WriteByte(']')
	return out.String()
}

func explicitRuneClassBody(ranges []rune) string {
	if len(ranges) == 0 {
		return ""
	}
	var out strings.Builder
	for i := 0; i+1 < len(ranges); i += 2 {
		fmt.Fprintf(&out, `\x{%x}`, ranges[i])
		if ranges[i+1] != ranges[i] {
			fmt.Fprintf(&out, `-\x{%x}`, ranges[i+1])
		}
	}
	return out.String()
}

func notNewlineRuneRanges(maxRune rune) []rune {
	if maxRune < 0 {
		return nil
	}
	ranges := []rune{0, maxRune}
	return subtractRuneRanges(ranges, []rune{'\n', '\n'})
}

func rewriteUCPShorthands(pattern string) string {
	ucpClassCache.once.Do(initUCPClasses)
	var out strings.Builder
	out.Grow(len(pattern))
	inClass := false
	quoted := false
	for i := 0; i < len(pattern); i++ {
		ch := pattern[i]
		if ch == '\\' {
			if i+1 >= len(pattern) {
				out.WriteByte(ch)
				continue
			}
			if pattern[i+1] == 'Q' {
				quoted = true
				out.WriteByte(ch)
				out.WriteByte(pattern[i+1])
				i++
				continue
			}
			if pattern[i+1] == 'E' {
				quoted = false
				out.WriteByte(ch)
				out.WriteByte(pattern[i+1])
				i++
				continue
			}
			if quoted {
				out.WriteByte(ch)
				out.WriteByte(pattern[i+1])
				i++
				continue
			}
			next := pattern[i+1]
			var replacement string
			switch next {
			case 'd':
				replacement = `\p{Nd}`
			case 'D':
				replacement = `\P{Nd}`
			case 's':
				replacement = ucpClassCache.white
			case 'S':
				replacement = ucpClassCache.notWhite
			case 'w':
				replacement = ucpClassCache.word
			case 'W':
				replacement = ucpClassCache.notWord
			default:
				out.WriteByte(ch)
				out.WriteByte(next)
				i++
				continue
			}
			if inClass {
				out.WriteString(replacement)
			} else {
				out.WriteByte('[')
				out.WriteString(replacement)
				out.WriteByte(']')
			}
			i++
			continue
		}
		if quoted {
			out.WriteByte(ch)
			continue
		}
		if ch == '[' {
			inClass = true
		} else if ch == ']' && inClass {
			inClass = false
		}
		out.WriteByte(ch)
	}
	return out.String()
}

func initUCPClasses() {
	ucpClassCache.white = `\x{0009}-\x{000d}\x{0020}\x{0085}\x{00a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}`
	ucpClassCache.notWhite = unicodeClassBody(func(r rune) bool {
		return !isUCPWhitespace(r)
	})
	ucpClassCache.word = `\pL\p{N}\p{M}\p{Pc}`
	ucpClassCache.notWord = unicodeClassBody(func(r rune) bool {
		return !isUCPWord(r)
	})
}

func unicodeClassBody(predicate func(rune) bool) string {
	var out strings.Builder
	for r := rune(0); r <= utf8.MaxRune; {
		if !predicate(r) {
			r++
			continue
		}
		start := r
		for r < utf8.MaxRune && predicate(r+1) {
			r++
		}
		appendUnicodeRange(&out, start, r)
		if r == utf8.MaxRune {
			break
		}
		r++
	}
	return out.String()
}

func appendUnicodeRange(out *strings.Builder, start, end rune) {
	fmt.Fprintf(out, `\x{%x}`, start)
	if end != start {
		fmt.Fprintf(out, `-\x{%x}`, end)
	}
}

func isUCPWhitespace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', '\u0085', '\u00a0',
		'\u1680', '\u2000', '\u2001', '\u2002', '\u2003', '\u2004',
		'\u2005', '\u2006', '\u2007', '\u2008', '\u2009', '\u200a',
		'\u2028', '\u2029', '\u202f', '\u205f', '\u3000':
		return true
	default:
		return false
	}
}

func isUCPWord(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsNumber(r) ||
		unicode.IsMark(r) || unicode.In(r, unicode.Pc)
}

func fastLiteral(rx *syntax.Regexp, meta patternMeta, special specialTokens) ([]byte, bool) {
	if meta.Flags&FlagCaseless != 0 || rx.Flags&syntax.FoldCase != 0 {
		return nil, false
	}
	if rx.Op != syntax.OpLiteral || len(rx.Rune) == 0 {
		return nil, false
	}
	for _, r := range rx.Rune {
		if special.is(r) {
			return nil, false
		}
	}
	if meta.Flags&FlagUTF8 == 0 {
		literal := make([]byte, len(rx.Rune))
		for i, r := range rx.Rune {
			if r < 0 || r > 0xff {
				return nil, false
			}
			literal[i] = byte(r)
		}
		return literal, true
	}
	return []byte(string(rx.Rune)), true
}

func regexpContainsRune(rx *syntax.Regexp, target rune) bool {
	if rx.Op == syntax.OpLiteral {
		for _, r := range rx.Rune {
			if r == target {
				return true
			}
		}
	}
	for _, sub := range rx.Sub {
		if regexpContainsRune(sub, target) {
			return true
		}
	}
	return false
}

func (c *nfaCompiler) newState(state nfaState) int {
	c.states = append(c.states, state)
	return len(c.states) - 1
}

func (c *nfaCompiler) checkContext() error {
	return checkCompileContext(c.ctx)
}

func (c *nfaCompiler) compile(rx *syntax.Regexp) (fragment, error) {
	if err := c.checkContext(); err != nil {
		return fragment{}, err
	}
	switch rx.Op {
	case syntax.OpNoMatch:
		return fragment{start: c.newState(nfaState{Kind: stateFail, Out1: -1, Out2: -1}), outs: nil}, nil
	case syntax.OpEmptyMatch:
		s := c.newState(nfaState{Kind: stateEpsilon, Out1: -1, Out2: -1})
		return fragment{start: s, outs: []patch{{state: s, slot: 1}}}, nil
	case syntax.OpLiteral:
		var result fragment
		for i, r := range rx.Rune {
			if err := c.checkContext(); err != nil {
				return fragment{}, err
			}
			if r == c.special.crNotLF {
				part := c.assertion(assertNextNotLF)
				if i == 0 {
					result = part
				} else {
					c.patch(result.outs, part.start)
					result.outs = part.outs
				}
				continue
			}
			if r == c.special.resetStart {
				part := c.assertion(assertResetStart)
				if i == 0 {
					result = part
				} else {
					c.patch(result.outs, part.start)
					result.outs = part.outs
				}
				continue
			}
			if r == c.special.endBeforeFinalNL {
				part := c.assertion(assertEndBeforeFinalNL)
				if i == 0 {
					result = part
				} else {
					c.patch(result.outs, part.start)
					result.outs = part.outs
				}
				continue
			}
			if r == c.special.grapheme {
				part, err := c.compileGrapheme()
				if err != nil {
					return fragment{}, err
				}
				if i == 0 {
					result = part
				} else {
					c.patch(result.outs, part.start)
					result.outs = part.outs
				}
				continue
			}
			var kind uint8 = stateChar
			state := nfaState{Kind: kind, Out1: -1, Out2: -1, Rune: r, Fold: rx.Flags&syntax.FoldCase != 0}
			if special := c.special.kind(r); special != 0 {
				state.Special = special
			}
			current := c.newState(state)
			part := fragment{start: current, outs: []patch{{state: current, slot: 1}}}
			if i == 0 {
				result = part
			} else {
				c.patch(result.outs, part.start)
				result.outs = part.outs
			}
		}
		return result, nil
	case syntax.OpCharClass:
		if charClassHasSingleton(rx.Rune, c.special.crNotLF) {
			ranges := make([]rune, 0, len(rx.Rune)-2)
			for i := 0; i+1 < len(rx.Rune); i += 2 {
				if rx.Rune[i] == c.special.crNotLF && rx.Rune[i+1] == c.special.crNotLF {
					continue
				}
				ranges = append(ranges, rx.Rune[i], rx.Rune[i+1])
			}
			var normal fragment
			if len(ranges) == 0 {
				normal, _ = c.compile(&syntax.Regexp{Op: syntax.OpNoMatch})
			} else {
				normal = fragment{
					start: c.newState(nfaState{
						Kind:   stateChar,
						Out1:   -1,
						Out2:   -1,
						Ranges: ranges,
						Fold:   rx.Flags&syntax.FoldCase != 0,
					}),
					outs: []patch{{state: len(c.states) - 1, slot: 1}},
				}
			}
			assertion := c.assertion(assertNextNotLF)
			split := c.newState(nfaState{Kind: stateEpsilon, Out1: normal.start, Out2: assertion.start})
			return fragment{start: split, outs: append(normal.outs, assertion.outs...)}, nil
		}
		s := c.newState(nfaState{
			Kind:   stateChar,
			Out1:   -1,
			Out2:   -1,
			Ranges: append([]rune(nil), rx.Rune...),
			Fold:   rx.Flags&syntax.FoldCase != 0,
		})
		return fragment{start: s, outs: []patch{{state: s, slot: 1}}}, nil
	case syntax.OpAnyCharNotNL:
		s := c.newState(nfaState{Kind: stateChar, Out1: -1, Out2: -1, AnyNoNL: true})
		return fragment{start: s, outs: []patch{{state: s, slot: 1}}}, nil
	case syntax.OpAnyChar:
		s := c.newState(nfaState{Kind: stateChar, Out1: -1, Out2: -1, Any: true})
		return fragment{start: s, outs: []patch{{state: s, slot: 1}}}, nil
	case syntax.OpCapture:
		if err := c.checkContext(); err != nil {
			return fragment{}, err
		}
		part, err := c.compile(rx.Sub[0])
		if err != nil || c.capture == nil {
			return part, err
		}
		group, ok := c.capture.groups[rx.Cap]
		if !ok {
			return part, nil // A private assertion-protection group, not a user capture.
		}
		begin := c.newState(nfaState{Kind: stateEpsilon, Out1: part.start, Out2: -1})
		end := c.newState(nfaState{Kind: stateEpsilon, Out1: -1, Out2: -1})
		c.capture.actions[begin], c.capture.actions[end] = group*2, group*2+1
		c.patch(part.outs, end)
		return fragment{start: begin, outs: []patch{{state: end, slot: 1}}}, nil
	case syntax.OpBeginLine:
		return c.assertion(assertBeginLine), nil
	case syntax.OpEndLine:
		return c.assertion(assertEndLine), nil
	case syntax.OpBeginText:
		return c.assertion(assertBeginText), nil
	case syntax.OpEndText:
		return c.assertion(assertEndText), nil
	case syntax.OpWordBoundary:
		if c.unicodeWord {
			return c.assertion(assertWordBoundaryUCP), nil
		}
		return c.assertion(assertWordBoundary), nil
	case syntax.OpNoWordBoundary:
		if c.unicodeWord {
			return c.assertion(assertNoWordBoundaryUCP), nil
		}
		return c.assertion(assertNoWordBoundary), nil
	case syntax.OpConcat:
		if len(rx.Sub) == 0 {
			return c.compile(&syntax.Regexp{Op: syntax.OpEmptyMatch})
		}
		result, err := c.compile(rx.Sub[0])
		if err != nil {
			return fragment{}, err
		}
		for _, sub := range rx.Sub[1:] {
			if err := c.checkContext(); err != nil {
				return fragment{}, err
			}
			part, err := c.compile(sub)
			if err != nil {
				return fragment{}, err
			}
			c.patch(result.outs, part.start)
			result.outs = part.outs
		}
		return result, nil
	case syntax.OpAlternate:
		if len(rx.Sub) == 0 {
			return c.compile(&syntax.Regexp{Op: syntax.OpNoMatch})
		}
		result, err := c.compile(rx.Sub[0])
		if err != nil {
			return fragment{}, err
		}
		for _, sub := range rx.Sub[1:] {
			if err := c.checkContext(); err != nil {
				return fragment{}, err
			}
			part, err := c.compile(sub)
			if err != nil {
				return fragment{}, err
			}
			split := c.newState(nfaState{Kind: stateEpsilon, Out1: result.start, Out2: part.start})
			result = fragment{start: split, outs: append(result.outs, part.outs...)}
		}
		return result, nil
	case syntax.OpStar:
		part, err := c.compile(rx.Sub[0])
		if err != nil {
			return fragment{}, err
		}
		split := c.newState(nfaState{Kind: stateEpsilon, Out1: part.start, Out2: -1})
		c.patch(part.outs, split)
		slot := uint8(2)
		if c.ordered && rx.Flags&syntax.NonGreedy != 0 {
			c.states[split].Out1, c.states[split].Out2 = c.states[split].Out2, c.states[split].Out1
			slot = 1
		}
		return fragment{start: split, outs: []patch{{state: split, slot: slot}}}, nil
	case syntax.OpPlus:
		part, err := c.compile(rx.Sub[0])
		if err != nil {
			return fragment{}, err
		}
		split := c.newState(nfaState{Kind: stateEpsilon, Out1: part.start, Out2: -1})
		c.patch(part.outs, split)
		slot := uint8(2)
		if c.ordered && rx.Flags&syntax.NonGreedy != 0 {
			c.states[split].Out1, c.states[split].Out2 = c.states[split].Out2, c.states[split].Out1
			slot = 1
		}
		return fragment{start: part.start, outs: []patch{{state: split, slot: slot}}}, nil
	case syntax.OpQuest:
		part, err := c.compile(rx.Sub[0])
		if err != nil {
			return fragment{}, err
		}
		split := c.newState(nfaState{Kind: stateEpsilon, Out1: part.start, Out2: -1})
		slot := uint8(2)
		if c.ordered && rx.Flags&syntax.NonGreedy != 0 {
			c.states[split].Out1, c.states[split].Out2 = c.states[split].Out2, c.states[split].Out1
			slot = 1
		}
		return fragment{start: split, outs: append(part.outs, patch{state: split, slot: slot})}, nil
	case syntax.OpRepeat:
		return c.compileRepeat(rx)
	default:
		return fragment{}, unsupportedSyntaxf("unsupported syntax operation %s", rx.Op)
	}
}

func (c *nfaCompiler) compileApproxLiteral(literal []byte, distance int, hamming bool, accept int) (fragment, error) {
	if err := c.checkContext(); err != nil {
		return fragment{}, err
	}
	width := distance + 1
	grid := make([]int, (len(literal)+1)*width)
	for i := range grid {
		grid[i] = c.newState(nfaState{Kind: stateEpsilon, Out1: -1, Out2: -1})
	}
	at := func(offset, used int) int {
		return grid[offset*width+used]
	}
	newChar := func(state nfaState) int {
		return c.newState(state)
	}
	for offset := len(literal); offset >= 0; offset-- {
		if err := c.checkContext(); err != nil {
			return fragment{}, err
		}
		for used := distance; used >= 0; used-- {
			if err := c.checkContext(); err != nil {
				return fragment{}, err
			}
			branches := make([]int, 0, 4)
			if offset == len(literal) {
				branches = append(branches, accept)
				if !hamming && used < distance {
					branches = append(branches, newChar(nfaState{
						Kind:    stateChar,
						Out1:    at(offset, used+1),
						Out2:    -1,
						Special: specialAnyByte,
					}))
				}
			} else {
				branches = append(branches, newChar(nfaState{
					Kind: stateChar,
					Out1: at(offset+1, used),
					Out2: -1,
					Rune: rune(literal[offset]),
				}))
				if used < distance {
					if hamming {
						branches = append(branches, newChar(nfaState{
							Kind:   stateChar,
							Out1:   at(offset+1, used+1),
							Out2:   -1,
							Ranges: byteRangesExcept(literal[offset]),
						}))
					} else {
						branches = append(branches,
							newChar(nfaState{
								Kind:   stateChar,
								Out1:   at(offset+1, used+1),
								Out2:   -1,
								Ranges: byteRangesExcept(literal[offset]),
							}),
							newChar(nfaState{
								Kind:    stateChar,
								Out1:    at(offset, used+1),
								Out2:    -1,
								Special: specialAnyByte,
							}),
							at(offset+1, used+1),
						)
					}
				}
			}
			c.setBranches(at(offset, used), branches)
		}
	}
	return fragment{start: at(0, 0)}, nil
}

func byteRangesExcept(value byte) []rune {
	switch value {
	case 0:
		return []rune{1, 0xff}
	case 0xff:
		return []rune{0, 0xfe}
	default:
		return []rune{0, rune(value) - 1, rune(value) + 1, 0xff}
	}
}

func (c *nfaCompiler) setBranches(state int, branches []int) {
	switch len(branches) {
	case 0:
		return
	case 1:
		c.states[state].Out1 = branches[0]
		return
	case 2:
		c.states[state].Out1 = branches[0]
		c.states[state].Out2 = branches[1]
		return
	default:
		tail := c.newState(nfaState{Kind: stateEpsilon, Out1: -1, Out2: -1})
		c.states[state].Out1 = branches[0]
		c.states[state].Out2 = tail
		c.setBranches(tail, branches[1:])
	}
}

func (c *nfaCompiler) compileRepeat(rx *syntax.Regexp) (fragment, error) {
	var result fragment
	haveResult := false
	for i := 0; i < rx.Min; i++ {
		if err := c.checkContext(); err != nil {
			return fragment{}, err
		}
		part, err := c.compile(rx.Sub[0])
		if err != nil {
			return fragment{}, err
		}
		if !haveResult {
			result, haveResult = part, true
		} else {
			c.patch(result.outs, part.start)
			result.outs = part.outs
		}
	}
	optional := rx.Max - rx.Min
	if rx.Max < 0 {
		star, err := c.compile(&syntax.Regexp{Op: syntax.OpStar, Flags: rx.Flags, Sub: []*syntax.Regexp{rx.Sub[0]}})
		if err != nil {
			return fragment{}, err
		}
		if !haveResult {
			result, haveResult = star, true
		} else {
			c.patch(result.outs, star.start)
			result.outs = star.outs
		}
	} else {
		for i := 0; i < optional; i++ {
			if err := c.checkContext(); err != nil {
				return fragment{}, err
			}
			part, err := c.compile(&syntax.Regexp{Op: syntax.OpQuest, Flags: rx.Flags, Sub: []*syntax.Regexp{rx.Sub[0]}})
			if err != nil {
				return fragment{}, err
			}
			if !haveResult {
				result, haveResult = part, true
			} else {
				c.patch(result.outs, part.start)
				result.outs = part.outs
			}
		}
	}
	if !haveResult {
		return c.compile(&syntax.Regexp{Op: syntax.OpEmptyMatch})
	}
	return result, nil
}

func (c *nfaCompiler) assertion(assert uint8) fragment {
	s := c.newState(nfaState{Kind: stateAssert, Out1: -1, Out2: -1, Assert: assert})
	return fragment{start: s, outs: []patch{{state: s, slot: 1}}}
}

func charClassHasSingleton(ranges []rune, target rune) bool {
	for i := 0; i+1 < len(ranges); i += 2 {
		if ranges[i] == target && ranges[i+1] == target {
			return true
		}
	}
	return false
}

func (c *nfaCompiler) patch(outs []patch, target int) {
	for _, out := range outs {
		if out.slot == 1 {
			c.states[out.state].Out1 = target
		} else {
			c.states[out.state].Out2 = target
		}
	}
}

func minWidth(rx *syntax.Regexp) int {
	switch rx.Op {
	case syntax.OpNoMatch:
		return 0
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return 0
	case syntax.OpLiteral, syntax.OpCharClass, syntax.OpAnyCharNotNL, syntax.OpAnyChar:
		if rx.Op == syntax.OpLiteral {
			return len(rx.Rune)
		}
		return 1
	case syntax.OpCapture:
		return minWidth(rx.Sub[0])
	case syntax.OpConcat:
		n := 0
		for _, sub := range rx.Sub {
			n += minWidth(sub)
		}
		return n
	case syntax.OpAlternate:
		if len(rx.Sub) == 0 {
			return 0
		}
		n := minWidth(rx.Sub[0])
		for _, sub := range rx.Sub[1:] {
			if v := minWidth(sub); v < n {
				n = v
			}
		}
		return n
	case syntax.OpStar, syntax.OpQuest:
		return 0
	case syntax.OpPlus:
		return minWidth(rx.Sub[0])
	case syntax.OpRepeat:
		return rx.Min * minWidth(rx.Sub[0])
	default:
		return 0
	}
}

func nullable(rx *syntax.Regexp, special specialTokens) bool {
	switch rx.Op {
	case syntax.OpNoMatch:
		return false
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return true
	case syntax.OpLiteral:
		for _, r := range rx.Rune {
			if r != special.crNotLF && r != special.resetStart &&
				r != special.endBeforeFinalNL {
				return false
			}
		}
		return true
	case syntax.OpCharClass, syntax.OpAnyCharNotNL, syntax.OpAnyChar:
		return false
	case syntax.OpCapture:
		return nullable(rx.Sub[0], special)
	case syntax.OpConcat:
		for _, sub := range rx.Sub {
			if !nullable(sub, special) {
				return false
			}
		}
		return true
	case syntax.OpAlternate:
		for _, sub := range rx.Sub {
			if nullable(sub, special) {
				return true
			}
		}
		return false
	case syntax.OpStar, syntax.OpQuest:
		return true
	case syntax.OpPlus:
		return nullable(rx.Sub[0], special)
	case syntax.OpRepeat:
		return rx.Min == 0 || nullable(rx.Sub[0], special)
	default:
		return false
	}
}

func estimateStates(rx *syntax.Regexp, limit int, tokens ...specialTokens) int {
	var special specialTokens
	if len(tokens) != 0 {
		special = tokens[0]
	}
	add := func(a, b int) int {
		if a > limit-b {
			return limit + 1
		}
		return a + b
	}
	mul := func(a, b int) int {
		if a == 0 || b == 0 {
			return 0
		}
		if a > limit/b {
			return limit + 1
		}
		return a * b
	}
	switch rx.Op {
	case syntax.OpNoMatch, syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return 1
	case syntax.OpLiteral:
		total := 0
		for _, r := range rx.Rune {
			part := 1
			if r == special.grapheme {
				part = graphemeNFAStateEstimate
			}
			total = add(total, part)
			if total > limit {
				return total
			}
		}
		return total
	case syntax.OpCharClass, syntax.OpAnyCharNotNL, syntax.OpAnyChar:
		return 1
	case syntax.OpCapture:
		return estimateStates(rx.Sub[0], limit, special)
	case syntax.OpConcat:
		total := 0
		for _, sub := range rx.Sub {
			total = add(total, estimateStates(sub, limit, special))
			if total > limit {
				return total
			}
		}
		return total
	case syntax.OpAlternate:
		total := 1
		for _, sub := range rx.Sub {
			total = add(total, estimateStates(sub, limit, special))
			if total > limit {
				return total
			}
		}
		return total
	case syntax.OpStar, syntax.OpPlus, syntax.OpQuest:
		return add(estimateStates(rx.Sub[0], limit, special), 1)
	case syntax.OpRepeat:
		sub := estimateStates(rx.Sub[0], limit, special)
		if rx.Max < 0 {
			return add(mul(sub, rx.Min), add(sub, 1))
		}
		return add(mul(sub, rx.Max), rx.Max-rx.Min)
	default:
		return limit + 1
	}
}

func estimateApproxStates(length, distance int, hamming bool, limit int) int {
	add := func(a, b int) int {
		if b < 0 || a > limit-b {
			return limit + 1
		}
		return a + b
	}
	mul := func(a, b int) int {
		if a <= 0 || b <= 0 {
			return 0
		}
		if a > limit/b {
			return limit + 1
		}
		return a * b
	}
	total := mul(length+1, distance+1)
	total = add(total, 1)
	if hamming {
		return add(total, mul(length, 2*(distance+1)))
	}
	total = add(total, mul(length, 3*(distance+1)))
	total = add(total, mul(length, 2*distance))
	return add(total, distance)
}

func charInRanges(r rune, ranges []rune) bool {
	for i := 0; i+1 < len(ranges); i += 2 {
		if r >= ranges[i] && r <= ranges[i+1] {
			return true
		}
	}
	return false
}

func foldCharInRanges(r rune, ranges []rune) bool {
	if charInRanges(r, ranges) {
		return true
	}
	for folded := unicode.SimpleFold(r); folded != r; folded = unicode.SimpleFold(folded) {
		if charInRanges(folded, ranges) {
			return true
		}
	}
	return false
}

func isHorizontal(r rune) bool {
	switch r {
	case '\t', ' ', '\u00a0', '\u1680', '\u180e', '\u2000', '\u2001', '\u2002', '\u2003',
		'\u2004', '\u2005', '\u2006', '\u2007', '\u2008', '\u2009', '\u200a',
		'\u202f', '\u205f', '\u3000':
		return true
	default:
		return false
	}
}

func isVertical(r rune) bool {
	switch r {
	case '\n', '\r', '\f', '\v', '\u0085', '\u2028', '\u2029':
		return true
	default:
		return false
	}
}

func isWord(r rune) bool {
	return r == '_' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'
}

func validUTF8(data []byte) bool {
	return utf8.Valid(data)
}
