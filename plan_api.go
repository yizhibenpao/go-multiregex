package acregexp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp/syntax"
)

// Rule is one user-facing regular-expression rule.
type Rule struct {
	ID   uint32
	Name string
	Expr string
	// Flags adds expression-level semantics to the plan facade. InputMode
	// still supplies the byte/UTF-8 mode and FlagAllowEmpty remains enabled
	// for backward compatibility with the original Rule API.
	Flags    Flags
	Priority int
}

// InputMode selects byte or UTF-8 rule semantics for a Program.
type InputMode uint8

const (
	ByteMode InputMode = iota
	UTF8Mode
)

// MatchMode selects the result selection policy. FindAllOverlapping defers
// callbacks until finalization so chunk boundaries cannot reorder equal-end
// results.
type MatchMode uint8

const (
	FindAny MatchMode = iota
	FindAllNonOverlapping
	// FindAllOverlapping reports every rule match, including matches whose
	// spans overlap. Results are ordered by End, Start, Priority and Rule ID.
	FindAllOverlapping
)

// Limits bounds the compile-time and runtime resources used by the
// plan-level API. Zero values select implementation defaults.
type Limits struct {
	// Shape limits are checked before NFA construction. Zero selects
	// implementation defaults.
	MaxPatternBytes        int
	MaxASTDepth            int
	MaxASTNodes            int
	MaxAlternationBranches int
	MaxRepeatCount         int
	MaxCharClassRanges     int
	MaxGuardNodes          int
	MaxGuardClauses        int // CNF conjunct limit; zero selects 32.
	MaxLiteralsPerClause   int // CNF disjunct limit; zero selects 16.
	MaxLiteralBytes        int
	MaxProofStates         int // Shared per-rule literal/CNF/first-set proof work budget; zero selects 65,536.
	MaxACBytes             int64
	MaxActivationWindow    int // Prefix/window/clause lookahead limit; zero selects 4,096 bytes.
	MaxNFAStates           int
	MaxDFAStates           int // Shared promoted-state plus cold-candidate slot limit.
	MaxDFABytes            int64
	// MaxShardNFAStates and MaxShardACBytes bound one deterministic P9
	// execution shard. Zero disables the additional shard gate.
	MaxShardNFAStates int
	MaxShardACBytes   int64
	// MaxTotalNFAStates and MaxTotalACBytes bound the conservative P9
	// execution-plan total. Zero disables the additional total gate.
	MaxTotalNFAStates int
	MaxTotalACBytes   int64
	// MaxTotalBytes bounds the conservative Program-wide compile-time memory
	// estimate, including the main database, ordered indexes and runtime
	// shard databases. Zero disables this additional gate.
	MaxTotalBytes int64
	// MaxRuntimeBytes bounds one Scanner's mutable retained storage across
	// pending output, input, NFA workspace, DFA, replay, execution shards and
	// capture confirmation. Zero records the budget without adding a gate.
	MaxRuntimeBytes int64
	// MaxBufferedBytes bounds ordered input/non-overlap replay storage and
	// deferred overlap endpoints. Zero selects 64 MiB. Exhaustion returns
	// sticky ErrResourceLimit.
	MaxBufferedBytes int
	// MaxReplayBytes bounds conservative retained failure-proof storage.
	// Zero selects 64 MiB. Exhaustion returns ErrResourceLimit, not a
	// silent fallback to unbounded repeated suffix scans.
	MaxReplayBytes int64
	// MaxCaptureBytes bounds conservative retained confirmation programs and
	// workspaces during ScanCaptures. Zero selects 64 MiB; it does not bound
	// caller-owned results, temporary parser storage, or the ordinary scanner.
	MaxCaptureBytes int64
	// MaxCaptureInputBytes bounds the retained complete input of a
	// CaptureScanner. Zero selects 64 MiB. It is separate from
	// MaxCaptureBytes because capture confirmation needs both the input and
	// its tag workspace.
	MaxCaptureInputBytes int64
	// MaxOutputMatches bounds callbacks emitted by one Scanner or
	// CaptureScanner. Zero disables this output budget. The limit counts
	// callbacks actually invoked, not matches retained before emission.
	MaxOutputMatches int64
}

// Options controls plan-level compilation.
type Options struct {
	InputMode InputMode
	MatchMode MatchMode
	EnableWM  bool // Permit automatic Wu-Manber selection for small long-literal sets.
	EnableDFA bool
	// DFAPromoteAfter is the exact ordered-subset observation threshold.
	// Zero selects 3; 1 caches immediately. The empty initial state bootstraps
	// the eligible byte cache. Ignored when DFA is disabled or ineligible.
	DFAPromoteAfter uint32
	// DisablePrefilter disables automatic positional/first-character activation
	// and whole-input rejection gates, not the exact literal AC matcher.
	// It provides the full ordered-NFA comparison path.
	DisablePrefilter bool
	Limits           Limits

	disableExecutionShards  bool
	disableOrderedExecution bool
}

func compileOptionsForPlan(options Options) (CompileOptions, error) {
	return normalizeCompileOptions(CompileOptions{
		Mode:                   ModeStream,
		MaxStates:              options.Limits.MaxNFAStates,
		MaxPatternBytes:        options.Limits.MaxPatternBytes,
		MaxASTDepth:            options.Limits.MaxASTDepth,
		MaxASTNodes:            options.Limits.MaxASTNodes,
		MaxAlternationBranches: options.Limits.MaxAlternationBranches,
		MaxRepeatCount:         options.Limits.MaxRepeatCount,
		MaxCharClassRanges:     options.Limits.MaxCharClassRanges,
	})
}

func planRuleFlags(rule Rule, options Options) Flags {
	flags := rule.Flags | FlagAllowEmpty
	if options.InputMode == UTF8Mode {
		flags |= FlagUTF8
	}
	return flags
}

func validatePlanRuleFlags(rule Rule, index int, options Options) error {
	if unknown := rule.Flags &^ knownFlags; unknown != 0 {
		return &CompileError{
			Index: index,
			ID:    rule.ID,
			Err:   fmt.Errorf("unknown rule flags: %#x", unknown),
		}
	}
	if rule.Flags&FlagLiteral != 0 && rule.Flags&FlagCombination != 0 {
		return &CompileError{
			Index: index,
			ID:    rule.ID,
			Err:   fmt.Errorf("FlagLiteral cannot be combined with FlagCombination"),
		}
	}
	if rule.Flags&FlagUCP != 0 &&
		rule.Flags&FlagUTF8 == 0 && options.InputMode != UTF8Mode {
		return &CompileError{
			Index: index,
			ID:    rule.ID,
			Err:   fmt.Errorf("FlagUCP requires FlagUTF8 or Options.InputMode=UTF8Mode"),
		}
	}
	return nil
}

func planRulesNeedLegacyExecution(rules []Rule) bool {
	// These flags are fully represented by the ordered NFA's parsed syntax
	// and per-state Unicode mode. Output-policy flags stay on the legacy path
	// because the plan-level result merger does not carry their per-rule
	// termination/suppression semantics.
	const planNativeFlags = FlagAllowEmpty |
		FlagUTF8 |
		FlagCaseless |
		FlagDotAll |
		FlagMultiline |
		FlagUCP |
		FlagLiteral
	for _, rule := range rules {
		if rule.Flags&^planNativeFlags != 0 {
			return true
		}
	}
	return false
}

func preparePlanRuleContext(
	ctx context.Context,
	rule Rule,
	options Options,
) (*syntax.Regexp, Flags, specialTokens, error) {
	compileOptions, err := compileOptionsForPlan(options)
	if err != nil {
		return nil, planRuleFlags(rule, options), specialTokens{}, err
	}
	return preparePlanRuleContextWithCompileOptions(
		ctx, rule, options, compileOptions,
	)
}

func preparePlanRuleContextWithCompileOptions(
	ctx context.Context,
	rule Rule,
	options Options,
	compileOptions CompileOptions,
) (*syntax.Regexp, Flags, specialTokens, error) {
	flags := planRuleFlags(rule, options)
	pattern := rule.Expr
	sourcePatternBytes := len(pattern)
	if flags&FlagLiteral != 0 {
		var err error
		pattern, err = literalExpressionPattern(pattern, flags)
		if err != nil {
			return nil, flags, specialTokens{}, err
		}
		flags &^= FlagLiteral
	}
	return preparePatternWithSourceLimitsContext(
		ctx, pattern, sourcePatternBytes, flags, compileOptions,
	)
}

// Program is immutable after CompileSet and can create independent
// scanners for concurrent callers.
type Program struct {
	db            *Database
	rules         []planRule
	options       Options
	priority      map[uint32]int
	analyses      []RuleAnalysis
	executionPlan ExecutionPlan
	allFinite     bool
	maxMatchLen   uint64
	dfaConfig     *lazyDFAConfig
	ordered       *orderedProgram
	// orderedFallback is the first compatibility view of orderedFallbacks. The
	// slice is used only with executionSources and is rebuilt from the
	// non-endpoint-safe subsets; neither enters the wire format.
	orderedFallbacks []*orderedProgram
	orderedFallback  *orderedProgram
	executionSources []executionShardSource
}

type planRule struct {
	rule     Rule
	pattern  int
	priority int
}

// Scanner owns mutable state for one Program input stream and is not safe for
// concurrent use. Create one scanner per concurrent caller; Reset, Stats and
// scan methods must not overlap on the same Scanner.
type Scanner struct {
	program           *Program
	budget            *runtimeBudget
	stream            *Stream
	pending           []Match
	pendingOrigins    []uint64
	pendingBytes      int
	peakPendingBytes  int
	resourceErr       error
	dfa               *lazyDFA
	ordered           *orderedMachine
	execution         *executionRuntime
	executionAnyFound bool
	executionCollect  func(Match) error
	fallbackEmit      func(Match) bool
	fallbackErr       error
	cursor            int64
	executionHaveLast bool
	executionLastEnd  int64
	captureCursor     *uint64
	inputBytes        uint64
	closed            bool
	terminated        bool
	scanErr           error
	emittedMatches    uint64
	outputBudgetOff   bool
	// orderedFallback is the first compatibility view of orderedFallbacks.
	orderedFallbacks []*orderedMachine
	orderedFallback  *orderedMachine
}

// ScanTerminationReason describes why a scanner stopped accepting more input.
// None means the scanner has not reached a sticky terminal condition.
type ScanTerminationReason uint8

const (
	ScanTerminationNone ScanTerminationReason = iota
	ScanTerminationCallback
	ScanTerminationCanceled
	ScanTerminationResourceLimit
)

func (r ScanTerminationReason) String() string {
	switch r {
	case ScanTerminationCallback:
		return "callback"
	case ScanTerminationCanceled:
		return "canceled"
	case ScanTerminationResourceLimit:
		return "resource_limit"
	default:
		return "none"
	}
}

// ScannerStats is a read-only snapshot of a scanner's optimizer counters.
// DFABytes and ReplayBytes charge retained optimizer storage conservatively,
// not total process heap usage. They exclude the immutable Program, NFA
// workspace, input buffer, allocator overhead and uncollected garbage.
type ScannerStats struct {
	DFAStates                int
	DFABytes                 int64
	DFAHits                  uint64
	DFAMisses                uint64
	DFAFrozen                bool
	DFAEligible              bool
	DFAColdStates            int    // Exact candidate counts without dense transition tables.
	DFADeferred              uint64 // Subset observations below the promotion threshold.
	DFAFreezeReason          string // Ordered cache: byte budget, state/candidate budget, or low reuse.
	Ordered                  bool   // An ordered NFA/cache is active, rather than the AC/legacy path.
	BufferedBytes            int
	PeakBufferedBytes        int
	ScanSteps                uint64 // Rune/byte consumption steps, including non-overlap replay.
	ReplayBytes              int64  // Conservative retained proof/page charges, including pooled pages.
	ReplayPages              int
	ReplayHits               uint64
	PrefilterActive          bool
	PrefilterBytes           int64 // Prefix/window/clause index plus one scanner's candidate ring.
	PrefilterScanned         uint64
	PrefilterHits            uint64
	PrefilterCandidates      uint64 // Candidate bitmap writes, including replay; overlapping windows share their marked tail.
	PrefilterFallbacks       uint64 // Incomplete lookahead at a chunk edge: seed the full NFA without waiting.
	PrefilterBackend         LiteralBackend
	PrefilterSearchChecks    uint64 // Skip/verification probes, or AC-covered bytes; not regex/NFA work.
	PrefilterSearchFallback  bool   // Selected skip backend currently uses its bounded-work AC fallback.
	PrefilterSkipped         uint64 // Root injections skipped in uncached VM boundaries.
	NFAStateVisits           uint64 // Unique state visits in uncached ordered closures.
	GateActive               bool
	GateBytes                int64 // Gate index, seen bitmap and conservative final-root-list allowance.
	GateFinal                bool
	GateRejected             int
	GateScanned              uint64
	GateHits                 uint64 // Rule-output visits, not regex matches.
	GateSkipped              uint64 // Rejected root entries bypassed by the uncached VM, respecting order/rune eligibility.
	GateBackend              LiteralBackend
	GateSearchChecks         uint64
	GateSearchFallback       bool
	FirstSetActive           bool
	FirstSetBytes            int64  // Immutable first-character masks/table; ranges share private analysis storage.
	FirstSetSkipped          uint64 // New roots omitted at uncached VM boundaries, never live continuations.
	ExecutionSharded         bool
	ExecutionShardCount      int
	ExecutionShardDispatches uint64 // Shards that scanned the current input chunks.
	ExecutionShardSkips      uint64 // Exact literal shards skipped by the candidate index.
	ExecutionCandidates      uint64
	EmittedMatches           uint64
	TerminationReason        ScanTerminationReason
}

// Stats returns counters since construction or the most recent Reset.
func (s *Scanner) Stats() ScannerStats {
	if s == nil {
		return ScannerStats{}
	}
	if s.execution != nil {
		stats := ScannerStats{
			BufferedBytes:            s.pendingBytes,
			PeakBufferedBytes:        s.peakPendingBytes,
			ExecutionSharded:         true,
			ExecutionShardCount:      len(s.execution.shards),
			ExecutionShardDispatches: s.execution.dispatches,
			ExecutionShardSkips:      s.execution.skips,
			ExecutionCandidates:      s.execution.candidates,
			EmittedMatches:           s.emittedMatches,
			TerminationReason:        s.scanTerminationReason(),
		}
		for _, fallback := range s.orderedFallbacks {
			addOrderedScannerStats(&stats, fallback)
		}
		if len(s.orderedFallbacks) == 0 {
			addOrderedScannerStats(&stats, s.orderedFallback)
		}
		return stats
	}
	if s.ordered != nil {
		stats := ScannerStats{
			EmittedMatches:    s.emittedMatches,
			TerminationReason: s.scanTerminationReason(),
		}
		addOrderedScannerStats(&stats, s.ordered)
		return stats
	}
	stats := ScannerStats{
		BufferedBytes:     s.pendingBytes,
		PeakBufferedBytes: s.peakPendingBytes,
		EmittedMatches:    s.emittedMatches,
		TerminationReason: s.scanTerminationReason(),
	}
	if s.dfa == nil {
		return stats
	}
	stats.DFAStates = len(s.dfa.states)
	stats.DFABytes = s.dfa.bytes
	stats.DFAHits = s.dfa.hits
	stats.DFAMisses = s.dfa.misses
	stats.DFAFrozen = s.dfa.frozen
	stats.DFAEligible = true
	return stats
}

func addOrderedScannerStats(stats *ScannerStats, machine *orderedMachine) {
	if stats == nil || machine == nil {
		return
	}
	stats.Ordered = true
	buffered := len(machine.buffer) - machine.head
	if buffered > stats.BufferedBytes {
		stats.BufferedBytes = buffered
	}
	if machine.peak > stats.PeakBufferedBytes {
		stats.PeakBufferedBytes = machine.peak
	}
	stats.ScanSteps += machine.steps
	stats.PrefilterSkipped += machine.prefixSkipped
	stats.NFAStateVisits += machine.stateVisits
	stats.FirstSetSkipped += machine.firstSkipped
	if first := machine.program.first; first != nil {
		stats.FirstSetActive = true
		stats.FirstSetBytes = budgetMaxInt64(stats.FirstSetBytes, first.bytes)
	}
	if prefix := machine.prefix; prefix != nil {
		stats.PrefilterActive = true
		stats.PrefilterBytes = budgetMaxInt64(stats.PrefilterBytes, prefix.index.bytes)
		stats.PrefilterScanned += prefix.scanned
		stats.PrefilterHits += prefix.hits
		stats.PrefilterCandidates += prefix.marked
		stats.PrefilterFallbacks += prefix.fallbacks
		stats.PrefilterBackend = prefix.index.backend
		if prefix.search != nil {
			stats.PrefilterSearchChecks += prefix.search.checks
			stats.PrefilterSearchFallback = stats.PrefilterSearchFallback || prefix.search.fallback
		} else {
			stats.PrefilterSearchChecks += prefix.scanned
		}
	}
	if rootPrefix := machine.program.rootPrefix; rootPrefix != nil {
		stats.PrefilterActive = true
		stats.PrefilterBytes = budgetMaxInt64(stats.PrefilterBytes, rootPrefix.bytes)
	}
	if gate := machine.gate; gate != nil {
		stats.GateActive = true
		stats.GateBytes = budgetMaxInt64(stats.GateBytes, gate.index.bytes)
		stats.GateFinal = stats.GateFinal || gate.final
		stats.GateRejected += gate.rejected
		stats.GateScanned += gate.scanned
		stats.GateHits += gate.hits
		stats.GateSkipped += gate.skipped
		stats.GateBackend = gate.index.backend
		if gate.search != nil {
			stats.GateSearchChecks += gate.search.checks
			stats.GateSearchFallback = stats.GateSearchFallback || gate.search.fallback
		}
	}
	if replay := machine.replay; replay != nil {
		stats.ReplayBytes = budgetMaxInt64(stats.ReplayBytes, replay.bytes)
		stats.ReplayPages += replay.pages
		stats.ReplayHits += replay.hits
	}
	if cache := machine.cache; cache != nil {
		stats.DFAEligible = true
		stats.DFAStates += len(cache.states)
		stats.DFABytes = budgetMaxInt64(stats.DFABytes, cache.bytes)
		stats.DFAHits += cache.hits
		stats.DFAMisses += cache.misses
		stats.DFAFrozen = stats.DFAFrozen || cache.frozen
		stats.DFAColdStates += len(cache.cold)
		stats.DFADeferred += cache.deferred
		if stats.DFAFreezeReason == "" {
			stats.DFAFreezeReason = cache.freezeReason
		}
	}
}

func budgetMaxInt64(left, right int64) int64 {
	if right > left {
		return right
	}
	return left
}

func (s *Scanner) scanTerminationReason() ScanTerminationReason {
	if s == nil {
		return ScanTerminationNone
	}
	if errors.Is(s.scanErr, ErrScanCanceled) {
		return ScanTerminationCanceled
	}
	if s.terminated {
		return ScanTerminationCallback
	}
	if errors.Is(s.resourceErr, ErrResourceLimit) {
		return ScanTerminationResourceLimit
	}
	return ScanTerminationNone
}

// RuntimeStats is the auditable retained-storage snapshot for one Scanner.
// It excludes the immutable Program, caller-owned results, Go allocator
// metadata, garbage collection and process RSS.
type RuntimeStats struct {
	Bytes          int64
	PeakBytes      int64
	Budget         int64
	BudgetExceeded bool
	BudgetResource string
}

// RuntimeStats returns retained mutable storage since construction or Reset.
func (s *Scanner) RuntimeStats() RuntimeStats {
	if s == nil || s.budget == nil {
		return RuntimeStats{}
	}
	bytes, peak, budget, exceeded, resource := s.budget.snapshot()
	return RuntimeStats{
		Bytes:          bytes,
		PeakBytes:      peak,
		Budget:         budget,
		BudgetExceeded: exceeded,
		BudgetResource: resource,
	}
}

var (
	ErrInvalidProgram = errors.New("acregexp: invalid program")
	ErrInvalidScanner = errors.New("acregexp: invalid scanner")
)

// CompileSet compiles a user-facing rule set. Byte, UTF-8 and mixed groups
// use ordered Thompson matching; pure literals use AC. \K resets the reported
// Match.Start, not search-origin, rule or internal path precedence.
func CompileSet(rules []Rule, options Options) (*Program, error) {
	return CompileSetContext(context.Background(), rules, options)
}

// CompileSetContext compiles a plan while observing ctx between plan phases
// and during the underlying regular-expression/NFA construction. A nil
// context is treated as context.Background().
func CompileSetContext(ctx context.Context, rules []Rule, options Options) (program *Program, err error) {
	ctx = normalizeCompileContext(ctx)
	defer func() {
		if recovered := recover(); recovered != nil {
			program = nil
			err = fmt.Errorf("acregexp: plan compile panic prevented: %v", recovered)
		}
	}()
	if err := checkCompileContext(ctx); err != nil {
		return nil, err
	}
	if len(rules) == 0 {
		return nil, fmt.Errorf("%w: no rules", ErrInvalidProgram)
	}
	if options.InputMode != ByteMode && options.InputMode != UTF8Mode {
		return nil, fmt.Errorf("%w: invalid input mode", ErrInvalidProgram)
	}
	if options.MatchMode != FindAny &&
		options.MatchMode != FindAllNonOverlapping &&
		options.MatchMode != FindAllOverlapping {
		return nil, fmt.Errorf("%w: invalid match mode", ErrInvalidProgram)
	}
	if options.Limits.MaxPatternBytes < 0 ||
		options.Limits.MaxASTDepth < 0 ||
		options.Limits.MaxASTNodes < 0 ||
		options.Limits.MaxAlternationBranches < 0 ||
		options.Limits.MaxRepeatCount < 0 ||
		options.Limits.MaxCharClassRanges < 0 ||
		options.Limits.MaxGuardNodes < 0 ||
		options.Limits.MaxLiteralBytes < 0 ||
		options.Limits.MaxNFAStates < 0 ||
		options.Limits.MaxDFAStates < 0 ||
		options.Limits.MaxDFABytes < 0 ||
		options.Limits.MaxShardNFAStates < 0 ||
		options.Limits.MaxShardACBytes < 0 ||
		options.Limits.MaxTotalNFAStates < 0 ||
		options.Limits.MaxTotalACBytes < 0 ||
		options.Limits.MaxTotalBytes < 0 ||
		options.Limits.MaxRuntimeBytes < 0 ||
		options.Limits.MaxOutputMatches < 0 {
		return nil, fmt.Errorf("%w: compile limits cannot be negative", ErrInvalidProgram)
	}
	if options.Limits.MaxBufferedBytes < 0 {
		return nil, fmt.Errorf("%w: MaxBufferedBytes cannot be negative", ErrInvalidProgram)
	}
	if options.Limits.MaxReplayBytes < 0 {
		return nil, fmt.Errorf("%w: MaxReplayBytes cannot be negative", ErrInvalidProgram)
	}
	if options.Limits.MaxCaptureBytes < 0 {
		return nil, fmt.Errorf("%w: MaxCaptureBytes cannot be negative", ErrInvalidProgram)
	}
	if options.Limits.MaxCaptureInputBytes < 0 {
		return nil, fmt.Errorf("%w: MaxCaptureInputBytes cannot be negative", ErrInvalidProgram)
	}
	if options.Limits.MaxProofStates < 0 {
		return nil, fmt.Errorf("%w: MaxProofStates cannot be negative", ErrInvalidProgram)
	}
	if options.Limits.MaxGuardClauses < 0 || options.Limits.MaxLiteralsPerClause < 0 {
		return nil, fmt.Errorf("%w: CNF limits cannot be negative", ErrInvalidProgram)
	}
	if options.Limits.MaxActivationWindow < 0 || options.Limits.MaxACBytes < 0 {
		return nil, fmt.Errorf("%w: prefix window and AC budgets cannot be negative", ErrInvalidProgram)
	}
	if options.InputMode == ByteMode {
		for i, rule := range rules {
			if rule.Flags&FlagUTF8 != 0 {
				return nil, &CompileError{
					Index: i,
					ID:    rule.ID,
					Err:   fmt.Errorf("FlagUTF8 is incompatible with ByteMode"),
				}
			}
		}
	}
	seen := make(map[uint32]struct{}, len(rules))
	expressions := make([]Expression, len(rules))
	metadata := make([]planRule, len(rules))
	analyses := make([]RuleAnalysis, len(rules))
	for i, rule := range rules {
		if err := checkCompileContext(ctx); err != nil {
			return nil, err
		}
		if _, exists := seen[rule.ID]; exists {
			return nil, fmt.Errorf("%w: duplicate rule id %d", ErrInvalidProgram, rule.ID)
		}
		if err := validatePlanRuleFlags(rule, i, options); err != nil {
			return nil, err
		}
		seen[rule.ID] = struct{}{}
		flags := planRuleFlags(rule, options)
		expressions[i] = Expression{ID: rule.ID, Pattern: rule.Expr, Flags: flags}
		if options.MatchMode == FindAllOverlapping {
			// The legacy stream runtime normally keeps only the earliest
			// start when no length constraint requires later starts. A
			// zero-valued lower bound enables its all-start path without
			// changing the accepted language or reported offsets.
			expressions[i].Extensions = &ExpressionExtensions{HasMinLength: true}
		}
		metadata[i] = planRule{rule: rule, pattern: i, priority: rule.Priority}
	}
	if planRulesNeedLegacyExecution(rules) {
		// The legacy Database already implements the complete expression flag
		// contract. Keep the plan facade exact by avoiding the ordered/shard
		// fast paths until their per-rule flag semantics are independently
		// proven.
		options.disableExecutionShards = true
		options.disableOrderedExecution = true
	}
	compileOptions, err := compileOptionsForPlan(options)
	if err != nil {
		return nil, err
	}
	db, err := CompileContext(ctx, expressions, compileOptions)
	if err != nil {
		return nil, err
	}
	if err := checkCompileContext(ctx); err != nil {
		return nil, err
	}
	if options.MatchMode == FindAllOverlapping {
		db.reportAllStarts = true
	}
	// Validate compilation/state budgets before constructing explanatory
	// metadata for expanded expressions.
	for i, rule := range rules {
		if err := checkCompileContext(ctx); err != nil {
			return nil, err
		}
		analysis, err :=
			analyzeRuleContextWithCompileOptionsAndLimits(
				ctx, rule, options.InputMode, compileOptions, options.Limits,
			)
		if err != nil {
			return nil, err
		}
		if err := validatePlanAnalysisLimits(rule, analysis, options.Limits); err != nil {
			return nil, err
		}
		analyses[i] = analysis
	}
	if err := checkCompileContext(ctx); err != nil {
		return nil, err
	}
	executionPlan, err := buildExecutionPlanContext(ctx, rules, analyses, options)
	if err != nil {
		return nil, err
	}
	executionPlan.MaxProgramBytes = options.Limits.MaxTotalBytes
	populateExecutionPlanBudget(&executionPlan, rules, analyses, db, nil, nil, nil)
	if err := checkProgramByteBudget(executionPlan); err != nil {
		return nil, err
	}
	executionSources, fallbackRules, err := buildExecutionShardSourcesContext(ctx, rules, executionPlan, options)
	if err != nil {
		return nil, err
	}
	if err := checkCompileContext(ctx); err != nil {
		return nil, err
	}
	if options.Limits.MaxACBytes > 0 && db.ac != nil {
		if acBytes := estimateACBytes(db.ac); acBytes > options.Limits.MaxACBytes {
			return nil, fmt.Errorf("%w: AC memory estimate %d exceeds MaxACBytes=%d",
				ErrInvalidProgram, acBytes, options.Limits.MaxACBytes)
		}
	}
	var dfaConfig *lazyDFAConfig
	var ordered *orderedProgram
	var orderedFallbacks []*orderedProgram
	var orderedFallback *orderedProgram
	if options.MatchMode != FindAllOverlapping && !options.disableOrderedExecution {
		ordered, err = compileOrderedProgram(ctx, rules, options, db)
		if err != nil {
			return nil, err
		}
		if len(executionSources) != 0 && len(fallbackRules) != 0 {
			fallbackGroups := buildExecutionFallbackGroups(fallbackRules, executionPlan)
			for _, fallbackGroup := range fallbackGroups {
				fallbackProgram, compileErr :=
					compileOrderedProgram(ctx, fallbackGroup, options, db)
				if compileErr != nil {
					if errors.Is(compileErr, ErrCompileCanceled) {
						return nil, compileErr
					}
					// The complete ordered program is already available. If
					// any partition cannot be compiled independently,
					// retain exact behavior by disabling execution shards
					// for this Program.
					executionSources = nil
					fallbackRules = nil
					orderedFallbacks = nil
					break
				}
				if fallbackProgram == nil || fallbackProgram.mixed {
					executionSources = nil
					fallbackRules = nil
					orderedFallbacks = nil
					break
				}
				orderedFallbacks = append(orderedFallbacks, fallbackProgram)
			}
			if len(executionSources) != 0 && len(orderedFallbacks) != 0 {
				orderedFallback = orderedFallbacks[0]
			}
		}
	}
	for i := range analyses {
		if err := checkCompileContext(ctx); err != nil {
			return nil, err
		}
		if err := proveAnalysisLiterals(ctx, &analyses[i], i, ordered, db, options.Limits); err != nil {
			return nil, err
		}
	}
	if err := checkCompileContext(ctx); err != nil {
		return nil, err
	}
	if ordered != nil {
		configureOrderedProgram(ordered, rules, analyses, options, db)
		if len(orderedFallbacks) != 0 {
			analysisByID := make(map[uint32]RuleAnalysis, len(analyses))
			for index, rule := range rules {
				analysisByID[rule.ID] = analyses[index]
			}
			fallbackGroups := buildExecutionFallbackGroups(fallbackRules, executionPlan)
			for groupIndex, fallbackProgram := range orderedFallbacks {
				if groupIndex >= len(fallbackGroups) {
					break
				}
				fallbackGroup := fallbackGroups[groupIndex]
				fallbackAnalyses := make([]RuleAnalysis, len(fallbackGroup))
				for ruleIndex, rule := range fallbackGroup {
					fallbackAnalyses[ruleIndex] = analysisByID[rule.ID]
				}
				configureOrderedProgram(fallbackProgram, fallbackGroup,
					fallbackAnalyses, options, db)
			}
		}
	} else {
		for i := range analyses {
			if options.MatchMode == FindAllOverlapping {
				analyses[i].PrefixReason = "overlap mode uses the legacy all-endpoint matcher"
				analyses[i].WindowReason = "overlap mode uses the legacy all-endpoint matcher"
				analyses[i].ClauseReason = "overlap mode uses the legacy all-endpoint matcher"
				analyses[i].GateReason = "overlap mode uses the legacy all-endpoint matcher"
				analyses[i].FirstSetReason = "overlap mode uses the legacy all-endpoint matcher"
			} else {
				analyses[i].PrefixReason = "exact literals use the literal AC matcher"
				analyses[i].WindowReason = "exact literals use the literal AC matcher"
				analyses[i].ClauseReason = "exact literals use the literal AC matcher"
				analyses[i].GateReason = "exact literals use the literal AC matcher"
				analyses[i].FirstSetReason = "exact literals use the literal AC matcher"
			}
		}
	}
	populateExecutionPlanBudget(&executionPlan, rules, analyses, db, executionSources, ordered,
		orderedFallbacks)
	if err := checkProgramByteBudget(executionPlan); err != nil {
		return nil, err
	}
	// Ordered programs use first-source relations in their own cache.
	// Legacy all-endpoint groups retain the minimum-start cache.
	if ordered == nil && options.MatchMode != FindAllOverlapping &&
		options.EnableDFA && !options.disableOrderedExecution &&
		lazyDFAEligible(db) {
		dfaConfig = &lazyDFAConfig{
			maxStates: options.Limits.MaxDFAStates,
			maxBytes:  options.Limits.MaxDFABytes,
		}
	}
	priority := make(map[uint32]int, len(metadata))
	for _, item := range metadata {
		priority[item.rule.ID] = item.priority
	}
	allFinite := true
	var maxMatchLen uint64
	for _, analysis := range analyses {
		if err := checkCompileContext(ctx); err != nil {
			return nil, err
		}
		if analysis.MaxLen == MaxInf {
			allFinite = false
			break
		}
		if analysis.MaxLen > maxMatchLen {
			maxMatchLen = analysis.MaxLen
		}
	}
	if err := checkCompileContext(ctx); err != nil {
		return nil, err
	}
	return &Program{
		db:               db,
		rules:            metadata,
		options:          options,
		priority:         priority,
		analyses:         analyses,
		executionPlan:    executionPlan,
		allFinite:        allFinite,
		maxMatchLen:      maxMatchLen,
		dfaConfig:        dfaConfig,
		ordered:          ordered,
		orderedFallbacks: orderedFallbacks,
		orderedFallback:  orderedFallback,
		executionSources: executionSources,
	}, nil
}

func configureOrderedProgram(
	program *orderedProgram,
	rules []Rule,
	analyses []RuleAnalysis,
	options Options,
	db *Database,
) {
	if program == nil {
		return
	}
	program.prefix = compilePrefixIndex(analyses, options, db)
	program.gate = compileRuleGate(analyses, options, db, program.prefix)
	program.first = compileFirstSetIndex(analyses, options, db, program)
	program.rootPrefix = compileOrderedRootPrefixIndex(analyses, options, db, program)
	if program.rootPrefix == nil {
		program.candidates = compileOrderedCandidateIndex(program, options, db)
	}
	shareOrderedLiteralPrefixes(program, rules, options)
	if options.MatchMode == FindAllNonOverlapping {
		program.emptyAccept = unconditionalAccept(program.states)
	}
	program.orderPrefixRoots(options, db)
}

func validatePlanAnalysisLimits(rule Rule, analysis RuleAnalysis, limits Limits) error {
	if limits.MaxGuardNodes > 0 && len(analysis.GuardNodes) > limits.MaxGuardNodes {
		return fmt.Errorf("%w: rule %d guard nodes %d exceed MaxGuardNodes=%d",
			ErrInvalidProgram, rule.ID, len(analysis.GuardNodes), limits.MaxGuardNodes)
	}
	if limits.MaxLiteralBytes > 0 {
		var literalBytes int
		for _, literal := range analysis.GuardAtoms {
			if len(literal) > limits.MaxLiteralBytes-literalBytes {
				return fmt.Errorf("%w: rule %d literal bytes exceed MaxLiteralBytes=%d",
					ErrInvalidProgram, rule.ID, limits.MaxLiteralBytes)
			}
			literalBytes += len(literal)
		}
	}
	return nil
}

func estimateACBytes(ac *acAutomaton) int64 {
	if ac == nil {
		return 0
	}
	// Charge retained capacities using conservative 64-bit node/header and
	// native-int sizes, including dense-table padding and slice headers.
	total := budgetBytesFor(int64(cap(ac.nodes)), 1088)
	for _, node := range ac.nodes {
		total = budgetAdd(total, budgetBytesFor(int64(cap(node.Output)), 8))
	}
	return total
}

// NewScanner returns an independent stream scanner.
func (p *Program) NewScanner() *Scanner {
	if p == nil || p.db == nil {
		return nil
	}
	return p.newScannerWithBudget(newRuntimeBudget(p.options.Limits.MaxRuntimeBytes))
}

func (p *Program) newScannerWithBudget(budget *runtimeBudget) *Scanner {
	if p == nil || p.db == nil {
		return nil
	}
	if len(p.executionSources) != 0 {
		execution, err := newExecutionRuntime(p.executionSources)
		if err != nil {
			return nil
		}
		scanner := &Scanner{program: p, execution: execution, budget: budget}
		scanner.executionCollect = scanner.collectExecutionMatch
		scanner.fallbackEmit = scanner.collectOrderedFallbackMatch
		newFallback := newOrderedMachinePerStart
		if p.options.MatchMode == FindAny {
			newFallback = newOrderedMachineWithOrigin
		}
		for _, fallbackProgram := range p.orderedFallbacks {
			fallback := newFallback(fallbackProgram, p.options)
			fallback.budget = budget
			fallback.emitOrigin = scanner.collectOrderedFallbackResult
			scanner.orderedFallbacks = append(scanner.orderedFallbacks, fallback)
		}
		if len(scanner.orderedFallbacks) != 0 {
			scanner.orderedFallback = scanner.orderedFallbacks[0]
		} else if p.orderedFallback != nil {
			fallback := newFallback(p.orderedFallback, p.options)
			fallback.budget = budget
			fallback.emitOrigin = scanner.collectOrderedFallbackResult
			scanner.orderedFallbacks = append(scanner.orderedFallbacks, fallback)
			scanner.orderedFallback = fallback
		}
		scanner.initializeRuntimeBudget()
		return scanner
	}
	if p.ordered != nil {
		ordered := newOrderedMachine(p.ordered, p.options)
		ordered.budget = budget
		scanner := &Scanner{program: p, ordered: ordered, budget: budget}
		scanner.initializeRuntimeBudget()
		return scanner
	}
	stream, err := p.db.OpenStream()
	if err != nil {
		return nil
	}
	scanner := &Scanner{program: p, stream: stream, budget: budget}
	if p.dfaConfig != nil {
		scanner.dfa = newLazyDFA(p.db, *p.dfaConfig)
	}
	scanner.initializeRuntimeBudget()
	return scanner
}

func (s *Scanner) initializeRuntimeBudget() {
	if s == nil || s.budget == nil {
		return
	}
	if err := s.syncRuntimeBudget(); err != nil {
		s.resourceErr = err
	}
}

func (s *Scanner) syncRuntimeBudget() error {
	if s == nil || s.budget == nil {
		return nil
	}
	var values [runtimeBudgetResourceCount]int64
	values[runtimePending] = int64(s.pendingBytes)
	if s.ordered != nil {
		input, workspace, dfa, replay := s.ordered.runtimeUsage()
		values[runtimeInput] = input
		values[runtimeWorkspace] = workspace
		values[runtimeDFA] = dfa
		values[runtimeReplay] = replay
	} else if len(s.orderedFallbacks) != 0 {
		for _, fallback := range s.orderedFallbacks {
			input, workspace, dfa, replay := fallback.runtimeUsage()
			values[runtimeInput] = budgetAdd(values[runtimeInput], input)
			values[runtimeWorkspace] = budgetAdd(values[runtimeWorkspace], workspace)
			values[runtimeDFA] = budgetAdd(values[runtimeDFA], dfa)
			values[runtimeReplay] = budgetAdd(values[runtimeReplay], replay)
		}
	} else if s.orderedFallback != nil {
		input, workspace, dfa, replay := s.orderedFallback.runtimeUsage()
		values[runtimeInput] = input
		values[runtimeWorkspace] = workspace
		values[runtimeDFA] = dfa
		values[runtimeReplay] = replay
	} else if s.stream != nil && s.stream.rt != nil {
		values[runtimeWorkspace] = s.stream.rt.runtimeBytes()
		if s.dfa != nil {
			values[runtimeDFA] = s.dfa.bytes
		}
	} else if s.dfa != nil {
		values[runtimeDFA] = s.dfa.bytes
	}
	if s.execution != nil {
		values[runtimeExecution] = s.execution.runtimeBytes()
	}
	return s.budget.updateScanner(values)
}

func (s *Scanner) replacePendingBudget(bytes int64) error {
	if s == nil || s.budget == nil {
		return nil
	}
	return s.budget.replace(runtimePending, bytes)
}

func (s *Scanner) replaceCaptureBudget(bytes int64) error {
	if s == nil || s.budget == nil {
		return nil
	}
	return s.budget.replace(runtimeCapture, bytes)
}

func (s *Scanner) enforceRuntimeBudget() error {
	if s == nil {
		return nil
	}
	if err := s.syncRuntimeBudget(); err != nil {
		s.resourceErr = err
		return err
	}
	return nil
}

func (s *Scanner) collectExecutionMatch(match Match) error {
	return s.collectExecutionMatchOrigin(match, uint64(match.From))
}

func (s *Scanner) collectExecutionMatchOrigin(match Match, origin uint64) error {
	if s.program.options.MatchMode == FindAny && s.executionAnyFound {
		return nil
	}
	if match.To > uint64(^uint64(0)>>1) || match.From > uint64(^uint64(0)>>1) {
		return fmt.Errorf("acregexp: match offset exceeds int64")
	}
	planMatch := Match{
		RuleID: match.ID,
		Start:  int64(match.From),
		End:    int64(match.To),
	}
	var err error
	if s.program.options.MatchMode == FindAllOverlapping {
		err = s.appendOverlappingPending(planMatch, origin)
	} else {
		err = s.appendExecutionPending(planMatch, origin)
	}
	if err != nil {
		s.resourceErr = err
		return err
	}
	return nil
}

func (s *Scanner) collectOrderedFallbackMatch(match Match) bool {
	return s.collectOrderedFallbackResult(match, uint64(match.Start))
}

func (s *Scanner) collectOrderedFallbackResult(match Match, origin uint64) bool {
	if s.fallbackErr != nil {
		return false
	}
	if match.Start < 0 || match.End < 0 {
		s.fallbackErr = fmt.Errorf("acregexp: ordered fallback produced a negative match offset")
		return false
	}
	s.fallbackErr = s.collectExecutionMatchOrigin(Match{
		ID:   match.RuleID,
		From: uint64(match.Start),
		To:   uint64(match.End),
	}, origin)
	return s.fallbackErr == nil
}

// ScanBytes scans one input chunk. Set final to true for the last chunk.
// The ordered engine emits once no higher-priority thread can win; it can
// retain lookahead for non-overlap replay, bounded by MaxBufferedBytes.
// Proven failed continuations are memoized within MaxReplayBytes.
// The legacy/AC path uses a finite-width selection watermark or finalization.
// Overlap mode defers endpoint callbacks until finalization and bounds the
// retained endpoint storage by MaxBufferedBytes.
func (s *Scanner) scanBytes(data []byte, final bool, emit func(Match) bool) error {
	if s == nil || s.program == nil ||
		(s.stream == nil && s.ordered == nil && len(s.orderedFallbacks) == 0 &&
			s.orderedFallback == nil && s.execution == nil) {
		return ErrInvalidScanner
	}
	if s.scanErr != nil {
		return s.scanErr
	}
	if s.terminated {
		return ErrScanTerminated
	}
	if s.resourceErr != nil {
		return s.resourceErr
	}
	if s.closed {
		return ErrClosedStream
	}
	if s.inputBytes > uint64(1<<63-1)-uint64(len(data)) {
		return fmt.Errorf("acregexp: input offset exceeds int64")
	}
	if s.execution != nil {
		if err := s.execution.scan(data, final, s.executionCollect); err != nil {
			if errors.Is(err, ErrResourceLimit) {
				s.resourceErr = err
			}
			return err
		}
		for _, fallback := range s.orderedFallbacks {
			s.fallbackErr = nil
			if err := fallback.feed(data, final, s.program.options.MatchMode, s.fallbackEmit); err != nil {
				if s.fallbackErr != nil {
					return s.fallbackErr
				}
				if s.resourceErr != nil {
					return s.resourceErr
				}
				if errors.Is(err, ErrScanTerminated) && s.terminated {
					return err
				}
				if errors.Is(err, ErrResourceLimit) {
					s.resourceErr = err
				}
				return err
			}
			if s.fallbackErr != nil {
				return s.fallbackErr
			}
		}
		if len(s.orderedFallbacks) == 0 && s.orderedFallback != nil {
			s.fallbackErr = nil
			if err := s.orderedFallback.feed(data, final, s.program.options.MatchMode, s.fallbackEmit); err != nil {
				if s.fallbackErr != nil {
					return s.fallbackErr
				}
				if s.resourceErr != nil {
					return s.resourceErr
				}
				if errors.Is(err, ErrScanTerminated) && s.terminated {
					return err
				}
				if errors.Is(err, ErrResourceLimit) {
					s.resourceErr = err
				}
				return err
			}
			if s.fallbackErr != nil {
				return s.fallbackErr
			}
		}
		s.inputBytes += uint64(len(data))
		if err := s.enforceRuntimeBudget(); err != nil {
			return err
		}
		s.closed = final
		if !final {
			if s.program.options.MatchMode != FindAllOverlapping {
				return s.emitExecutionReady(emit)
			}
			return nil
		}
		if s.program.options.MatchMode == FindAllOverlapping {
			return s.emitOverlapping(emit)
		}
		return s.emitExecutionSelected(emit)
	}
	if s.ordered != nil {
		orderedEmit := s.wrapOrderedEmit(emit)
		if err := s.ordered.feed(data, final, s.program.options.MatchMode, orderedEmit); err != nil {
			if s.resourceErr != nil {
				return s.resourceErr
			}
			if errors.Is(err, ErrScanTerminated) {
				s.terminated = true
			} else if errors.Is(err, ErrResourceLimit) {
				s.resourceErr = err
			}
			return err
		}
		s.inputBytes += uint64(len(data))
		if err := s.enforceRuntimeBudget(); err != nil {
			return err
		}
		s.closed = final
		return nil
	}
	collect := func(match Match) error {
		if match.To > uint64(^uint64(0)>>1) || match.From > uint64(^uint64(0)>>1) {
			return fmt.Errorf("acregexp: match offset exceeds int64")
		}
		planMatch := Match{
			RuleID: match.ID,
			Start:  int64(match.From),
			End:    int64(match.To),
		}
		if s.program.options.MatchMode == FindAllOverlapping {
			if err := s.appendOverlappingPending(planMatch, uint64(planMatch.Start)); err != nil {
				s.resourceErr = err
				return err
			}
			return nil
		}
		s.pending = append(s.pending, planMatch)
		s.pendingOrigins = append(s.pendingOrigins, uint64(planMatch.Start))
		return nil
	}
	if s.dfa != nil && !s.dfa.frozen {
		consumed, err := s.dfa.scan(data, collect)
		if err != nil {
			if errors.Is(err, ErrResourceLimit) {
				s.resourceErr = err
			}
			return err
		}
		if s.dfa.frozen {
			s.dfa.transfer(s.stream)
			if err := s.stream.Scan(data[consumed:], collect); err != nil {
				if errors.Is(err, ErrResourceLimit) {
					s.resourceErr = err
				}
				return err
			}
		}
	} else if err := s.stream.Scan(data, collect); err != nil {
		if errors.Is(err, ErrResourceLimit) {
			s.resourceErr = err
		}
		return err
	}
	s.inputBytes += uint64(len(data))
	if err := s.enforceRuntimeBudget(); err != nil {
		return err
	}
	if !final {
		if s.program.options.MatchMode == FindAllNonOverlapping {
			return s.emitReady(emit)
		}
		// Overlap mode retains pending endpoints until finalization so a
		// chunk boundary cannot split matches with the same end offset.
		return nil
	}
	if s.dfa != nil && !s.dfa.frozen {
		s.dfa.transfer(s.stream)
	}
	if err := s.stream.Close(collect); err != nil {
		s.closed = true
		if errors.Is(err, ErrResourceLimit) {
			s.resourceErr = err
		}
		return err
	}
	s.closed = true
	if s.program.options.MatchMode == FindAllOverlapping {
		return s.emitOverlapping(emit)
	}
	return s.emitSelected(emit)
}

// ScanBytes scans one input chunk. Set final to true for the last chunk.
func (s *Scanner) ScanBytes(data []byte, final bool, emit func(Match) bool) error {
	if s != nil && s.execution != nil &&
		final &&
		s.program.options.MatchMode != FindAllOverlapping &&
		len(data) > scanContextChunkBytes {
		for offset := 0; offset < len(data); {
			end := offset + scanContextChunkBytes
			if end > len(data) {
				end = len(data)
			}
			chunkFinal := final && end == len(data)
			if err := s.scanBytes(data[offset:end], chunkFinal, emit); err != nil {
				return err
			}
			offset = end
		}
		return nil
	}
	return s.scanBytes(data, final, emit)
}

const scanContextChunkBytes = 32 * 1024

func scanContextError(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", ErrScanCanceled, err)
	}
	return nil
}

func (s *Scanner) cancelScan(err error) error {
	if s == nil || err == nil {
		return err
	}
	if s.scanErr == nil {
		s.scanErr = err
	}
	s.terminated = true
	return s.scanErr
}

// ScanBytesContext scans input in bounded internal chunks and checks ctx
// between chunks. Cancellation is sticky until Reset so callers cannot
// unknowingly resume from an input position that was only partially consumed.
func (s *Scanner) ScanBytesContext(ctx context.Context, data []byte, final bool, emit func(Match) bool) error {
	if s == nil || s.program == nil ||
		(s.stream == nil && s.ordered == nil && len(s.orderedFallbacks) == 0 &&
			s.orderedFallback == nil && s.execution == nil) {
		return ErrInvalidScanner
	}
	if s.scanErr != nil {
		return s.scanErr
	}
	if err := scanContextError(ctx); err != nil {
		return s.cancelScan(err)
	}
	if len(data) == 0 {
		return s.scanBytes(nil, final, emit)
	}
	for offset := 0; offset < len(data); {
		if err := scanContextError(ctx); err != nil {
			return s.cancelScan(err)
		}
		end := offset + scanContextChunkBytes
		if end > len(data) {
			end = len(data)
		}
		chunkFinal := final && end == len(data)
		if err := s.scanBytes(data[offset:end], chunkFinal, emit); err != nil {
			return err
		}
		offset = end
	}
	return nil
}

// ScanVectored scans chunks as one logical input and finalizes after the last
// chunk. Empty chunks are accepted and preserve the same state as an
// equivalent sequence of non-final ScanBytes calls.
func (s *Scanner) ScanVectored(chunks [][]byte, emit func(Match) bool) error {
	return s.ScanVectoredContext(context.Background(), chunks, emit)
}

// ScanVectoredContext scans chunks as one logical input with bounded
// cancellation checks between internal input chunks.
func (s *Scanner) ScanVectoredContext(ctx context.Context, chunks [][]byte, emit func(Match) bool) error {
	for _, chunk := range chunks {
		if err := s.ScanBytesContext(ctx, chunk, false, emit); err != nil {
			return err
		}
	}
	return s.ScanBytesContext(ctx, nil, true, emit)
}

// ScanReader scans until EOF and finalizes the scanner. A read's data is
// consumed before its error; non-EOF errors leave the scanner open for resume.
// Invalid Read counts return ErrInvalidScanner without consuming that read.
// After 100 consecutive (0, nil) reads it returns io.ErrNoProgress, also
// without finalizing. It cannot interrupt a Reader blocked inside Read.
func (s *Scanner) ScanReader(reader io.Reader, emit func(Match) bool) error {
	return s.ScanReaderContext(context.Background(), reader, emit)
}

// ScanReaderContext scans until EOF while checking ctx before each Reader
// call and between bounded input chunks. It cannot interrupt a Reader blocked
// inside Read.
func (s *Scanner) ScanReaderContext(ctx context.Context, reader io.Reader, emit func(Match) bool) error {
	if reader == nil {
		return fmt.Errorf("%w: nil reader", ErrInvalidScanner)
	}
	if s == nil || s.program == nil ||
		(s.stream == nil && s.ordered == nil && len(s.orderedFallbacks) == 0 &&
			s.orderedFallback == nil && s.execution == nil) {
		return ErrInvalidScanner
	}
	if s.scanErr != nil {
		return s.scanErr
	}
	if s.terminated {
		return ErrScanTerminated
	}
	if s.resourceErr != nil {
		return s.resourceErr
	}
	if s.closed {
		return ErrClosedStream
	}
	if err := scanContextError(ctx); err != nil {
		return s.cancelScan(err)
	}
	buffer := make([]byte, 32*1024)
	emptyReads := 0
	for {
		if err := scanContextError(ctx); err != nil {
			return s.cancelScan(err)
		}
		n, err := reader.Read(buffer)
		if n < 0 || n > len(buffer) {
			return fmt.Errorf("%w: reader returned invalid Read count %d for buffer of %d", ErrInvalidScanner, n, len(buffer))
		}
		if n > 0 {
			emptyReads = 0
			final := err == io.EOF
			if scanErr := s.ScanBytesContext(ctx, buffer[:n], final, emit); scanErr != nil {
				return scanErr
			}
			if final {
				return nil
			}
		}
		if err != nil {
			if err == io.EOF {
				return s.ScanBytesContext(ctx, nil, true, emit)
			}
			return err
		}
		if n == 0 {
			emptyReads++
			if emptyReads == 100 {
				return io.ErrNoProgress
			}
		}
	}
}

// Reset discards input, matches and optimizer state and makes the scanner reusable.
// Ordered scanners retain their private NFA workspace capacity, including growth
// from previous inputs. Create a new scanner to release that retained capacity.
func (s *Scanner) Reset() {
	if s == nil || s.program == nil || s.program.db == nil {
		return
	}
	if s.execution != nil {
		if err := s.execution.reset(); err != nil {
			s.closed = true
			return
		}
		if len(s.orderedFallbacks) != 0 {
			for _, fallback := range s.orderedFallbacks {
				fallback.reset(s.program.options)
			}
		} else if s.orderedFallback != nil {
			s.orderedFallback.reset(s.program.options)
		}
		s.clearPending()
		s.peakPendingBytes = 0
		s.resourceErr = nil
		s.scanErr = nil
		s.executionAnyFound = false
		s.cursor = 0
		s.executionHaveLast = false
		s.executionLastEnd = 0
		s.inputBytes = 0
		s.emittedMatches = 0
		s.budget.reset()
		_ = s.syncRuntimeBudget()
		s.closed = false
		s.terminated = false
		return
	}
	if s.program.ordered != nil {
		s.ordered.reset(s.program.options)
		s.inputBytes = 0
		s.emittedMatches = 0
		s.closed, s.terminated = false, false
		s.resourceErr = nil
		s.scanErr = nil
		s.budget.reset()
		if err := s.syncRuntimeBudget(); err != nil {
			s.resourceErr = err
		}
		return
	}
	stream, err := s.program.db.OpenStream()
	if err != nil {
		s.stream = nil
		s.closed = true
		return
	}
	s.stream = stream
	s.clearPending()
	s.peakPendingBytes = 0
	s.resourceErr = nil
	s.scanErr = nil
	s.dfa = nil
	if s.program.dfaConfig != nil {
		s.dfa = newLazyDFA(s.program.db, *s.program.dfaConfig)
	}
	s.cursor = 0
	s.executionHaveLast = false
	s.executionLastEnd = 0
	s.inputBytes = 0
	s.emittedMatches = 0
	s.closed = false
	s.terminated = false
	s.budget.reset()
	if err := s.syncRuntimeBudget(); err != nil {
		s.resourceErr = err
	}
}

func (s *Scanner) emitSelected(emit func(Match) bool) error {
	if len(s.pending) == 0 {
		return nil
	}
	matches := append([]Match(nil), s.pending...)
	s.clearPending()
	return s.emitCandidates(matches, emit)
}

const overlapPendingMatchBytes = 64

func (s *Scanner) appendOverlappingPending(match Match, origin uint64) error {
	return s.appendBufferedPending(match, origin, "overlapping")
}

func (s *Scanner) appendExecutionPending(match Match, origin uint64) error {
	return s.appendBufferedPending(match, origin, "execution")
}

func (s *Scanner) appendBufferedPending(match Match, origin uint64, kind string) error {
	limit := s.program.options.Limits.MaxBufferedBytes
	if limit == 0 {
		limit = defaultMaxBufferedBytes
	}
	if s.pendingBytes > limit-overlapPendingMatchBytes {
		return fmt.Errorf("%w: %s match buffer exceeds MaxBufferedBytes=%d",
			ErrResourceLimit, kind, limit)
	}
	maxEntries := limit / overlapPendingMatchBytes
	if maxEntries == 0 {
		return fmt.Errorf("%w: %s match buffer exceeds MaxBufferedBytes=%d",
			ErrResourceLimit, kind, limit)
	}
	nextBytes := s.pendingBytes + overlapPendingMatchBytes
	if err := s.replacePendingBudget(int64(nextBytes)); err != nil {
		return fmt.Errorf("%w: %s pending output exceeds MaxRuntimeBytes",
			ErrResourceLimit, kind)
	}
	if len(s.pending) == cap(s.pending) {
		nextCap := cap(s.pending)
		if nextCap == 0 {
			nextCap = 1
		}
		if nextCap < maxEntries {
			if nextCap > maxEntries/2 {
				nextCap = maxEntries
			} else {
				nextCap *= 2
			}
		}
		if nextCap <= len(s.pending) {
			return fmt.Errorf("%w: %s match buffer exceeds MaxBufferedBytes=%d",
				ErrResourceLimit, kind, limit)
		}
		grown := make([]Match, len(s.pending), nextCap)
		copy(grown, s.pending)
		s.pending = grown
	}
	s.pending = append(s.pending, match)
	s.pendingOrigins = append(s.pendingOrigins, origin)
	s.pendingBytes = nextBytes
	if s.pendingBytes > s.peakPendingBytes {
		s.peakPendingBytes = s.pendingBytes
	}
	return nil
}

func (s *Scanner) clearPending() {
	if s == nil {
		return
	}
	s.pending = s.pending[:0]
	s.pendingOrigins = s.pendingOrigins[:0]
	s.pendingBytes = 0
	_ = s.replacePendingBudget(0)
}

func (s *Scanner) emitExecutionReady(emit func(Match) bool) error {
	if len(s.pending) == 0 {
		return nil
	}
	safeBefore := ^uint64(0)
	if s.execution != nil {
		safeBefore = s.execution.safeBefore(s.inputBytes)
	}
	for _, fallback := range s.orderedFallbacks {
		fallbackBefore := fallback.unresolvedStart()
		if fallbackBefore < safeBefore {
			safeBefore = fallbackBefore
		}
	}
	if len(s.orderedFallbacks) == 0 && s.orderedFallback != nil {
		fallbackBefore := s.orderedFallback.unresolvedStart()
		if fallbackBefore < safeBefore {
			safeBefore = fallbackBefore
		}
	}
	if safeBefore == 0 {
		return nil
	}
	all := s.pending
	origins := s.pendingOrigins
	readyEnd := len(all)
	for index := 0; index < readyEnd; {
		if origins[index] < safeBefore {
			index++
			continue
		}
		readyEnd--
		all[index], all[readyEnd] = all[readyEnd], all[index]
		origins[index], origins[readyEnd] = origins[readyEnd], origins[index]
	}
	ready := all[:readyEnd]
	readyOrigins := origins[:readyEnd]
	s.pending = all[readyEnd:]
	s.pendingOrigins = origins[readyEnd:]
	s.pendingBytes -= len(ready) * overlapPendingMatchBytes
	if s.pendingBytes < 0 {
		s.pendingBytes = 0
	}
	if err := s.replacePendingBudget(int64(s.pendingBytes)); err != nil {
		s.resourceErr = err
		return err
	}
	if len(ready) == 0 {
		return nil
	}
	err := s.emitExecutionCandidates(ready, readyOrigins, emit)
	keepLen := len(s.pending)
	copy(all[:keepLen], s.pending)
	s.pending = all[:keepLen]
	copy(origins[:keepLen], s.pendingOrigins)
	s.pendingOrigins = origins[:keepLen]
	if err == nil && s.program.options.MatchMode == FindAny {
		s.executionAnyFound = true
		s.clearPending()
	}
	return err
}

func (s *Scanner) emitExecutionSelected(emit func(Match) bool) error {
	if s.program.options.MatchMode == FindAny && s.executionAnyFound {
		s.clearPending()
		return nil
	}
	hadPending := len(s.pending) != 0
	err := s.emitExecutionCandidates(s.pending, s.pendingOrigins, emit)
	s.clearPending()
	if err == nil && hadPending && s.program.options.MatchMode == FindAny {
		s.executionAnyFound = true
	}
	return err
}

func (s *Scanner) emitExecutionCandidates(
	matches []Match,
	origins []uint64,
	emit func(Match) bool,
) error {
	if len(matches) == 0 {
		return nil
	}
	s.sortExecutionPending(matches, origins)
	if s.program.options.MatchMode == FindAny {
		return s.emitMatch(emit, matches[0])
	}
	matches, origins = deduplicateExecutionPending(matches, origins)
	for _, match := range matches {
		if match.Start < s.cursor {
			continue
		}
		if match.Start == match.End &&
			s.executionHaveLast &&
			s.executionLastEnd == match.End {
			if match.Start == int64(^uint64(0)>>1) {
				return fmt.Errorf("acregexp: empty match offset exceeds int64")
			}
			s.cursor = match.Start + 1
			if s.captureCursor != nil {
				*s.captureCursor = uint64(s.cursor)
			}
			continue
		}
		if err := s.emitMatch(emit, match); err != nil {
			return err
		}
		s.executionHaveLast = true
		s.executionLastEnd = match.End
		if match.End > match.Start {
			s.cursor = match.End
		} else {
			if match.Start == int64(^uint64(0)>>1) {
				return fmt.Errorf("acregexp: empty match offset exceeds int64")
			}
			s.cursor = match.Start + 1
		}
	}
	return nil
}

func deduplicateExecutionPending(
	matches []Match,
	origins []uint64,
) ([]Match, []uint64) {
	if len(matches) < 2 {
		return matches, origins
	}
	write := 1
	for read := 1; read < len(matches); read++ {
		previous := matches[write-1]
		current := matches[read]
		if previous.RuleID == current.RuleID &&
			previous.Start == current.Start &&
			previous.End == current.End {
			continue
		}
		matches[write] = current
		origins[write] = origins[read]
		write++
	}
	return matches[:write], origins[:write]
}

func (s *Scanner) sortExecutionPending(matches []Match, origins []uint64) {
	originFirst := s.program.options.MatchMode == FindAny
	for root := len(matches)/2 - 1; root >= 0; root-- {
		siftExecutionPendingHeap(matches, origins, root, len(matches),
			s.program.priority, originFirst)
	}
	for end := len(matches) - 1; end > 0; end-- {
		matches[0], matches[end] = matches[end], matches[0]
		origins[0], origins[end] = origins[end], origins[0]
		siftExecutionPendingHeap(matches, origins, 0, end,
			s.program.priority, originFirst)
	}
}

func siftExecutionPendingHeap(
	matches []Match,
	origins []uint64,
	root, size int,
	priority map[uint32]int,
	originFirst bool,
) {
	for {
		child := root*2 + 1
		if child >= size {
			return
		}
		if child+1 < size &&
			executionPendingLess(origins[child], matches[child],
				origins[child+1], matches[child+1], priority, originFirst) {
			child++
		}
		if !executionPendingLess(origins[root], matches[root],
			origins[child], matches[child], priority, originFirst) {
			return
		}
		matches[root], matches[child] = matches[child], matches[root]
		origins[root], origins[child] = origins[child], origins[root]
		root = child
	}
}

func executionPendingLess(
	leftOrigin uint64,
	left Match,
	rightOrigin uint64,
	right Match,
	priority map[uint32]int,
	originFirst bool,
) bool {
	if originFirst && leftOrigin != rightOrigin {
		return leftOrigin < rightOrigin
	}
	if !originFirst && left.Start != right.Start {
		leftReset := leftOrigin != uint64(left.Start)
		rightReset := rightOrigin != uint64(right.Start)
		if left.Start != left.End && right.Start != right.End &&
			(leftReset || rightReset) {
			return leftOrigin < rightOrigin
		}
		return left.Start < right.Start
	}
	if !originFirst &&
		left.RuleID == right.RuleID &&
		left.Start == right.Start &&
		left.End == right.End &&
		leftOrigin != rightOrigin {
		return leftOrigin < rightOrigin
	}
	if !originFirst && leftOrigin != rightOrigin &&
		leftOrigin != uint64(left.Start) &&
		rightOrigin != uint64(right.Start) {
		return leftOrigin < rightOrigin
	}
	lp := priority[left.RuleID]
	rp := priority[right.RuleID]
	if lp != rp {
		return lp < rp
	}
	if left.RuleID != right.RuleID {
		return left.RuleID < right.RuleID
	}
	if left.End != right.End {
		return left.End > right.End
	}
	return false
}

func (s *Scanner) emitOverlapping(emit func(Match) bool) error {
	if len(s.pending) == 0 {
		return nil
	}
	matches := s.pending
	s.sortPlanMatches(matches, true)
	matches = deduplicatePlanMatches(matches)
	s.clearPending()
	for _, match := range matches {
		if err := s.emitMatch(emit, match); err != nil {
			return err
		}
	}
	return nil
}

func (s *Scanner) emitReady(emit func(Match) bool) error {
	processed := s.stream.rt.pos
	if s.dfa != nil && !s.dfa.frozen {
		processed = s.dfa.position
	}
	if !s.program.allFinite || len(s.pending) == 0 || processed <= s.program.maxMatchLen {
		return nil
	}
	safeBefore := processed - s.program.maxMatchLen
	var ready []Match
	keep := s.pending[:0]
	for _, match := range s.pending {
		if uint64(match.Start) < safeBefore {
			ready = append(ready, match)
		} else {
			keep = append(keep, match)
		}
	}
	s.pending = keep
	s.pendingOrigins = s.pendingOrigins[:len(keep)]
	if err := s.replacePendingBudget(int64(s.pendingBytes)); err != nil {
		s.resourceErr = err
		return err
	}
	if len(ready) == 0 {
		return nil
	}
	return s.emitCandidates(ready, emit)
}

func (s *Scanner) emitCandidates(matches []Match, emit func(Match) bool) error {
	s.sortPlanMatches(matches, false)
	matches = deduplicatePlanMatches(matches)
	if len(matches) == 0 {
		return nil
	}
	if s.program.options.MatchMode == FindAny {
		return s.emitMatch(emit, matches[0])
	}
	for _, match := range matches {
		if match.Start < s.cursor {
			continue
		}
		if s.execution != nil &&
			s.program.options.MatchMode == FindAllNonOverlapping &&
			match.Start == match.End &&
			s.executionHaveLast &&
			s.executionLastEnd == match.End {
			if match.Start == int64(^uint64(0)>>1) {
				return fmt.Errorf("acregexp: empty match offset exceeds int64")
			}
			s.cursor = match.Start + 1
			continue
		}
		if err := s.emitMatch(emit, match); err != nil {
			return err
		}
		if s.execution != nil &&
			s.program.options.MatchMode == FindAllNonOverlapping {
			s.executionHaveLast = true
			s.executionLastEnd = match.End
		}
		if match.End > match.Start {
			s.cursor = match.End
		} else {
			if match.Start == int64(^uint64(0)>>1) {
				return fmt.Errorf("acregexp: empty match offset exceeds int64")
			}
			s.cursor = match.Start + 1
		}
	}
	return nil
}

func (s *Scanner) sortPlanMatches(matches []Match, overlapping bool) {
	for root := len(matches)/2 - 1; root >= 0; root-- {
		siftPlanMatchHeap(matches, root, len(matches), s.program.priority, overlapping)
	}
	for end := len(matches) - 1; end > 0; end-- {
		matches[0], matches[end] = matches[end], matches[0]
		siftPlanMatchHeap(matches, 0, end, s.program.priority, overlapping)
	}
}

func siftPlanMatchHeap(matches []Match, root, size int, priority map[uint32]int, overlapping bool) {
	for {
		child := root*2 + 1
		if child >= size {
			return
		}
		if child+1 < size && planMatchLess(matches[child], matches[child+1], priority, overlapping) {
			child++
		}
		if !planMatchLess(matches[root], matches[child], priority, overlapping) {
			return
		}
		matches[root], matches[child] = matches[child], matches[root]
		root = child
	}
}

func planMatchLess(left, right Match, priority map[uint32]int, overlapping bool) bool {
	if overlapping {
		if left.End != right.End {
			return left.End < right.End
		}
		if left.Start != right.Start {
			return left.Start < right.Start
		}
	} else if left.Start != right.Start {
		return left.Start < right.Start
	}
	if !overlapping && left.Start != right.Start {
		return left.Start < right.Start
	}
	lp := priority[left.RuleID]
	rp := priority[right.RuleID]
	if lp != rp {
		return lp < rp
	}
	if left.RuleID != right.RuleID {
		return left.RuleID < right.RuleID
	}
	if !overlapping && left.End != right.End {
		return left.End > right.End
	}
	return false
}

func (s *Scanner) outputLimitError() error {
	if s == nil || s.outputBudgetOff || s.program == nil {
		return nil
	}
	limit := s.program.options.Limits.MaxOutputMatches
	if limit <= 0 || s.emittedMatches < uint64(limit) {
		return nil
	}
	err := fmt.Errorf("%w: output callback count exceeds MaxOutputMatches=%d",
		ErrResourceLimit, limit)
	s.resourceErr = err
	return err
}

func (s *Scanner) emitMatch(emit func(Match) bool, match Match) error {
	if emit == nil {
		return nil
	}
	if err := s.outputLimitError(); err != nil {
		return err
	}
	s.emittedMatches++
	if emit(match) {
		return nil
	}
	s.terminated = true
	return ErrScanTerminated
}

func (s *Scanner) wrapOrderedEmit(emit func(Match) bool) func(Match) bool {
	if emit == nil {
		return nil
	}
	return func(match Match) bool {
		if err := s.outputLimitError(); err != nil {
			return false
		}
		s.emittedMatches++
		if emit(match) {
			return true
		}
		s.terminated = true
		return false
	}
}

func deduplicatePlanMatches(matches []Match) []Match {
	if len(matches) < 2 {
		return matches
	}
	out := matches[:0]
	for _, match := range matches {
		if len(out) != 0 {
			last := out[len(out)-1]
			if last.RuleID == match.RuleID &&
				last.Start == match.Start && last.End == match.End {
				continue
			}
		}
		out = append(out, match)
	}
	return out
}
