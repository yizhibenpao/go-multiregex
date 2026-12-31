package acregexp

import (
	"context"
	"errors"
	"fmt"
	"regexp/syntax"
)

// executionShardSource is immutable Program-owned metadata. The Database is
// shared by scanners; each Scanner opens its own mutable Stream.
type executionShardSource struct {
	groupID     uint32
	shardID     uint32
	maxMatchLen uint64
	db          *Database
}

type executionShardRuntime struct {
	source  executionShardSource
	stream  *Stream
	handler MatchHandler
	indexed bool
	literal bool
}

type executionCandidateIndex struct {
	byByte  [256][]int
	unknown []int
}

// executionRuntime runs independent exact shards and forwards raw endpoint
// matches to the owning plan-level scanner. Complex ordered rules are kept out
// of this endpoint path; the caller runs their per-start ordered fallback
// separately before applying the final global selection policy.
type executionRuntime struct {
	shards          []executionShardRuntime
	index           executionCandidateIndex
	candidateStamps []uint32
	candidateEpoch  uint32
	candidateWork   []int
	candidates      uint64
	dispatches      uint64
	skips           uint64
	emit            func(Match) error
}

func buildExecutionShardSources(
	rules []Rule,
	plan ExecutionPlan,
	options Options,
) ([]executionShardSource, []Rule, error) {
	return buildExecutionShardSourcesContext(context.Background(), rules, plan, options)
}

func buildExecutionShardSourcesContext(
	ctx context.Context,
	rules []Rule,
	plan ExecutionPlan,
	options Options,
) ([]executionShardSource, []Rule, error) {
	ctx = normalizeCompileContext(ctx)
	if err := checkCompileContext(ctx); err != nil {
		return nil, nil, err
	}
	if options.disableExecutionShards {
		return nil, nil, nil
	}
	byID := make(map[uint32]Rule, len(rules))
	complexityByID := make(map[uint32]RuleComplexity, len(plan.Rules))
	for _, complexity := range plan.Rules {
		complexityByID[complexity.RuleID] = complexity
	}
	for _, rule := range rules {
		byID[rule.ID] = rule
	}
	shardSafe := make(map[uint32]bool, len(rules))
	var fallbackRules []Rule
	hasByteRules := false
	hasUTF8Rules := false
	for _, rule := range rules {
		complexity, ok := complexityByID[rule.ID]
		if !ok {
			return nil, nil, fmt.Errorf("%w: execution plan missing rule %d",
				ErrInvalidProgram, rule.ID)
		}
		_, utf8Mode, _, ok, prepareErr := prepareExecutionRuleContext(ctx, rule, options)
		if prepareErr != nil {
			return nil, nil, prepareErr
		}
		if !ok {
			return nil, nil, nil
		}
		if utf8Mode {
			hasUTF8Rules = true
		} else {
			hasByteRules = true
		}
		safe := options.MatchMode == FindAllOverlapping
		if !safe {
			var safeErr error
			safe, safeErr = executionRuleIsEndpointShardSafeContext(ctx, rule, complexity, options)
			if safeErr != nil {
				return nil, nil, safeErr
			}
		}
		shardSafe[rule.ID] = safe
		if options.MatchMode != FindAllOverlapping && !safe {
			if !executionRuleIsPerStartFallbackSafe(complexity, options.MatchMode) {
				return nil, nil, nil
			}
			fallbackRules = append(fallbackRules, rule)
		}
	}
	if hasByteRules && hasUTF8Rules &&
		options.MatchMode != FindAllOverlapping && len(fallbackRules) != 0 {
		return nil, nil, nil
	}
	if options.MatchMode != FindAllOverlapping {
		if len(fallbackRules) == len(rules) {
			return nil, nil, nil
		}
		if len(fallbackRules) == 0 && plan.ShardCount <= 1 {
			return nil, nil, nil
		}
	} else if plan.ShardCount <= 1 {
		return nil, nil, nil
	}
	sources := make([]executionShardSource, 0, plan.ShardCount)
	for _, group := range plan.Groups {
		for _, shard := range group.Shards {
			if err := checkCompileContext(ctx); err != nil {
				return nil, nil, err
			}
			expressions := make([]Expression, 0, len(shard.RuleIDs))
			var shardMaxMatchLen uint64
			for _, ruleID := range shard.RuleIDs {
				if err := checkCompileContext(ctx); err != nil {
					return nil, nil, err
				}
				if !shardSafe[ruleID] {
					continue
				}
				complexity := complexityByID[ruleID]
				if complexity.MaxLen == MaxInf {
					shardMaxMatchLen = MaxInf
				} else if shardMaxMatchLen != MaxInf && complexity.MaxLen > shardMaxMatchLen {
					shardMaxMatchLen = complexity.MaxLen
				}
				rule, ok := byID[ruleID]
				if !ok {
					return nil, nil, fmt.Errorf("%w: execution shard references rule %d",
						ErrInvalidProgram, ruleID)
				}
				expressions = append(expressions, Expression{
					ID:         rule.ID,
					Pattern:    rule.Expr,
					Flags:      planRuleFlags(rule, options),
					Extensions: &ExpressionExtensions{HasMinLength: true},
				})
			}
			if len(expressions) == 0 {
				continue
			}
			db, err := CompileContext(ctx, expressions, CompileOptions{
				Mode:      ModeStream,
				MaxStates: options.Limits.MaxNFAStates,
			})
			if err != nil {
				if errors.Is(err, ErrCompileCanceled) {
					return nil, nil, err
				}
				return nil, nil, fmt.Errorf("%w: compile execution shard group=%d shard=%d: %v",
					ErrInvalidProgram, group.ID, shard.ID, err)
			}
			db.reportAllStarts = true
			sources = append(sources, executionShardSource{
				groupID:     group.ID,
				shardID:     shard.ID,
				maxMatchLen: shardMaxMatchLen,
				db:          db,
			})
		}
	}
	if len(sources) == 0 || (len(fallbackRules) == 0 && len(sources) <= 1) {
		return nil, nil, nil
	}
	return sources, fallbackRules, nil
}

// buildExecutionFallbackGroups mirrors the deterministic shard packing used
// by the execution plan. Endpoint-safe rules remain in execution shards;
// complex rules in each planned shard get an independent ordered machine.
// The caller still performs the final global selection, so splitting a
// fallback group cannot change priority or non-overlap semantics.
func buildExecutionFallbackGroups(
	fallbackRules []Rule,
	plan ExecutionPlan,
) [][]Rule {
	if len(fallbackRules) == 0 {
		return nil
	}
	byID := make(map[uint32]Rule, len(fallbackRules))
	for _, rule := range fallbackRules {
		byID[rule.ID] = rule
	}
	used := make(map[uint32]struct{}, len(fallbackRules))
	groups := make([][]Rule, 0, plan.ShardCount)
	for _, group := range plan.Groups {
		for _, shard := range group.Shards {
			ids := make(map[uint32]struct{}, len(shard.RuleIDs))
			for _, ruleID := range shard.RuleIDs {
				if _, ok := byID[ruleID]; ok {
					ids[ruleID] = struct{}{}
				}
			}
			if len(ids) == 0 {
				continue
			}
			groupRules := make([]Rule, 0, len(ids))
			for _, rule := range fallbackRules {
				if _, ok := ids[rule.ID]; !ok {
					continue
				}
				if _, ok := used[rule.ID]; ok {
					continue
				}
				groupRules = append(groupRules, rule)
				used[rule.ID] = struct{}{}
			}
			if len(groupRules) != 0 {
				groups = append(groups, groupRules)
			}
		}
	}
	if len(used) != len(fallbackRules) {
		remaining := make([]Rule, 0, len(fallbackRules)-len(used))
		for _, rule := range fallbackRules {
			if _, ok := used[rule.ID]; !ok {
				remaining = append(remaining, rule)
			}
		}
		if len(remaining) != 0 {
			groups = append(groups, remaining)
		}
	}
	return groups
}

func executionRuleIsDeterministicEndpointOnly(rule RuleComplexity) bool {
	return rule.Group != ApproximateGroup && rule.Group != SupersetGroup &&
		!rule.HasMatchStartReset && !rule.HasApproximate &&
		!rule.HasCombination && !rule.Nullable &&
		rule.MinLen != 0 && rule.MaxLen != MaxInf &&
		rule.MinLen == rule.MaxLen
}

func executionRuleIsGreedyLinearEndpointOnly(
	rule Rule,
	complexity RuleComplexity,
	options Options,
) bool {
	ok, _ := executionRuleIsGreedyLinearEndpointOnlyContext(
		context.Background(), rule, complexity, options,
	)
	return ok
}

func executionRuleIsGreedyLinearEndpointOnlyContext(
	ctx context.Context,
	rule Rule,
	complexity RuleComplexity,
	options Options,
) (bool, error) {
	rx, _, special, ok, err := prepareExecutionRuleContext(ctx, rule, options)
	if err != nil {
		return false, err
	}
	if !ok || regexpHasNonGreedy(rx) {
		return false, nil
	}
	if err := checkCompileContext(ctx); err != nil {
		return false, err
	}
	return complexity.Group != ApproximateGroup &&
		complexity.Group != SupersetGroup &&
		!complexity.HasAssertions && !complexity.HasCaptures &&
		!complexity.HasMatchStartReset && !complexity.HasApproximate &&
		!complexity.HasCombination && !complexity.Nullable &&
		complexity.MinLen != 0 && complexity.MaxLen != MaxInf &&
		complexity.MinLen != complexity.MaxLen &&
		complexity.MaxAlternateWidth == 0 &&
		!regexpContainsRune(rx, special.resetStart), nil
}

func executionRuleIsEndpointShardSafe(
	rule Rule,
	complexity RuleComplexity,
	options Options,
) bool {
	safe, _ := executionRuleIsEndpointShardSafeContext(
		context.Background(), rule, complexity, options,
	)
	return safe
}

func executionRuleIsEndpointShardSafeContext(
	ctx context.Context,
	rule Rule,
	complexity RuleComplexity,
	options Options,
) (bool, error) {
	if executionRuleIsDeterministicEndpointOnly(complexity) {
		return true, nil
	}
	return executionRuleIsGreedyLinearEndpointOnlyContext(ctx, rule, complexity, options)
}

func executionRuleIsPerStartFallbackSafe(complexity RuleComplexity, mode MatchMode) bool {
	return complexity.Group != ApproximateGroup &&
		complexity.Group != SupersetGroup &&
		!complexity.HasApproximate &&
		!complexity.HasCombination &&
		(mode == FindAny || !complexity.HasMatchStartReset)
}

func prepareExecutionRule(
	rule Rule,
	options Options,
) (*syntax.Regexp, bool, specialTokens, bool) {
	rx, utf8Mode, special, ok, _ :=
		prepareExecutionRuleContext(context.Background(), rule, options)
	return rx, utf8Mode, special, ok
}

func prepareExecutionRuleContext(
	ctx context.Context,
	rule Rule,
	options Options,
) (*syntax.Regexp, bool, specialTokens, bool, error) {
	rx, flags, special, err :=
		preparePlanRuleContext(ctx, rule, options)
	if err != nil {
		return nil, flags&FlagUTF8 != 0, special, false, err
	}
	return rx, flags&FlagUTF8 != 0, special, true, nil
}

func newExecutionRuntime(sources []executionShardSource) (*executionRuntime, error) {
	if len(sources) == 0 {
		return nil, nil
	}
	runtime := &executionRuntime{
		shards:          make([]executionShardRuntime, len(sources)),
		candidateStamps: make([]uint32, len(sources)),
		candidateWork:   make([]int, 0, len(sources)),
	}
	for i, source := range sources {
		stream, err := source.db.OpenStream()
		if err != nil {
			return nil, err
		}
		runtime.shards[i] = executionShardRuntime{
			source: source,
			stream: stream,
		}
		candidates, indexed, literal := executionShardCandidateBytes(source.db)
		runtime.shards[i].indexed = indexed
		runtime.shards[i].literal = literal
		if indexed {
			for candidate, possible := range candidates {
				if !possible {
					continue
				}
				runtime.index.byByte[candidate] =
					append(runtime.index.byByte[candidate], i)
			}
		} else {
			runtime.index.unknown = append(runtime.index.unknown, i)
		}
		index := i
		runtime.shards[i].handler = func(match Match) error {
			return runtime.forward(index, match)
		}
	}
	return runtime, nil
}

func executionShardCandidateBytes(db *Database) ([256]bool, bool, bool) {
	var candidates [256]bool
	if db == nil || db.requiresEndBeforeFinalNL || len(db.combinations) != 0 {
		return candidates, false, false
	}

	indexed := false
	literal := false
	if db.ac != nil {
		literal = len(db.states) == 0 && len(db.byteStarts) == 0 &&
			len(db.starts) == 0
		for _, pattern := range db.patterns {
			if !pattern.Fast || len(pattern.Literal) == 0 {
				if literal {
					return [256]bool{}, false, false
				}
				continue
			}
			first := pattern.Literal[0]
			if pattern.Flags&FlagCaseless != 0 {
				// AC stores caseless literals after foldByte. Build a
				// conservative inverse image for the first byte so the
				// execution scheduler can still skip impossible shards.
				folded := foldByte(first)
				for value := 0; value < 256; value++ {
					if foldByte(byte(value)) == folded {
						candidates[value] = true
					}
				}
			} else {
				candidates[first] = true
			}
			indexed = true
		}
	}
	if db.requiresUTF8 {
		if literal && indexed {
			return candidates, true, true
		}
		if len(db.starts) != 0 {
			if len(db.startFilters) != len(db.starts) {
				return [256]bool{}, false, false
			}
			for _, filter := range db.startFilters {
				if !filter.enabled || filter.nullable {
					return [256]bool{}, false, false
				}
				addUTF8StartBytes(&candidates, filter.ranges)
			}
			indexed = true
		}
		if len(db.byteStarts) != 0 {
			if startCandidates, ok := executionByteStartCandidates(db); ok {
				for value, possible := range startCandidates {
					candidates[value] = candidates[value] || possible
				}
			} else {
				if len(db.byteStartFilters) != len(db.byteStarts) {
					return [256]bool{}, false, false
				}
				for _, filter := range db.byteStartFilters {
					if !filter.enabled || filter.nullable {
						return [256]bool{}, false, false
					}
					for value := 0; value < 256; value++ {
						if charInRanges(rune(value), filter.ranges) {
							candidates[value] = true
						}
					}
				}
			}
			indexed = true
		}
		if !indexed {
			return [256]bool{}, false, false
		}
		return candidates, true, false
	}
	if len(db.byteStarts) != 0 {
		if startCandidates, ok := executionByteStartCandidates(db); ok {
			for value, possible := range startCandidates {
				candidates[value] = candidates[value] || possible
			}
			indexed = true
		} else {
			if len(db.byteStartFilters) != len(db.byteStarts) {
				return [256]bool{}, false, false
			}
			for _, filter := range db.byteStartFilters {
				if !filter.enabled || filter.nullable {
					return [256]bool{}, false, false
				}
				for value := 0; value < 256; value++ {
					if charInRanges(rune(value), filter.ranges) {
						candidates[value] = true
					}
				}
			}
			indexed = true
		}
	}
	if !indexed {
		return [256]bool{}, false, false
	}
	return candidates, true, false
}

func executionByteStartCandidates(db *Database) ([256]bool, bool) {
	var candidates [256]bool
	if db == nil || len(db.byteStarts) == 0 {
		return candidates, false
	}
	seen := make([]bool, len(db.states))
	stack := make([]int, 0, len(db.byteStarts))
	hasChar := false
	for _, start := range db.byteStarts {
		stack = append(stack[:0], start)
		for len(stack) != 0 {
			index := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if index < 0 || index >= len(db.states) || seen[index] {
				continue
			}
			seen[index] = true
			state := &db.states[index]
			switch state.Kind {
			case stateEpsilon, stateAssert:
				stack = append(stack, state.Out1, state.Out2)
			case stateChar:
				if state.Special != 0 {
					return [256]bool{}, false
				}
				hasChar = true
				for value := 0; value < 256; value++ {
					if matchesRune(state, rune(value)) {
						candidates[value] = true
					}
				}
			case stateMatch:
				// A nullable start can match without a first byte, so
				// no byte-only candidate filter is safe.
				return [256]bool{}, false
			}
		}
	}
	if !hasChar {
		return [256]bool{}, false
	}
	return candidates, true
}

func addUTF8StartBytes(candidates *[256]bool, ranges []rune) {
	if candidates == nil {
		return
	}
	for value := 0; value < 256; value++ {
		lo, hi, valid := utf8LeadRange(byte(value))
		if valid && runeRangesIntersect(ranges, lo, hi) {
			candidates[value] = true
		}
	}
}

func runeRangesIntersect(ranges []rune, minimum, maximum rune) bool {
	for index := 0; index+1 < len(ranges); index += 2 {
		if ranges[index] <= maximum && ranges[index+1] >= minimum {
			return true
		}
	}
	return false
}

func executionShardHasLiveState(rt *runtimeState) bool {
	if rt == nil {
		return false
	}
	if rt.acState != 0 || len(rt.raw.states) != 0 ||
		len(rt.pendingUTF8) != 0 {
		return true
	}
	return rt.byteNFA != nil && len(rt.byteNFA.raw.states) != 0
}

func (r *executionRuntime) forward(index int, match Match) error {
	if r == nil || index < 0 || index >= len(r.shards) {
		return ErrInvalidScanner
	}
	r.candidates++
	if r.emit == nil {
		return nil
	}
	return r.emit(match)
}

func (r *executionRuntime) markCandidate(index int) {
	if r.candidateStamps[index] == r.candidateEpoch {
		return
	}
	r.candidateStamps[index] = r.candidateEpoch
	r.candidateWork = append(r.candidateWork, index)
}

func (r *executionRuntime) schedule(data []byte) []int {
	r.candidateEpoch++
	if r.candidateEpoch == 0 {
		for i := range r.candidateStamps {
			r.candidateStamps[i] = 0
		}
		r.candidateEpoch = 1
	}
	r.candidateWork = r.candidateWork[:0]
	for _, index := range r.index.unknown {
		r.markCandidate(index)
	}
	for _, value := range data {
		for _, index := range r.index.byByte[value] {
			r.markCandidate(index)
		}
	}
	for i := range r.shards {
		shard := &r.shards[i]
		if shard.indexed && executionShardHasLiveState(shard.stream.rt) {
			r.markCandidate(i)
		}
	}
	return r.candidateWork
}

func (r *executionRuntime) safeBefore(inputBytes uint64) uint64 {
	if r == nil || len(r.shards) == 0 {
		return ^uint64(0)
	}
	safeBefore := ^uint64(0)
	for i := range r.shards {
		maxLen := r.shards[i].source.maxMatchLen
		if maxLen == MaxInf || inputBytes <= maxLen {
			return 0
		}
		before := inputBytes - maxLen
		if before < safeBefore {
			safeBefore = before
		}
	}
	return safeBefore
}

func (r *executionRuntime) scan(data []byte, final bool, emit func(Match) error) error {
	if r == nil || len(r.shards) == 0 {
		return ErrInvalidScanner
	}
	r.emit = emit
	defer func() { r.emit = nil }()
	active := r.schedule(data)
	activeSet := r.candidateStamps
	for i := range r.shards {
		if len(data) != 0 && activeSet[i] != r.candidateEpoch {
			shard := &r.shards[i]
			if !shard.indexed {
				return ErrInvalidMode
			}
			if err := shard.stream.skipExecutionCandidates(data, shard.literal); err != nil {
				return err
			}
			r.skips++
		}
	}
	for _, i := range active {
		shard := &r.shards[i]
		if len(data) != 0 {
			if err := shard.stream.Scan(data, shard.handler); err != nil {
				return err
			}
			r.dispatches++
		}
	}
	if final {
		for i := range r.shards {
			if err := r.shards[i].stream.Close(r.shards[i].handler); err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *executionRuntime) reset() error {
	if r == nil {
		return ErrInvalidScanner
	}
	for i := range r.shards {
		if err := r.shards[i].stream.Reset(); err != nil {
			return err
		}
	}
	r.candidates = 0
	r.dispatches = 0
	r.skips = 0
	r.candidateEpoch = 0
	r.candidateWork = r.candidateWork[:0]
	for i := range r.candidateStamps {
		r.candidateStamps[i] = 0
	}
	r.emit = nil
	return nil
}
