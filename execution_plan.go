package acregexp

import (
	"context"
	"fmt"
	"regexp/syntax"
	"sort"
)

// ExecutionGroupKind identifies the deterministic exact-execution class
// selected for a plan rule. The classification is an optimization contract;
// it does not weaken the regular-language matcher.
type ExecutionGroupKind uint8

const (
	LiteralGroup ExecutionGroupKind = iota
	CheapDFAGroup
	WindowNFAGroup
	ComplexNFAGroup
	ApproximateGroup
	SupersetGroup
)

func (k ExecutionGroupKind) String() string {
	switch k {
	case LiteralGroup:
		return "LiteralGroup"
	case CheapDFAGroup:
		return "CheapDFAGroup"
	case WindowNFAGroup:
		return "WindowNFAGroup"
	case ComplexNFAGroup:
		return "ComplexNFAGroup"
	case ApproximateGroup:
		return "ApproximateGroup"
	case SupersetGroup:
		return "SupersetGroup"
	default:
		return fmt.Sprintf("ExecutionGroupKind(%d)", k)
	}
}

// RuleComplexity is the immutable compile-time complexity image of one plan
// rule. It is conservative: a larger estimate may select a slower group, but
// must never remove a possible match.
type RuleComplexity struct {
	RuleID   uint32
	Name     string
	Priority int
	Group    ExecutionGroupKind

	InputMode InputMode
	Nullable  bool
	MinLen    uint64
	MaxLen    uint64

	HasAssertions      bool
	HasCaptures        bool
	HasMatchStartReset bool
	HasApproximate     bool
	HasCombination     bool

	NFAStates         int
	EpsilonBranches   int
	RepeatDepth       int
	MaxAlternateWidth int

	RequiredLiteralCount int
	RequiredLiteralBytes int
	FixedPrefixBytes     int
	FixedSuffixBytes     int
	DFAEligible          bool
	WindowEligible       bool
}

// ExecutionShardPlan describes one independently budgeted deterministic
// shard. Overlap-mode Programs can execute these shards independently and
// merge their raw endpoints at the plan layer.
type ExecutionShardPlan struct {
	ID      uint32
	RuleIDs []uint32

	EstimatedNFAStates int
	EstimatedACBytes   int64
	Limits             Limits
}

// ExecutionGroupPlan describes one deterministic rule group. RuleIDs are
// sorted by ID and Groups are sorted by Kind; callers can compare plans
// across builds without depending on map iteration order.
type ExecutionGroupPlan struct {
	ID   uint32
	Kind ExecutionGroupKind

	RuleIDs            []uint32
	EstimatedNFAStates int
	EstimatedACBytes   int64
	MaxMatchLen        uint64
	HasUnboundedRule   bool
	Shards             []ExecutionShardPlan

	// Limits is the configured group budget envelope. Shards carry the
	// independently packed P9.2 budget view.
	Limits Limits
}

// ExecutionPlan is the immutable compile-time dispatch plan for a Program.
// P9.2 adds deterministic shard packing and optional Program-level budget
// gates. P9.3 activates raw-endpoint shard dispatch for overlap mode and for
// the deterministic endpoint-safe subset of non-overlap modes; complex
// ordered execution remains on its existing exact engine.
type ExecutionPlan struct {
	Rules  []RuleComplexity
	Groups []ExecutionGroupPlan

	TotalRuleCount         int
	EstimatedNFAStates     int
	EstimatedACBytes       int64
	EstimatedNFABytes      int64
	EstimatedIndexBytes    int64
	EstimatedMetadataBytes int64
	EstimatedShardBytes    int64
	EstimatedProgramBytes  int64
	MaxProgramBytes        int64
	HasUnboundedRule       bool
	ShardCount             int
}

type executionShape struct {
	hasAssertions     bool
	hasCaptures       bool
	epsilonBranches   int
	repeatDepth       int
	maxAlternateWidth int
}

// ExplainExecutionPlan returns an independent snapshot of the deterministic
// P9 execution plan. Mutating the returned slices does not affect Program.
func (p *Program) ExplainExecutionPlan() ExecutionPlan {
	if p == nil {
		return ExecutionPlan{}
	}
	return cloneExecutionPlan(p.executionPlan)
}

func cloneExecutionPlan(plan ExecutionPlan) ExecutionPlan {
	plan.Rules = append([]RuleComplexity(nil), plan.Rules...)
	plan.Groups = append([]ExecutionGroupPlan(nil), plan.Groups...)
	for i := range plan.Groups {
		plan.Groups[i].RuleIDs = append([]uint32(nil), plan.Groups[i].RuleIDs...)
		plan.Groups[i].Shards = append([]ExecutionShardPlan(nil), plan.Groups[i].Shards...)
		for j := range plan.Groups[i].Shards {
			plan.Groups[i].Shards[j].RuleIDs =
				append([]uint32(nil), plan.Groups[i].Shards[j].RuleIDs...)
		}
	}
	return plan
}

func buildExecutionPlan(
	rules []Rule,
	analyses []RuleAnalysis,
	options Options,
) (ExecutionPlan, error) {
	return buildExecutionPlanContext(context.Background(), rules, analyses, options)
}

func buildExecutionPlanContext(
	ctx context.Context,
	rules []Rule,
	analyses []RuleAnalysis,
	options Options,
) (ExecutionPlan, error) {
	ctx = normalizeCompileContext(ctx)
	if err := checkCompileContext(ctx); err != nil {
		return ExecutionPlan{}, err
	}
	if len(rules) != len(analyses) {
		return ExecutionPlan{}, fmt.Errorf("%w: execution plan input mismatch", ErrInvalidProgram)
	}
	complexities := make([]RuleComplexity, len(rules))
	complexityByID := make(map[uint32]RuleComplexity, len(rules))
	groups := make(map[ExecutionGroupKind]*ExecutionGroupPlan)
	plan := ExecutionPlan{
		TotalRuleCount: len(rules),
		Rules:          complexities,
	}
	for i, rule := range rules {
		if err := checkCompileContext(ctx); err != nil {
			return ExecutionPlan{}, err
		}
		complexity, err := classifyRuleComplexityContext(ctx, rule, analyses[i], options)
		if err != nil {
			return ExecutionPlan{}, err
		}
		complexities[i] = complexity
		complexityByID[complexity.RuleID] = complexity
		plan.EstimatedNFAStates += complexity.NFAStates
		if complexity.MaxLen == MaxInf {
			plan.HasUnboundedRule = true
		}
		if group := groups[complexity.Group]; group != nil {
			group.RuleIDs = append(group.RuleIDs, rule.ID)
			group.EstimatedNFAStates += complexity.NFAStates
			if complexity.MaxLen == MaxInf {
				group.HasUnboundedRule = true
			} else if complexity.MaxLen > group.MaxMatchLen {
				group.MaxMatchLen = complexity.MaxLen
			}
			continue
		}
		group := &ExecutionGroupPlan{
			Kind:    complexity.Group,
			RuleIDs: []uint32{rule.ID},
			Limits:  options.Limits,
		}
		group.EstimatedNFAStates = complexity.NFAStates
		if complexity.MaxLen == MaxInf {
			group.HasUnboundedRule = true
		} else {
			group.MaxMatchLen = complexity.MaxLen
		}
		groups[complexity.Group] = group
	}
	plan.EstimatedACBytes = estimateExecutionACBytes(complexities)
	for _, group := range groups {
		if err := checkCompileContext(ctx); err != nil {
			return ExecutionPlan{}, err
		}
		sort.Slice(group.RuleIDs, func(i, j int) bool { return group.RuleIDs[i] < group.RuleIDs[j] })
		group.EstimatedACBytes = estimateGroupACBytes(group, complexityByID)
		var rejected uint32
		var rejectReason string
		var packErr error
		group.Shards, rejected, rejectReason, packErr =
			packExecutionShardsContext(ctx, *group, complexityByID, options.Limits)
		if packErr != nil {
			return ExecutionPlan{}, packErr
		}
		if group.Shards == nil {
			return ExecutionPlan{}, fmt.Errorf("%w: rule %d in execution group %s exceeds %s shard budget",
				ErrResourceLimit, rejected, group.Kind, rejectReason)
		}
		plan.ShardCount += len(group.Shards)
		plan.Groups = append(plan.Groups, *group)
	}
	if err := checkCompileContext(ctx); err != nil {
		return ExecutionPlan{}, err
	}
	if options.Limits.MaxTotalNFAStates > 0 &&
		plan.EstimatedNFAStates > options.Limits.MaxTotalNFAStates {
		return ExecutionPlan{}, fmt.Errorf("%w: execution plan NFA estimate %d exceeds MaxTotalNFAStates=%d",
			ErrResourceLimit, plan.EstimatedNFAStates, options.Limits.MaxTotalNFAStates)
	}
	if options.Limits.MaxTotalACBytes > 0 &&
		plan.EstimatedACBytes > options.Limits.MaxTotalACBytes {
		return ExecutionPlan{}, fmt.Errorf("%w: execution plan AC estimate %d exceeds MaxTotalACBytes=%d",
			ErrResourceLimit, plan.EstimatedACBytes, options.Limits.MaxTotalACBytes)
	}
	sort.Slice(plan.Groups, func(i, j int) bool {
		return plan.Groups[i].Kind < plan.Groups[j].Kind
	})
	for i := range plan.Groups {
		if err := checkCompileContext(ctx); err != nil {
			return ExecutionPlan{}, err
		}
		plan.Groups[i].ID = uint32(i + 1)
	}
	for i := range complexities {
		if err := checkCompileContext(ctx); err != nil {
			return ExecutionPlan{}, err
		}
		analyses[i].ExecutionGroup = complexities[i].Group
	}
	return plan, nil
}

type executionShardItem struct {
	ruleID uint32
	nfa    int
	ac     int64
}

func packExecutionShards(
	group ExecutionGroupPlan,
	complexities map[uint32]RuleComplexity,
	limits Limits,
) ([]ExecutionShardPlan, uint32, string) {
	shards, rejected, reason, _ :=
		packExecutionShardsContext(context.Background(), group, complexities, limits)
	return shards, rejected, reason
}

func packExecutionShardsContext(
	ctx context.Context,
	group ExecutionGroupPlan,
	complexities map[uint32]RuleComplexity,
	limits Limits,
) ([]ExecutionShardPlan, uint32, string, error) {
	ctx = normalizeCompileContext(ctx)
	if err := checkCompileContext(ctx); err != nil {
		return nil, 0, "", err
	}
	maxNFA := limits.MaxShardNFAStates
	maxAC := limits.MaxShardACBytes
	items := make([]executionShardItem, 0, len(group.RuleIDs))
	for _, ruleID := range group.RuleIDs {
		if err := checkCompileContext(ctx); err != nil {
			return nil, 0, "", err
		}
		complexity := complexities[ruleID]
		items = append(items, executionShardItem{
			ruleID: ruleID,
			nfa:    complexity.NFAStates,
			ac:     int64(complexity.FixedPrefixBytes+complexity.RequiredLiteralBytes) * 16,
		})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].nfa != items[j].nfa {
			return items[i].nfa > items[j].nfa
		}
		if items[i].ac != items[j].ac {
			return items[i].ac > items[j].ac
		}
		return items[i].ruleID < items[j].ruleID
	})
	type shardState struct {
		ids []uint32
		nfa int
		ac  int64
	}
	states := make([]shardState, 0, len(items))
	for _, item := range items {
		if err := checkCompileContext(ctx); err != nil {
			return nil, 0, "", err
		}
		if maxNFA > 0 && item.nfa > maxNFA {
			return nil, item.ruleID, "NFA", nil
		}
		if maxAC > 0 && item.ac > maxAC {
			return nil, item.ruleID, "AC", nil
		}
		placed := false
		for i := range states {
			if err := checkCompileContext(ctx); err != nil {
				return nil, 0, "", err
			}
			if maxNFA > 0 && states[i].nfa > maxNFA-item.nfa {
				continue
			}
			if maxAC > 0 && states[i].ac > maxAC-item.ac {
				continue
			}
			states[i].ids = append(states[i].ids, item.ruleID)
			states[i].nfa += item.nfa
			states[i].ac += item.ac
			placed = true
			break
		}
		if !placed {
			states = append(states, shardState{
				ids: []uint32{item.ruleID},
				nfa: item.nfa,
				ac:  item.ac,
			})
		}
	}
	shards := make([]ExecutionShardPlan, len(states))
	for i, state := range states {
		if err := checkCompileContext(ctx); err != nil {
			return nil, 0, "", err
		}
		sort.Slice(state.ids, func(a, b int) bool { return state.ids[a] < state.ids[b] })
		shards[i] = ExecutionShardPlan{
			ID:                 uint32(i + 1),
			RuleIDs:            state.ids,
			EstimatedNFAStates: state.nfa,
			EstimatedACBytes:   state.ac,
			Limits:             limits,
		}
	}
	return shards, 0, "", nil
}

func classifyRuleComplexity(rule Rule, analysis RuleAnalysis, options Options) (RuleComplexity, error) {
	return classifyRuleComplexityContext(context.Background(), rule, analysis, options)
}

func classifyRuleComplexityContext(
	ctx context.Context,
	rule Rule,
	analysis RuleAnalysis,
	options Options,
) (RuleComplexity, error) {
	ctx = normalizeCompileContext(ctx)
	if err := checkCompileContext(ctx); err != nil {
		return RuleComplexity{}, err
	}
	if options.InputMode != ByteMode && options.InputMode != UTF8Mode {
		return RuleComplexity{}, ErrInvalidMode
	}
	if rule.Flags&FlagCombination != 0 {
		return RuleComplexity{
			RuleID:         rule.ID,
			Name:           rule.Name,
			Priority:       rule.Priority,
			Group:          ComplexNFAGroup,
			InputMode:      options.InputMode,
			MinLen:         analysis.MinLen,
			MaxLen:         analysis.MaxLen,
			HasCombination: true,
		}, nil
	}
	rx, flags, special, err := preparePlanRuleContext(ctx, rule, options)
	if err != nil {
		return RuleComplexity{}, err
	}
	var shape executionShape
	inspectExecutionShape(rx, &shape)
	if err := checkCompileContext(ctx); err != nil {
		return RuleComplexity{}, err
	}
	hasReset := regexpContainsRune(rx, special.resetStart)
	hasSpecialAssertion := regexpContainsRune(rx, special.endBeforeFinalNL)
	hasAssertions := shape.hasAssertions || hasSpecialAssertion
	nfaStates := estimateStates(rx, 1<<20, special)
	if err := checkCompileContext(ctx); err != nil {
		return RuleComplexity{}, err
	}
	windowEligible := len(analysis.FixedPrefix) != 0 || len(analysis.RequiredLiterals) != 0
	literal := isExecutionLiteral(rx, flags, special)
	dfaEligible := options.InputMode == ByteMode &&
		options.EnableDFA &&
		!hasAssertions &&
		!shape.hasCaptures &&
		!hasReset &&
		nfaStates <= 128

	group := ComplexNFAGroup
	switch {
	case literal:
		group = LiteralGroup
	case hasAssertions || shape.hasCaptures || hasReset:
		group = ComplexNFAGroup
	case dfaEligible:
		group = CheapDFAGroup
	case windowEligible:
		group = WindowNFAGroup
	}
	requiredBytes := 0
	for _, literal := range analysis.RequiredLiterals {
		requiredBytes += len(literal)
	}
	return RuleComplexity{
		RuleID:               rule.ID,
		Name:                 rule.Name,
		Priority:             rule.Priority,
		Group:                group,
		InputMode:            options.InputMode,
		Nullable:             analysis.Nullable,
		MinLen:               analysis.MinLen,
		MaxLen:               analysis.MaxLen,
		HasAssertions:        hasAssertions,
		HasCaptures:          shape.hasCaptures,
		HasMatchStartReset:   hasReset,
		NFAStates:            nfaStates,
		EpsilonBranches:      shape.epsilonBranches,
		RepeatDepth:          shape.repeatDepth,
		MaxAlternateWidth:    shape.maxAlternateWidth,
		RequiredLiteralCount: len(analysis.RequiredLiterals),
		RequiredLiteralBytes: requiredBytes,
		FixedPrefixBytes:     len(analysis.FixedPrefix),
		FixedSuffixBytes:     len(analysis.FixedSuffix),
		DFAEligible:          dfaEligible,
		WindowEligible:       windowEligible,
	}, nil
}

func regexpHasNonGreedy(rx *syntax.Regexp) bool {
	if rx == nil {
		return false
	}
	if rx.Flags&syntax.NonGreedy != 0 {
		return true
	}
	for _, sub := range rx.Sub {
		if regexpHasNonGreedy(sub) {
			return true
		}
	}
	return false
}

func regexpHasUniqueEndpoint(rx *syntax.Regexp, utf8Mode bool, special specialTokens) bool {
	unique, nullable, _ := regexpUniqueEndpointInfo(rx, utf8Mode, special)
	return unique && !nullable
}

func regexpUniqueEndpointInfo(
	rx *syntax.Regexp,
	utf8Mode bool,
	special specialTokens,
) (unique, nullable bool, first CharSet) {
	if rx == nil {
		return true, true, CharSet{}
	}
	switch rx.Op {
	case syntax.OpNoMatch:
		return true, false, CharSet{}
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine,
		syntax.OpBeginText, syntax.OpEndText, syntax.OpWordBoundary,
		syntax.OpNoWordBoundary:
		return true, true, CharSet{}
	case syntax.OpLiteral:
		if len(rx.Rune) == 0 {
			return true, true, CharSet{}
		}
		if special.is(rx.Rune[0]) {
			return false, false, CharSet{}
		}
		return true, false, firstSetForRule(rx, utf8Mode, special)
	case syntax.OpCharClass, syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return true, false, firstSetForRule(rx, utf8Mode, special)
	case syntax.OpCapture:
		if len(rx.Sub) != 1 {
			return false, false, CharSet{}
		}
		return regexpUniqueEndpointInfo(rx.Sub[0], utf8Mode, special)
	case syntax.OpAlternate:
		var result CharSet
		for _, sub := range rx.Sub {
			subUnique, subNullable, subFirst :=
				regexpUniqueEndpointInfo(sub, utf8Mode, special)
			if !subUnique || subNullable {
				return false, false, CharSet{}
			}
			if charSetsIntersect(result, subFirst) {
				return false, false, CharSet{}
			}
			result = unionCharSet(result, subFirst)
		}
		return true, false, result
	case syntax.OpConcat:
		var result CharSet
		prefixNullable := true
		for _, sub := range rx.Sub {
			subUnique, subNullable, subFirst :=
				regexpUniqueEndpointInfo(sub, utf8Mode, special)
			if !subUnique {
				return false, false, CharSet{}
			}
			if prefixNullable {
				result = unionCharSet(result, subFirst)
			}
			prefixNullable = prefixNullable && subNullable
		}
		return true, prefixNullable, result
	case syntax.OpRepeat:
		if rx.Min != rx.Max || len(rx.Sub) != 1 {
			return false, false, CharSet{}
		}
		if rx.Min == 0 {
			return true, true, CharSet{}
		}
		subUnique, subNullable, subFirst :=
			regexpUniqueEndpointInfo(rx.Sub[0], utf8Mode, special)
		if !subUnique || subNullable {
			return false, false, CharSet{}
		}
		return true, false, subFirst
	case syntax.OpQuest, syntax.OpStar, syntax.OpPlus:
		return false, false, CharSet{}
	default:
		return false, false, CharSet{}
	}
}

func charSetsIntersect(left, right CharSet) bool {
	if left.Any {
		return right.Any || len(right.Ranges) != 0
	}
	if right.Any {
		return len(left.Ranges) != 0
	}
	for _, l := range left.Ranges {
		for _, r := range right.Ranges {
			if l.Lo <= r.Hi && r.Lo <= l.Hi {
				return true
			}
		}
	}
	return false
}

func inspectExecutionShape(rx *syntax.Regexp, shape *executionShape) {
	if rx == nil || shape == nil {
		return
	}
	switch rx.Op {
	case syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText,
		syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		shape.hasAssertions = true
	case syntax.OpCapture:
		shape.hasCaptures = true
	case syntax.OpAlternate:
		if len(rx.Sub) > shape.maxAlternateWidth {
			shape.maxAlternateWidth = len(rx.Sub)
		}
		if len(rx.Sub) > 1 {
			shape.epsilonBranches += len(rx.Sub) - 1
		}
	case syntax.OpQuest, syntax.OpStar, syntax.OpPlus, syntax.OpRepeat:
		shape.repeatDepth++
	}
	for _, sub := range rx.Sub {
		inspectExecutionShape(sub, shape)
	}
}

func isExecutionLiteral(rx *syntax.Regexp, flags Flags, special specialTokens) bool {
	if rx == nil || rx.Op != syntax.OpLiteral || len(rx.Rune) == 0 ||
		flags&FlagCaseless != 0 || rx.Flags&syntax.FoldCase != 0 {
		return false
	}
	for _, value := range rx.Rune {
		if special.is(value) {
			return false
		}
	}
	return true
}

func estimateExecutionACBytes(complexities []RuleComplexity) int64 {
	var total int64
	for _, complexity := range complexities {
		total += int64(complexity.FixedPrefixBytes+complexity.RequiredLiteralBytes) * 16
	}
	return total
}

func estimateGroupACBytes(group *ExecutionGroupPlan, complexities map[uint32]RuleComplexity) int64 {
	var total int64
	for _, ruleID := range group.RuleIDs {
		if complexity, ok := complexities[ruleID]; ok {
			total += int64(complexity.FixedPrefixBytes+complexity.RequiredLiteralBytes) * 16
		}
	}
	return total
}
