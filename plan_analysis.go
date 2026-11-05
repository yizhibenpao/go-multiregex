package acregexp

import (
	"context"
	"fmt"
	"regexp/syntax"
	"sort"
	"unicode"
	"unicode/utf8"
)

// MaxInf denotes an unbounded rule width.
const MaxInf = UnboundedWidth

// RuneRange is one inclusive character range in a CharSet.
type RuneRange struct {
	Lo rune
	Hi rune
}

// CharSet is a conservative first-character set.
type CharSet struct {
	Any    bool
	Ranges []RuneRange
}

// Contains reports whether r belongs to the set.
func (s CharSet) Contains(r rune) bool {
	if s.Any {
		return true
	}
	for _, item := range s.Ranges {
		if r < item.Lo {
			return false
		}
		if r <= item.Hi {
			return true
		}
	}
	return false
}

// Literal is a byte literal discovered by static analysis.
type Literal []byte

// AnchorKind identifies the conservative activation hint for a rule.
type AnchorKind uint8

const (
	AnchorNone AnchorKind = iota
	AnchorPrefix
	AnchorFiniteWindow
	AnchorFirstSet
	AnchorGateOnly
)

// AnchorPlan is an optimization hint. It is never used as a correctness
// decision by itself.
type AnchorPlan struct {
	Kind      AnchorKind
	AtomID    uint32
	MaxBefore uint32
	MaxWindow uint32
}

// GuardOp identifies a node in a necessary-condition DAG.
type GuardOp uint8

const (
	GuardTrue GuardOp = iota
	GuardAtom
	GuardAnd
	GuardOr
)

// GuardNode is a necessary-condition DAG node. Atom indexes GuardAtoms.
type GuardNode struct {
	Op    GuardOp
	Atom  uint32
	Left  uint32
	Right uint32
}

// RuleAnalysis contains conservative static properties of one plan-level
// rule. Guard and anchor data are hints only until a runtime optimizer proves
// that they can safely reduce activation.
type RuleAnalysis struct {
	ID       uint32
	Name     string
	Priority int
	// ExecutionGroup is the deterministic P9.1 exact-execution class.
	ExecutionGroup ExecutionGroupKind

	Nullable bool
	MinLen   uint64
	MaxLen   uint64

	FirstSet         CharSet
	FirstSetProof    FirstSetProof
	FirstSetActive   bool
	FirstSetReason   string
	FixedPrefix      Literal
	FixedSuffix      Literal
	RequiredLiterals []Literal
	// LiteralProofs contains candidate necessity checks over the entire
	// consumed span (before any \K start reset). AnalyzeRule proposes unchecked
	// candidates; CompileSet fills the bounded proof results in Explain.
	LiteralProofs          []LiteralProof
	PrefixProof            LiteralProof // Certifies FixedPrefix at the search origin, not merely somewhere in the span.
	PrefixActive           bool
	PrefixReason           string
	PrefilterBackend       LiteralBackend
	PrefilterBackendReason string
	Activation             ActivationPlan
	PlanWork               int // Optional candidate enumeration charged to the shared proof budget.
	// WindowProofs records bounded-distance attempts, including alternatives
	// to a certified prefix. Activation.ProofIndex identifies the selection.
	WindowProofs []LiteralWindowProof
	WindowActive bool
	WindowReason string

	GuardRoot  uint32
	GuardNodes []GuardNode
	GuardAtoms []Literal
	Anchor     AnchorPlan
	// GuardClauses is a budget-weakened CNF fallback. Each member indexes
	// GuardAtoms; members are ORed, clauses ANDed. An empty CNF means True.
	GuardClauses      [][]uint32
	GuardCNFWork      int
	GuardCNFLimited   bool
	ClauseProofs      []GuardClauseProof
	ClauseActive      bool
	ClauseReason      string
	GateProof         RuleGateProof
	GateActive        bool
	GateReason        string
	GateBackend       LiteralBackend
	GateBackendReason string
}

// AnalyzeRule returns conservative static properties for one rule.
func AnalyzeRule(rule Rule, mode InputMode) (analysis RuleAnalysis, err error) {
	return AnalyzeRuleContext(context.Background(), rule, mode)
}

// AnalyzeRuleContext returns conservative static properties while observing
// ctx between analysis phases. A nil context is treated as context.Background().
func AnalyzeRuleContext(ctx context.Context, rule Rule, mode InputMode) (analysis RuleAnalysis, err error) {
	compileOptions, err := normalizeCompileOptions(CompileOptions{})
	if err != nil {
		return RuleAnalysis{}, err
	}
	return analyzeRuleContextWithCompileOptions(ctx, rule, mode, compileOptions)
}

func analyzeRuleContextWithCompileOptions(
	ctx context.Context,
	rule Rule,
	mode InputMode,
	compileOptions CompileOptions,
) (analysis RuleAnalysis, err error) {
	return analyzeRuleContextWithCompileOptionsAndLimits(
		ctx, rule, mode, compileOptions, Limits{},
	)
}

func analyzeRuleContextWithCompileOptionsAndLimits(
	ctx context.Context,
	rule Rule,
	mode InputMode,
	compileOptions CompileOptions,
	limits Limits,
) (analysis RuleAnalysis, err error) {
	ctx = normalizeCompileContext(ctx)
	defer func() {
		if recovered := recover(); recovered != nil {
			analysis = RuleAnalysis{}
			err = fmt.Errorf("acregexp: rule analysis panic prevented: %v", recovered)
		}
	}()
	if err := checkCompileContext(ctx); err != nil {
		return RuleAnalysis{}, err
	}
	if mode != ByteMode && mode != UTF8Mode {
		return RuleAnalysis{}, ErrInvalidMode
	}
	if err := validatePlanRuleFlags(rule, 0, Options{InputMode: mode}); err != nil {
		return RuleAnalysis{}, err
	}
	options := Options{InputMode: mode}
	if rule.Flags&FlagCombination != 0 {
		return RuleAnalysis{
			ID:             rule.ID,
			Name:           rule.Name,
			Priority:       rule.Priority,
			MinLen:         0,
			MaxLen:         MaxInf,
			FirstSetReason: "logical combination is evaluated by the legacy database",
			PrefixReason:   "logical combination is evaluated by the legacy database",
			WindowReason:   "logical combination is evaluated by the legacy database",
			ClauseReason:   "logical combination is evaluated by the legacy database",
			GateReason:     "logical combination is evaluated by the legacy database",
			FirstSetActive: false,
			ExecutionGroup: ComplexNFAGroup,
		}, nil
	}
	rx, flags, special, err :=
		preparePlanRuleContextWithCompileOptions(ctx, rule, options, compileOptions)
	if err != nil {
		return RuleAnalysis{}, err
	}
	if err := checkCompileContext(ctx); err != nil {
		return RuleAnalysis{}, err
	}
	minLen, maxLen := expressionWidthBounds(rx, flags&FlagUTF8 != 0, special)
	if err := checkCompileContext(ctx); err != nil {
		return RuleAnalysis{}, err
	}
	first := firstSetForRule(rx, flags&FlagUTF8 != 0, special)
	if err := checkCompileContext(ctx); err != nil {
		return RuleAnalysis{}, err
	}
	prefix := fixedPrefixForRule(rx, flags, special)
	if err := checkCompileContext(ctx); err != nil {
		return RuleAnalysis{}, err
	}
	suffix := fixedSuffixForRule(rx, flags, special)
	if err := checkCompileContext(ctx); err != nil {
		return RuleAnalysis{}, err
	}
	required := requiredLiterals(rx, flags&FlagUTF8 != 0, special)
	if err := checkCompileContext(ctx); err != nil {
		return RuleAnalysis{}, err
	}
	builder := newGuardBuilderWithLimits(limits.MaxGuardNodes, limits.MaxLiteralBytes)
	root := builder.build(rx, flags&FlagUTF8 != 0, special)
	if builder.err != nil {
		return RuleAnalysis{}, fmt.Errorf("%w: rule %d: %v",
			ErrInvalidProgram, rule.ID, builder.err)
	}
	if err := checkCompileContext(ctx); err != nil {
		return RuleAnalysis{}, err
	}
	analysis = RuleAnalysis{
		ID:               rule.ID,
		Name:             rule.Name,
		Priority:         rule.Priority,
		Nullable:         nullable(rx, special),
		MinLen:           minLen,
		MaxLen:           maxLen,
		FirstSet:         first,
		FixedPrefix:      prefix,
		FixedSuffix:      suffix,
		RequiredLiterals: cloneLiterals(required),
		GuardRoot:        root,
	}
	if len(prefix) != 0 {
		analysis.Anchor = AnchorPlan{
			Kind:   AnchorPrefix,
			AtomID: builder.atomID(prefix),
		}
	} else if len(required) != 0 {
		analysis.Anchor = AnchorPlan{
			Kind:   AnchorGateOnly,
			AtomID: builder.atomID(longestLiteral(required)),
		}
	} else if len(first.Ranges) != 0 || first.Any {
		analysis.Anchor = AnchorPlan{Kind: AnchorFirstSet}
	} else {
		analysis.Anchor = AnchorPlan{Kind: AnchorNone}
	}
	// Anchor selection may intern a synthesized prefix atom.
	analysis.GuardNodes = append([]GuardNode(nil), builder.nodes...)
	analysis.GuardAtoms = cloneLiterals(builder.atoms)
	analysis.LiteralProofs = literalCandidates(analysis, rx, flags&FlagUTF8 != 0, special)
	if err := checkCompileContext(ctx); err != nil {
		return RuleAnalysis{}, err
	}
	return analysis, nil
}

// Explain returns an immutable snapshot of the plan-level static analyses.
func (p *Program) Explain() []RuleAnalysis {
	if p == nil {
		return nil
	}
	out := make([]RuleAnalysis, len(p.analyses))
	for i, analysis := range p.analyses {
		out[i] = cloneRuleAnalysis(analysis)
	}
	return out
}

func cloneRuleAnalysis(value RuleAnalysis) RuleAnalysis {
	value.FixedPrefix = append(Literal(nil), value.FixedPrefix...)
	value.FixedSuffix = append(Literal(nil), value.FixedSuffix...)
	value.RequiredLiterals = cloneLiterals(value.RequiredLiterals)
	value.PrefixProof.Literal = append(Literal(nil), value.PrefixProof.Literal...)
	value.WindowProofs = append([]LiteralWindowProof(nil), value.WindowProofs...)
	for i := range value.WindowProofs {
		value.WindowProofs[i].Literal = append(Literal(nil), value.WindowProofs[i].Literal...)
	}
	value.LiteralProofs = append([]LiteralProof(nil), value.LiteralProofs...)
	for i := range value.LiteralProofs {
		value.LiteralProofs[i].Literal = append(Literal(nil), value.LiteralProofs[i].Literal...)
	}
	value.GuardNodes = append([]GuardNode(nil), value.GuardNodes...)
	value.GuardAtoms = cloneLiterals(value.GuardAtoms)
	value.GuardClauses = append([][]uint32(nil), value.GuardClauses...)
	for i := range value.GuardClauses {
		value.GuardClauses[i] = append([]uint32(nil), value.GuardClauses[i]...)
	}
	value.ClauseProofs = append([]GuardClauseProof(nil), value.ClauseProofs...)
	for i := range value.ClauseProofs {
		value.ClauseProofs[i].Atoms = append([]uint32(nil), value.ClauseProofs[i].Atoms...)
	}
	value.GateProof.Atoms = append([]uint32(nil), value.GateProof.Atoms...)
	value.FirstSet.Ranges = append([]RuneRange(nil), value.FirstSet.Ranges...)
	return value
}

func cloneLiterals(values []Literal) []Literal {
	out := make([]Literal, len(values))
	for i, value := range values {
		out[i] = append(Literal(nil), value...)
	}
	return out
}

func requiredLiterals(rx *syntax.Regexp, utf8Mode bool, special specialTokens) []Literal {
	if rx == nil {
		return nil
	}
	switch rx.Op {
	case syntax.OpLiteral:
		if literal := literalBytes(rx, utf8Mode, special); len(literal) != 0 {
			return []Literal{literal}
		}
		return nil
	case syntax.OpCapture:
		return requiredLiterals(rx.Sub[0], utf8Mode, special)
	case syntax.OpConcat:
		var out []Literal
		for _, sub := range rx.Sub {
			out = unionLiterals(out, requiredLiterals(sub, utf8Mode, special))
		}
		return out
	case syntax.OpAlternate:
		if len(rx.Sub) == 0 {
			return nil
		}
		out := requiredLiterals(rx.Sub[0], utf8Mode, special)
		for _, sub := range rx.Sub[1:] {
			out = intersectLiterals(out, requiredLiterals(sub, utf8Mode, special))
		}
		return out
	case syntax.OpPlus:
		return requiredLiterals(rx.Sub[0], utf8Mode, special)
	case syntax.OpRepeat:
		if rx.Min == 0 {
			return nil
		}
		return requiredLiterals(rx.Sub[0], utf8Mode, special)
	default:
		return nil
	}
}

func unionLiterals(left, right []Literal) []Literal {
	out := cloneLiterals(left)
	for _, value := range right {
		if !containsLiteral(out, value) {
			out = append(out, append(Literal(nil), value...))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) > len(out[j])
		}
		return string(out[i]) < string(out[j])
	})
	return out
}

func intersectLiterals(left, right []Literal) []Literal {
	var out []Literal
	for _, value := range left {
		if containsLiteral(right, value) {
			out = append(out, append(Literal(nil), value...))
		}
	}
	return out
}

func containsLiteral(values []Literal, target Literal) bool {
	for _, value := range values {
		if string(value) == string(target) {
			return true
		}
	}
	return false
}

func longestLiteral(values []Literal) Literal {
	if len(values) == 0 {
		return nil
	}
	longest := values[0]
	for _, value := range values[1:] {
		if len(value) > len(longest) {
			longest = value
		}
	}
	return longest
}

type firstSetInfo struct {
	set      CharSet
	nullable bool
}

func firstSetForRule(rx *syntax.Regexp, utf8Mode bool, special specialTokens) CharSet {
	info := firstSet(rx, utf8Mode, special)
	return info.set
}

func firstSet(rx *syntax.Regexp, utf8Mode bool, special specialTokens) firstSetInfo {
	if rx == nil {
		return firstSetInfo{nullable: true}
	}
	switch rx.Op {
	case syntax.OpNoMatch:
		return firstSetInfo{}
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine,
		syntax.OpBeginText, syntax.OpEndText, syntax.OpWordBoundary,
		syntax.OpNoWordBoundary:
		return firstSetInfo{nullable: true}
	case syntax.OpLiteral:
		if len(rx.Rune) == 0 {
			return firstSetInfo{nullable: true}
		}
		if special.is(rx.Rune[0]) {
			// Special tokens may consume a character or be zero-width. Until
			// specialized analysis is available, only overestimate this hint.
			return firstSetInfo{set: CharSet{Any: true}, nullable: true}
		}
		set := singletonSet(rx.Rune[0], utf8Mode)
		if rx.Flags&syntax.FoldCase != 0 && !special.is(rx.Rune[0]) {
			for folded := unicode.SimpleFold(rx.Rune[0]); folded != rx.Rune[0]; folded = unicode.SimpleFold(folded) {
				set = unionCharSet(set, singletonSet(folded, utf8Mode))
			}
		}
		return firstSetInfo{set: set}
	case syntax.OpCharClass:
		return firstSetInfo{
			set:      rangesToSet(rx.Rune, utf8Mode),
			nullable: false,
		}
	case syntax.OpAnyChar:
		if utf8Mode {
			return firstSetInfo{set: CharSet{Any: true}}
		}
		return firstSetInfo{set: CharSet{Ranges: []RuneRange{{Lo: 0, Hi: 0xff}}}}
	case syntax.OpAnyCharNotNL:
		maxRune := rune(0xff)
		if utf8Mode {
			maxRune = utf8.MaxRune
		}
		return firstSetInfo{
			set: CharSet{Ranges: []RuneRange{
				{Lo: 0, Hi: '\n' - 1},
				{Lo: '\n' + 1, Hi: maxRune},
			}},
		}
	case syntax.OpCapture:
		return firstSet(rx.Sub[0], utf8Mode, special)
	case syntax.OpAlternate:
		var result firstSetInfo
		result.nullable = false
		for _, sub := range rx.Sub {
			item := firstSet(sub, utf8Mode, special)
			result.set = unionCharSet(result.set, item.set)
			result.nullable = result.nullable || item.nullable
		}
		return result
	case syntax.OpConcat:
		var result firstSetInfo
		result.nullable = true
		for _, sub := range rx.Sub {
			item := firstSet(sub, utf8Mode, special)
			result.set = unionCharSet(result.set, item.set)
			if !item.nullable {
				result.nullable = false
				break
			}
		}
		return result
	case syntax.OpQuest, syntax.OpStar:
		item := firstSet(rx.Sub[0], utf8Mode, special)
		item.nullable = true
		return item
	case syntax.OpPlus:
		return firstSet(rx.Sub[0], utf8Mode, special)
	case syntax.OpRepeat:
		item := firstSet(rx.Sub[0], utf8Mode, special)
		if rx.Min == 0 {
			item.nullable = true
		}
		return item
	default:
		return firstSetInfo{nullable: true}
	}
}

func singletonSet(value rune, utf8Mode bool) CharSet {
	if !utf8Mode && (value < 0 || value > 0xff) {
		return CharSet{}
	}
	return CharSet{Ranges: []RuneRange{{Lo: value, Hi: value}}}
}

func rangesToSet(values []rune, utf8Mode bool) CharSet {
	var ranges []RuneRange
	maxRune := utf8.MaxRune
	if !utf8Mode {
		maxRune = 0xff
	}
	for i := 0; i+1 < len(values); i += 2 {
		lo, hi := values[i], values[i+1]
		if hi < 0 || lo > maxRune {
			continue
		}
		if lo < 0 {
			lo = 0
		}
		if hi > maxRune {
			hi = maxRune
		}
		ranges = append(ranges, RuneRange{Lo: lo, Hi: hi})
	}
	return normalizeCharSet(CharSet{Ranges: ranges})
}

func unionCharSet(left, right CharSet) CharSet {
	if left.Any || right.Any {
		return CharSet{Any: true}
	}
	ranges := make([]RuneRange, 0, len(left.Ranges)+len(right.Ranges))
	ranges = append(ranges, left.Ranges...)
	ranges = append(ranges, right.Ranges...)
	return normalizeCharSet(CharSet{Ranges: ranges})
}

func normalizeCharSet(value CharSet) CharSet {
	if value.Any || len(value.Ranges) == 0 {
		return value
	}
	sort.Slice(value.Ranges, func(i, j int) bool {
		if value.Ranges[i].Lo != value.Ranges[j].Lo {
			return value.Ranges[i].Lo < value.Ranges[j].Lo
		}
		return value.Ranges[i].Hi < value.Ranges[j].Hi
	})
	out := value.Ranges[:0]
	for _, item := range value.Ranges {
		if item.Hi < item.Lo {
			continue
		}
		if len(out) != 0 && item.Lo <= out[len(out)-1].Hi+1 {
			if item.Hi > out[len(out)-1].Hi {
				out[len(out)-1].Hi = item.Hi
			}
			continue
		}
		out = append(out, item)
	}
	value.Ranges = out
	return value
}

func fixedPrefixForRule(rx *syntax.Regexp, flags Flags, special specialTokens) Literal {
	if flags&FlagCaseless != 0 {
		return nil
	}
	return fixedPrefix(rx, flags&FlagUTF8 != 0, special)
}

func fixedPrefix(rx *syntax.Regexp, utf8Mode bool, special specialTokens) Literal {
	if rx == nil {
		return nil
	}
	switch rx.Op {
	case syntax.OpCapture:
		return fixedPrefix(rx.Sub[0], utf8Mode, special)
	case syntax.OpLiteral:
		return literalBytes(rx, utf8Mode, special)
	case syntax.OpConcat:
		var out Literal
		for _, sub := range rx.Sub {
			if isZeroWidth(sub, special) {
				continue
			}
			part := fixedPrefix(sub, utf8Mode, special)
			if len(part) == 0 {
				break
			}
			out = append(out, part...)
			_, maxWidth := expressionWidthBounds(sub, utf8Mode, special)
			if maxWidth != uint64(len(part)) {
				break
			}
		}
		return out
	case syntax.OpAlternate:
		if len(rx.Sub) == 0 {
			return nil
		}
		out := fixedPrefix(rx.Sub[0], utf8Mode, special)
		for _, sub := range rx.Sub[1:] {
			out = commonLiteralPrefix(out, fixedPrefix(sub, utf8Mode, special))
		}
		return out
	case syntax.OpRepeat:
		if rx.Min <= 0 {
			return nil
		}
		part := fixedPrefix(rx.Sub[0], utf8Mode, special)
		if len(part) == 0 {
			return nil
		}
		_, maxWidth := expressionWidthBounds(rx.Sub[0], utf8Mode, special)
		if maxWidth != uint64(len(part)) {
			return part
		}
		return repeatFixedLiteral(part, rx.Min)
	case syntax.OpPlus:
		return fixedPrefix(rx.Sub[0], utf8Mode, special)
	default:
		return nil
	}
}

func fixedSuffixForRule(rx *syntax.Regexp, flags Flags, special specialTokens) Literal {
	if flags&FlagCaseless != 0 {
		return nil
	}
	return fixedSuffix(rx, flags&FlagUTF8 != 0, special)
}

func fixedSuffix(rx *syntax.Regexp, utf8Mode bool, special specialTokens) Literal {
	if rx == nil {
		return nil
	}
	switch rx.Op {
	case syntax.OpCapture:
		return fixedSuffix(rx.Sub[0], utf8Mode, special)
	case syntax.OpLiteral:
		return literalBytes(rx, utf8Mode, special)
	case syntax.OpConcat:
		var out Literal
		for i := len(rx.Sub) - 1; i >= 0; i-- {
			sub := rx.Sub[i]
			if isZeroWidth(sub, special) {
				continue
			}
			part := fixedSuffix(sub, utf8Mode, special)
			if len(part) == 0 {
				break
			}
			out = append(append(Literal(nil), part...), out...)
			_, maxWidth := expressionWidthBounds(sub, utf8Mode, special)
			if maxWidth != uint64(len(part)) {
				break
			}
		}
		return out
	case syntax.OpAlternate:
		if len(rx.Sub) == 0 {
			return nil
		}
		out := fixedSuffix(rx.Sub[0], utf8Mode, special)
		for _, sub := range rx.Sub[1:] {
			out = commonLiteralSuffix(out, fixedSuffix(sub, utf8Mode, special))
		}
		return out
	case syntax.OpRepeat:
		if rx.Min <= 0 {
			return nil
		}
		part := fixedSuffix(rx.Sub[0], utf8Mode, special)
		if len(part) == 0 {
			return nil
		}
		_, maxWidth := expressionWidthBounds(rx.Sub[0], utf8Mode, special)
		if maxWidth != uint64(len(part)) {
			return part
		}
		return repeatFixedLiteral(part, rx.Min)
	case syntax.OpPlus:
		return fixedSuffix(rx.Sub[0], utf8Mode, special)
	default:
		return nil
	}
}

// repeatFixedLiteral keeps analysis-time prefix/suffix expansion bounded. A
// longer repeated literal is still a valid fixed fragment, but materializing
// every repetition is only an optional selectivity optimization and can
// otherwise allocate before the later NFA/resource gates reject the rule.
func repeatFixedLiteral(part Literal, count int) Literal {
	if len(part) == 0 || count <= 0 {
		return nil
	}
	if count > defaultMaxPrefixWindow/len(part) {
		return part
	}
	out := make(Literal, 0, len(part)*count)
	for i := 0; i < count; i++ {
		out = append(out, part...)
	}
	return out
}

func literalBytes(rx *syntax.Regexp, utf8Mode bool, special specialTokens) Literal {
	if rx == nil || rx.Op != syntax.OpLiteral || rx.Flags&syntax.FoldCase != 0 {
		return nil
	}
	for _, value := range rx.Rune {
		if special.is(value) || (!utf8Mode && (value < 0 || value > 0xff)) {
			return nil
		}
	}
	if utf8Mode {
		return Literal(string(rx.Rune))
	}
	out := make(Literal, len(rx.Rune))
	for i, value := range rx.Rune {
		out[i] = byte(value)
	}
	return out
}

func isZeroWidth(rx *syntax.Regexp, special specialTokens) bool {
	if rx == nil {
		return true
	}
	switch rx.Op {
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine,
		syntax.OpBeginText, syntax.OpEndText, syntax.OpWordBoundary,
		syntax.OpNoWordBoundary:
		return true
	case syntax.OpCapture:
		return isZeroWidth(rx.Sub[0], special)
	default:
		return false
	}
}

func commonLiteralPrefix(left, right Literal) Literal {
	n := len(left)
	if len(right) < n {
		n = len(right)
	}
	for i := 0; i < n; i++ {
		if left[i] != right[i] {
			n = i
			break
		}
	}
	return append(Literal(nil), left[:n]...)
}

func commonLiteralSuffix(left, right Literal) Literal {
	n := len(left)
	if len(right) < n {
		n = len(right)
	}
	for i := 1; i <= n; i++ {
		if left[len(left)-i] != right[len(right)-i] {
			n = i - 1
			break
		}
	}
	return append(Literal(nil), left[len(left)-n:]...)
}

type guardBuilder struct {
	nodes           []GuardNode
	atoms           []Literal
	atomIDs         map[string]uint32
	nodeIDs         map[guardNodeKey]uint32
	maxNodes        int
	maxLiteralBytes int
	literalBytes    int
	err             error
}

type guardNodeKey struct {
	op         GuardOp
	atom, left uint32
	right      uint32
}

func newGuardBuilder() *guardBuilder {
	return newGuardBuilderWithLimits(0, 0)
}

func newGuardBuilderWithLimits(maxNodes, maxLiteralBytes int) *guardBuilder {
	builder := &guardBuilder{
		atomIDs:         make(map[string]uint32),
		nodeIDs:         make(map[guardNodeKey]uint32),
		maxNodes:        maxNodes,
		maxLiteralBytes: maxLiteralBytes,
	}
	builder.nodes = append(builder.nodes, GuardNode{Op: GuardTrue})
	builder.nodeIDs[guardNodeKey{op: GuardTrue}] = 0
	return builder
}

func (b *guardBuilder) atomID(value Literal) uint32 {
	if b == nil || b.err != nil || len(value) == 0 {
		return 0
	}
	if id, ok := b.atomIDs[string(value)]; ok {
		return id
	}
	if b.maxLiteralBytes > 0 &&
		len(value) > b.maxLiteralBytes-b.literalBytes {
		b.err = fmt.Errorf("literal bytes exceed MaxLiteralBytes=%d", b.maxLiteralBytes)
		return 0
	}
	id := uint32(len(b.atoms))
	b.atoms = append(b.atoms, append(Literal(nil), value...))
	b.atomIDs[string(value)] = id
	b.literalBytes += len(value)
	return id
}

func (b *guardBuilder) node(node GuardNode) uint32 {
	if b == nil || b.err != nil {
		return 0
	}
	key := guardNodeKey{op: node.Op, atom: node.Atom, left: node.Left, right: node.Right}
	if id, ok := b.nodeIDs[key]; ok {
		return id
	}
	if b.maxNodes > 0 && len(b.nodes) >= b.maxNodes {
		b.err = fmt.Errorf("guard nodes exceed MaxGuardNodes=%d", b.maxNodes)
		return 0
	}
	id := uint32(len(b.nodes))
	b.nodes = append(b.nodes, node)
	b.nodeIDs[key] = id
	return id
}

func (b *guardBuilder) and(left, right uint32) uint32 {
	if left == 0 {
		return right
	}
	if right == 0 {
		return left
	}
	return b.node(GuardNode{Op: GuardAnd, Left: left, Right: right})
}

func (b *guardBuilder) or(left, right uint32) uint32 {
	if left == 0 || right == 0 {
		return 0
	}
	if left == right {
		return left
	}
	return b.node(GuardNode{Op: GuardOr, Left: left, Right: right})
}

func (b *guardBuilder) build(rx *syntax.Regexp, utf8Mode bool, special specialTokens) uint32 {
	if b == nil || b.err != nil || rx == nil {
		return 0
	}
	switch rx.Op {
	case syntax.OpLiteral:
		if literal := literalBytes(rx, utf8Mode, special); len(literal) != 0 {
			return b.node(GuardNode{Op: GuardAtom, Atom: b.atomID(literal)})
		}
		return 0
	case syntax.OpCapture:
		return b.build(rx.Sub[0], utf8Mode, special)
	case syntax.OpConcat:
		result := uint32(0)
		for _, sub := range rx.Sub {
			result = b.and(result, b.build(sub, utf8Mode, special))
		}
		return result
	case syntax.OpAlternate:
		if len(rx.Sub) == 0 {
			return 0
		}
		result := b.build(rx.Sub[0], utf8Mode, special)
		for _, sub := range rx.Sub[1:] {
			result = b.or(result, b.build(sub, utf8Mode, special))
		}
		return result
	case syntax.OpPlus:
		return b.build(rx.Sub[0], utf8Mode, special)
	case syntax.OpRepeat:
		if rx.Min == 0 {
			return 0
		}
		return b.build(rx.Sub[0], utf8Mode, special)
	default:
		return 0
	}
}
