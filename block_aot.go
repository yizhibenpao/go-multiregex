package acregexp

import (
	"context"
	"fmt"
)

// BlockAOTOptions bounds this experimental, independent compiler. Zero selects
// a default. MaxBytes accounts conservatively for compiler allocations, not
// just the final table. No option changes the source Database or its runtime.
type BlockAOTOptions struct {
	MaxInputStates    int
	MaxPatterns       int
	MaxWitnessLength  int
	MaxWitnessPaths   int
	MaxPathDepth      int
	MaxPathWork       int
	MaxWitnesses      int
	MaxWitnessStates  int
	MaxProductStates  int
	MaxProofWork      int
	MaxDFAStates      int
	MaxBytes          int64
	MaxPlanBytes      int64
	MaxProofTotalWork int64
	MaxWork           int64
	DisableWitnesses  bool
}

// BlockAOTReport contains enough graph identities and proof inputs to replay
// discovery and coverage against the same source database.
type BlockAOTReport struct {
	FallbackReason        string
	InputNFAStates        int
	InputNFARules         int
	Candidates            int
	DiscoverySkippedRoots []uint32
	SkippedCandidates     int
	Paths                 []BlockAOTPath
	Merges                []BlockAOTMerge
	Witnesses             []BlockAOTWitness
	Coverage              []BlockAOTCoverage
	CoveredIDs            []uint32
	RemainingIDs          []uint32
	WitnessSourceIDs      []uint32
	GraphStates           int
	GraphStarts           int
	ByteClasses           int
	DFAStates             int
	MinimizedStates       int
	MinimizationRounds    int
	EOFStates             int
	TableBytes            int64
	PlanBytes             int64
	ProofWork             int64
	ReservedBytes         int64
	Work                  int64
}

// BlockAOTByteSet is an exact predicate over the 256 input bytes.
type BlockAOTByteSet [4]uint64

type BlockAOTPath struct {
	PatternID  uint32
	Start      int
	States     []int
	Predicates []BlockAOTByteSet
}

// A proof node is either a source Path (>= 0), or a union of Left and Right
// nodes differing only at Position. All indexes refer to Merges in the report.
type BlockAOTMerge struct {
	Path     int
	Left     int
	Right    int
	Position int
}

type BlockAOTWitness struct {
	Predicates []BlockAOTByteSet
	Proof      int
}

type BlockAOTCoverage struct {
	PatternID     uint32
	Covered       bool
	ProductStates int
	Digest        string
	Reason        string
}

// BlockAOTPlan is a complete immutable boolean block matcher.
// P1 exposes only boolean scanning; P3 adds source-bound sidecar serialization.
type BlockAOTPlan struct {
	class      [256]uint8
	classCount int
	next       []uint16
	eof        []bool
	start      uint16
	hit        uint16

	// Private provenance is bound only after compilation succeeds. Holding the
	// pattern pointer prevents address reuse after in-place UnmarshalBinary.
	source         *Database
	sourcePattern  *patternMeta
	sourcePatterns int
}

func (p *BlockAOTPlan) AnyString(data string) bool { return blockAOTAny(p, data) }
func (p *BlockAOTPlan) Any(data []byte) bool       { return blockAOTAny(p, data) }

func blockAOTAny[T ~string | ~[]byte](p *BlockAOTPlan, data T) bool {
	q := p.start
	for i := 0; i < len(data); i++ {
		q = p.next[int(q)*p.classCount+int(p.class[data[i]])]
		if q == p.hit {
			return true
		}
	}
	return p.eof[q]
}

type blockAOTBudget struct {
	ctx                     context.Context
	maxWork, work           int64
	maxBytes, bytes         int64
	peak                    int64
	maxProofWork, proofWork int64
	reason                  string
	err                     error
}

func (b *blockAOTBudget) spend(n int64) bool {
	if b.err != nil || b.reason != "" {
		return false
	}
	if err := checkCompileContext(b.ctx); err != nil {
		b.err = err
		return false
	}
	if n < 0 || n > b.maxWork-b.work {
		b.reason = "compiler work budget"
		return false
	}
	b.work += n
	return true
}

func (b *blockAOTBudget) reserve(n int64) bool {
	if !b.spend(1) {
		return false
	}
	if n < 0 || n > b.maxBytes-b.bytes {
		b.reason = "compiler byte budget"
		return false
	}
	b.bytes += n
	if b.bytes > b.peak {
		b.peak = b.bytes
	}
	return true
}

func (b *blockAOTBudget) prove(n int64) bool {
	if !b.spend(n) {
		return false
	}
	if n < 0 || n > b.maxProofWork-b.proofWork {
		b.reason = "total proof work budget"
		return false
	}
	b.proofWork += n
	return true
}

func normalizeBlockAOTOptions(o BlockAOTOptions) (BlockAOTOptions, error) {
	defaults := []struct {
		p   *int
		n   int
		max int
	}{
		{&o.MaxInputStates, 262144, maxNFAStatesLimit},
		{&o.MaxPatterns, 8192, 1 << 20},
		{&o.MaxWitnessLength, 8, 64},
		{&o.MaxWitnessPaths, 4096, 1 << 20},
		{&o.MaxPathDepth, 4096, 1 << 20},
		{&o.MaxPathWork, 65536, 1 << 28},
		{&o.MaxWitnesses, 2, 64},
		{&o.MaxWitnessStates, 4096, 65536},
		{&o.MaxProductStates, 262144, 1 << 24},
		{&o.MaxProofWork, 1 << 20, 1 << 30},
		{&o.MaxDFAStates, 65536, 65536},
	}
	for _, limit := range defaults {
		if *limit.p < 0 || *limit.p > limit.max {
			return o, fmt.Errorf("%w: invalid BlockAOT limit", ErrInvalidCompileOptions)
		}
		if *limit.p == 0 {
			*limit.p = limit.n
		}
	}
	if o.MaxBytes < 0 || o.MaxWork < 0 || o.MaxPlanBytes < 0 || o.MaxProofTotalWork < 0 {
		return o, fmt.Errorf("%w: negative BlockAOT budget", ErrInvalidCompileOptions)
	}
	if o.MaxBytes == 0 {
		o.MaxBytes = 256 << 20
	}
	if o.MaxWork == 0 {
		o.MaxWork = 1 << 30
	}
	if o.MaxPlanBytes == 0 {
		o.MaxPlanBytes = 16 << 20
	}
	if o.MaxProofTotalWork == 0 {
		o.MaxProofTotalWork = 1 << 28
	}
	return o, nil
}

// CompileBlockAOT derives a whole-library boolean plan from a byte Block
// Database. Unsupported semantics or exhausted budgets yield (nil, report,
// nil), requesting exact fallback to the unchanged source Database.
// Cancellation returns ErrCompileCanceled wrapping the context error.
func CompileBlockAOT(ctx context.Context, db *Database, options BlockAOTOptions) (plan *BlockAOTPlan, report BlockAOTReport, err error) {
	b := &blockAOTBudget{ctx: normalizeCompileContext(ctx)}
	defer func() {
		if canceled := checkCompileContext(b.ctx); canceled != nil {
			b.err = canceled
		}
		report.Work, report.ReservedBytes = b.work, b.peak
		report.ProofWork = b.proofWork
		if b.err != nil {
			plan, err = nil, b.err
		} else if b.reason != "" {
			plan, report.FallbackReason = nil, b.reason
		}
	}()
	o, err := normalizeBlockAOTOptions(options)
	if err != nil {
		return nil, report, err
	}
	b.maxWork, b.maxBytes, b.maxProofWork = o.MaxWork, o.MaxBytes, o.MaxProofTotalWork
	if !b.spend(1) {
		return nil, report, nil
	}
	if db == nil {
		return nil, report, ErrInvalidDatabase
	}
	report.InputNFAStates, report.InputNFARules = len(db.states), len(db.byteStarts)
	if len(db.states) > o.MaxInputStates {
		b.reason = "input state budget"
		return nil, report, nil
	}
	if len(db.patterns) > o.MaxPatterns {
		b.reason = "input pattern budget"
		return nil, report, nil
	}
	roots, predicates, ok := blockAOTValidate(db, o, b)
	if !ok {
		return nil, report, nil
	}
	var witnesses []BlockAOTWitness
	if !o.DisableWitnesses {
		candidates := blockAOTDiscover(db, roots, predicates, o, b, &report)
		if b.reason != "" || b.err != nil {
			return nil, report, nil
		}
		report.Candidates = len(candidates)
		witnesses = blockAOTSelect(db, roots, predicates, candidates, o, b, &report)
	}
	if b.reason != "" || b.err != nil {
		return nil, report, nil
	}
	report.Witnesses = witnesses
	certificateBytes := int64(len(report.Merges)) * int64(24+64*o.MaxWitnessLength)
	if !b.reserve(certificateBytes) {
		return nil, report, nil
	}
	if !blockAOTVerifyWitnessesBudget(db, &report, b) {
		if b.err != nil || b.reason != "" {
			return nil, report, nil
		}
		return nil, report, ErrInvalidDatabase
	}
	covered := make([]bool, len(db.patterns))
	if len(witnesses) != 0 {
		oracle := blockAOTBuildWitnessDFA(witnesses, predicates, o, b)
		if oracle == nil {
			return nil, report, nil
		}
		for pattern, start := range roots {
			if !b.spend(1) {
				return nil, report, nil
			}
			if start < 0 {
				continue
			}
			proof := blockAOTProve(db, start, pattern, predicates, oracle, o, b)
			report.Coverage = append(report.Coverage, proof)
			covered[pattern] = proof.Covered
			if b.reason != "" || b.err != nil {
				return nil, report, nil
			}
		}
	}
	for pattern, start := range roots {
		if !b.spend(1) {
			return nil, report, nil
		}
		if start < 0 {
			continue
		}
		if covered[pattern] {
			report.CoveredIDs = append(report.CoveredIDs, db.patterns[pattern].ID)
		} else {
			report.RemainingIDs = append(report.RemainingIDs, db.patterns[pattern].ID)
		}
	}
	source := make([]bool, len(db.patterns))
	for _, w := range witnesses {
		if !blockAOTSources(w.Proof, report.Merges, report.Paths, db, source, b) {
			return nil, report, nil
		}
	}
	for i, yes := range source {
		if !b.spend(1) {
			return nil, report, nil
		}
		if yes {
			report.WitnessSourceIDs = append(report.WitnessSourceIDs, db.patterns[i].ID)
		}
	}
	graph := blockAOTReducedGraph(db, roots, covered, source, o, b)
	if graph == nil {
		return nil, report, nil
	}
	report.GraphStates, report.GraphStarts = len(graph.states), len(graph.starts)
	raw := blockAOTDeterminize(graph, o, b)
	if raw == nil {
		return nil, report, nil
	}
	report.ByteClasses, report.DFAStates = len(raw.reps), len(raw.eof)
	plan, rounds := blockAOTMinimize(raw, o, b)
	if plan == nil {
		return nil, report, nil
	}
	report.MinimizationRounds, report.MinimizedStates = rounds, len(plan.eof)
	report.TableBytes = int64(len(plan.next)) * 2
	report.PlanBytes = report.TableBytes + int64(len(plan.eof)) + 352
	for _, yes := range plan.eof {
		if !b.spend(1) {
			return nil, report, nil
		}
		if yes {
			report.EOFStates++
		}
	}
	// The 24-byte provenance fits the existing conservative 352-byte plan
	// overhead and is also charged to the compiler allocation budget.
	if !b.reserve(24) {
		return nil, report, nil
	}
	plan.source, plan.sourcePatterns = db, len(db.patterns)
	if len(db.patterns) != 0 {
		plan.sourcePattern = &db.patterns[0]
	}
	return plan, report, nil
}

func blockAOTValidate(db *Database, o BlockAOTOptions, b *blockAOTBudget) ([]int, []BlockAOTByteSet, bool) {
	if db.mode != ModeBlock || db.requiresUTF8 || db.requiresEndBeforeFinalNL ||
		len(db.starts) != 0 || len(db.combinations) != 0 || db.trackAllStarts || db.reportAllStarts {
		b.reason = "unsupported block semantics"
		return nil, nil, false
	}
	if !b.reserve(int64(len(db.patterns))*256 + int64(len(db.states))*32) {
		return nil, nil, false
	}
	roots := make([]int, len(db.patterns))
	predicates := make([]BlockAOTByteSet, len(db.states))
	ordinal := 0
	ids := make(map[uint32]bool)
	for i, p := range db.patterns {
		if !b.spend(1) {
			return nil, nil, false
		}
		if ids[p.ID] {
			b.err = ErrInvalidDatabase
			return nil, nil, false
		}
		ids[p.ID] = true
		const allowed = FlagCaseless | FlagDotAll | FlagMultiline | FlagAllowEmpty | FlagSOMLeftmost | FlagLiteral
		if p.Flags & ^allowed != 0 || p.Ext != (ExpressionExtensions{}) || p.Quiet || p.Single || p.Combination {
			b.reason = "unsupported expression semantics"
			return nil, nil, false
		}
		roots[i] = -1
		if p.Fast {
			if len(p.Literal) == 0 {
				b.err = ErrInvalidDatabase
				return nil, nil, false
			}
			continue
		}
		if ordinal >= len(db.byteStarts) || p.Accept < 0 || p.Accept >= len(db.states) ||
			db.states[p.Accept].Kind != stateMatch || db.states[p.Accept].Pattern != i {
			b.err = ErrInvalidDatabase
			return nil, nil, false
		}
		roots[i] = db.byteStarts[ordinal]
		ordinal++
		if roots[i] < 0 || roots[i] >= len(db.states) {
			b.err = ErrInvalidDatabase
			return nil, nil, false
		}
	}
	if ordinal != len(db.byteStarts) {
		b.err = ErrInvalidDatabase
		return nil, nil, false
	}
	for i, s := range db.states {
		if !b.spend(1) {
			return nil, nil, false
		}
		for _, next := range [2]int{s.Out1, s.Out2} {
			if next < -1 || next >= len(db.states) {
				b.err = ErrInvalidDatabase
				return nil, nil, false
			}
		}
		switch s.Kind {
		case stateEpsilon, stateFail:
		case stateChar:
			if s.Special != 0 && s.Special != specialAnyByte {
				b.reason = "unsupported character predicate"
				return nil, nil, false
			}
			if len(s.Ranges)%2 != 0 || s.Out1 < 0 {
				b.err = ErrInvalidDatabase
				return nil, nil, false
			}
			if !b.spend(1280 * int64(1+len(s.Ranges))) {
				return nil, nil, false
			}
			for c := 0; c < 256; c++ {
				if matchesRune(&s, rune(c)) {
					predicates[i].add(byte(c))
				}
			}
		case stateAssert:
			if s.Assert != assertBeginLine && s.Assert != assertEndLine {
				b.reason = fmt.Sprintf("unsupported assertion %d", s.Assert)
				return nil, nil, false
			}
			if s.Out1 < 0 {
				b.err = ErrInvalidDatabase
				return nil, nil, false
			}
		case stateMatch:
			if s.Pattern < 0 || s.Pattern >= len(db.patterns) || db.patterns[s.Pattern].Accept != i || db.patterns[s.Pattern].Fast {
				b.err = ErrInvalidDatabase
				return nil, nil, false
			}
		default:
			b.reason = "unsupported NFA state"
			return nil, nil, false
		}
	}
	if !blockAOTValidateOwnership(db, roots, b) || !blockAOTValidateFast(db, o, b) {
		return nil, nil, false
	}
	return roots, predicates, true
}
