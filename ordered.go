package acregexp

import (
	"context"
	"fmt"
	"regexp/syntax"
	"sort"
	"unicode/utf8"
)

const defaultMaxBufferedBytes = 64 << 20

type orderedProgram struct {
	states             []nfaState
	starts             []int
	ruleStarts         []int
	startRules         []int
	ids                []uint32
	utf8               bool
	finalNewline       bool
	emptyAccept        []bool
	mixed              bool
	hasMatchStartReset bool
	ruleUTF8           []bool
	stateUTF8          []bool
	prefix             *prefixIndex
	rootPrefix         *orderedRootPrefixIndex
	gate               *prefixIndex
	first              *firstSetIndex
	candidates         *orderedCandidateIndex
}

func compileOrderedProgram(ctx context.Context, rules []Rule, options Options, db *Database) (program *orderedProgram, err error) {
	ctx = normalizeCompileContext(ctx)
	defer func() {
		if recovered := recover(); recovered != nil {
			program = nil
			err = fmt.Errorf("acregexp: ordered compile panic prevented: %v", recovered)
		}
	}()
	if err := checkCompileContext(ctx); err != nil {
		return nil, err
	}
	fastByID := make(map[uint32]bool, len(db.patterns))
	for _, pattern := range db.patterns {
		fastByID[pattern.ID] = pattern.Fast
	}
	allFast := true
	for _, rule := range rules {
		allFast = allFast && fastByID[rule.ID]
	}
	if allFast {
		// Exact literals have no internal branch/quantifier precedence.
		return nil, nil
	}
	program = &orderedProgram{ids: make([]uint32, len(rules)), ruleUTF8: make([]bool, len(rules))}
	starts := make([]int, len(rules))
	stateEnds := make([]int, len(rules))
	compiler := nfaCompiler{ctx: ctx, ordered: true}
	maxStates := options.Limits.MaxNFAStates
	if maxStates <= 0 {
		maxStates = 1_000_000
	}
	for index, rule := range rules {
		if err := checkCompileContext(ctx); err != nil {
			return nil, err
		}
		rx, flags, special, parseErr :=
			preparePlanRuleContext(ctx, rule, options)
		if parseErr != nil {
			return nil, parseErr
		}
		if err := checkCompileContext(ctx); err != nil {
			return nil, err
		}
		mode := flags&FlagUTF8 != 0
		program.ruleUTF8[index] = mode
		program.utf8 = program.utf8 || mode
		program.mixed = program.mixed || mode != program.ruleUTF8[0]
		program.hasMatchStartReset =
			program.hasMatchStartReset || regexpContainsRune(rx, special.resetStart)
		program.finalNewline = program.finalNewline || regexpContainsRune(rx, special.endBeforeFinalNL)
		rx = normalizeOrderedRepeats(rx, special)
		remaining := maxStates - len(compiler.states)
		if remaining <= 0 || estimateStates(rx, remaining-1, special) >= remaining {
			return nil, &CompileError{Index: index, ID: rule.ID, Err: fmt.Errorf("ordered NFA exceeds MaxStates=%d", maxStates)}
		}
		compiler.special = special
		compiler.unicodeWord = flags&FlagUCP != 0
		begin := len(compiler.states)
		part, compileErr := compiler.compile(rx)
		if compileErr != nil {
			return nil, &CompileError{Index: index, ID: rule.ID, Err: compileErr}
		}
		accept := compiler.newState(nfaState{Kind: stateMatch, Out1: -1, Out2: -1, Pattern: index})
		if len(compiler.states) > maxStates {
			return nil, &CompileError{Index: index, ID: rule.ID, Err: fmt.Errorf("compiled ordered NFA exceeds MaxStates=%d", maxStates)}
		}
		compiler.patch(part.outs, accept)
		for state := begin; state < len(compiler.states); state++ {
			compiler.states[state].Pattern = index
		}
		starts[index] = part.start
		program.ids[index] = rule.ID
		stateEnds[index] = len(compiler.states)
	}
	if err := checkCompileContext(ctx); err != nil {
		return nil, err
	}
	order := make([]int, len(rules))
	for index := range order {
		if err := checkCompileContext(ctx); err != nil {
			return nil, err
		}
		order[index] = index
	}
	sort.Slice(order, func(i, j int) bool {
		left, right := rules[order[i]], rules[order[j]]
		if left.Priority != right.Priority {
			return left.Priority < right.Priority
		}
		return left.ID < right.ID
	})
	// Identical expressions have identical paths and search origins. Only
	// their first priority/ID winner can be selected by this ordered API.
	// Share that root so closure deduplication also shares their execution;
	// retain every original graph/root for proofs, limits and rule metadata.
	type rootKey struct {
		expr  string
		flags Flags
	}
	roots := make(map[rootKey]int, len(rules))
	for _, index := range order {
		key := rootKey{
			expr:  rules[index].Expr,
			flags: planRuleFlags(rules[index], options),
		}
		start, exists := roots[key]
		if !exists {
			start = starts[index]
			roots[key] = start
		}
		program.starts = append(program.starts, start)
		program.startRules = append(program.startRules, index)
	}
	program.ruleStarts = starts
	program.states = compiler.states
	if program.mixed {
		program.stateUTF8 = make([]bool, len(program.states))
		begin := 0
		for index, end := range stateEnds {
			if program.ruleUTF8[index] {
				for state := begin; state < end; state++ {
					program.stateUTF8[state] = true
				}
			}
			begin = end
		}
	}
	if options.MatchMode == FindAllNonOverlapping {
		program.emptyAccept = unconditionalAccept(program.states)
	}
	return program, nil
}

type orderedLiteralChain struct {
	root   int
	states []int
	runes  []rune
}

const minOrderedSharedPrefixRunes = 8

// shareOrderedLiteralPrefixes is deliberately narrower than language
// equivalence. It only runs for the complete ordered-NFA path, where no
// per-rule prefilter or whole-input gate can disagree about root eligibility.
// A shared linear byte prefix fans out in priority order after its last byte;
// every accepting suffix and rule metadata remains private.
func shareOrderedLiteralPrefixes(program *orderedProgram, rules []Rule, options Options) {
	if program == nil || !options.DisablePrefilter || program.utf8 || program.mixed ||
		program.prefix != nil || program.gate != nil || program.first != nil {
		return
	}
	maxStates := options.Limits.MaxNFAStates
	if maxStates <= 0 {
		maxStates = 1_000_000
	}
	groups := make(map[string][]orderedLiteralChain)
	var groupOrder []string
	seenRoots := make(map[int]struct{}, len(program.starts))
	for rank, rule := range program.startRules {
		if rank >= len(program.starts) || rule < 0 || rule >= len(rules) {
			continue
		}
		root := program.starts[rank]
		if _, exists := seenRoots[root]; exists {
			continue
		}
		chain := orderedLiteralChainFrom(program.states, root)
		if len(chain.runes) < minOrderedSharedPrefixRunes {
			continue
		}
		key := string(chain.runes[:4])
		if _, exists := groups[key]; !exists {
			groupOrder = append(groupOrder, key)
		}
		chain.root = root
		groups[key] = append(groups[key], chain)
		seenRoots[root] = struct{}{}
	}
	for _, key := range groupOrder {
		members := groups[key]
		if len(members) < 2 {
			continue
		}
		common := len(members[0].runes)
		for _, member := range members[1:] {
			if len(member.runes) < common {
				common = len(member.runes)
			}
			for index := 0; index < common; index++ {
				if member.runes[index] != members[0].runes[index] {
					common = index
					break
				}
			}
		}
		if common < minOrderedSharedPrefixRunes || len(program.states)+len(members)-1 > maxStates {
			continue
		}
		sharedRoot := members[0].root
		sharedLast := members[0].states[common-1]
		branch := -1
		for index := len(members) - 1; index >= 0; index-- {
			continuation := members[index].states[common-1]
			continuation = program.states[continuation].Out1
			if branch < 0 {
				branch = continuation
			} else {
				nextBranch := branch
				branch = len(program.states)
				program.states = append(program.states, nfaState{
					Kind:    stateEpsilon,
					Out1:    continuation,
					Out2:    nextBranch,
					Pattern: -1,
				})
			}
			for rank, root := range program.starts {
				if root == members[index].root {
					program.starts[rank] = sharedRoot
				}
			}
		}
		program.states[sharedLast].Out1 = branch
	}
}

func orderedLiteralChainFrom(states []nfaState, root int) orderedLiteralChain {
	chain := orderedLiteralChain{root: root}
	for steps := 0; root >= 0 && root < len(states) && steps <= len(states); steps++ {
		state := states[root]
		if state.Kind != stateChar || state.Fold || state.Any || state.AnyNoNL ||
			state.Special != 0 || len(state.Ranges) != 0 {
			break
		}
		chain.states = append(chain.states, root)
		chain.runes = append(chain.runes, state.Rune)
		root = state.Out1
	}
	return chain
}

// An unconditional epsilon acceptance at the next boundary will replace the
// current candidate and invalidate its pending evidence. Avoid recording that
// short-lived evidence on ordinary greedy/cache-hit paths.
func (m *orderedMachine) rememberContinuation() error {
	if m.replay == nil || !m.haveMatch {
		return nil
	}
	for _, thread := range m.raw {
		if m.program.emptyAccept[thread.state] {
			return nil
		}
	}
	return m.replay.record(m.pos, m.raw)
}

// A nullable x* must use (x+)? so that its first empty iteration reaches the
// exit before lower-priority consuming paths. A single split would revisit
// itself and suppress that path during epsilon deduplication.
func normalizeOrderedRepeats(rx *syntax.Regexp, special specialTokens) *syntax.Regexp {
	copyRX := *rx
	if len(rx.Sub) != 0 {
		copyRX.Sub = make([]*syntax.Regexp, len(rx.Sub))
		for index, child := range rx.Sub {
			copyRX.Sub[index] = normalizeOrderedRepeats(child, special)
		}
	}
	if rx.Op == syntax.OpStar && nullable(rx.Sub[0], special) {
		copyRX.Op = syntax.OpQuest
		copyRX.Sub = []*syntax.Regexp{{Op: syntax.OpPlus, Flags: rx.Flags, Sub: copyRX.Sub}}
	}
	return &copyRX
}

type orderedThread struct {
	state  int
	start  uint64
	origin uint64
	source uint32
	delay  uint8 // Mixed UTF-8 continuation: bytes until this state becomes ready.
}

type orderedMachine struct {
	program            *orderedProgram
	raw, next          []orderedThread
	closure            []orderedThread
	stack              []orderedThread
	seen               []uint32
	stamp              uint32
	pos                uint64
	prev               rune
	hasPrev            bool
	graphemeState      int
	candidate          Match
	haveMatch          bool
	matchPrev          rune
	matchHasPrev       bool
	matchGraphemeState int
	matchPattern       int
	matchSource        uint32
	matchOrigin        uint64
	updated            bool
	lastEnd            uint64
	haveLast           bool
	found              bool
	done               bool

	buffer []byte
	base   uint64
	head   int
	limit  int
	peak   int
	err    error
	budget *runtimeBudget
	cache  *orderedCache
	steps  uint64
	replay *replayMemo
	// A memo-pruned step is input-position-specific and must not enter the
	// position-independent DFA cache. Synchronize its live subset on re-entry.
	cacheDirty                 bool
	mixedInput                 mixedContext
	matchMixed                 mixedContext
	prefix                     *prefixMachine
	gate                       *ruleGateMachine
	gatedRoots                 []orderedGateRoot
	rootCandidates             []int
	rootMarks                  []uint32
	rootStamp                  uint32
	gateTail, gateByteTail     uint64
	prefixSkipped, stateVisits uint64
	firstSkipped               uint64

	// Only suppressed empty matches bypass capture callbacks, which otherwise
	// advance their own cursor. Ordinary scanners leave this nil.
	captureCursor *uint64
	// perStart emits the first ordered candidate for each search origin and
	// advances by one input unit, instead of advancing by the match end.
	perStart          bool
	trackSearchOrigin bool
	emitOrigin        func(Match, uint64) bool
}

func newOrderedMachine(program *orderedProgram, options Options) *orderedMachine {
	return newOrderedMachineMode(program, options, false, false)
}

func newOrderedMachinePerStart(program *orderedProgram, options Options) *orderedMachine {
	return newOrderedMachineMode(program, options, true,
		program != nil && program.hasMatchStartReset)
}

func newOrderedMachineWithOrigin(program *orderedProgram, options Options) *orderedMachine {
	return newOrderedMachineMode(program, options, false,
		program != nil && program.hasMatchStartReset)
}

func newOrderedMachineMode(
	program *orderedProgram,
	options Options,
	perStart, trackSearchOrigin bool,
) *orderedMachine {
	if program == nil {
		return nil
	}
	size := len(program.states)
	// Most expanded states are dormant. Start with one thread per root;
	// append grows each frontier when the input actually activates more.
	threads := len(program.starts)
	m := &orderedMachine{
		program:           program,
		raw:               make([]orderedThread, 0, threads),
		next:              make([]orderedThread, 0, threads),
		closure:           make([]orderedThread, 0, threads),
		stack:             make([]orderedThread, 0, 3*threads),
		seen:              make([]uint32, size),
		graphemeState:     grAny,
		perStart:          perStart,
		trackSearchOrigin: trackSearchOrigin,
	}
	if program.rootPrefix != nil {
		m.rootMarks = make([]uint32, len(program.starts))
	}
	m.initialize(options)
	return m
}

func (m *orderedMachine) reset(options Options) {
	// Retain this scanner's workspace and its deduplication epoch together.
	// Each closure advances the epoch; its wrap path clears seen before reuse.
	// Input, callbacks, errors, candidates and optimizer state start afresh.
	cache, replay := m.cache, m.replay
	perStart := m.perStart
	trackSearchOrigin := m.trackSearchOrigin
	emitOrigin := m.emitOrigin
	*m = orderedMachine{
		program:           m.program,
		raw:               m.raw[:0],
		next:              m.next[:0],
		closure:           m.closure[:0],
		stack:             m.stack[:0],
		rootCandidates:    m.rootCandidates[:0],
		rootMarks:         m.rootMarks,
		rootStamp:         m.rootStamp,
		seen:              m.seen,
		stamp:             m.stamp,
		budget:            m.budget,
		graphemeState:     grAny,
		cache:             cache,
		replay:            replay,
		perStart:          perStart,
		trackSearchOrigin: trackSearchOrigin,
		emitOrigin:        emitOrigin,
	}
	m.initialize(options)
}

func (m *orderedMachine) initialize(options Options) {
	m.limit = options.Limits.MaxBufferedBytes
	if m.limit <= 0 {
		m.limit = defaultMaxBufferedBytes
	}
	m.prefix = newPrefixMachine(m.program.prefix)
	m.gate = newRuleGate(m.program.gate)
	if options.EnableDFA && !m.trackSearchOrigin {
		promoteAfter := options.DFAPromoteAfter
		if promoteAfter == 0 {
			promoteAfter = defaultDFAPromoteAfter
		}
		config := lazyDFAConfig{
			maxStates: options.Limits.MaxDFAStates,
			maxBytes:  options.Limits.MaxDFABytes,
		}
		if m.cache == nil || !m.cache.reset() {
			m.cache = newOrderedCache(m.program, config, promoteAfter)
		} else {
			m.cache.promoteAfter = promoteAfter
		}
	} else {
		m.cache = nil
	}
	if !m.perStart && options.MatchMode == FindAllNonOverlapping {
		if m.replay == nil {
			m.replay = newReplayMemo(options.Limits.MaxReplayBytes)
		} else {
			m.replay.reset(options.Limits.MaxReplayBytes)
		}
	} else {
		m.replay = nil
	}
}

func (m *orderedMachine) rootThread(state int, source uint32) orderedThread {
	thread := orderedThread{state: state, start: m.pos, source: source}
	if m.trackSearchOrigin {
		thread.origin = m.pos
	}
	return thread
}

func (m *orderedMachine) searchOrigin(thread orderedThread) uint64 {
	if m.trackSearchOrigin {
		return thread.origin
	}
	return thread.start
}

func (m *orderedMachine) feed(data []byte, final bool, mode MatchMode, emit func(Match) bool) error {
	if m.err != nil {
		return m.err
	}
	m.materializeCachedRoots()
	m.gate.scan(data, final)
	if m.gate != nil && m.gate.rejected != 0 {
		// Only final input can prove a rule impossible over the entire
		// stream. Before final, no starts or live histories are discarded.
		m.compactGateRoots()
		live := m.raw[:0]
		for _, thread := range m.raw {
			if !m.gate.rejects(m.program.states[thread.state].Pattern) {
				live = append(live, thread)
			}
		}
		m.raw = live
		m.cache.invalidateTransitions()
		m.cacheDirty = true
		if m.gate.rejected == len(m.program.starts) && !m.haveMatch {
			m.done = true
		}
	}
	for len(data) != 0 {
		if m.head != 0 {
			copy(m.buffer, m.buffer[m.head:])
			m.buffer = m.buffer[:len(m.buffer)-m.head]
			m.base += uint64(m.head)
			m.head = 0
		}
		n := m.limit - len(m.buffer)
		if n <= 0 {
			m.err = fmt.Errorf("%w: ordered replay buffer exceeds MaxBufferedBytes=%d", ErrResourceLimit, m.limit)
			return m.err
		}
		if n > 32*1024 {
			n = 32 * 1024
		}
		if n > len(data) {
			n = len(data)
		}
		if cap(m.buffer)-len(m.buffer) < n {
			capacity := 2 * cap(m.buffer)
			if capacity < len(m.buffer)+n {
				capacity = len(m.buffer) + n
			}
			if capacity > m.limit {
				capacity = m.limit
			}
			if m.budget != nil {
				if err := m.budget.replace(runtimeInput, int64(capacity)); err != nil {
					m.err = err
					return err
				}
			}
			buffer := make([]byte, len(m.buffer), capacity)
			copy(buffer, m.buffer)
			m.buffer = buffer
		}
		m.buffer = append(m.buffer, data[:n]...)
		if len(m.buffer) > m.peak {
			m.peak = len(m.buffer)
		}
		data = data[n:]
		if err := m.run(final && len(data) == 0, mode, emit); err != nil {
			m.err = err
			return err
		}
	}
	if err := m.run(final, mode, emit); err != nil {
		m.err = err
		return err
	}
	return nil
}

func (m *orderedMachine) peek(pos uint64, final bool) (rune, int, error) {
	offset := int(pos - m.base)
	if offset == len(m.buffer) {
		return 0, 0, nil
	}
	if !m.program.utf8 {
		return rune(m.buffer[offset]), 1, nil
	}
	data := m.buffer[offset:]
	if !utf8.FullRune(data) && !final {
		return 0, 0, nil
	}
	r, width := utf8.DecodeRune(data)
	if r == utf8.RuneError && width == 1 {
		return 0, 0, fmt.Errorf("acregexp: invalid UTF-8 input at byte offset %d", pos)
	}
	return r, width, nil
}

func (m *orderedMachine) release(mode MatchMode) {
	keep := m.pos
	if m.perStart {
		if m.haveMatch && m.matchOrigin < keep {
			keep = m.matchOrigin
		}
		for _, thread := range m.raw {
			origin := m.searchOrigin(thread)
			if origin < keep {
				keep = origin
			}
		}
	} else if mode == FindAllNonOverlapping && m.haveMatch && uint64(m.candidate.End) < keep {
		keep = uint64(m.candidate.End)
	}
	m.head = int(keep - m.base)
}

// unresolvedStart returns the earliest search origin whose result can still
// change. It is used when an ordered fallback is merged with independent
// endpoint shards. A candidate remains unresolved while an older live thread
// can still produce a match, until the caller's global selector accepts or
// discards it.
func (m *orderedMachine) unresolvedStart() uint64 {
	if m == nil {
		return ^uint64(0)
	}
	if m.haveMatch {
		frontier := m.matchOrigin
		for _, thread := range m.raw {
			origin := m.searchOrigin(thread)
			if origin < frontier {
				frontier = origin
			}
		}
		return frontier
	}
	if m.found {
		if m.matchOrigin == ^uint64(0) {
			return ^uint64(0)
		}
		return m.matchOrigin + 1
	}
	if m.done {
		return ^uint64(0)
	}
	frontier := m.pos
	for _, thread := range m.raw {
		origin := m.searchOrigin(thread)
		if origin < frontier {
			frontier = origin
		}
	}
	return frontier
}

func (m *orderedMachine) run(final bool, mode MatchMode, emit func(Match) bool) error {
	if m.program.mixed {
		return m.runMixed(final, mode, emit)
	}
	for {
		if m.found || m.done {
			// Even after FindAny, UTF-8 validation covers supplied input.
			if m.pos == m.base+uint64(len(m.buffer)) {
				m.release(mode)
				return nil
			}
			r, width, err := m.peek(m.pos, final)
			if err != nil || width == 0 {
				return err
			}
			m.pos += uint64(width)
			m.prev, m.hasPrev = r, true
			m.graphemeState, _ = graphemeTransitionForProperty(m.graphemeState, graphemeProperty(r))
			m.release(mode)
			continue
		}
		if m.haveMatch && len(m.raw) == 0 {
			ready, err := m.commit(final, mode, emit)
			if err != nil || !ready {
				return err
			}
			continue
		}
		if m.prefix != nil && m.prefix.index.allAnchored &&
			!m.haveMatch && len(m.raw) == 0 {
			skipped, err := m.skipLiteralMisses(mode, final)
			if err != nil {
				return err
			}
			if skipped {
				continue
			}
		}
		r, width, err := m.peek(m.pos, final)
		if err != nil {
			return err
		}
		hasNext := width != 0
		atEnd := m.pos == m.base+uint64(len(m.buffer))
		if !hasNext && (!final || !atEnd) {
			return nil
		}
		if !final && m.program.finalNewline && r == '\n' && m.pos+uint64(width) == m.base+uint64(len(m.buffer)) {
			return nil
		}
		nextIsFinal := final && m.pos+uint64(width) == m.base+uint64(len(m.buffer))
		m.prefix.prepare(m, final)
		var proofs *replayPage
		if m.replay != nil {
			proofs = m.replay.at(m.pos)
		}
		useCache := hasNext && proofs == nil && m.cache != nil &&
			!m.perStart && !m.cache.frozen
		// Root-prefix filtering is position-sensitive: the active root set can
		// change at every search origin. A cached empty transition would
		// otherwise replay a prior origin's filtered root decision.
		if m.program.rootPrefix != nil {
			useCache = false
		}
		filtered := useCache && !m.haveMatch && m.prefix != nil && m.prefix.filtered
		if filtered {
			// With no live threads, certified roots that cannot consume
			// this byte leave the empty subset unchanged. Reuse only these
			// empty self-loops; do not grow rule-specific subset tables.
			value := byte(r)
			useCache = len(m.raw) == 0 &&
				m.prefix.index.firstMask[value/64]&(uint64(1)<<uint(value%64)) == 0
		}
		if useCache && m.cacheDirty {
			if len(m.raw) == 0 && !m.haveMatch {
				m.cache.current = m.cache.initial
			} else {
				m.cache.current = m.cache.intern(m.raw, m.haveMatch)
			}
			m.cacheDirty = false
			useCache = !m.cache.frozen
		}
		if useCache {
			var transition *orderedTransition
			if m.cache.current != nil {
				transition = m.cache.current.transitions[byte(r)]
			}
			if transition != nil {
				m.cache.observe(true)
				m.applyCached(transition, r)
				if m.replay != nil {
					if transition.pattern >= 0 {
						m.replay.discardPending()
					}
					if !transition.before {
						if err := m.rememberContinuation(); err != nil {
							return err
						}
					}
				}
				m.release(mode)
				continue
			}
			m.cache.observe(false)
		}
		m.boundary(r, hasNext, nextIsFinal, !hasNext, proofs)
		if m.updated && m.replay != nil {
			m.replay.discardPending()
		}
		if m.haveMatch && (len(m.closure) == 0 || !hasNext) {
			if useCache {
				m.cache.record(m, byte(r), nil, true)
			}
			ready, err := m.commit(final, mode, emit)
			if err != nil || !ready {
				return err
			}
			continue
		}
		if !hasNext {
			m.done = true
			return nil
		}
		m.next = m.next[:0]
		for _, thread := range m.closure {
			state := &m.program.states[thread.state]
			if matchesRune(state, r) && state.Out1 >= 0 {
				m.next = append(m.next, orderedThread{
					state:  state.Out1,
					start:  thread.start,
					origin: thread.origin,
					source: thread.source,
				})
			}
		}
		if useCache {
			m.cache.record(m, byte(r), m.next, false)
		} else if m.cache != nil && !m.cache.frozen {
			m.cacheDirty = true
		}
		m.raw, m.next = m.next, m.raw
		m.pos += uint64(width)
		m.steps++
		m.prev, m.hasPrev = r, true
		m.graphemeState, _ = graphemeTransitionForProperty(m.graphemeState, graphemeProperty(r))
		if err := m.rememberContinuation(); err != nil {
			return err
		}
		m.release(mode)
	}
}

// DFS epsilon expansion retains first-path precedence. Each state enters the
// closure at most once per boundary; there is no recursive/backtracking VM.
func (m *orderedMachine) boundary(next rune, hasNext, nextIsFinal, end bool, proofs *replayPage) {
	m.materializeCachedRoots()
	m.updated = false
	m.stamp++
	if m.stamp == 0 {
		for index := range m.seen {
			m.seen[index] = 0
		}
		m.stamp = 1
	}
	m.closure = m.closure[:0]
	add := func(seed orderedThread) bool {
		m.stack = append(m.stack[:0], seed)
		for len(m.stack) != 0 {
			thread := m.stack[len(m.stack)-1]
			m.stack = m.stack[:len(m.stack)-1]
			if thread.state < 0 || m.seen[thread.state] == m.stamp {
				continue
			}
			m.seen[thread.state] = m.stamp
			m.stateVisits++
			if proofs.contains(thread.state, m.pos) {
				m.replay.hits++
				continue
			}
			state := &m.program.states[thread.state]
			switch state.Kind {
			case stateEpsilon:
				m.stack = append(m.stack,
					orderedThread{
						state:  state.Out2,
						start:  thread.start,
						origin: thread.origin,
						source: thread.source,
					},
					orderedThread{
						state:  state.Out1,
						start:  thread.start,
						origin: thread.origin,
						source: thread.source,
					})
			case stateAssert:
				if state.Assert == assertResetStart {
					// Reset only the reported start tag. Queue position still
					// retains search-origin, rule and internal path precedence.
					thread.state, thread.start = state.Out1, m.pos
					m.stack = append(m.stack, thread)
					continue
				}
				holds := assertionHoldsState(state, m.pos, m.prev, m.hasPrev, next, hasNext, nextIsFinal, end, m.graphemeState)
				// Go permits \B on empty text. Keep this ordered-API rule
				// separate from the legacy all-endpoint assertion policy.
				if end && m.pos == 0 && (state.Assert == assertNoWordBoundary || state.Assert == assertNoWordBoundaryUCP) {
					holds = true
				}
				if holds {
					m.stack = append(m.stack, orderedThread{
						state:  state.Out1,
						start:  thread.start,
						origin: thread.origin,
						source: thread.source,
					})
				}
			case stateChar:
				m.closure = append(m.closure, thread)
			case stateMatch:
				m.candidate = Match{RuleID: m.program.ids[state.Pattern], Start: int64(thread.start), End: int64(m.pos)}
				m.matchOrigin = m.searchOrigin(thread)
				m.haveMatch = true
				m.matchPrev, m.matchHasPrev = m.prev, m.hasPrev
				m.matchGraphemeState = m.graphemeState
				m.matchPattern, m.matchSource, m.updated = state.Pattern, thread.source, true
				return false
			}
		}
		return true
	}
	for index, seed := range m.raw {
		seed.source = uint32(index)
		if !add(seed) {
			return
		}
	}
	if !m.haveMatch {
		if m.prefix != nil && m.prefix.skipRoots {
			m.prefixSkipped += uint64(len(m.program.starts))
			return
		}
		m.seedRoots(add, true, uint32(len(m.raw)), next, hasNext)
	}
}

func (m *orderedMachine) advancePerStart(final bool) (uint64, rune, bool, bool, bool, error) {
	origin := m.matchOrigin
	if origin < m.base || origin > m.base+uint64(len(m.buffer)) {
		return 0, 0, false, false, false,
			fmt.Errorf("acregexp: ordered fallback lost search origin")
	}
	if !m.program.mixed {
		r, width, err := m.peek(origin, final)
		if err != nil {
			return 0, 0, false, false, false, err
		}
		if width == 0 {
			if !final {
				return 0, 0, false, false, false, nil
			}
			return origin, 0, false, true, true, nil
		}
		return origin + uint64(width), r, true, false, true, nil
	}
	offset := int(origin - m.base)
	if offset == len(m.buffer) {
		if !final {
			return 0, 0, false, false, false, nil
		}
		return origin, 0, false, true, true, nil
	}
	if m.program.ruleUTF8[m.matchPattern] {
		data := m.buffer[offset:]
		if !utf8.FullRune(data) && !final {
			return 0, 0, false, false, false, nil
		}
		r, width := utf8.DecodeRune(data)
		if r == utf8.RuneError && width == 1 {
			return 0, 0, false, false, false,
				fmt.Errorf("acregexp: invalid UTF-8 input at byte offset %d", origin)
		}
		return origin + uint64(width), r, true, false, true, nil
	}
	return origin + 1, rune(m.buffer[offset]), true, false, true, nil
}

func (m *orderedMachine) commit(final bool, mode MatchMode, emit func(Match) bool) (bool, error) {
	match := m.candidate
	end := uint64(match.End)
	nextPos := end
	prev, hasPrev := m.matchPrev, m.matchHasPrev
	nextGraphemeState := m.matchGraphemeState
	empty := match.Start == match.End
	if m.perStart && mode != FindAny {
		var done bool
		var ready bool
		var err error
		nextPos, prev, hasPrev, done, ready, err = m.advancePerStart(final)
		if err != nil {
			return false, err
		}
		if !ready {
			return false, nil
		}
		if done {
			m.done = true
		}
	} else if empty && mode == FindAllNonOverlapping {
		var r rune
		var width int
		var err error
		if m.program.mixed {
			if end < m.matchMixed.end {
				width = 1
				if m.program.ruleUTF8[m.matchPattern] {
					width = int(m.matchMixed.end - end)
				}
				r = rune(m.buffer[int(end-m.base)+width-1])
			}
		} else {
			r, width, err = m.peek(end, final)
		}
		if err != nil {
			return false, err
		}
		if width == 0 && !final {
			return false, nil
		}
		if width == 0 {
			m.done = true
		} else {
			nextPos += uint64(width)
			prev, hasPrev = r, true
			nextGraphemeState, _ = graphemeTransitionForProperty(m.graphemeState, graphemeProperty(r))
		}
	}
	// Like Go FindAll, ignore an empty match adjacent to the previous match.
	if m.replay != nil {
		if err := m.replay.confirm(); err != nil {
			return false, err
		}
	}
	suppress := !m.perStart && empty && m.haveLast && m.lastEnd == end
	if !suppress {
		if m.emitOrigin != nil {
			if !m.emitOrigin(match, m.matchOrigin) {
				return false, ErrScanTerminated
			}
		} else if emit != nil && !emit(match) {
			return false, ErrScanTerminated
		}
		m.lastEnd, m.haveLast = end, true
	} else if m.captureCursor != nil {
		*m.captureCursor = nextPos
	}
	m.haveMatch = false
	m.raw = m.raw[:0]
	if m.cache != nil && !m.cache.frozen {
		m.cache.current = m.cache.initial
		m.cacheDirty = false
	}
	if mode == FindAny {
		m.found = true
	} else {
		m.pos, m.prev, m.hasPrev = nextPos, prev, hasPrev
		m.graphemeState = nextGraphemeState
		if m.prefix != nil {
			m.prefix.resume(nextPos)
		}
		if m.program.mixed && !m.perStart {
			m.mixedInput = m.matchMixed
		}
		if m.replay != nil {
			m.replay.advance(nextPos)
		}
	}
	m.release(mode)
	return true, nil
}
