package acregexp

import (
	"context"
	"fmt"
	"regexp/syntax"
	"strconv"
	"strings"
	"unicode/utf8"
)

const defaultMaxCaptureBytes = 64 << 20

// Capture is a numbered capture's byte range. Captures[0] is the reported
// whole match. A nonparticipating group has Start=End=-1, distinct from an
// empty participating group. Name is empty for unnamed groups and group zero.
type Capture struct {
	Name       string
	Start, End int64
}

// CaptureMatch adds caller-owned capture ranges to a plan-level Match.
// The captures remain valid and may be modified after the callback returns.
type CaptureMatch struct {
	Match
	Captures []Capture
}

// ScanCaptures scans one complete input with the Program's match policy,
// then confirms the winning paths with capture tags. It is an explicit slow
// path: ordinary ScanBytes/ScanReader do not allocate or copy capture tags.
//
// Anchors, boundaries and byte/UTF-8 offsets use the original input, not a
// sliced match. Captures can precede Match.Start when \K resets that start.
// Input must remain unchanged during this call. A false callback returns
// ErrScanTerminated. A nil callback performs ordinary validation/scanning
// without constructing confirmation programs or capture results.
//
// This complete-input API does not add capture reporting to Scanner's
// streaming methods or the legacy all-endpoint Database API.
func (p *Program) ScanCaptures(data []byte, emit func(CaptureMatch) bool) error {
	return p.ScanCapturesContext(context.Background(), data, emit)
}

// ScanCapturesContext is ScanCaptures with bounded cancellation checks around
// the ordinary scan, capture compilation and confirmation steps.
func (p *Program) ScanCapturesContext(
	ctx context.Context,
	data []byte,
	emit func(CaptureMatch) bool,
) error {
	return p.scanCapturesWithBudgetContext(ctx, data, emit, nil)
}

func (p *Program) scanCapturesWithBudget(
	data []byte,
	emit func(CaptureMatch) bool,
	budget *runtimeBudget,
) error {
	return p.scanCapturesWithBudgetContext(context.Background(), data, emit, budget)
}

func (p *Program) scanCapturesWithBudgetContext(
	ctx context.Context,
	data []byte,
	emit func(CaptureMatch) bool,
	budget *runtimeBudget,
) error {
	if p == nil || p.db == nil {
		return ErrInvalidProgram
	}
	if err := scanContextError(ctx); err != nil {
		return err
	}
	if budget == nil {
		budget = newRuntimeBudget(p.options.Limits.MaxRuntimeBytes)
	}
	scanner := p.newScannerWithBudget(budget)
	if scanner == nil {
		return ErrInvalidScanner
	}
	scanner.outputBudgetOff = true
	if emit == nil {
		return scanner.ScanBytesContext(ctx, data, true, nil)
	}
	remaining := p.options.Limits.MaxCaptureBytes
	if remaining == 0 {
		remaining = defaultMaxCaptureBytes
	}
	var cursor uint64
	scanner.captureCursor = &cursor
	if scanner.ordered != nil {
		scanner.ordered.captureCursor = &cursor
	}
	for _, fallback := range scanner.orderedFallbacks {
		fallback.captureCursor = &cursor
	}
	if len(scanner.orderedFallbacks) == 0 && scanner.orderedFallback != nil {
		scanner.orderedFallback.captureCursor = &cursor
	}
	var indexes map[uint32]int
	verifiers := make(map[uint32]*captureVerifier)
	var captureErr error
	var captureUsed int64
	var emitted uint64
	err := scanner.ScanBytesContext(ctx, data, true, func(match Match) bool {
		if captureErr = scanContextError(ctx); captureErr != nil {
			return false
		}
		if indexes == nil {
			charge := int64(len(p.rules))*64 + 128
			if charge > remaining {
				captureErr = fmt.Errorf("%w: capture rule index exceeds MaxCaptureBytes", ErrResourceLimit)
				return false
			}
			captureUsed += charge
			if captureErr = scanner.replaceCaptureBudget(captureUsed); captureErr != nil {
				return false
			}
			remaining -= charge
			indexes = make(map[uint32]int, len(p.rules))
			for index, rule := range p.rules {
				indexes[rule.rule.ID] = index
			}
		}
		v := verifiers[match.RuleID]
		if v == nil {
			var charge int64
			if captureErr = scanContextError(ctx); captureErr != nil {
				return false
			}
			v, charge, captureErr = compileCapture(p.rules[indexes[match.RuleID]].rule, p.options, remaining)
			if captureErr != nil {
				return false
			}
			if captureErr = scanContextError(ctx); captureErr != nil {
				return false
			}
			captureUsed += charge
			if captureErr = scanner.replaceCaptureBudget(captureUsed); captureErr != nil {
				return false
			}
			remaining -= charge
			verifiers[match.RuleID] = v
		}
		if scanner.ordered == nil {
			if p.options.MatchMode == FindAllOverlapping {
				cursor = uint64(match.Start)
			} else {
				cursor = uint64(scanner.cursor)
			}
		}
		var captures []Capture
		if captureErr = scanContextError(ctx); captureErr != nil {
			return false
		}
		captures, captureErr = v.confirmContext(ctx, data, cursor, match)
		if captureErr != nil {
			return false
		}
		if p.options.Limits.MaxOutputMatches > 0 &&
			emitted >= uint64(p.options.Limits.MaxOutputMatches) {
			captureErr = fmt.Errorf("%w: output callback count exceeds MaxOutputMatches=%d",
				ErrResourceLimit, p.options.Limits.MaxOutputMatches)
			return false
		}
		emitted++
		if !emit(CaptureMatch{Match: match, Captures: captures}) {
			return false
		}
		if captureErr = scanContextError(ctx); captureErr != nil {
			return false
		}
		if scanner.ordered != nil ||
			len(scanner.orderedFallbacks) != 0 ||
			scanner.orderedFallback != nil {
			// Keep ordinary commits free of capture work. Only an ignored
			// adjacent empty match needs the ordered machine's cursor hook.
			cursor = uint64(match.End)
			if match.Start == match.End && cursor < uint64(len(data)) {
				width := 1
				if v.utf8 {
					_, width = utf8.DecodeRune(data[int(cursor):])
				}
				cursor += uint64(width)
			}
		}
		return true
	})
	if captureErr != nil {
		return captureErr
	}
	if err == nil {
		return scanContextError(ctx)
	}
	return err
}

// Tags are side metadata on private epsilon states; normal NFA kinds,
// Database serialization and the non-capture compiler output are unchanged.
type captureCompile struct {
	groups  map[int]int
	actions map[int]int
}

type captureVerifier struct {
	states                  []nfaState
	start                   int
	utf8                    bool
	allEndpoints            bool
	resetStart              bool
	names                   []string
	actions                 map[int]int
	raw, next, stack        []int
	rawTags, nextTags, tags []int64
	seed, best              []int64
	seen                    []uint32
	stamp                   uint32
	visits                  uint64
}

// Label only user captures before the shared parser inserts private \K
// wrappers. Logical numbers may be reused by branch-reset alternatives.
// This pass does not change the ordinary compiler or serialized databases.
func labelCaptureGroups(pattern string) (string, []string, map[string]int, error) {
	type scope struct {
		noAuto      bool
		branchReset bool
		base, max   int
	}
	var out strings.Builder
	out.Grow(len(pattern))
	names := []string{""}
	labels := make(map[string]int)
	stack := make([]scope, 0, 8)
	number, noAuto, quoted := 0, false, false
	for i := 0; i < len(pattern); i++ {
		ch := pattern[i]
		if ch == '\\' && i+1 < len(pattern) {
			next := pattern[i+1]
			if next == 'Q' {
				quoted = true
			} else if next == 'E' {
				quoted = false
			}
			out.WriteString(pattern[i : i+2])
			i++
			continue
		}
		if quoted {
			out.WriteByte(ch)
			continue
		}
		if ch == '[' {
			if end := findCharacterClassEnd(pattern, i); end >= 0 {
				out.WriteString(pattern[i : end+1])
				i = end
				continue
			}
		}
		if ch == '|' && len(stack) != 0 {
			top := &stack[len(stack)-1]
			if top.branchReset {
				if number > top.max {
					top.max = number
				}
				number = top.base
			}
		}
		if ch == ')' && len(stack) != 0 {
			top := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			noAuto = top.noAuto
			if top.branchReset && top.max > number {
				number = top.max
			}
		}
		if ch != '(' {
			out.WriteByte(ch)
			continue
		}
		if strings.HasPrefix(pattern[i:], "(?#") {
			if end := strings.IndexByte(pattern[i+3:], ')'); end >= 0 {
				i += end + 3
				continue
			}
		}
		if strings.HasPrefix(pattern[i:], "(?n)") || strings.HasPrefix(pattern[i:], "(?-n)") {
			noAuto = pattern[i+2] == 'n'
			i += strings.IndexByte(pattern[i:], ')')
			continue
		}
		if strings.HasPrefix(pattern[i:], "(?J)") || strings.HasPrefix(pattern[i:], "(?-J)") {
			i += strings.IndexByte(pattern[i:], ')')
			continue
		}
		top := scope{noAuto: noAuto}
		switch {
		case strings.HasPrefix(pattern[i:], "(?|"):
			top.branchReset, top.base, top.max = true, number, number
			stack = append(stack, top)
			out.WriteString("(?:")
			i += 2
			continue
		case strings.HasPrefix(pattern[i:], "(?n:"):
			stack = append(stack, top)
			noAuto = true
			out.WriteString("(?:")
			i += 3
			continue
		}
		stack = append(stack, top)
		name, header, terminator := "", 0, byte('>')
		if strings.HasPrefix(pattern[i:], "(?P<") {
			header = 4
		} else if strings.HasPrefix(pattern[i:], "(?<") && i+3 < len(pattern) &&
			pattern[i+3] != '=' && pattern[i+3] != '!' {
			header = 3
		} else if strings.HasPrefix(pattern[i:], "(?'") {
			header = 3
			terminator = '\''
		}
		if header != 0 {
			end := strings.IndexByte(pattern[i+header:], terminator)
			if end < 0 {
				return "", nil, nil, fmt.Errorf("acregexp: unterminated capture name")
			}
			name = pattern[i+header : i+header+end]
			i += header + end
		} else if i+1 < len(pattern) && pattern[i+1] == '?' {
			out.WriteByte(ch)
			continue
		} else if noAuto {
			out.WriteString("(?:")
			continue
		}
		number++
		if number == len(names) {
			names = append(names, name)
		} else if name != "" {
			if names[number] != "" && names[number] != name {
				return "", nil, nil, fmt.Errorf("acregexp: capture %d has conflicting branch-reset names", number)
			}
			names[number] = name
		}
		label := "acCapture" + strconv.Itoa(number)
		labels[label] = number
		out.WriteString("(?P<")
		out.WriteString(label)
		out.WriteByte('>')
	}
	return out.String(), names, labels, nil
}

func captureGroups(rx *syntax.Regexp, labels map[string]int) map[int]int {
	groups := make(map[int]int)
	stack := []*syntax.Regexp{rx}
	for len(stack) != 0 {
		node := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if node.Op == syntax.OpCapture {
			if number, user := labels[node.Name]; user {
				groups[node.Cap] = number
			}
		}
		stack = append(stack, node.Sub...)
	}
	return groups
}

// Every stack slot has an independent tag vector. The fixed allowance
// includes compiler states/maps/headers; class storage is added separately.
// This is retained verifier/workspace accounting, not a Go heap peak bound.
func captureCharge(states, slots int, ranges int64) (int64, bool) {
	cells := int64(states) * int64(slots)
	if states <= 0 || slots < 2 || cells > int64(int(^uint(0)>>1))/2 {
		return 0, false
	}
	charge := int64(states)*292 + cells*32 + int64(slots)*80 + ranges + 512
	return charge, true
}

func compileCapture(rule Rule, options Options, remaining int64) (*captureVerifier, int64, error) {
	flags := planRuleFlags(rule, options)
	return compileCapturePattern(rule.Expr, flags, options, remaining)
}

func compileCaptureExpression(expression Expression, options Options, remaining int64) (*captureVerifier, int64, error) {
	if expression.Flags&FlagCombination != 0 {
		return nil, 0, fmt.Errorf("%w: logical combinations have no capture path", ErrCaptureUnavailable)
	}
	if expression.Flags&FlagPrefilter != 0 {
		return nil, 0, fmt.Errorf("%w: prefilter expressions may produce false positives",
			ErrCaptureUnavailable)
	}
	pattern := expression.Pattern
	flags := expression.Flags | FlagAllowEmpty
	if flags&FlagLiteral != 0 {
		var err error
		pattern, err = literalExpressionPattern(pattern, flags)
		if err != nil {
			return nil, 0, err
		}
		flags &^= FlagLiteral
	}
	return compileCapturePattern(pattern, flags, options, remaining)
}

func compileCapturePattern(pattern string, flags Flags, options Options, remaining int64) (*captureVerifier, int64, error) {
	exhausted := func() (*captureVerifier, int64, error) {
		return nil, 0, fmt.Errorf("%w: capture confirmation exceeds MaxCaptureBytes", ErrResourceLimit)
	}
	if remaining < 512 {
		return exhausted()
	}
	var err error
	pattern, flags, err = rewriteControlVerbs(pattern, flags)
	if err != nil {
		return nil, 0, err
	}
	pattern, names, labels, err := labelCaptureGroups(rewriteExtendedSyntax(pattern))
	if err != nil {
		return nil, 0, err
	}
	rx, flags, special, err := parsePattern(pattern, flags)
	if err != nil {
		return nil, 0, err
	}
	groups := captureGroups(rx, labels)
	rx = normalizeOrderedRepeats(rx.Simplify(), special)
	maxStates := options.Limits.MaxNFAStates
	if maxStates <= 0 {
		maxStates = 1_000_000
	}
	states := estimateStates(rx, maxStates, special)
	var ranges int64
	stack := []*syntax.Regexp{rx}
	for len(stack) != 0 {
		node := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		extra := 0
		if node.Op == syntax.OpCapture {
			if _, ok := groups[node.Cap]; ok {
				extra = 2
			}
		}
		if node.Op == syntax.OpAlternate && len(node.Sub) > 2 {
			extra += len(node.Sub) - 2
		}
		if node.Op == syntax.OpCharClass {
			ranges += int64(len(node.Rune)) * 8
			if charClassHasSingleton(node.Rune, special.crNotLF) {
				extra += 2
			}
		}
		if extra > maxStates-states {
			return nil, 0, fmt.Errorf("%w: capture NFA exceeds MaxNFAStates", ErrResourceLimit)
		}
		states += extra
		stack = append(stack, node.Sub...)
	}
	if states >= maxStates {
		return nil, 0, fmt.Errorf("%w: capture NFA exceeds MaxNFAStates", ErrResourceLimit)
	}
	states++ // Final acceptance.
	slots := len(names) * 2
	charge, fits := captureCharge(states, slots, ranges)
	if !fits || charge > remaining {
		return exhausted()
	}
	tags := &captureCompile{groups: groups, actions: make(map[int]int)}
	c := nfaCompiler{ordered: true, special: special, unicodeWord: flags&FlagUCP != 0, capture: tags}
	part, err := c.compile(rx)
	if err != nil {
		return nil, 0, err
	}
	accept := c.newState(nfaState{Kind: stateMatch, Out1: -1, Out2: -1})
	c.patch(part.outs, accept)
	if len(c.states) > states {
		return nil, 0, fmt.Errorf("%w: capture NFA estimate exceeded", ErrResourceLimit)
	}
	v := &captureVerifier{
		states: c.states, start: part.start, utf8: flags&FlagUTF8 != 0,
		allEndpoints: options.MatchMode == FindAllOverlapping,
		resetStart:   regexpContainsRune(rx, special.resetStart), names: names, actions: tags.actions,
		raw: make([]int, 0, states), next: make([]int, 0, states), stack: make([]int, 0, states*2),
		rawTags: make([]int64, states*slots), nextTags: make([]int64, states*slots), tags: make([]int64, states*slots*2),
		seed: make([]int64, slots), best: make([]int64, slots), seen: make([]uint32, states),
	}
	return v, charge, nil
}

func (v *captureVerifier) push(state int, tags []int64) {
	if state < 0 {
		return
	}
	offset := len(v.stack) * len(v.seed)
	copy(v.tags[offset:offset+len(v.seed)], tags)
	v.stack = append(v.stack, state)
}

// Expand in first-path order, copying tags only in this opt-in verifier.
// A first acceptance prunes lower-priority paths just like the ordered VM.
func (v *captureVerifier) add(state int, tags []int64, pos int, prev, next rune, width, inputLen, matchEnd int,
	graphemeState int) bool {
	slots := len(v.seed)
	v.stack = v.stack[:0]
	v.push(state, tags)
	for len(v.stack) != 0 {
		index := len(v.stack) - 1
		state := v.stack[index]
		values := v.tags[index*slots : (index+1)*slots]
		v.stack = v.stack[:index]
		if v.seen[state] == v.stamp {
			continue
		}
		v.seen[state] = v.stamp
		v.visits++
		if slot, ok := v.actions[state]; ok {
			values[slot] = int64(pos)
		}
		instruction := &v.states[state]
		switch instruction.Kind {
		case stateEpsilon:
			v.push(instruction.Out2, values)
			v.push(instruction.Out1, values)
		case stateAssert:
			if instruction.Assert == assertResetStart {
				values[0] = int64(pos)
				v.push(instruction.Out1, values)
				continue
			}
			holds := assertionHoldsState(instruction, uint64(pos), prev, pos > 0, next,
				width != 0, pos+width == inputLen, pos == inputLen, graphemeState)
			if pos == 0 && inputLen == 0 &&
				(instruction.Assert == assertNoWordBoundary || instruction.Assert == assertNoWordBoundaryUCP) {
				holds = true
			}
			if holds {
				v.push(instruction.Out1, values)
			}
		case stateChar:
			if pos < matchEnd && width != 0 && matchesRune(instruction, next) && instruction.Out1 >= 0 {
				offset := len(v.next) * slots
				copy(v.nextTags[offset:offset+slots], values)
				v.next = append(v.next, instruction.Out1)
			}
		case stateMatch:
			if v.allEndpoints && pos != matchEnd {
				continue
			}
			copy(v.best, values)
			v.best[1] = int64(pos)
			return false
		}
	}
	return true
}

// The first pass has already proved the winning endpoint. Stop confirmation
// there, while assertions still inspect the original surrounding input.
// Re-running failed greedy suffixes beyond it could otherwise be quadratic.
func (v *captureVerifier) confirm(data []byte, cursor uint64, match Match) ([]Capture, error) {
	return v.confirmContext(context.Background(), data, cursor, match)
}

func (v *captureVerifier) confirmContext(
	ctx context.Context,
	data []byte,
	cursor uint64,
	match Match,
) ([]Capture, error) {
	pos, end := int(cursor), int(match.End)
	if v.utf8 {
		for pos < len(data) && !utf8.RuneStart(data[pos]) {
			pos++
		}
	}
	graphemeState := grAny
	for offset := 0; offset < pos; {
		r, width := rune(data[offset]), 1
		if v.utf8 {
			r, width = utf8.DecodeRune(data[offset:])
		}
		graphemeState, _ = graphemeTransitionForProperty(graphemeState, graphemeProperty(r))
		offset += width
	}
	v.raw, v.next = v.raw[:0], v.next[:0]
	for index := range v.seed {
		v.seed[index], v.best[index] = -1, -1
	}
	haveMatch := false
	for pos <= end {
		if err := scanContextError(ctx); err != nil {
			return nil, err
		}
		var next, prev rune
		width := 0
		if pos < len(data) {
			next, width = rune(data[pos]), 1
			if v.utf8 {
				next, width = utf8.DecodeRune(data[pos:])
			}
		}
		if pos > 0 {
			prev = rune(data[pos-1])
			if v.utf8 {
				prev, _ = utf8.DecodeLastRune(data[:pos])
			}
		}
		v.stamp++
		if v.stamp == 0 {
			for index := range v.seen {
				v.seen[index] = 0
			}
			v.stamp = 1
		}
		v.next = v.next[:0]
		for index, state := range v.raw {
			tags := v.rawTags[index*len(v.seed) : (index+1)*len(v.seed)]
			if !v.add(state, tags, pos, prev, next, width, len(data), end, graphemeState) {
				haveMatch = true
				break
			}
		}
		if !haveMatch {
			v.seed[0] = int64(pos)
			if !v.add(v.start, v.seed, pos, prev, next, width, len(data), end, graphemeState) {
				haveMatch = true
			}
		}
		if pos == end {
			break
		}
		v.raw, v.next = v.next, v.raw
		v.rawTags, v.nextTags = v.nextTags, v.rawTags
		if width != 0 {
			graphemeState, _ = graphemeTransitionForProperty(graphemeState, graphemeProperty(next))
		}
		pos += width
	}
	if !haveMatch || v.best[0] != match.Start || v.best[1] != match.End {
		return nil, fmt.Errorf("acregexp: capture confirmation differs for rule %d at [%d,%d)",
			match.RuleID, match.Start, match.End)
	}
	result := make([]Capture, len(v.names))
	for index, name := range v.names {
		result[index] = Capture{Name: name, Start: v.best[index*2], End: v.best[index*2+1]}
	}
	return result, nil
}
