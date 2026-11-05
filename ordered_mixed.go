package acregexp

import (
	"fmt"
	"unicode/utf8"
)

// The global rune clock remains aligned to the original input even when a
// byte match ends inside a rune and a new non-overlap search starts there.
type mixedContext struct {
	start, end uint64
	value      rune
	prev       rune
	hasPrev    bool
}

func (m *orderedMachine) mixedPeek(final bool) (bool, error) {
	ctx := &m.mixedInput
	if m.pos < ctx.end {
		return true, nil
	}
	if ctx.start < ctx.end {
		m.graphemeState, _ = graphemeTransitionForProperty(m.graphemeState, graphemeProperty(ctx.value))
		ctx.prev, ctx.hasPrev = ctx.value, true
	}
	ctx.start, ctx.end = m.pos, m.pos
	ctx.value = 0
	offset := int(m.pos - m.base)
	if offset == len(m.buffer) {
		return false, nil
	}
	data := m.buffer[offset:]
	if !utf8.FullRune(data) && !final {
		return false, nil
	}
	value, width := utf8.DecodeRune(data)
	if value == utf8.RuneError && width == 1 {
		return false, fmt.Errorf("acregexp: invalid UTF-8 input at byte offset %d", m.pos)
	}
	ctx.value, ctx.end = value, m.pos+uint64(width)
	return true, nil
}

func (m *orderedMachine) runMixed(final bool, mode MatchMode, emit func(Match) bool) error {
	for {
		if !m.found && !m.done && m.haveMatch && len(m.raw) == 0 {
			ready, err := m.commit(final, mode, emit)
			if err != nil || !ready {
				return err
			}
			continue
		}
		hasNext, err := m.mixedPeek(final)
		if err != nil {
			return err
		}
		atEnd := m.pos == m.base+uint64(len(m.buffer))
		if !hasNext && (!final || !atEnd) {
			return nil
		}
		if m.found || m.done {
			if !hasNext {
				m.release(mode)
				return nil
			}
			m.prev, m.hasPrev = rune(m.buffer[int(m.pos-m.base)]), true
			m.pos++
			m.release(mode)
			continue
		}
		var next rune
		if hasNext {
			next = rune(m.buffer[int(m.pos-m.base)])
		}
		nextIsFinal := final && m.pos+1 == m.base+uint64(len(m.buffer))
		if !final && m.program.finalNewline && next == '\n' && m.pos+1 == m.base+uint64(len(m.buffer)) {
			return nil
		}
		m.prefix.prepare(m, final)
		m.mixedBoundary(next, hasNext, nextIsFinal, !hasNext, final)
		if m.updated && m.replay != nil {
			m.replay.discardPending()
		}
		if m.haveMatch && (len(m.closure) == 0 || !hasNext) {
			ready, err := m.commit(final, mode, emit)
			if err != nil || !ready {
				return err
			}
			continue
		}
		if !hasNext {
			m.done = true
			m.release(mode)
			return nil
		}
		m.next = m.next[:0]
		for _, thread := range m.closure {
			if thread.delay != 0 {
				thread.delay--
				m.next = append(m.next, thread)
				continue
			}
			state := &m.program.states[thread.state]
			value, delay := next, uint8(0)
			if m.program.stateUTF8[thread.state] {
				value = m.mixedInput.value
				delay = uint8(m.mixedInput.end - m.pos - 1)
			}
			if matchesRune(state, value) && state.Out1 >= 0 {
				m.next = append(m.next, orderedThread{
					state:  state.Out1,
					start:  thread.start,
					origin: thread.origin,
					delay:  delay,
				})
			}
		}
		m.raw, m.next = m.next, m.raw
		m.prev, m.hasPrev = next, true
		m.pos++
		m.steps++
		if err := m.rememberContinuation(); err != nil {
			return err
		}
		m.release(mode)
	}
}

// UTF-8 states are ready only on global rune boundaries. Between boundaries,
// delayed placeholders retain their original priority relative to byte paths.
// All UTF-8 threads share that clock, so state-only epsilon deduplication is
// still valid; no state can be simultaneously ready and delayed.
func (m *orderedMachine) mixedBoundary(next rune, hasNext, nextIsFinal, end, final bool) {
	m.updated = false
	m.stamp++
	if m.stamp == 0 {
		for index := range m.seen {
			m.seen[index] = 0
		}
		m.stamp = 1
	}
	m.closure = m.closure[:0]
	runeBoundary := m.pos == m.mixedInput.start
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
			at := m.pos + uint64(thread.delay)
			if m.replay != nil && m.replay.at(at).contains(thread.state, at) {
				m.replay.hits++
				continue
			}
			if thread.delay != 0 {
				m.closure = append(m.closure, thread)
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
					},
					orderedThread{
						state:  state.Out1,
						start:  thread.start,
						origin: thread.origin,
					})
			case stateAssert:
				if state.Assert == assertResetStart {
					thread.state, thread.start = state.Out1, m.pos
					m.stack = append(m.stack, thread)
					continue
				}
				prev, hasPrev, value, finalNext := m.prev, m.hasPrev, next, nextIsFinal
				if m.program.stateUTF8[thread.state] {
					prev, hasPrev, value = m.mixedInput.prev, m.mixedInput.hasPrev, m.mixedInput.value
					finalNext = final && m.mixedInput.end == m.base+uint64(len(m.buffer))
				}
				holds := assertionHoldsState(state, m.pos, prev, hasPrev, value, hasNext, finalNext, end, m.graphemeState)
				if end && m.pos == 0 && (state.Assert == assertNoWordBoundary || state.Assert == assertNoWordBoundaryUCP) {
					holds = true
				}
				if holds {
					m.stack = append(m.stack, orderedThread{
						state:  state.Out1,
						start:  thread.start,
						origin: thread.origin,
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
				m.matchMixed = m.mixedInput
				m.matchPattern, m.updated = state.Pattern, true
				return false
			}
		}
		return true
	}
	for _, thread := range m.raw {
		if !add(thread) {
			return
		}
	}
	if !m.haveMatch {
		m.seedRoots(add, runeBoundary, 0, next, hasNext)
	}
}
