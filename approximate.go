package acregexp

import (
	"fmt"
	"regexp/syntax"
)

// compileApproxRegexp takes the product of the byte NFA and an error counter.
// Literal expressions retain their original compiler and serialized graph.
func (c *nfaCompiler) compileApproxRegexp(rx *syntax.Regexp, distance int, hamming bool, pattern, limit int) (fragment, int, error) {
	if err := c.checkContext(); err != nil {
		return fragment{}, 0, err
	}
	base := &nfaCompiler{ctx: c.ctx, unicodeWord: c.unicodeWord, special: c.special}
	part, err := base.compile(rx)
	if err != nil {
		return fragment{}, 0, err
	}
	end := base.newState(nfaState{Kind: stateMatch, Out1: -1, Out2: -1})
	base.patch(part.outs, end)

	chars := 0
	for i := range base.states {
		if err := c.checkContext(); err != nil {
			return fragment{}, 0, err
		}
		state := &base.states[i]
		if state.Kind == stateAssert {
			return fragment{}, 0, fmt.Errorf("approximate matching does not support assertions or match-start resets")
		}
		if state.Kind != stateChar {
			continue
		}
		// A Unicode-only predicate denotes no byte transition. Deleting or
		// substituting it must not manufacture words from an empty language.
		possible := false
		for b := rune(0); b <= 0xff; b++ {
			if matchesRune(state, b) {
				possible = true
				break
			}
		}
		if !possible {
			*state = nfaState{Kind: stateFail, Out1: -1, Out2: -1}
		} else {
			chars++
		}
	}
	width := distance + 1
	extra := 5 // Three character branches and two epsilon tails per edit layer.
	if hamming {
		extra = 2 // Exact and substitution branches.
	}
	needed := int64(len(base.states))*int64(width) + int64(chars)*int64(distance)*int64(extra) + 1
	if !hamming {
		needed += int64(distance) // Insertions after the base accept state.
	}
	if needed > int64(limit) {
		return fragment{}, 0, fmt.Errorf("approximate expression exceeds remaining MaxStates=%d", limit)
	}

	accept := c.newState(nfaState{Kind: stateMatch, Out1: -1, Out2: -1, Pattern: pattern})
	grid := len(c.states)
	for i := 0; i < len(base.states)*width; i++ {
		c.newState(nfaState{Kind: stateEpsilon, Out1: -1, Out2: -1})
	}
	at := func(state, used int) int {
		if state < 0 {
			return -1
		}
		return grid + state*width + used
	}
	anyByte := func(out int) int {
		return c.newState(nfaState{Kind: stateChar, Out1: out, Out2: -1, Special: specialAnyByte})
	}
	for i, state := range base.states {
		if err := c.checkContext(); err != nil {
			return fragment{}, 0, err
		}
		for used := 0; used <= distance; used++ {
			if err := c.checkContext(); err != nil {
				return fragment{}, 0, err
			}
			entry := at(i, used)
			switch state.Kind {
			case stateFail:
				c.states[entry] = state
			case stateEpsilon:
				c.states[entry].Out1 = at(state.Out1, used)
				c.states[entry].Out2 = at(state.Out2, used)
			case stateMatch:
				c.states[entry].Out1 = accept
				if !hamming && used < distance {
					insertion := anyByte(at(i, used+1))
					c.states[entry].Out2 = insertion
				}
			case stateChar:
				exact := state
				exact.Out1, exact.Out2 = at(state.Out1, used), -1
				if used == distance {
					c.states[entry] = exact
					continue
				}
				// Charging a substitution even for a matching byte is safe:
				// the exact transition always supplies the lower-cost path.
				branches := []int{c.newState(exact), anyByte(at(state.Out1, used+1))}
				if !hamming {
					branches = append(branches, anyByte(at(i, used+1)), at(state.Out1, used+1))
				}
				c.setBranches(entry, branches)
			}
		}
	}
	return fragment{start: at(part.start, 0)}, accept, nil
}

// The accept is allocated first and this product has no edges into earlier
// expressions. Keep the visited workspace local to this expression.
func approximateAcceptsEmpty(states []nfaState, start, accept int) bool {
	seen := make([]bool, len(states)-accept)
	stack := []int{start}
	for len(stack) != 0 {
		i := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if i < 0 || seen[i-accept] {
			continue
		}
		if i == accept {
			return true
		}
		seen[i-accept] = true
		if states[i].Kind == stateEpsilon {
			stack = append(stack, states[i].Out1, states[i].Out2)
		}
	}
	return false
}
