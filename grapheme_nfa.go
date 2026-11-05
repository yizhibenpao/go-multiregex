package acregexp

import "fmt"

// graphemeNFAStateEstimate is deliberately conservative. It covers the
// Unicode 14.0.0 parser states, one boundary assertion per parser state, and
// one alternation over the grapheme properties for every parser state.
const graphemeNFAStateEstimate = 512

func graphemeTransitionForProperty(state, prop int) (nextState int, boundary bool) {
	if transition, ok := grTransitions[[2]int{state, prop}]; ok {
		return transition[0], transition[1] == grBoundary
	}

	transAnyProp, okAnyProp := grTransitions[[2]int{state, prAny}]
	transAnyState, okAnyState := grTransitions[[2]int{grAny, prop}]
	if okAnyProp && okAnyState {
		nextState = transAnyState[0]
		boundary = transAnyState[1] == grBoundary
		if transAnyProp[2] < transAnyState[2] {
			boundary = transAnyProp[1] == grBoundary
		}
		return nextState, boundary
	}
	if okAnyProp {
		return transAnyProp[0], transAnyProp[1] == grBoundary
	}
	if okAnyState {
		return transAnyState[0], transAnyState[1] == grBoundary
	}
	return grAny, true
}

func (c *nfaCompiler) compileGrapheme() (fragment, error) {
	const parserStateCount = grRIEven + 1
	const firstProperty = prAny
	const lastProperty = prExtendedPictographic

	nodes := make([]int, parserStateCount)
	for state := 0; state < parserStateCount; state++ {
		if err := c.checkContext(); err != nil {
			return fragment{}, err
		}
		nodes[state] = c.newState(nfaState{Kind: stateEpsilon, Out1: -1, Out2: -1})
	}

	boundaries := make([]patch, 0, parserStateCount)
	for state := 0; state < parserStateCount; state++ {
		if err := c.checkContext(); err != nil {
			return fragment{}, err
		}
		assert := c.newState(nfaState{
			Kind:   stateAssert,
			Out1:   -1,
			Out2:   -1,
			Assert: assertGraphemeBoundary,
			Rune:   rune(state),
		})
		notBoundary := c.newState(nfaState{
			Kind:   stateAssert,
			Out1:   -1,
			Out2:   -1,
			Assert: assertNotGraphemeBoundary,
			Rune:   rune(state),
		})
		branches := -1
		for prop := lastProperty; prop >= firstProperty; prop-- {
			if err := c.checkContext(); err != nil {
				return fragment{}, err
			}
			nextState, _ := graphemeTransitionForProperty(state, prop)
			char := c.newState(nfaState{
				Kind:    stateChar,
				Out1:    nodes[nextState],
				Out2:    -1,
				Special: specialGraphemePropertyBase + rune(prop),
			})
			if branches < 0 {
				branches = char
			} else {
				branches = c.newState(nfaState{
					Kind: stateEpsilon,
					Out1: char,
					Out2: branches,
				})
			}
		}
		if branches < 0 {
			return fragment{}, fmt.Errorf("acregexp: grapheme property table is empty")
		}
		c.states[nodes[state]].Out1 = assert
		c.states[notBoundary].Out1 = branches
		c.states[nodes[state]].Out2 = notBoundary
		boundaries = append(boundaries, patch{state: assert, slot: 1})
	}

	root := -1
	for prop := lastProperty; prop >= firstProperty; prop-- {
		if err := c.checkContext(); err != nil {
			return fragment{}, err
		}
		nextState, _ := graphemeTransitionForProperty(grAny, prop)
		char := c.newState(nfaState{
			Kind:    stateChar,
			Out1:    nodes[nextState],
			Out2:    -1,
			Special: specialGraphemePropertyBase + rune(prop),
		})
		if root < 0 {
			root = char
		} else {
			root = c.newState(nfaState{
				Kind: stateEpsilon,
				Out1: char,
				Out2: root,
			})
		}
	}
	if root < 0 {
		return fragment{}, fmt.Errorf("acregexp: grapheme property table is empty")
	}
	start := c.newState(nfaState{
		Kind:   stateAssert,
		Out1:   root,
		Out2:   -1,
		Assert: assertGraphemeStart,
	})
	return fragment{start: start, outs: boundaries}, nil
}
