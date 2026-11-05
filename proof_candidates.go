package acregexp

import "regexp/syntax"

// A representative word is only a proposal, never evidence. In particular,
// choosing the empty arm in (ab|a)b proposes "ab" across the concat boundary;
// the product automaton, not this choice, decides whether it is necessary.
func literalCandidates(a RuleAnalysis, rx *syntax.Regexp, utf8Mode bool, special specialTokens) []LiteralProof {
	var out []LiteralProof
	seen := make(map[string]bool)
	add := func(value Literal) {
		if len(value) != 0 && !seen[string(value)] {
			seen[string(value)] = true
			out = append(out, LiteralProof{Literal: value})
		}
	}
	add(a.FixedPrefix)
	add(a.FixedSuffix)
	for _, value := range a.RequiredLiterals {
		add(value)
	}
	for _, value := range a.GuardAtoms {
		add(value)
	}
	if word, ok := representativeWord(rx, utf8Mode, special, defaultMaxProofStates); ok {
		add(word)
	}
	return out
}

func representativeWord(rx *syntax.Regexp, utf8Mode bool, special specialTokens, limit int) (Literal, bool) {
	if rx == nil {
		return nil, true
	}
	switch rx.Op {
	case syntax.OpNoMatch:
		return nil, false
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine,
		syntax.OpBeginText, syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary,
		syntax.OpStar, syntax.OpQuest:
		return nil, true
	case syntax.OpCapture, syntax.OpPlus:
		return representativeWord(rx.Sub[0], utf8Mode, special, limit)
	case syntax.OpLiteral:
		var out Literal
		for _, r := range rx.Rune {
			switch special.kind(r) {
			case specialGraphemeToken:
				return nil, false
			case specialCRNotLF, specialResetStart, specialEndBeforeFinalNL:
				continue
			case specialHorizontal:
				r = '\t'
			case specialVertical:
				r = '\n'
			case specialNotHorizontal, specialNotVertical, specialAnyByte:
				r = 0
			}
			part := Literal{byte(r)}
			if utf8Mode {
				part = Literal(string(r))
			} else if r < 0 || r > 255 {
				return nil, false
			}
			if len(part) > limit-len(out) {
				return nil, false
			}
			out = append(out, part...)
		}
		return out, true
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		if limit < 1 {
			return nil, false
		}
		return Literal{0}, true
	case syntax.OpCharClass:
		if len(rx.Rune) == 0 {
			return nil, false
		}
		return representativeWord(&syntax.Regexp{Op: syntax.OpLiteral, Rune: rx.Rune[:1]}, utf8Mode, special, limit)
	case syntax.OpConcat:
		var out Literal
		for _, sub := range rx.Sub {
			part, ok := representativeWord(sub, utf8Mode, special, limit-len(out))
			if !ok {
				return nil, false
			}
			out = append(out, part...)
		}
		return out, true
	case syntax.OpAlternate:
		var best Literal
		found := false
		for _, sub := range rx.Sub {
			part, ok := representativeWord(sub, utf8Mode, special, limit)
			if ok && (!found || len(part) < len(best)) {
				best, found = part, true
			}
		}
		return best, found
	case syntax.OpRepeat:
		if rx.Min == 0 {
			return nil, true
		}
		part, ok := representativeWord(rx.Sub[0], utf8Mode, special, limit/rx.Min)
		if !ok {
			return nil, false
		}
		out := make(Literal, 0, len(part)*rx.Min)
		for i := 0; i < rx.Min; i++ {
			out = append(out, part...)
		}
		return out, true
	default:
		return nil, false
	}
}
